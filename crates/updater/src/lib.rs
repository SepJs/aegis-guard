use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const ENGINE_VERSION: &str = "6.1.0-ENTERPRISE";
pub const SIGNATURE_DB_VERSION: &str = "2026.12.25.1-ENT";
const GITHUB_API_URL: &str = "https://api.github.com/repos/SepJs/aegis-guard/releases/latest";
const RELEASES_FALLBACK_URL: &str = "https://github.com/SepJs/aegis-guard/releases";
const CACHE_TTL: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateChannel {
    Stable,
    Lts,
    Canary,
}

impl Default for UpdateChannel {
    fn default() -> Self {
        Self::Stable
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoUpdatePolicy {
    pub auto_update_enabled: bool,
    pub auto_apply_updates: bool,
    pub channel: UpdateChannel,
    pub check_interval_hours: u32,
}

impl Default for AutoUpdatePolicy {
    fn default() -> Self {
        Self {
            auto_update_enabled: true,
            auto_apply_updates: false,
            channel: UpdateChannel::Stable,
            check_interval_hours: 6,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformInstallPlan {
    pub platform: String,
    pub arch: String,
    pub package_kind: String,
    pub requires_elevation: bool,
    pub atomic_replace: bool,
    pub command: String,
    pub steps: Vec<String>,
}

pub fn parse_sha256sums(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        let mut parts = trimmed.splitn(2, |c: char| c.is_ascii_whitespace());
        if let (Some(hash), Some(rest)) = (parts.next(), parts.next()) {
            if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                let raw_name = rest.trim().trim_start_matches('*');
                if let Some(base) = Path::new(raw_name).file_name().and_then(|s| s.to_str()) {
                    map.insert(base.to_string(), hash.to_ascii_lowercase());
                }
            }
        }
    }
    map
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn verify_bytes_sha256(bytes: &[u8], expected_hex: &str) -> (bool, String, String) {
    let actual = hex_encode(&Sha256::digest(bytes));
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return (false, actual, expected);
    }
    let ok = ct_eq_bytes(actual.as_bytes(), expected.as_bytes());
    (ok, actual, expected)
}

pub fn plan_platform_update_install(
    platform: &str,
    arch: &str,
    asset_name: &str,
    downloaded_path: &str,
) -> PlatformInstallPlan {
    let lower = asset_name.to_ascii_lowercase();
    let safe_path = if downloaded_path.is_empty() {
        format!("<downloads>/{}", if asset_name.is_empty() { "aegis-update" } else { asset_name })
    } else {
        downloaded_path.to_string()
    };

    if platform == "windows" || platform == "win32" {
        return PlatformInstallPlan {
            platform: platform.into(),
            arch: arch.into(),
            package_kind: "nsis".into(),
            requires_elevation: true,
            atomic_replace: false,
            command: format!("\"{}\" /S /R", safe_path),
            steps: vec![
                "Verify SHA-256 checksum against SHA256SUMS.txt.".into(),
                "Launch signed NSIS Windows Setup Wizard (/S for silent auto-update).".into(),
                "Restart Aegis-Guard background service.".into(),
            ],
        };
    }
    if platform == "macos" || platform == "darwin" {
        return PlatformInstallPlan {
            platform: platform.into(),
            arch: arch.into(),
            package_kind: "dmg".into(),
            requires_elevation: false,
            atomic_replace: true,
            command: format!(
                "hdiutil attach \"{}\" -nobrowse && ditto /Volumes/Aegis-Guard/Aegis-Guard.app /Applications/Aegis-Guard.app && hdiutil detach /Volumes/Aegis-Guard",
                safe_path
            ),
            steps: vec![
                "Verify SHA-256 checksum against SHA256SUMS.txt.".into(),
                "Mount DMG silently and atomically replace /Applications/Aegis-Guard.app.".into(),
                "Detach volume and relaunch Aegis-Guard.".into(),
            ],
        };
    }
    if lower.ends_with(".deb") {
        return PlatformInstallPlan {
            platform: platform.into(),
            arch: arch.into(),
            package_kind: "deb".into(),
            requires_elevation: true,
            atomic_replace: false,
            command: format!("sudo dpkg -i \"{}\"", safe_path),
            steps: vec![
                "Verify SHA-256 checksum.".into(),
                "Upgrade Debian/Ubuntu package with dpkg.".into(),
                "Restart aegis-guard daemon.".into(),
            ],
        };
    }
    if lower.ends_with(".rpm") {
        return PlatformInstallPlan {
            platform: platform.into(),
            arch: arch.into(),
            package_kind: "rpm".into(),
            requires_elevation: true,
            atomic_replace: false,
            command: format!("sudo rpm -Uvh \"{}\"", safe_path),
            steps: vec![
                "Verify SHA-256 checksum.".into(),
                "Upgrade RPM package cleanly.".into(),
                "Restart aegis-guard daemon.".into(),
            ],
        };
    }
    if lower.ends_with(".pkg.tar.zst") {
        return PlatformInstallPlan {
            platform: platform.into(),
            arch: arch.into(),
            package_kind: "pacman".into(),
            requires_elevation: true,
            atomic_replace: false,
            command: format!("sudo pacman -U --noconfirm \"{}\"", safe_path),
            steps: vec![
                "Verify SHA-256 checksum.".into(),
                "Upgrade Arch package via pacman.".into(),
                "Restart aegis-guard daemon.".into(),
            ],
        };
    }
    PlatformInstallPlan {
        platform: platform.into(),
        arch: arch.into(),
        package_kind: "appimage".into(),
        requires_elevation: false,
        atomic_replace: true,
        command: format!("chmod +x \"{}\" && mv -f \"{}\" \"$APPIMAGE\"", safe_path, safe_path),
        steps: vec![
            "Verify SHA-256 checksum against SHA256SUMS.txt.".into(),
            "Mark AppImage executable and atomically replace active binary.".into(),
            "Relaunch Aegis-Guard.".into(),
        ],
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub current_version: String,
    pub engine_version: String,
    pub latest_version: String,
    pub release_url: String,
    pub release_notes: String,
    pub update_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_asset_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksums_url: Option<String>,
    pub checked_at: i64,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default = "default_true")]
    pub auto_update_enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: String,
    body: Option<String>,
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

static UPDATE_CACHE: OnceLock<Mutex<Option<(Instant, UpdateInfo)>>> = OnceLock::new();

fn cache() -> &'static Mutex<Option<(Instant, UpdateInfo)>> {
    UPDATE_CACHE.get_or_init(|| Mutex::new(None))
}

fn is_safe_github_url(raw: &str) -> bool {
    if !raw.starts_with("https://") {
        return false;
    }
    let without_scheme = &raw["https://".len()..];
    let host = without_scheme.split('/').next().unwrap_or("").to_ascii_lowercase();
    matches!(
        host.as_str(),
        "github.com" | "objects.githubusercontent.com" | "release-assets.githubusercontent.com"
    )
}

fn select_platform_assets(assets: &[GithubAsset]) -> (Option<String>, Option<String>, Option<String>) {
    let checksums_url = assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("sha256sums.txt") && is_safe_github_url(&a.browser_download_url))
        .map(|a| a.browser_download_url.clone());

    let safe_assets: Vec<&GithubAsset> = assets
        .iter()
        .filter(|a| is_safe_github_url(&a.browser_download_url))
        .collect();

    let pick = |predicate: &dyn Fn(&str) -> bool| -> Option<&GithubAsset> {
        safe_assets.iter().copied().find(|a| predicate(&a.name.to_ascii_lowercase()))
    };

    let chosen = if cfg!(target_os = "macos") {
        pick(&|n| n.contains("universal") && n.ends_with(".dmg"))
            .or_else(|| {
                if cfg!(target_arch = "aarch64") {
                    pick(&|n| (n.contains("arm64") || n.contains("aarch64")) && n.ends_with(".dmg"))
                } else {
                    pick(&|n| (n.contains("x86_64") || n.contains("amd64") || n.contains("x64")) && n.ends_with(".dmg"))
                }
            })
            .or_else(|| pick(&|n| n.ends_with(".dmg")))
    } else if cfg!(target_os = "windows") {
        if cfg!(target_arch = "x86") {
            pick(&|n| (n.contains("win32") || n.contains("i686") || n.contains("x86")) && (n.ends_with(".exe") || n.ends_with(".msi") || n.ends_with(".zip")))
                .or_else(|| pick(&|n| n.ends_with(".exe") || n.ends_with(".msi")))
        } else {
            pick(&|n| (n.contains("win64") || n.contains("x64") || n.contains("x86_64") || n.contains("amd64")) && (n.ends_with(".exe") || n.ends_with(".msi")))
                .or_else(|| pick(&|n| (n.contains("win64") || n.contains("x64") || n.contains("x86_64")) && n.ends_with(".zip")))
                .or_else(|| pick(&|n| n.ends_with(".exe") || n.ends_with(".msi")))
        }
    } else {
        pick(&|n| n.ends_with(".appimage"))
            .or_else(|| pick(&|n| n.ends_with(".deb")))
            .or_else(|| pick(&|n| n.ends_with(".rpm")))
            .or_else(|| pick(&|n| n.ends_with(".pkg.tar.zst")))
    };

    (
        chosen.map(|a| a.browser_download_url.clone()),
        chosen.map(|a| a.name.clone()),
        checksums_url,
    )
}

fn offline_info(error_msg: String) -> UpdateInfo {
    UpdateInfo {
        current_version: CURRENT_VERSION.into(),
        engine_version: ENGINE_VERSION.into(),
        latest_version: CURRENT_VERSION.into(),
        release_url: RELEASES_FALLBACK_URL.into(),
        release_notes: String::new(),
        update_available: false,
        published_at: None,
        download_url: None,
        download_asset_name: None,
        checksums_url: None,
        checked_at: now_millis(),
        source: "offline".into(),
        error: Some(error_msg),
        auto_update_enabled: true,
    }
}

pub async fn check_update() -> Result<UpdateInfo> {
    check_update_with_options(false).await
}

pub async fn check_update_with_options(force: bool) -> Result<UpdateInfo> {
    if !force {
        if let Ok(guard) = cache().lock() {
            if let Some((fetched_at, ref info)) = *guard {
                if fetched_at.elapsed() < CACHE_TTL {
                    let mut cached = info.clone();
                    cached.source = "cache".into();
                    return Ok(cached);
                }
            }
        }
    }

    debug!(force, "checking for update against GitHub API");
    let client = reqwest::Client::builder()
        .user_agent(format!("aegis-guard/{}", CURRENT_VERSION))
        .timeout(Duration::from_secs(8))
        .build()?;

    let resp = match client
        .get(GITHUB_API_URL)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "update check network failure");
            return Ok(offline_info(format!("Network unreachable: {}", e)));
        }
    };

    let status = resp.status();
    if status.as_u16() == 403 || status.as_u16() == 429 {
        let msg = "GitHub API rate limit reached. Try again later.".to_string();
        return Ok(offline_info(msg));
    }
    if status.as_u16() == 404 {
        let msg = "No published GitHub release found yet.".to_string();
        return Ok(offline_info(msg));
    }
    if !status.is_success() {
        let msg = format!("GitHub API returned HTTP {}.", status.as_u16());
        return Ok(offline_info(msg));
    }

    let release: GithubRelease = resp
        .json()
        .await
        .map_err(|e| anyhow!("Invalid GitHub release payload: {}", e))?;

    let latest_raw = release.tag_name.trim().trim_start_matches(['v', 'V']);
    let latest = semver::Version::parse(latest_raw)
        .map_err(|e| anyhow!("Invalid release tag '{}': {}", release.tag_name, e))?;
    let current = semver::Version::parse(CURRENT_VERSION)?;
    let update_available = latest > current;

    let (download_url, download_asset_name, checksums_url) = select_platform_assets(&release.assets);
    let safe_release_url = if is_safe_github_url(&release.html_url) {
        release.html_url
    } else {
        RELEASES_FALLBACK_URL.into()
    };

    let notes_preview = release
        .body
        .unwrap_or_default()
        .trim()
        .chars()
        .take(420)
        .collect::<String>();

    let info = UpdateInfo {
        current_version: CURRENT_VERSION.into(),
        engine_version: ENGINE_VERSION.into(),
        latest_version: latest.to_string(),
        release_url: safe_release_url,
        release_notes: notes_preview,
        update_available,
        published_at: release.published_at,
        download_url,
        download_asset_name,
        checksums_url,
        checked_at: now_millis(),
        source: "github".into(),
        error: None,
        auto_update_enabled: true,
    };

    if update_available {
        info!(current = CURRENT_VERSION, latest = %latest, "update available");
    } else {
        debug!(version = CURRENT_VERSION, "already up to date");
    }

    if let Ok(mut guard) = cache().lock() {
        *guard = Some((Instant::now(), info.clone()));
    }

    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_parse_and_verify() {
        let data = b"aegis-guard-release-1.3.1";
        let expected = hex_encode(&Sha256::digest(data));
        let sums = format!("{}  dist/Aegis-Guard_1.3.1_amd64.AppImage\n", expected);
        let parsed = parse_sha256sums(&sums);
        assert_eq!(parsed.get("Aegis-Guard_1.3.1_amd64.AppImage"), Some(&expected));
        assert!(verify_bytes_sha256(data, &expected).0);
        assert!(!verify_bytes_sha256(b"tampered", &expected).0);
        assert!(!verify_bytes_sha256(data, "bad").0);
    }

    #[test]
    fn install_planner_selects_native_os_strategy() {
        let win = plan_platform_update_install("windows", "x86_64", "Aegis-Guard_1.3.1_x64-setup.exe", "C:\\tmp\\setup.exe");
        assert_eq!(win.package_kind, "nsis");
        assert!(win.command.contains("/S"));
        let mac = plan_platform_update_install("macos", "aarch64", "Aegis-Guard_1.3.1_universal.dmg", "/tmp/a.dmg");
        assert_eq!(mac.package_kind, "dmg");
        assert!(mac.atomic_replace);
        let deb = plan_platform_update_install("linux", "x86_64", "aegis_1.3.1_amd64.deb", "/tmp/a.deb");
        assert_eq!(deb.package_kind, "deb");
    }
}
