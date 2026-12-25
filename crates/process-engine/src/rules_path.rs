use std::collections::HashMap;
use crate::models::{AnomalyDetail, Confidence, ProcInfo};

const FORBIDDEN_UNIX_PREFIXES: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/"];
const FORBIDDEN_WIN_MARKERS: &[&str] = &[
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "/appdata/local/temp/",
    "/windows/temp/",
    "/users/public/",
];

fn match_forbidden_dir(exe_lower: &str) -> Option<&'static str> {
    if let Some(&prefix) = FORBIDDEN_UNIX_PREFIXES.iter().find(|&&p| exe_lower.starts_with(p)) {
        return Some(prefix);
    }
    FORBIDDEN_WIN_MARKERS.iter().copied().find(|&m| exe_lower.contains(m))
}
const SAFE_DOT_SEGMENTS: &[&str] = &[
    ".venv", ".nvm", ".cargo", ".npm", ".local", ".cache", ".rustup",
    ".vscode-server", ".config", ".pyenv", ".pnpm", ".bun", ".yarn",
];
const OBFUSCATION_PATTERNS: &[&str] = &[
    "base64 -d", "base64 --decode", "eval($_", "iex(", "fromcharcode", "/dev/tcp/", "/dev/udp/",
    ">${ifs}", "${ifs}", "downloadstring", "invoke-expression", "bypass -enc", "hidden -enc"
];

const BENIGN_DESKTOP_DAEMONS: &[&str] = &[
    "gnome-shell", "gnome-session", "gnome-session-binary", "gnome-session-ctl",
    "gnome-keyring-daemon", "gnome-terminal-server", "mutter", "xwayland", "xorg",
    "kwin_x11", "kwin_wayland", "plasmashell", "kded5", "kded6", "kglobalaccel",
    "systemd", "systemd-journald", "systemd-udevd", "systemd-logind", "systemd-resolved",
    "dbus-daemon", "dbus-broker", "dbus-launch",
    "pipewire", "pipewire-pulse", "wireplumber", "pulseaudio",
    "gdm", "gdm3", "gdm-session-worker", "sddm", "lightdm", "polkitd",
    "at-spi-bus-launcher", "at-spi2-registryd", "dconf-service", "ibus-daemon",
    "flatpak-dbus-proxy", "flatpak-portal", "snapd", "packagekitd", "fwupd", "upowerd", "udisksd",
    "networkmanager", "wpa_supplicant", "avahi-daemon", "cupsd", "bluetoothd", "thermald",
    "dockerd", "containerd", "containerd-shim", "containerd-shim-runc-v2", "podman", "conmon",
    "sshd", "cron", "crond", "chronyd", "ntpd", "rsyslogd", "nix-daemon", "ollama",
    "code", "codium", "cursor", "electron", "spotify", "discord", "slack", "telegram-desktop",
    "vlc", "gimp", "blender", "obs", "nautilus", "dolphin", "thunar", "konsole", "alacritty", "kitty", "tmux", "screen",
    "svchost", "explorer", "services", "lsass", "csrss", "wininit", "winlogon", "dwm",
    "smss", "spoolsv", "searchhost", "searchindexer", "taskhostw", "msmpeng", "smartscreen",
    "onedrive", "conhost", "windowsterminal", "wt", "fontdrvhost",
    "launchd", "kernel_task", "windowserver", "finder", "dock", "mds", "mds_stores",
    "mdworker", "cfprefsd", "loginwindow", "spotlight", "controlcenter", "notificationcenter",
    "trustd", "coreaudiod", "coreservicesd", "configd", "fseventsd", "airportd",
    "diskarbitrationd", "distnoted", "syslogd", "notifyd", "kextd", "opendirectoryd",
];

fn is_exempt_proc(proc: &ProcInfo) -> bool {
    if proc.pid == std::process::id() {
        return true;
    }
    let raw_name = proc.name.to_lowercase();
    let name_lower = raw_name.strip_suffix(".exe").unwrap_or(&raw_name);
    let exe_lower = proc.exe.as_deref().unwrap_or("").to_lowercase();
    if name_lower.contains("aegis-guard")
        || name_lower.contains("aegis_guard")
        || name_lower.contains("aegis-process-engine")
        || name_lower.contains("aegis-network-observer")
        || name_lower.contains("aegis-installer")
        || exe_lower.contains("aegis-guard")
        || exe_lower.contains("aegis-process-engine")
        || exe_lower.contains("aegis-network-observer")
        || exe_lower.starts_with("/tmp/.mount_")
        || exe_lower.starts_with("/snap/")
        || exe_lower.starts_with("/var/lib/flatpak/")
        || exe_lower.starts_with("/nix/store/")
    {
        return true;
    }
    if BENIGN_DESKTOP_DAEMONS.contains(&name_lower)
        || name_lower.starts_with("gsd-")
        || name_lower.starts_with("gvfs")
        || name_lower.starts_with("xdg-")
        || name_lower.starts_with("flatpak-")
        || name_lower.starts_with("systemd-")
        || name_lower.starts_with("webkit")
    {
        return true;
    }
    false
}

pub struct PathRuleEngine;

impl PathRuleEngine {
    pub fn new() -> Self { Self }

    pub fn evaluate(&self, proc: &ProcInfo, known: &HashMap<u32, ProcInfo>) -> Option<AnomalyDetail> {
        if is_exempt_proc(proc) {
            return None;
        }
        let ancestors = self.build_ancestors(proc.ppid, known);
        if let Some(d) = self.path_001(proc, &ancestors) { return Some(d); }
        if let Some(d) = self.path_002(proc, &ancestors) { return Some(d); }
        if let Some(d) = self.path_004(proc, &ancestors) { return Some(d); }
        if let Some(d) = self.arg_001(proc, &ancestors)  { return Some(d); }
        if let Some(d) = self.arg_003(proc, &ancestors)  { return Some(d); }
        if let Some(d) = self.env_001(proc, &ancestors)  { return Some(d); }
        if let Some(d) = self.env_002(proc, &ancestors)  { return Some(d); }
        None
    }

    fn path_001(&self, proc: &ProcInfo, ancestors: &[u32]) -> Option<AnomalyDetail> {
        let exe = proc.exe.as_deref()?;
        let exe_lower = exe.to_lowercase();
        if exe_lower.starts_with("/tmp/.mount_") {
            return None;
        }
        let name_lower = proc.name.to_lowercase();
        if matches!(
            name_lower.as_str(),
            "node"|"tsx"|"vite"|"npm"|"npx"|"yarn"|"pnpm"|"bun"|"cargo"|"go"|"pip"|"pip3"|
            "esbuild"|"rustc"|"gcc"|"g++"|"clang"|"make"|"cmake"|"python"|"python3"|"java"|"playwright"
        ) {
            return None;
        }
        let dir = match_forbidden_dir(&exe_lower)?;
        let in_shm = dir == "/dev/shm/";
        Some(AnomalyDetail {
            rule: "PATH-001".into(),
            confidence: if in_shm { Confidence::High } else { Confidence::Low },
            priority_tier: if in_shm { "P2".into() } else { "P4".into() },
            risk_score: if in_shm { 76 } else { 30 },
            reason: format!("Process '{}' (pid {}) is executing from '{}', a writable temporary directory.", proc.name, proc.pid, dir),
            parent_exe: None, ancestors: ancestors.to_vec(),
        })
    }

    fn path_002(&self, proc: &ProcInfo, ancestors: &[u32]) -> Option<AnomalyDetail> {
        let exe = proc.exe.as_deref()?;
        if !exe.starts_with("/proc/") || !exe.contains("/fd/") { return None; }
        Some(AnomalyDetail {
            rule: "PATH-002".into(), confidence: Confidence::High,
            priority_tier: "P2".into(), risk_score: 84,
            reason: format!("Process '{}' (pid {}) appears to be executing from '{}'. Matches memfd_create() execution.", proc.name, proc.pid, exe),
            parent_exe: None, ancestors: ancestors.to_vec(),
        })
    }

    fn path_004(&self, proc: &ProcInfo, ancestors: &[u32]) -> Option<AnomalyDetail> {
        let exe = proc.exe.as_deref()?;
        let exe_lower = exe.to_lowercase();
        if exe_lower.starts_with("/tmp/.mount_") {
            return None;
        }
        let has_traversal = exe.contains("/../")
            || exe.contains("/./")
            || exe.contains("\\..\\")
            || exe.contains("\\.\\");
        let hidden_in_tmp = match_forbidden_dir(&exe_lower).is_some()
            && exe_lower
                .split(['/', '\\'])
                .any(|seg| seg.starts_with('.') && seg.len() > 1 && !SAFE_DOT_SEGMENTS.contains(&seg));
        if !has_traversal && !hidden_in_tmp { return None; }
        Some(AnomalyDetail {
            rule: "PATH-004".into(), confidence: Confidence::Medium,
            priority_tier: "P3".into(), risk_score: 52,
            reason: format!("Process '{}' (pid {}) path '{}' contains traversal or hidden temp segment.", proc.name, proc.pid, exe),
            parent_exe: None, ancestors: ancestors.to_vec(),
        })
    }

    fn arg_001(&self, proc: &ProcInfo, ancestors: &[u32]) -> Option<AnomalyDetail> {
        if proc.cmdline.is_empty() { return None; }
        let name_lower = proc.name.to_lowercase();
        let full_cmd = proc.cmdline.join(" ");
        let lower = full_cmd.to_lowercase();
        let critical_pipe = lower.contains("/dev/tcp/") || lower.contains("/dev/udp/");
        if !critical_pipe && matches!(name_lower.as_str(), "node"|"vite"|"tsx"|"esbuild"|"webpack"|"vitest"|"jest"|"tsc"|"cargo"|"go"|"playwright") {
            return None;
        }
        let hit = OBFUSCATION_PATTERNS.iter().find(|&&pat| lower.contains(pat))?;
        Some(AnomalyDetail {
            rule: "ARG-001".into(),
            confidence: if critical_pipe { Confidence::High } else { Confidence::Low },
            priority_tier: if critical_pipe { "P1".into() } else { "P3".into() },
            risk_score: if critical_pipe { 92 } else { 38 },
            reason: format!("Process '{}' (pid {}) has command-line indicator '{}': `{}`.", proc.name, proc.pid, hit, truncate(&full_cmd, 120)),
            parent_exe: None, ancestors: ancestors.to_vec(),
        })
    }

    fn arg_003(&self, proc: &ProcInfo, ancestors: &[u32]) -> Option<AnomalyDetail> {
        if proc.cmdline.is_empty() { return None; }
        let argv0 = &proc.cmdline[0];
        if argv0.trim().is_empty() && !argv0.is_empty() {
            return Some(AnomalyDetail {
                rule: "ARG-003".into(), confidence: Confidence::Medium,
                priority_tier: "P3".into(), risk_score: 56,
                reason: format!("Process '{}' (pid {}) has whitespace-only argv[0].", proc.name, proc.pid),
                parent_exe: None, ancestors: ancestors.to_vec(),
            });
        }
        None
    }

    fn env_001(&self, proc: &ProcInfo, ancestors: &[u32]) -> Option<AnomalyDetail> {
        let env = read_environ(proc.pid)?;
        let ld_preload = env.iter().find(|line| line.starts_with("LD_PRELOAD="))?;
        let value = ld_preload.trim_start_matches("LD_PRELOAD=");
        if value.is_empty() { return None; }
        // Only flag LD_PRELOAD pointing to volatile/untrusted writable paths or hidden shared libs
        let suspicious = value.split([':', ' ']).filter(|s| !s.is_empty()).any(|lib| {
            let l = lib.to_lowercase();
            let base = l.rsplit('/').next().unwrap_or("");
            l.starts_with("/tmp/")
                || l.starts_with("/dev/shm/")
                || l.starts_with("/var/tmp/")
                || l.starts_with("/run/user/")
                || (base.starts_with('.') && l.ends_with(".so"))
        });
        if !suspicious { return None; }
        Some(AnomalyDetail {
            rule: "ENV-001".into(), confidence: Confidence::High,
            priority_tier: "P2".into(), risk_score: 80,
            reason: format!("Process '{}' (pid {}) has volatile/untrusted LD_PRELOAD set to '{}'.", proc.name, proc.pid, truncate(value, 80)),
            parent_exe: None, ancestors: ancestors.to_vec(),
        })
    }

    fn env_002(&self, proc: &ProcInfo, ancestors: &[u32]) -> Option<AnomalyDetail> {
        let env = read_environ(proc.pid)?;
        let path_var = env.iter().find(|line| line.starts_with("PATH="))?;
        let value = path_var.trim_start_matches("PATH=");
        // Note: Do NOT match empty segments (trailing ':' in distro login PATH) to avoid desktop session false positives
        let bad: Vec<&str> = value.split(':').filter(|seg| {
            *seg == "." || seg.starts_with("/tmp") || seg.starts_with("/var/tmp") || seg.starts_with("/dev/shm")
        }).collect();
        if bad.is_empty() { return None; }
        Some(AnomalyDetail {
            rule: "ENV-002".into(), confidence: Confidence::Medium,
            priority_tier: "P3".into(), risk_score: 45,
            reason: format!("Process '{}' (pid {}) has writable segments in PATH: {:?}.", proc.name, proc.pid, bad),
            parent_exe: None, ancestors: ancestors.to_vec(),
        })
    }

    fn build_ancestors(&self, mut ppid: u32, known: &HashMap<u32, ProcInfo>) -> Vec<u32> {
        let mut chain = Vec::new();
        let mut seen = std::collections::HashSet::new();
        while ppid > 1 && !seen.contains(&ppid) {
            seen.insert(ppid); chain.push(ppid);
            ppid = known.get(&ppid).map(|p| p.ppid).unwrap_or(0);
        }
        chain
    }
}

impl Default for PathRuleEngine { fn default() -> Self { Self::new() } }

fn read_environ(pid: u32) -> Option<Vec<String>> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read(format!("/proc/{}/environ", pid)).ok()?;
        Some(raw.split(|&b| b == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}
