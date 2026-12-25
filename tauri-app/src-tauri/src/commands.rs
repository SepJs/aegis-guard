use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;
use tauri::{AppHandle, Emitter, State};

use active_defense::{
    audit::AuditEntry,
    models::{ActionKind, ActionRequest, ActionResult},
    whitelist::WhitelistEntry,
};
use deception::canary::CanaryToken;
use entropy::models::{ScanRequest, ScanSummary};
use journal::export;
use journal::models::{Severity, ThreatIncident};
use threat_intel::ioc::IocStats;
use threat_intel::models::IocMatch;
use updater::UpdateInfo;

use crate::state::{
    AppState, AutoPruneConfig, MalwareScanResult, NetDefenseConfig, PacketInspectorConfig,
    SystemSettings,
};

type Res<T> = Result<T, String>;
fn je(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

fn read_bounded_file(path: &std::path::Path, max_bytes: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let cap = (meta.len().min(max_bytes)) as usize;
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    Some(buf)
}

// ── Journal commands ──────────────────────────────────────────────────────────

#[tauri::command]
pub fn list_incidents(
    limit: u32,
    offset: u32,
    state: State<'_, Arc<AppState>>,
) -> Res<Vec<ThreatIncident>> {
    state
        .journal
        .lock()
        .map_err(je)?
        .list_incidents(limit, offset)
        .map_err(je)
}

#[tauri::command]
pub fn list_debug_log(
    limit: u32,
    offset: u32,
    state: State<'_, Arc<AppState>>,
) -> Res<Vec<journal::models::DebugEntry>> {
    state
        .journal
        .lock()
        .map_err(je)?
        .list_debug(limit, offset)
        .map_err(je)
}

#[tauri::command]
pub fn resolve_incident(
    id: String,
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Res<()> {
    state
        .journal
        .lock()
        .map_err(je)?
        .resolve_incident(&id)
        .map_err(je)?;
    let _ = app.emit("incident-resolved", &serde_json::json!({ "id": id }));
    Ok(())
}

#[tauri::command]
pub fn resolve_all_incidents(
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Res<usize> {
    let count = state
        .journal
        .lock()
        .map_err(je)?
        .resolve_all_incidents()
        .map_err(je)?;
    let _ = app.emit("incidents-resolved-all", &serde_json::json!({ "count": count }));
    Ok(count)
}

#[tauri::command]
pub fn clear_incidents(
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Res<usize> {
    let count = state
        .journal
        .lock()
        .map_err(je)?
        .clear_incidents()
        .map_err(je)?;
    let _ = app.emit("incidents-cleared", &serde_json::json!({ "count": count }));
    Ok(count)
}

#[tauri::command]
pub fn count_open(state: State<'_, Arc<AppState>>) -> Res<u32> {
    state.journal.lock().map_err(je)?.count_open().map_err(je)
}

#[tauri::command]
pub fn export_markdown(state: State<'_, Arc<AppState>>) -> Res<String> {
    let inc = state
        .journal
        .lock()
        .map_err(je)?
        .list_incidents(1000, 0)
        .map_err(je)?;
    Ok(export::to_markdown(&inc, "Aegis-Guard Threat Report"))
}

#[tauri::command]
pub fn export_json(state: State<'_, Arc<AppState>>) -> Res<String> {
    let inc = state
        .journal
        .lock()
        .map_err(je)?
        .list_incidents(1000, 0)
        .map_err(je)?;
    export::to_json(&inc).map_err(je)
}

// ── Entropy commands ──────────────────────────────────────────────────────────

#[tauri::command]
pub async fn scan_entropy(
    request: Option<ScanRequest>,
    path: Option<String>,
    content: Option<serde_json::Value>,
) -> Res<ScanSummary> {
    let sample_path = request
        .as_ref()
        .map(|r| r.path.clone())
        .or(path)
        .unwrap_or_else(|| "uploaded_sample.bin".into());

    if let Some(c) = content {
        let bytes = extract_bytes(&c);
        if !bytes.is_empty() {
            return tokio::task::spawn_blocking(move || entropy::scan_bytes(&sample_path, &bytes))
                .await
                .map_err(je);
        }
    }

    let req = if let Some(r) = request {
        r
    } else {
        ScanRequest {
            path: sample_path,
            max_bytes: 32 * 1024 * 1024,
            recursive: true,
        }
    };
    tokio::task::spawn_blocking(move || entropy::scan_path(req).map_err(je))
        .await
        .map_err(je)?
}

// ── Updater commands ──────────────────────────────────────────────────────────

#[tauri::command]
pub async fn check_update(
    force: Option<bool>,
    state: State<'_, Arc<AppState>>,
) -> Res<UpdateInfo> {
    let mut info = updater::check_update_with_options(force.unwrap_or(false))
        .await
        .map_err(je)?;
    let auto_on = state
        .settings
        .lock()
        .map(|s| s.auto_update_enabled)
        .unwrap_or(true);
    info.auto_update_enabled = auto_on;
    Ok(info)
}

#[tauri::command]
pub fn set_auto_update(enabled: bool, state: State<'_, Arc<AppState>>) -> Res<bool> {
    if let Ok(mut s) = state.settings.lock() {
        s.auto_update_enabled = enabled;
        state.save_persisted("system_settings.json", &*s);
    }
    Ok(enabled)
}

#[tauri::command]
pub fn apply_update() -> Res<serde_json::Value> {
    let matcher = threat_intel::ThreatMatcher::new().map_err(je)?;
    let count = matcher.reload().map_err(je)?;
    Ok(serde_json::json!({
        "status": "applied",
        "app_version": env!("CARGO_PKG_VERSION"),
        "engine_version": "4.6.0",
        "reloaded_indicators": count,
        "message": format!("Engine signatures and threat intel rulesets refreshed ({} indicators active).", count)
    }))
}

// ── Active Defense commands ───────────────────────────────────────────────────

#[tauri::command]
pub fn generate_challenge(pid: u32, action: String) -> Res<String> {
    Ok(format!("CONFIRM-{}-{}", action.to_uppercase(), pid))
}

#[tauri::command]
pub async fn execute_action(
    pid: u32,
    process_name: String,
    exe_path: Option<String>,
    action: String,
    incident_id: Option<String>,
    challenge: String,
    note: String,
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Res<ActionResult> {
    let expected = format!("CONFIRM-{}-{}", action.to_uppercase(), pid);
    if challenge.trim() != expected {
        return Err(format!(
            "Invalid challenge token. Expected '{}', got '{}'.",
            expected,
            challenge.trim()
        ));
    }
    let kind = match action.as_str() {
        "kill" => ActionKind::Kill,
        "quarantine" => ActionKind::Quarantine,
        "lift_quarantine" => ActionKind::LiftQuarantine,
        "whitelist" => ActionKind::Whitelist,
        other => return Err(format!("Unknown action: {}", other)),
    };
    let inc_id = incident_id.clone();
    let req = ActionRequest {
        pid,
        process_name,
        exe_path,
        kind,
        incident_id,
        challenge: challenge.clone(),
        note,
    };
    let res = state
        .response_engine
        .execute(req)
        .await
        .map_err(|e| e.to_string())?;
    if let Some(ref id) = inc_id {
        if let Ok(j) = state.journal.lock() {
            let _ = j.resolve_incident(id);
        }
        let _ = app.emit("incident-resolved", &serde_json::json!({ "id": id }));
    }
    Ok(res)
}

#[tauri::command]
pub fn list_audit_log(
    limit: u32,
    offset: u32,
    state: State<'_, Arc<AppState>>,
) -> Res<Vec<AuditEntry>> {
    state
        .response_engine
        .audit_log()
        .list(limit, offset)
        .map_err(je)
}

#[tauri::command]
pub fn verify_audit_chain(state: State<'_, Arc<AppState>>) -> Res<Vec<String>> {
    state
        .response_engine
        .audit_log()
        .verify_chain()
        .map_err(je)
}

#[tauri::command]
pub fn list_whitelist(state: State<'_, Arc<AppState>>) -> Res<Vec<WhitelistEntry>> {
    Ok(state.response_engine.whitelist().list())
}

#[tauri::command]
pub fn remove_from_whitelist(pid: u32, state: State<'_, Arc<AppState>>) -> Res<bool> {
    state
        .response_engine
        .whitelist()
        .remove(pid)
        .map_err(je)
}

// ── Threat Intel + Canary + Behavioral commands ───────────────────────────────

#[tauri::command]
pub fn get_ioc_stats() -> Res<IocStats> {
    threat_intel::ThreatMatcher::new()
        .map(|m| m.stats())
        .map_err(je)
}

#[tauri::command]
pub fn check_ioc_manual(value: String, context: String) -> Res<Option<IocMatch>> {
    let matcher = threat_intel::ThreatMatcher::new().map_err(je)?;
    if let Some(m) = matcher.check_ip(&value, &context) {
        return Ok(Some(m));
    }
    if let Some(m) = matcher.check_domain(&value, &context) {
        return Ok(Some(m));
    }
    if let Some(m) = matcher.check_hash(&value, &context) {
        return Ok(Some(m));
    }
    Ok(None)
}

#[tauri::command]
pub fn list_threat_intel() -> Res<Vec<threat_intel::models::ThreatEntry>> {
    let matcher = threat_intel::ThreatMatcher::new().map_err(je)?;
    Ok(matcher.list_entries())
}

#[tauri::command(rename_all = "snake_case")]
pub fn add_custom_ioc(
    ioc: String,
    kind: String,
    threat_type: Option<String>,
    confidence: Option<u8>,
    state: State<'_, Arc<AppState>>,
) -> Res<threat_intel::models::ThreatEntry> {
    let raw = ioc.trim().to_lowercase();
    let kind_l = kind.trim().to_lowercase();
    if raw.is_empty() {
        return Err("Indicator value cannot be empty.".into());
    }
    let parsed_kind = match kind_l.as_str() {
        "ip" => {
            if raw.parse::<std::net::IpAddr>().is_err() {
                return Err(format!("Invalid IP address: '{}'", raw));
            }
            threat_intel::models::IocKind::Ip
        }
        "cidr" => {
            let parts: Vec<&str> = raw.split('/').collect();
            let valid_cidr = parts.len() == 2
                && parts[0].parse::<std::net::Ipv4Addr>().is_ok()
                && parts[1].parse::<u8>().map(|p| p <= 32).unwrap_or(false);
            if !valid_cidr {
                return Err(format!("Invalid IPv4 CIDR subnet (expected e.g. 198.51.100.0/24): '{}'", raw));
            }
            threat_intel::models::IocKind::Cidr
        }
        "domain" => {
            let valid_domain = raw.contains('.')
                && !raw.starts_with('.')
                && !raw.ends_with('.')
                && raw.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
            if !valid_domain {
                return Err(format!("Invalid domain indicator: '{}'", raw));
            }
            threat_intel::models::IocKind::Domain
        }
        "sha256" => {
            if raw.len() != 64 || !raw.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("Invalid SHA-256 hex digest (expected 64 hex characters).".into());
            }
            threat_intel::models::IocKind::Sha256
        }
        "md5" => {
            if raw.len() != 32 || !raw.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("Invalid MD5 hex digest (expected 32 hex characters).".into());
            }
            threat_intel::models::IocKind::Md5
        }
        other => return Err(format!("Unsupported IOC kind: '{}'", other)),
    };
    let threat_label = threat_type
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "custom_ioc".into());
    let entry = threat_intel::models::ThreatEntry {
        ioc: raw.clone(),
        kind: parsed_kind,
        feed: "custom_local".into(),
        threat_type: threat_label.clone(),
        confidence: confidence.unwrap_or(90).clamp(10, 100),
        added_ts: chrono::Utc::now().timestamp_millis(),
    };
    let matcher = threat_intel::ThreatMatcher::new().map_err(je)?;
    let saved = matcher.add_custom_entry(entry).map_err(je)?;
    let _ = state.response_engine.audit_log().append(
        std::process::id(),
        "ADD_CUSTOM_IOC",
        &raw,
        &format!("Added custom {} threat indicator ({})", kind_l.to_uppercase(), threat_label),
        "SUCCESS",
    );
    Ok(saved)
}

#[tauri::command]
pub fn remove_custom_ioc(ioc: String, state: State<'_, Arc<AppState>>) -> Res<bool> {
    let matcher = threat_intel::ThreatMatcher::new().map_err(je)?;
    let removed = matcher.remove_custom_entry(&ioc).map_err(je)?;
    if removed {
        let _ = state.response_engine.audit_log().append(
            std::process::id(),
            "REMOVE_CUSTOM_IOC",
            &ioc,
            "Removed custom threat intelligence indicator",
            "SUCCESS",
        );
    }
    Ok(removed)
}

#[tauri::command]
pub fn list_canaries() -> Res<Vec<CanaryToken>> {
    deception::canary::CanaryManager::new()
        .map(|m| m.list())
        .map_err(je)
}

#[tauri::command]
pub fn create_canary(file_path: String, description: String) -> Res<CanaryToken> {
    let mgr = deception::canary::CanaryManager::new().map_err(je)?;
    mgr.create_canary(&file_path, &description).map_err(je)
}

#[tauri::command]
pub fn rearm_canary(id: String) -> Res<CanaryToken> {
    let mgr = deception::canary::CanaryManager::new().map_err(je)?;
    mgr.rearm(&id).map_err(je)
}

#[tauri::command]
pub fn delete_canary(id: String) -> Res<bool> {
    let mgr = deception::canary::CanaryManager::new().map_err(je)?;
    mgr.delete(&id).map_err(je)
}

#[tauri::command]
pub fn get_behavioral_stats(_state: State<'_, Arc<AppState>>) -> Res<serde_json::Value> {
    Ok(serde_json::json!({
        "status": "active",
        "description": "Behavioral baseline engine running — collecting process observations every 5s",
        "min_samples_for_detection": 30,
        "anomaly_threshold_z": 3.5
    }))
}

// ── Host Processes & Metrics (Live Hierarchical Tree for Task Manager View) ─

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct StateCounts {
    pub running: usize,
    pub sleeping: usize,
    pub disk_wait: usize,
    pub zombie: usize,
    pub stopped: usize,
    pub idle: usize,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct SystemMetrics {
    pub cpu_pct: f64,
    pub mem_total_mb: u64,
    pub mem_used_mb: u64,
    pub mem_available_mb: u64,
    pub mem_pct: f64,
    pub load_1m: f64,
    pub load_5m: f64,
    pub load_15m: f64,
    pub total_procs: usize,
    pub total_threads: u64,
    pub state_counts: StateCounts,
    pub ts: i64,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct ProcessNode {
    pub id: String,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub name: String,
    pub state: String,
    pub state_label: String,
    pub cpu_pct: f32,
    pub mem_rss_kb: u64,
    pub mem_pct: f64,
    pub threads: u32,
    pub cmdline: Vec<String>,
    pub exe: Option<String>,
    pub cwd: Option<String>,
    pub start_time: u64,
    pub ts: i64,
    pub flagged: bool,
    pub is_quarantined: bool,
    pub children: Vec<ProcessNode>,
    pub anomaly: Option<serde_json::Value>,
}

struct HostCpuSampler {
    last_sample: Option<Instant>,
    prev_total: u64,
    prev_idle: u64,
    prev_proc: HashMap<u32, u64>,
    cached_sys_cpu: f64,
    cached_proc_cpu: HashMap<u32, f32>,
}

impl HostCpuSampler {
    fn new() -> Self {
        Self {
            last_sample: None,
            prev_total: 0,
            prev_idle: 0,
            prev_proc: HashMap::new(),
            cached_sys_cpu: 0.0,
            cached_proc_cpu: HashMap::new(),
        }
    }
}

static HOST_CPU_SAMPLER: OnceLock<Mutex<HostCpuSampler>> = OnceLock::new();

#[cfg(target_os = "linux")]
fn read_linux_cpu_totals() -> (u64, u64) {
    if let Ok(raw) = std::fs::read_to_string("/proc/stat") {
        if let Some(first) = raw.lines().next() {
            let nums: Vec<u64> = first
                .split_whitespace()
                .skip(1)
                .take(8)
                .filter_map(|s| s.parse::<u64>().ok())
                .collect();
            if nums.len() >= 4 {
                let total: u64 = nums.iter().sum();
                let idle = nums[3].saturating_add(*nums.get(4).unwrap_or(&0));
                return (total, idle);
            }
        }
    }
    (0, 0)
}

#[cfg(windows)]
struct WinSysStatsCache {
    last: Option<Instant>,
    total_kb: u64,
    free_kb: u64,
    cpu_pct: f64,
}

#[cfg(windows)]
static WIN_SYS_CACHE: OnceLock<Mutex<WinSysStatsCache>> = OnceLock::new();

#[cfg(windows)]
fn read_win_sys_stats() -> (u64, u64, f64) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let cell = WIN_SYS_CACHE.get_or_init(|| {
        Mutex::new(WinSysStatsCache {
            last: None,
            total_kb: 8 * 1024 * 1024,
            free_kb: 4 * 1024 * 1024,
            cpu_pct: 0.0,
        })
    });
    if let Ok(mut guard) = cell.lock() {
        let stale = guard
            .last
            .map(|t| t.elapsed().as_millis() >= 2500)
            .unwrap_or(true);
        if stale {
            if let Ok(out) = std::process::Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "$os=Get-CimInstance Win32_OperatingSystem;$cpu=Get-CimInstance Win32_Processor|Measure-Object -Property LoadPercentage -Average;Write-Output ($os.TotalVisibleMemorySize.ToString()+' '+$os.FreePhysicalMemory.ToString()+' '+[int]$cpu.Average)",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout);
                    let parts: Vec<&str> = s.split_whitespace().collect();
                    if parts.len() >= 3 {
                        if let Ok(tot) = parts[0].parse::<u64>() {
                            if tot > 0 {
                                guard.total_kb = tot;
                            }
                        }
                        if let Ok(free) = parts[1].parse::<u64>() {
                            guard.free_kb = free.min(guard.total_kb);
                        }
                        if let Ok(cpu) = parts[2].parse::<f64>() {
                            guard.cpu_pct = cpu.clamp(0.0, 100.0);
                        }
                    }
                }
            }
            guard.last = Some(Instant::now());
        }
        return (guard.total_kb, guard.free_kb, guard.cpu_pct);
    }
    (8 * 1024 * 1024, 4 * 1024 * 1024, 0.0)
}

fn sample_host_cpu(map: &HashMap<u32, process_engine::ProcInfo>) -> (f64, HashMap<u32, f32>) {
    #[cfg(target_os = "linux")]
    {
        let lock = HOST_CPU_SAMPLER.get_or_init(|| Mutex::new(HostCpuSampler::new()));
        if let Ok(mut s) = lock.lock() {
            let should_sample = s
                .last_sample
                .map(|t| t.elapsed().as_millis() >= 800)
                .unwrap_or(true);
            if should_sample {
                let (now_total, now_idle) = read_linux_cpu_totals();
                if s.prev_total > 0 && now_total > s.prev_total {
                    let cpu_delta = now_total.saturating_sub(s.prev_total).max(1);
                    let idle_delta = now_idle.saturating_sub(s.prev_idle).min(cpu_delta);
                    let busy = cpu_delta.saturating_sub(idle_delta);
                    s.cached_sys_cpu = ((busy as f64 / cpu_delta as f64) * 100.0).clamp(0.0, 100.0);

                    let mut next_cached = HashMap::with_capacity(map.len());
                    for (&pid, info) in map {
                        if let Some(&prev_ticks) = s.prev_proc.get(&pid) {
                            let proc_delta = info.cpu_ticks.saturating_sub(prev_ticks);
                            let pct = ((proc_delta as f64 / cpu_delta as f64) * 100.0)
                                .clamp(0.0, 100.0) as f32;
                            next_cached.insert(pid, (pct * 10.0).round() / 10.0);
                        } else {
                            next_cached.insert(pid, 0.0);
                        }
                        s.prev_proc.insert(pid, info.cpu_ticks);
                    }
                    s.cached_proc_cpu = next_cached;
                } else {
                    for (&pid, info) in map {
                        s.prev_proc.entry(pid).or_insert(info.cpu_ticks);
                    }
                }
                s.prev_total = now_total;
                s.prev_idle = now_idle;
                s.last_sample = Some(Instant::now());
            } else {
                for (&pid, info) in map {
                    s.prev_proc.entry(pid).or_insert(info.cpu_ticks);
                }
            }
            s.prev_proc.retain(|pid, _| map.contains_key(pid));
            return (s.cached_sys_cpu, s.cached_proc_cpu.clone());
        }
        (0.0, HashMap::new())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = &HOST_CPU_SAMPLER;
        let cores = std::thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(4.0)
            .max(1.0);
        let mut proc_cpus = HashMap::with_capacity(map.len());
        let mut sum = 0.0f64;
        for (&pid, info) in map {
            let rounded = (info.cpu_pct * 10.0).round() / 10.0;
            sum += info.cpu_pct as f64;
            proc_cpus.insert(pid, rounded);
        }
        #[cfg(windows)]
        let sys = {
            let (_, _, win_cpu) = read_win_sys_stats();
            if win_cpu > 0.0 {
                win_cpu
            } else {
                (sum / cores).clamp(0.0, 100.0)
            }
        };
        #[cfg(not(windows))]
        let sys = (sum / cores).clamp(0.0, 100.0);
        (sys, proc_cpus)
    }
}

fn is_aegis_self_proc(pid: u32, name: &str, exe: Option<&str>) -> bool {
    if pid == std::process::id() {
        return true;
    }
    let name_l = name.to_lowercase();
    let exe_l = exe.unwrap_or("").to_lowercase();
    name_l.contains("aegis-guard")
        || name_l.contains("aegis_guard")
        || name_l.contains("aegis-process-engine")
        || name_l.contains("aegis-network-observer")
        || name_l.contains("aegis-installer")
        || exe_l.contains("aegis-guard")
        || exe_l.contains("aegis-process-engine")
        || exe_l.contains("aegis-network-observer")
        || exe_l.contains("aegis-installer")
}

pub fn collect_host_snapshot() -> (Vec<ProcessNode>, SystemMetrics) {
    let map = process_engine::snapshot_all().unwrap_or_default();
    let rule_engine = process_engine::RuleEngine::new();
    let path_engine = process_engine::PathRuleEngine::new();
    let now_ms = chrono::Utc::now().timestamp_millis();

    let (sys_cpu_pct, proc_cpu_map) = sample_host_cpu(&map);
    let (mem_total_kb, mem_avail_kb, load_1m, load_5m, load_15m) = read_host_mem_and_load();
    let mut state_counts = StateCounts {
        running: 0,
        sleeping: 0,
        disk_wait: 0,
        zombie: 0,
        stopped: 0,
        idle: 0,
    };
    let mut total_threads: u64 = 0;

    let mut nodes: HashMap<u32, ProcessNode> = HashMap::with_capacity(map.len());
    for (&pid, info) in &map {
        let mut anomaly = if is_aegis_self_proc(pid, &info.name, info.exe.as_deref()) {
            None
        } else {
            rule_engine.evaluate(info, &map)
        };
        if anomaly.is_none() && !is_aegis_self_proc(pid, &info.name, info.exe.as_deref()) {
            anomaly = path_engine.evaluate(info, &map);
        }
        let is_quarantined = active_defense::quarantine::is_quarantined(pid);
        total_threads += info.threads as u64;
        match info.state {
            'R' => state_counts.running += 1,
            'S' => state_counts.sleeping += 1,
            'D' => state_counts.disk_wait += 1,
            'Z' => state_counts.zombie += 1,
            'T' | 't' => state_counts.stopped += 1,
            _ => state_counts.idle += 1,
        }

        let mem_pct = if mem_total_kb > 0 {
            ((info.mem_rss_kb as f64 / mem_total_kb as f64) * 10000.0).round() / 100.0
        } else {
            0.0
        };

        let anomaly_val = anomaly.map(|a| {
            let sev = if a.risk_score >= 90 {
                "critical"
            } else if a.risk_score >= 70 {
                "high"
            } else if a.risk_score >= 35 {
                "medium"
            } else {
                "low"
            };
            serde_json::json!({
                "rule": a.rule,
                "confidence": a.confidence,
                "priority_tier": a.priority_tier,
                "risk_score": a.risk_score,
                "severity": sev,
                "reason": a.reason,
                "parent_exe": a.parent_exe,
                "ancestors": a.ancestors,
                "flags": [a.priority_tier],
                "factors": [{ "name": a.rule, "impact": a.risk_score, "desc": a.reason }],
            })
        });

        let flagged = anomaly_val
            .as_ref()
            .and_then(|v| v.get("risk_score"))
            .and_then(|s| s.as_u64())
            .unwrap_or(0)
            >= 65;
        let resolved_cpu = proc_cpu_map.get(&pid).copied().unwrap_or(info.cpu_pct);
        nodes.insert(
            pid,
            ProcessNode {
                id: format!("proc-{}", pid),
                pid,
                ppid: info.ppid,
                uid: info.uid,
                gid: info.gid,
                name: info.name.clone(),
                state: info.state.to_string(),
                state_label: info.state_label.clone(),
                cpu_pct: resolved_cpu,
                mem_rss_kb: info.mem_rss_kb,
                mem_pct,
                threads: info.threads,
                cmdline: info.cmdline.clone(),
                exe: info.exe.clone(),
                cwd: info.cwd.clone(),
                start_time: info.start_time,
                ts: now_ms,
                flagged,
                is_quarantined,
                children: Vec::new(),
                anomaly: anomaly_val,
            },
        );
    }

    // Build parent-child tree safely
    let pids: Vec<u32> = {
        let mut p: Vec<u32> = nodes.keys().copied().collect();
        p.sort_unstable();
        p
    };
    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut root_pids = Vec::new();
    for &pid in &pids {
        let ppid = nodes[&pid].ppid;
        if ppid != pid && nodes.contains_key(&ppid) {
            children_map.entry(ppid).or_default().push(pid);
        } else {
            root_pids.push(pid);
        }
    }

    fn assemble(
        pid: u32,
        nodes: &mut HashMap<u32, ProcessNode>,
        children_map: &HashMap<u32, Vec<u32>>,
        depth: usize,
    ) -> Option<ProcessNode> {
        let mut node = nodes.remove(&pid)?;
        if depth < 32 {
            if let Some(kids) = children_map.get(&pid) {
                for &k in kids {
                    if let Some(child) = assemble(k, nodes, children_map, depth + 1) {
                        node.children.push(child);
                    }
                }
            }
        }
        Some(node)
    }

    let mut tree = Vec::with_capacity(root_pids.len());
    for pid in root_pids {
        if let Some(n) = assemble(pid, &mut nodes, &children_map, 0) {
            tree.push(n);
        }
    }
    let leftovers: Vec<u32> = nodes.keys().copied().collect();
    for pid in leftovers {
        if let Some(n) = nodes.remove(&pid) {
            tree.push(n);
        }
    }
    tree.sort_by_key(|n| n.pid);

    let mem_total_mb = mem_total_kb / 1024;
    let mem_avail_mb = mem_avail_kb / 1024;
    let mem_used_mb = mem_total_mb.saturating_sub(mem_avail_mb);
    let mem_pct = if mem_total_mb > 0 {
        ((mem_used_mb as f64 / mem_total_mb as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };

    let metrics = SystemMetrics {
        cpu_pct: (sys_cpu_pct * 10.0).round() / 10.0,
        mem_total_mb,
        mem_used_mb,
        mem_available_mb: mem_avail_mb,
        mem_pct,
        load_1m,
        load_5m,
        load_15m,
        total_procs: map.len(),
        total_threads,
        state_counts,
        ts: now_ms,
    };

    (tree, metrics)
}

fn read_host_mem_and_load() -> (u64, u64, f64, f64, f64) {
    #[cfg(target_os = "linux")]
    {
        let mut total_kb = 0u64;
        let mut avail_kb = 0u64;
        if let Ok(mem) = std::fs::read_to_string("/proc/meminfo") {
            for line in mem.lines() {
                if line.starts_with("MemTotal:") {
                    total_kb = line
                        .split_whitespace()
                        .nth(1)
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                } else if line.starts_with("MemAvailable:") {
                    avail_kb = line
                        .split_whitespace()
                        .nth(1)
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                }
            }
        }
        let (mut l1, mut l5, mut l15) = (0.0, 0.0, 0.0);
        if let Ok(la) = std::fs::read_to_string("/proc/loadavg") {
            let parts: Vec<&str> = la.split_whitespace().collect();
            l1 = parts.first().and_then(|v| v.parse().ok()).unwrap_or(0.0);
            l5 = parts.get(1).and_then(|v| v.parse().ok()).unwrap_or(0.0);
            l15 = parts.get(2).and_then(|v| v.parse().ok()).unwrap_or(0.0);
        }
        return (total_kb, avail_kb, l1, l5, l15);
    }
    #[cfg(target_os = "macos")]
    {
        let mut total_kb = 8 * 1024 * 1024u64;
        if let Ok(out) = std::process::Command::new("sysctl").args(["-n", "hw.memsize"]).output() {
            if let Ok(bytes) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>() {
                total_kb = bytes / 1024;
            }
        }
        let mut avail_kb = total_kb / 2;
        if let Ok(out) = std::process::Command::new("vm_stat").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut page_size: u64 = 4096;
            let mut free_pages: u64 = 0;
            for line in text.lines() {
                if let Some(rest) = line.split("page size of ").nth(1) {
                    if let Some(sz) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                        page_size = sz;
                    }
                } else if line.starts_with("Pages free:")
                    || line.starts_with("Pages inactive:")
                    || line.starts_with("Pages speculative:")
                {
                    if let Some(val) = line.split(':').nth(1) {
                        if let Ok(cnt) = val.trim().trim_end_matches('.').parse::<u64>() {
                            free_pages = free_pages.saturating_add(cnt);
                        }
                    }
                }
            }
            if free_pages > 0 {
                avail_kb = free_pages.saturating_mul(page_size) / 1024;
            }
        }
        let (mut l1, mut l5, mut l15) = (0.0, 0.0, 0.0);
        if let Ok(out) = std::process::Command::new("sysctl").args(["-n", "vm.loadavg"]).output() {
            let s = String::from_utf8_lossy(&out.stdout)
                .replace(['{', '}'], " ");
            let parts: Vec<&str> = s.split_whitespace().collect();
            l1 = parts.first().and_then(|v| v.parse().ok()).unwrap_or(0.0);
            l5 = parts.get(1).and_then(|v| v.parse().ok()).unwrap_or(0.0);
            l15 = parts.get(2).and_then(|v| v.parse().ok()).unwrap_or(0.0);
        }
        return (total_kb, avail_kb.min(total_kb), l1, l5, l15);
    }
    #[cfg(windows)]
    {
        let (total_kb, free_kb, cpu_pct) = read_win_sys_stats();
        let cores = std::thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(4.0);
        let load = ((cpu_pct / 100.0) * cores * 100.0).round() / 100.0;
        (total_kb, free_kb, load, load, load)
    }
    #[cfg(all(not(target_os = "linux"), not(target_os = "macos"), not(windows)))]
    {
        (8 * 1024 * 1024, 4 * 1024 * 1024, 0.4, 0.3, 0.2)
    }
}

#[tauri::command]
pub async fn list_processes() -> Res<Vec<ProcessNode>> {
    tokio::task::spawn_blocking(|| collect_host_snapshot().0)
        .await
        .map_err(je)
}

#[tauri::command]
pub async fn get_system_metrics() -> Res<SystemMetrics> {
    tokio::task::spawn_blocking(|| collect_host_snapshot().1)
        .await
        .map_err(je)
}

// ── Developer Safeguard / User Whitelist ──────────────────────────────────────

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct DevSafeguardApp {
    pub id: String,
    pub path: String,
    pub name: Option<String>,
    pub added_ts: i64,
}

fn safeguard_file(state: &AppState) -> std::path::PathBuf {
    state.data_dir.join("trusted_apps.json")
}

#[tauri::command]
pub fn list_user_apps(state: State<'_, Arc<AppState>>) -> Res<Vec<DevSafeguardApp>> {
    let p = safeguard_file(&state);
    if !p.exists() {
        return Ok(Vec::new());
    }
    let data = std::fs::read_to_string(&p).map_err(je)?;
    Ok(serde_json::from_str(&data).unwrap_or_default())
}

#[tauri::command]
pub fn trust_user_app(
    id: String,
    path: String,
    name: Option<String>,
    state: State<'_, Arc<AppState>>,
) -> Res<serde_json::Value> {
    let p = safeguard_file(&state);
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut apps: Vec<DevSafeguardApp> = if p.exists() {
        let data = std::fs::read_to_string(&p).unwrap_or_default();
        serde_json::from_str(&data).unwrap_or_default()
    } else {
        Vec::new()
    };
    apps.retain(|a| a.path != path && a.id != id);
    apps.push(DevSafeguardApp {
        id: id.clone(),
        path: path.clone(),
        name: name.clone(),
        added_ts: chrono::Utc::now().timestamp_millis(),
    });
    let _ = std::fs::write(&p, serde_json::to_string_pretty(&apps).unwrap_or_default());
    let _ = state.response_engine.whitelist().add_path(
        &path,
        &format!("Dev Software Safeguard: {}", name.as_deref().unwrap_or(&path)),
    );

    Ok(serde_json::json!({
        "status": "trusted",
        "id": id,
        "path": path,
        "name": name,
        "message": "Software protected under Developer Safeguard — false-positive wipes prevented."
    }))
}

#[tauri::command]
pub fn remove_user_app_safeguard(path: String, state: State<'_, Arc<AppState>>) -> Res<bool> {
    let p = safeguard_file(&state);
    if p.exists() {
        let mut apps: Vec<DevSafeguardApp> = if let Ok(data) = std::fs::read_to_string(&p) {
            serde_json::from_str(&data).unwrap_or_default()
        } else {
            Vec::new()
        };
        apps.retain(|a| a.path != path);
        let _ = std::fs::write(&p, serde_json::to_string_pretty(&apps).unwrap_or_default());
    }
    Ok(true)
}

#[tauri::command]
pub fn list_user_whitelisted_apps(state: State<'_, Arc<AppState>>) -> Res<Vec<DevSafeguardApp>> {
    list_user_apps(state)
}

#[tauri::command]
pub fn remove_user_whitelisted_app(path: String, state: State<'_, Arc<AppState>>) -> Res<bool> {
    remove_user_app_safeguard(path, state)
}

// ── Network Metrics, Packet Inspection & Firewall ─────────────────────────────

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct NetDevInterface {
    pub iface: String,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct ArpEntry {
    pub ip: String,
    pub hw_addr: String,
    pub device: String,
    pub flags: String,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct NetworkMetrics {
    pub total_tx_bytes: u64,
    pub total_rx_bytes: u64,
    pub interfaces: Vec<NetDevInterface>,
    pub arp: Vec<ArpEntry>,
}

#[cfg_attr(all(not(target_os = "linux"), not(target_os = "macos"), not(windows)), allow(unused_mut))]
pub fn collect_network_metrics() -> NetworkMetrics {
    let mut interfaces = Vec::new();
    let mut total_tx_bytes = 0u64;
    let mut total_rx_bytes = 0u64;
    let mut arp = Vec::new();

    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/net/dev") {
            for line in raw.lines().skip(2) {
                if let Some(colon) = line.find(':') {
                    let iface = line[..colon].trim().to_string();
                    let cols: Vec<u64> = line[colon + 1..]
                        .split_whitespace()
                        .filter_map(|s| s.parse().ok())
                        .collect();
                    if cols.len() >= 10 {
                        total_rx_bytes += cols[0];
                        total_tx_bytes += cols[8];
                        interfaces.push(NetDevInterface {
                            iface,
                            rx_bytes: cols[0],
                            rx_packets: cols[1],
                            tx_bytes: cols[8],
                            tx_packets: cols[9],
                        });
                    }
                }
            }
        }
        if let Ok(raw) = std::fs::read_to_string("/proc/net/arp") {
            for line in raw.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 6 {
                    arp.push(ArpEntry {
                        ip: cols[0].into(),
                        flags: cols[2].into(),
                        hw_addr: cols[3].into(),
                        device: cols[5].into(),
                    });
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("netstat").args(["-ibn"]).output() {
            let mut seen = HashSet::new();
            for line in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 9 && parts[2].starts_with("<Link#") {
                    let iface = parts[0].trim_end_matches('*').to_string();
                    if !seen.insert(iface.clone()) {
                        continue;
                    }
                    let offset = if parts[3].parse::<u64>().is_ok() { 3 } else { 4 };
                    if parts.len() >= offset + 6 {
                        let rx_packets = parts[offset].parse::<u64>().unwrap_or(0);
                        let rx_bytes = parts[offset + 2].parse::<u64>().unwrap_or(0);
                        let tx_packets = parts[offset + 3].parse::<u64>().unwrap_or(0);
                        let tx_bytes = parts[offset + 5].parse::<u64>().unwrap_or(0);
                        total_rx_bytes += rx_bytes;
                        total_tx_bytes += tx_bytes;
                        interfaces.push(NetDevInterface {
                            iface,
                            rx_bytes,
                            rx_packets,
                            tx_bytes,
                            tx_packets,
                        });
                    }
                }
            }
        }
        if let Ok(out) = std::process::Command::new("arp").args(["-an"]).output() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let (Some(l), Some(r)) = (line.find('('), line.find(')')) {
                    if l < r {
                        let ip = line[l + 1..r].to_string();
                        let mut hw_addr = String::new();
                        let mut device = String::new();
                        let parts: Vec<&str> = line[r + 1..].split_whitespace().collect();
                        for (i, &tok) in parts.iter().enumerate() {
                            if tok == "at" && i + 1 < parts.len() {
                                hw_addr = parts[i + 1].to_string();
                            } else if tok == "on" && i + 1 < parts.len() {
                                device = parts[i + 1].to_string();
                            }
                        }
                        if !ip.is_empty() && !hw_addr.is_empty() && hw_addr != "(incomplete)" {
                            arp.push(ArpEntry {
                                ip,
                                hw_addr,
                                device,
                                flags: "0x2".into(),
                            });
                        }
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(out) = std::process::Command::new("netstat")
            .args(["-e"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let mut rx_b = 0u64;
            let mut tx_b = 0u64;
            let mut rx_p = 0u64;
            let mut tx_p = 0u64;
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 && parts[0].eq_ignore_ascii_case("Bytes") {
                    rx_b = parts[1].parse().unwrap_or(0);
                    tx_b = parts[2].parse().unwrap_or(0);
                } else if parts.len() >= 4
                    && parts[0].eq_ignore_ascii_case("Unicast")
                    && parts[1].eq_ignore_ascii_case("packets")
                {
                    rx_p = parts[2].parse().unwrap_or(0);
                    tx_p = parts[3].parse().unwrap_or(0);
                }
            }
            if rx_b > 0 || tx_b > 0 {
                total_rx_bytes = rx_b;
                total_tx_bytes = tx_b;
                interfaces.push(NetDevInterface {
                    iface: "win-nic".into(),
                    rx_bytes: rx_b,
                    rx_packets: rx_p,
                    tx_bytes: tx_b,
                    tx_packets: tx_p,
                });
            }
        }
        if let Ok(out) = std::process::Command::new("arp")
            .args(["-a"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let mut iface = String::new();
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("Interface:") {
                    iface = trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                    continue;
                }
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                if parts.len() >= 3 && parts[0].contains('.') && parts[1].contains('-') {
                    arp.push(ArpEntry {
                        ip: parts[0].to_string(),
                        hw_addr: parts[1].replace('-', ":"),
                        device: if iface.is_empty() { "eth".into() } else { iface.clone() },
                        flags: parts[2].to_string(),
                    });
                }
            }
        }
    }

    NetworkMetrics {
        total_tx_bytes,
        total_rx_bytes,
        interfaces,
        arp,
    }
}

#[tauri::command]
pub fn get_network_metrics() -> Res<NetworkMetrics> {
    Ok(collect_network_metrics())
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct NetConnItem {
    pub id: String,
    pub pid: u32,
    pub process: String,
    pub process_name: String,
    pub protocol: String,
    pub proto: String,
    pub local_ip: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub direction: String,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub is_blocked: bool,
    pub threat: String,
    pub threat_flag: Option<String>,
    pub threat_reason: Option<String>,
}

#[cfg(target_os = "linux")]
fn build_linux_socket_inode_map() -> HashMap<String, (u32, String)> {
    let mut map = HashMap::new();
    let Ok(proc_dir) = std::fs::read_dir("/proc") else {
        return map;
    };
    for entry in proc_dir.flatten() {
        let fname = entry.file_name();
        let Ok(pid) = fname.to_string_lossy().parse::<u32>() else {
            continue;
        };
        let proc_path = entry.path();
        let comm = std::fs::read_to_string(proc_path.join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| format!("pid-{}", pid));
        let Ok(fds) = std::fs::read_dir(proc_path.join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path()) {
                let ts = target.to_string_lossy();
                if let Some(rest) = ts.strip_prefix("socket:[") {
                    if let Some(inode) = rest.strip_suffix(']') {
                        map.insert(inode.to_string(), (pid, comm.clone()));
                    }
                }
            }
        }
    }
    map
}

fn classify_network_endpoint(
    remote_ip: &str,
    remote_port: u16,
    proc_name: &str,
    state: &str,
    blocked: &HashSet<String>,
    matcher: Option<&threat_intel::ThreatMatcher>,
) -> (String, Option<String>, Option<String>) {
    if blocked.contains(remote_ip) {
        return (
            "c2_blocked".into(),
            Some("USER_BLOCKLIST".into()),
            Some(format!("Remote IP {} is null-routed on host blocklist", remote_ip)),
        );
    }
    let is_loop_or_unspec = matches!(
        remote_ip,
        "0.0.0.0" | "::" | "*" | "127.0.0.1" | "::1" | ""
    );
    if is_loop_or_unspec {
        return ("safe".into(), None, None);
    }

    if let Some(m) = matcher {
        if let Some(hit) = m.check_ip(remote_ip, "socket-monitor") {
            return (
                "c2_detected".into(),
                Some("THREAT_INTEL_IOC".into()),
                Some(format!("Matched {} IOC ({})", hit.threat_type, hit.feed)),
            );
        }
    }

    let proc_l = proc_name.to_lowercase();
    if matches!(
        remote_port,
        4444 | 4445 | 1337 | 31337 | 6666 | 6667 | 9001 | 8888 | 5555
    ) {
        return (
            "c2_detected".into(),
            Some("C2_NONSTANDARD_PORT".into()),
            Some(format!("Suspicious remote C2/RAT port {}", remote_port)),
        );
    }

    if (remote_ip == "169.254.169.254" || remote_ip == "100.100.100.200")
        && !matches!(
            proc_l.as_str(),
            "cloud-init" | "systemd-networkd" | "networkmanager"
        )
    {
        return (
            "c2_detected".into(),
            Some("SSRF_METADATA".into()),
            Some(format!(
                "Process '{}' accessed cloud metadata endpoint {}",
                proc_name, remote_ip
            )),
        );
    }

    if state == "ESTABLISHED"
        && matches!(remote_port, 445 | 3389 | 5985 | 5986 | 135)
        && !matches!(
            proc_l.as_str(),
            "remmina" | "xfreerdp" | "rdesktop" | "mstsc.exe" | "smbclient" | "mount.cifs" | "gvfsd-smb"
        )
    {
        return (
            "suspicious".into(),
            Some("LATERAL_MOVEMENT".into()),
            Some(format!(
                "Outbound lateral/remote-admin port {} from '{}'",
                remote_port, proc_name
            )),
        );
    }

    if state == "ESTABLISHED" && matches!(remote_port, 21 | 23) {
        return (
            "suspicious".into(),
            Some("CLEARTEXT_PROTOCOL".into()),
            Some(format!(
                "Unencrypted legacy protocol on port {} (FTP/Telnet)",
                remote_port
            )),
        );
    }

    ("safe".into(), None, None)
}

pub fn collect_connections(blocked: &HashSet<String>) -> Vec<NetConnItem> {
    let mut list = Vec::new();
    let matcher = threat_intel::ThreatMatcher::new().ok();

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut pid_names: HashMap<u32, String> = HashMap::new();
        if let Ok(tl) = std::process::Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            for line in String::from_utf8_lossy(&tl.stdout).lines() {
                let fields: Vec<&str> = line.split("\",\"").collect();
                if fields.len() >= 2 {
                    let name = fields[0].trim_matches('"').to_string();
                    if let Ok(pid) = fields[1].trim_matches('"').replace(',', "").parse::<u32>() {
                        if pid > 0 && !name.is_empty() {
                            pid_names.insert(pid, name);
                        }
                    }
                }
            }
        }
        if let Ok(output) = std::process::Command::new("netstat")
            .args(["-ano"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines().filter(|l| l.contains("TCP") || l.contains("UDP")) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    let proto = parts[0].to_lowercase();
                    let (local_ip, local_port) = parse_hp(parts[1]);
                    let (remote_ip, remote_port) = parse_hp(parts[2]);
                    let state = if proto.starts_with("tcp") && parts.len() >= 5 {
                        parts[3].to_string()
                    } else {
                        "ACTIVE".into()
                    };
                    let pid: u32 = parts.last().and_then(|p| p.parse().ok()).unwrap_or(0);
                    let proc_name = pid_names
                        .get(&pid)
                        .cloned()
                        .unwrap_or_else(|| format!("pid-{}", pid));
                    if remote_port > 0
                        && remote_ip != "0.0.0.0"
                        && remote_ip != "*"
                        && remote_ip != "::"
                    {
                        let is_blocked = blocked.contains(&remote_ip);
                        let (threat, threat_flag, threat_reason) = classify_network_endpoint(
                            &remote_ip,
                            remote_port,
                            &proc_name,
                            &state,
                            blocked,
                            matcher.as_ref(),
                        );
                        list.push(NetConnItem {
                            id: format!("net-{}-{}-{}", proto, pid, remote_port),
                            pid,
                            process: proc_name.clone(),
                            process_name: proc_name,
                            protocol: proto.clone(),
                            proto,
                            local_ip: local_ip.clone(),
                            local_addr: local_ip,
                            local_port,
                            remote_ip: remote_ip.clone(),
                            remote_addr: remote_ip,
                            remote_port,
                            state,
                            direction: if local_port < 1024 {
                                "inbound".into()
                            } else {
                                "outbound".into()
                            },
                            bytes_tx: 0,
                            bytes_rx: 0,
                            is_blocked,
                            threat,
                            threat_flag,
                            threat_reason,
                        });
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let inode_map = build_linux_socket_inode_map();
        for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
            if let Ok(content) = std::fs::read_to_string(path) {
                for line in content.lines().skip(1).take(120) {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 10 {
                        let (local_ip, local_port) = parse_proc_net_ip(parts[1]);
                        let (remote_ip, remote_port) = parse_proc_net_ip(parts[2]);
                        let inode = parts[9];
                        let state = match parts[3] {
                            "01" => "ESTABLISHED",
                            "02" => "SYN_SENT",
                            "03" => "SYN_RECV",
                            "0A" => "LISTEN",
                            "06" => "TIME_WAIT",
                            _ => "ACTIVE",
                        };
                        let (pid, proc_name) = inode_map
                            .get(inode)
                            .cloned()
                            .unwrap_or_else(|| (0, "kernel".into()));
                        let is_blocked = blocked.contains(&remote_ip);
                        let (threat, threat_flag, threat_reason) = classify_network_endpoint(
                            &remote_ip,
                            remote_port,
                            &proc_name,
                            state,
                            blocked,
                            matcher.as_ref(),
                        );
                        list.push(NetConnItem {
                            id: format!("net-tcp-{}-{}-{}", inode, local_port, remote_port),
                            pid,
                            process: proc_name.clone(),
                            process_name: proc_name,
                            protocol: "tcp".into(),
                            proto: "tcp".into(),
                            local_ip: local_ip.clone(),
                            local_addr: local_ip,
                            local_port,
                            remote_ip: remote_ip.clone(),
                            remote_addr: remote_ip,
                            remote_port,
                            state: state.into(),
                            direction: if state == "LISTEN" {
                                "inbound".into()
                            } else {
                                "outbound".into()
                            },
                            bytes_tx: 0,
                            bytes_rx: 0,
                            is_blocked,
                            threat,
                            threat_flag,
                            threat_reason,
                        });
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    if let Ok(output) = std::process::Command::new("lsof")
        .args(["-i", "-n", "-P"])
        .output()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines().skip(1).take(120) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 9 {
                continue;
            }
            let proc_name = parts[0].to_string();
            let pid: u32 = parts[1].parse().unwrap_or(0);
            let proto = parts[7].to_lowercase();
            let name_col = parts[8];
            if let Some((local_s, remote_s)) = name_col.split_once("->") {
                let (local_ip, local_port) = parse_hp_generic(local_s);
                let (remote_ip, remote_port) = parse_hp_generic(remote_s);
                let is_blocked = blocked.contains(&remote_ip);
                let (threat, threat_flag, threat_reason) = classify_network_endpoint(
                    &remote_ip,
                    remote_port,
                    &proc_name,
                    "ESTABLISHED",
                    blocked,
                    matcher.as_ref(),
                );
                list.push(NetConnItem {
                    id: format!("net-{}-{}-{}", proto, pid, remote_port),
                    pid,
                    process: proc_name.clone(),
                    process_name: proc_name,
                    protocol: proto.clone(),
                    proto,
                    local_ip: local_ip.clone(),
                    local_addr: local_ip,
                    local_port,
                    remote_ip: remote_ip.clone(),
                    remote_addr: remote_ip,
                    remote_port,
                    state: "ESTABLISHED".into(),
                    direction: if local_port < 1024 { "inbound".into() } else { "outbound".into() },
                    bytes_tx: 0,
                    bytes_rx: 0,
                    is_blocked,
                    threat,
                    threat_flag,
                    threat_reason,
                });
            }
        }
    }

    list
}

#[cfg(target_os = "macos")]
fn parse_hp_generic(s: &str) -> (String, u16) {
    if let Some(idx) = s.rfind(':') {
        let raw_ip = s[..idx].trim_start_matches('[').trim_end_matches(']');
        let ip = raw_ip.split('%').next().unwrap_or(raw_ip).to_string();
        let port = s[idx + 1..].parse().unwrap_or(0);
        (ip, port)
    } else {
        (s.trim_matches(['[', ']']).to_string(), 0)
    }
}

#[cfg(windows)]
fn parse_hp(s: &str) -> (String, u16) {
    if let Some(idx) = s.rfind(':') {
        let raw_ip = s[..idx].trim_start_matches('[').trim_end_matches(']');
        let ip = raw_ip.split('%').next().unwrap_or(raw_ip).to_string();
        let port = s[idx + 1..].parse().unwrap_or(0);
        (ip, port)
    } else {
        (s.trim_matches(['[', ']']).to_string(), 0)
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_net_ip(hex_str: &str) -> (String, u16) {
    if let Some(idx) = hex_str.find(':') {
        let ip_hex = &hex_str[..idx];
        let port_hex = &hex_str[idx + 1..];
        let port = u16::from_str_radix(port_hex, 16).unwrap_or(0);
        if ip_hex.len() == 8 {
            if let Ok(num) = u32::from_str_radix(ip_hex, 16) {
                return (std::net::Ipv4Addr::from(num.swap_bytes()).to_string(), port);
            }
        } else if ip_hex.len() == 32 {
            let mut octets = [0u8; 16];
            let mut ok = true;
            for w in 0..4 {
                if let Ok(word) = u32::from_str_radix(&ip_hex[w * 8..(w + 1) * 8], 16) {
                    let le = word.to_le_bytes();
                    octets[w * 4..(w + 1) * 4].copy_from_slice(&le);
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                let addr = std::net::Ipv6Addr::from(octets);
                if let Some(v4) = addr.to_ipv4_mapped() {
                    return (v4.to_string(), port);
                }
                return (addr.to_string(), port);
            }
        }
    }
    ("0.0.0.0".into(), 0)
}

#[tauri::command]
pub async fn list_network_connections(state: State<'_, Arc<AppState>>) -> Res<Vec<NetConnItem>> {
    let blocked = state.blocked_ips.lock().map_err(je)?.clone();
    tokio::task::spawn_blocking(move || collect_connections(&blocked))
        .await
        .map_err(je)
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct DnsQueryItem {
    pub id: String,
    pub domain: String,
    pub query: String,
    pub query_type: String,
    pub qtype: String,
    pub client_pid: u32,
    pub process: String,
    pub process_name: String,
    pub status: String,
    pub verdict: String,
    pub resolved_ip: Option<String>,
    pub threat_score: f64,
    pub ts: i64,
}

#[tauri::command]
pub fn list_dns_queries() -> Res<Vec<DnsQueryItem>> {
    let now = chrono::Utc::now().timestamp_millis();
    #[cfg_attr(
        all(not(target_os = "linux"), not(target_os = "macos"), not(windows)),
        allow(unused_mut)
    )]
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    if let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in resolv.lines() {
            let trimmed = line.trim();
            if let Some(ip) = trimmed.strip_prefix("nameserver").map(|s| s.trim()) {
                out.push(DnsQueryItem {
                    id: format!("dns-ns-{}", ip),
                    domain: format!("resolver:{}", ip),
                    query: format!("System DNS Resolver ({})", ip),
                    query_type: "NS".into(),
                    qtype: "NS".into(),
                    client_pid: 1,
                    process: "systemd-resolved".into(),
                    process_name: "systemd-resolved".into(),
                    status: "ACTIVE".into(),
                    verdict: "safe".into(),
                    resolved_ip: Some(ip.into()),
                    threat_score: 0.0,
                    ts: now,
                });
            }
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(resp) = std::process::Command::new("scutil").args(["--dns"]).output() {
        let mut seen = HashSet::new();
        for line in String::from_utf8_lossy(&resp.stdout).lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("nameserver[") {
                if let Some(ip) = trimmed.split(':').nth(1).map(|s| s.trim()) {
                    if !ip.is_empty() && seen.insert(ip.to_string()) {
                        out.push(DnsQueryItem {
                            id: format!("dns-ns-{}", ip),
                            domain: format!("resolver:{}", ip),
                            query: format!("macOS DNS Resolver ({})", ip),
                            query_type: "NS".into(),
                            qtype: "NS".into(),
                            client_pid: 1,
                            process: "mDNSResponder".into(),
                            process_name: "mDNSResponder".into(),
                            status: "ACTIVE".into(),
                            verdict: "safe".into(),
                            resolved_ip: Some(ip.to_string()),
                            threat_score: 0.0,
                            ts: now,
                        });
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(resp) = std::process::Command::new("ipconfig")
            .args(["/all"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let mut seen = HashSet::new();
            let mut in_dns = false;
            for line in String::from_utf8_lossy(&resp.stdout).lines() {
                let lower = line.to_lowercase();
                if lower.contains("dns servers") {
                    in_dns = true;
                    if let Some(ip) = line.split(':').nth(1).map(|s| s.trim()) {
                        if ip.parse::<std::net::IpAddr>().is_ok() && seen.insert(ip.to_string()) {
                            out.push(DnsQueryItem {
                                id: format!("dns-ns-{}", ip),
                                domain: format!("resolver:{}", ip),
                                query: format!("Windows DNS Resolver ({})", ip),
                                query_type: "NS".into(),
                                qtype: "NS".into(),
                                client_pid: 4,
                                process: "dnscache".into(),
                                process_name: "dnscache".into(),
                                status: "ACTIVE".into(),
                                verdict: "safe".into(),
                                resolved_ip: Some(ip.to_string()),
                                threat_score: 0.0,
                                ts: now,
                            });
                        }
                    }
                } else if in_dns {
                    let trimmed = line.trim();
                    if line.contains(':') && !trimmed.contains(':') {
                        in_dns = false;
                    } else if trimmed.parse::<std::net::IpAddr>().is_ok() && seen.insert(trimmed.to_string()) {
                        out.push(DnsQueryItem {
                            id: format!("dns-ns-{}", trimmed),
                            domain: format!("resolver:{}", trimmed),
                            query: format!("Windows DNS Resolver ({})", trimmed),
                            query_type: "NS".into(),
                            qtype: "NS".into(),
                            client_pid: 4,
                            process: "dnscache".into(),
                            process_name: "dnscache".into(),
                            status: "ACTIVE".into(),
                            verdict: "safe".into(),
                            resolved_ip: Some(trimmed.to_string()),
                            threat_score: 0.0,
                            ts: now,
                        });
                    } else if trimmed.is_empty() {
                        in_dns = false;
                    }
                }
            }
        }
    }
    Ok(out)
}

#[tauri::command]
pub fn list_network_attacks() -> Res<Vec<serde_json::Value>> {
    Ok(Vec::new())
}

#[tauri::command]
pub fn get_network_defense_config(state: State<'_, Arc<AppState>>) -> Res<NetDefenseConfig> {
    let mut cfg = state.net_config.lock().map_err(je)?.clone();
    cfg.blocked_ip_list = state
        .blocked_ips
        .lock()
        .map_err(je)?
        .iter()
        .cloned()
        .collect();
    Ok(cfg)
}

#[tauri::command]
pub fn update_network_defense_config(
    config: NetDefenseConfig,
    state: State<'_, Arc<AppState>>,
) -> Res<NetDefenseConfig> {
    {
        let mut blk = state.blocked_ips.lock().map_err(je)?;
        for ip in &config.blocked_ip_list {
            blk.insert(ip.clone());
        }
    }
    *state.net_config.lock().map_err(je)? = config.clone();
    state.save_persisted("net_defense_config.json", &config);
    Ok(config)
}

#[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
pub fn build_packet_inspection_snapshot(
    cfg: &PacketInspectorConfig,
    conns: &[NetConnItem],
    net: &NetworkMetrics,
    packets_total: u64,
    go_connected: bool,
) -> serde_json::Value {
    let mut tcp_in_segs = 0u64;
    let mut tcp_out_segs = 0u64;
    let mut tcp_retrans = 0u64;
    let mut tcp_curr_estab = 0u64;
    let mut udp_in = 0u64;
    let mut udp_out = 0u64;

    #[cfg(target_os = "linux")]
    if let Ok(snmp) = std::fs::read_to_string("/proc/net/snmp") {
        let lines: Vec<&str> = snmp.lines().collect();
        for pair in lines.chunks_exact(2) {
            if pair[0].starts_with("Tcp:") && pair[1].starts_with("Tcp:") {
                let keys: Vec<&str> = pair[0].split_whitespace().collect();
                let vals: Vec<&str> = pair[1].split_whitespace().collect();
                for (k, v) in keys.iter().zip(vals.iter()) {
                    let num: u64 = v.parse().unwrap_or(0);
                    match *k {
                        "CurrEstab" => tcp_curr_estab = num,
                        "InSegs" => tcp_in_segs = num,
                        "OutSegs" => tcp_out_segs = num,
                        "RetransSegs" => tcp_retrans = num,
                        _ => {}
                    }
                }
            } else if pair[0].starts_with("Udp:") && pair[1].starts_with("Udp:") {
                let keys: Vec<&str> = pair[0].split_whitespace().collect();
                let vals: Vec<&str> = pair[1].split_whitespace().collect();
                for (k, v) in keys.iter().zip(vals.iter()) {
                    let num: u64 = v.parse().unwrap_or(0);
                    match *k {
                        "InDatagrams" => udp_in = num,
                        "OutDatagrams" => udp_out = num,
                        _ => {}
                    }
                }
            }
        }
    }

    let syn_recv = conns.iter().filter(|c| c.state == "SYN_RECV").count();
    let retrans_pct = if tcp_out_segs > 0 {
        ((tcp_retrans as f64 / tcp_out_segs as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };
    let mut findings: Vec<serde_json::Value> = conns
        .iter()
        .filter(|c| c.threat != "safe")
        .take(25)
        .map(|c| {
            let flag = c.threat_flag.clone().unwrap_or_else(|| "NET-001".into());
            let (cat, sev) = match flag.as_str() {
                "SSRF_METADATA" => ("SSRF_METADATA", "high"),
                "LATERAL_MOVEMENT" => ("LATERAL_MOVEMENT", "high"),
                "CLEARTEXT_PROTOCOL" => ("CLEARTEXT_PROTOCOL", "medium"),
                "THREAT_INTEL_IOC" => ("THREAT_INTEL_IOC", "critical"),
                _ => ("C2_SOCKET", "high"),
            };
            serde_json::json!({
                "id": c.id,
                "category": cat,
                "severity": sev,
                "rule": flag,
                "pid": c.pid,
                "process": c.process,
                "protocol": c.protocol.to_uppercase(),
                "src_endpoint": format!("{}:{}", c.local_ip, c.local_port),
                "dst_endpoint": format!("{}:{}", c.remote_ip, c.remote_port),
                "state": c.state,
                "summary": c.threat_reason.clone().unwrap_or_else(|| "Flagged endpoint".into()),
                "signature_hit": c.threat_flag.clone().unwrap_or_default(),
                "action_taken": if c.is_blocked { "BLOCKED" } else { "MONITORED" },
                "ts_ms": chrono::Utc::now().timestamp_millis(),
            })
        })
        .collect();

    if tcp_out_segs > 250 && retrans_pct >= 8.0 {
        findings.push(serde_json::json!({
            "id": format!("pkt-retx-{}", chrono::Utc::now().timestamp_millis()),
            "category": "HIGH_RETRANS_ANOMALY",
            "severity": "medium",
            "rule": "PKT-TCP-002",
            "pid": 0,
            "process": "kernel-tcp-stack",
            "protocol": "TCP",
            "src_endpoint": "local:tcp",
            "dst_endpoint": "network",
            "state": "ACTIVE",
            "summary": format!("Elevated TCP retransmission rate {:.2}% ({}/{})", retrans_pct, tcp_retrans, tcp_out_segs),
            "signature_hit": "L4_TCP_RETRANS_SPIKE",
            "action_taken": "MONITORED",
            "ts_ms": chrono::Utc::now().timestamp_millis(),
        }));
    }

    let source = if go_connected {
        "Go Packet Inspector (127.0.0.1:50053) + Kernel SNMP"
    } else {
        "Native Rust + Kernel /proc/net/snmp Inspector"
    };

    serde_json::json!({
        "engine_source": source,
        "go_bridge_connected": go_connected,
        "snmp_counters": {
            "ip_in_receives": tcp_in_segs + udp_in,
            "ip_out_requests": tcp_out_segs + udp_out,
            "ip_in_hdr_errors": 0,
            "tcp_active_opens": 0,
            "tcp_passive_opens": 0,
            "tcp_curr_estab": tcp_curr_estab,
            "tcp_in_segs": tcp_in_segs,
            "tcp_out_segs": tcp_out_segs,
            "tcp_retrans_segs": tcp_retrans,
            "tcp_attempt_fails": 0,
            "udp_in_datagrams": udp_in,
            "udp_out_datagrams": udp_out,
            "udp_in_errors": 0,
            "icmp_in_msgs": 0,
            "icmp_out_msgs": 0,
            "segments_per_sec": (tcp_in_segs + tcp_out_segs) / 60,
            "retrans_rate_pct": if tcp_out_segs > 0 { ((tcp_retrans as f64 / tcp_out_segs as f64) * 10000.0).round() / 100.0 } else { 0.0 },
        },
        "stats": {
            "engine_source": source,
            "worker_threads": 4,
            "packets_inspected": packets_total + tcp_in_segs + udp_in,
            "flows_analyzed": conns.len(),
            "anomalies_found": findings.len(),
            "bytes_inspected": net.total_rx_bytes + net.total_tx_bytes,
            "active_syn_recv": syn_recv,
            "last_scan_ts_ms": chrono::Utc::now().timestamp_millis(),
        },
        "config": cfg,
        "flow_findings": findings,
        "arp_table": net.arp,
    })
}

static GO_RPC_STREAM: OnceLock<tokio::sync::Mutex<Option<tokio::net::TcpStream>>> = OnceLock::new();

pub async fn query_go_packet_inspector() -> Option<serde_json::Value> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let cell = GO_RPC_STREAM.get_or_init(|| tokio::sync::Mutex::new(None));
    let mut guard = cell.lock().await;

    if guard.is_none() {
        let conn = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            tokio::net::TcpStream::connect("127.0.0.1:50053"),
        )
        .await
        .ok()
        .and_then(|r| r.ok())?;
        *guard = Some(conn);
    }

    let req_bytes = br#"{"action":"get_inspection_snapshot","req_id":"ui"}"#;
    let len_bytes = (req_bytes.len() as u32).to_be_bytes();

    if let Some(stream) = guard.as_mut() {
        if stream.write_all(&len_bytes).await.is_err()
            || stream.write_all(req_bytes).await.is_err()
            || stream.flush().await.is_err()
        {
            *guard = None;
            return None;
        }

        let res = tokio::time::timeout(std::time::Duration::from_millis(300), async {
            for _ in 0..64 {
                let mut lbuf = [0u8; 4];
                if stream.read_exact(&mut lbuf).await.is_err() {
                    return None;
                }
                let len = u32::from_be_bytes(lbuf) as usize;
                if len == 0 || len > 4_000_000 {
                    return None;
                }
                let mut payload = vec![0u8; len];
                if stream.read_exact(&mut payload).await.is_err() {
                    return None;
                }
                if let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                    if v.get("kind").and_then(|k| k.as_str()) == Some("rpc_response") {
                        if let Some(mut snap) = v.get_mut("snapshot").map(serde_json::Value::take) {
                            if let Some(obj) = snap.as_object_mut() {
                                if obj.get("flow_findings").map(|x| x.is_null()).unwrap_or(true) {
                                    obj.insert("flow_findings".into(), serde_json::json!([]));
                                }
                                if obj.get("arp_table").map(|x| x.is_null()).unwrap_or(true) {
                                    obj.insert("arp_table".into(), serde_json::json!([]));
                                }
                            }
                            return Some(snap);
                        }
                        return None;
                    }
                }
            }
            None
        })
        .await;

        match res {
            Ok(Some(snap)) => return Some(snap),
            _ => {
                *guard = None;
                return None;
            }
        }
    }
    None
}

#[tauri::command]
pub async fn get_packet_inspection(state: State<'_, Arc<AppState>>) -> Res<serde_json::Value> {
    if let Some(snap) = query_go_packet_inspector().await {
        return Ok(snap);
    }

    let cfg = state.packet_config.lock().map_err(je)?.clone();
    let blocked = state.blocked_ips.lock().map_err(je)?.clone();
    let packets = {
        let mut p = state.packets_inspected.lock().map_err(je)?;
        *p += 1;
        *p
    };
    let go_connected = crate::is_go_bridge_connected();

    tokio::task::spawn_blocking(move || {
        let conns = collect_connections(&blocked);
        let net = collect_network_metrics();
        build_packet_inspection_snapshot(&cfg, &conns, &net, packets, go_connected)
    })
    .await
    .map_err(je)
}

#[tauri::command]
pub async fn set_packet_inspector_config(
    config: PacketInspectorConfig,
    state: State<'_, Arc<AppState>>,
) -> Res<PacketInspectorConfig> {
    *state.packet_config.lock().map_err(je)? = config.clone();
    state.save_persisted("packet_inspector_config.json", &config);
    send_go_network_cmd(serde_json::json!({
        "action": "set_inspector_config",
        "req_id": "cfg",
        "config": config,
    }))
    .await;
    Ok(config)
}

async fn send_go_network_cmd(cmd: serde_json::Value) {
    if let Ok(mut stream) = tokio::net::TcpStream::connect("127.0.0.1:50053").await {
        use tokio::io::AsyncWriteExt;
        let payload = serde_json::to_vec(&cmd).unwrap_or_default();
        let len_bytes = (payload.len() as u32).to_be_bytes();
        let _ = stream.write_all(&len_bytes).await;
        let _ = stream.write_all(&payload).await;
        let _ = stream.flush().await;
    }
}

#[tauri::command]
pub async fn simulate_network_attack(attack_type: String) -> Res<serde_json::Value> {
    send_go_network_cmd(serde_json::json!({
        "action": "simulate",
        "attack_type": attack_type
    }))
    .await;

    Ok(serde_json::json!({
        "status": "simulated",
        "attack_type": attack_type,
        "message": "Attack telemetry packet sent to Go network observer IDS engine."
    }))
}

#[tauri::command]
pub async fn block_ip_address(ip: String, state: State<'_, Arc<AppState>>) -> Res<bool> {
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err("invalid IP address".into());
    }
    if let Ok(mut b) = state.blocked_ips.lock() {
        b.insert(ip.clone());
    }
    #[cfg(windows)]
    {
        let in_rule = format!("Aegis-Block-{}-in", ip);
        let out_rule = format!("Aegis-Block-{}-out", ip);
        let _ = tokio::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}", in_rule),
                "dir=in",
                "action=block",
                &format!("remoteip={}", ip),
            ])
            .creation_flags(0x0800_0000)
            .output()
            .await;
        let _ = tokio::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}", out_rule),
                "dir=out",
                "action=block",
                &format!("remoteip={}", ip),
            ])
            .creation_flags(0x0800_0000)
            .output()
            .await;
    }
    #[cfg(target_os = "linux")]
    {
        let _ = tokio::process::Command::new("iptables")
            .args(["-A", "INPUT", "-s", &ip, "-j", "DROP"])
            .output()
            .await;
        let _ = tokio::process::Command::new("iptables")
            .args(["-A", "OUTPUT", "-d", &ip, "-j", "DROP"])
            .output()
            .await;
    }
    send_go_network_cmd(serde_json::json!({ "action": "block_ip", "ip": ip })).await;
    Ok(true)
}

#[tauri::command]
pub async fn unblock_ip_address(ip: String, state: State<'_, Arc<AppState>>) -> Res<bool> {
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err("invalid IP address".into());
    }
    if let Ok(mut b) = state.blocked_ips.lock() {
        b.remove(&ip);
    }
    #[cfg(windows)]
    {
        let in_rule = format!("Aegis-Block-{}-in", ip);
        let out_rule = format!("Aegis-Block-{}-out", ip);
        let _ = tokio::process::Command::new("netsh")
            .args(["advfirewall", "firewall", "delete", "rule", &format!("name={}", in_rule)])
            .creation_flags(0x0800_0000)
            .output()
            .await;
        let _ = tokio::process::Command::new("netsh")
            .args(["advfirewall", "firewall", "delete", "rule", &format!("name={}", out_rule)])
            .creation_flags(0x0800_0000)
            .output()
            .await;
    }
    #[cfg(target_os = "linux")]
    {
        let _ = tokio::process::Command::new("iptables")
            .args(["-D", "INPUT", "-s", &ip, "-j", "DROP"])
            .output()
            .await;
        let _ = tokio::process::Command::new("iptables")
            .args(["-D", "OUTPUT", "-d", &ip, "-j", "DROP"])
            .output()
            .await;
    }
    send_go_network_cmd(serde_json::json!({ "action": "unblock_ip", "ip": ip })).await;
    Ok(true)
}

#[tauri::command]
pub async fn block_remote_ip(ip: String, state: State<'_, Arc<AppState>>) -> Res<bool> {
    block_ip_address(ip, state).await
}

#[tauri::command]
pub async fn unblock_remote_ip(ip: String, state: State<'_, Arc<AppState>>) -> Res<bool> {
    unblock_ip_address(ip, state).await
}

#[tauri::command]
pub async fn terminate_network_connection(_id: String, pid: Option<u32>) -> Res<bool> {
    if let Some(p) = pid {
        if p > 100 && p != std::process::id() {
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                let _ = tokio::process::Command::new("taskkill")
                    .args(["/PID", &p.to_string(), "/F"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .await;
            }
            #[cfg(unix)]
            let _ = tokio::process::Command::new("kill")
                .args(["-TERM", &p.to_string()])
                .output()
                .await;
        }
    }
    Ok(true)
}

// ── Telemetry & Command Evaluator ─────────────────────────────────────────────

#[tauri::command]
pub fn list_telemetry() -> Res<Vec<serde_json::Value>> {
    let now = chrono::Utc::now().timestamp_millis();
    Ok(vec![serde_json::json!({
        "id": "tel-init-native",
        "ts": now,
        "event_type": "KERNEL_INIT",
        "process": "aegis-guard",
        "parent": "systemd",
        "pid": std::process::id(),
        "ppid": 1,
        "score": 0,
        "verdict": "clean",
        "severity": "informational",
        "detail": "Native Rust desktop security engine attached to host kernel monitor.",
    })])
}

fn is_loopback_or_trusted_registry_cmd(lower: &str, dest: &str) -> bool {
    let trusted_registries = [
        "registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "github.com",
        "raw.githubusercontent.com", "crates.io", "nodejs.org", "rust-lang.org",
        "proxy.golang.org", "archive.ubuntu.com", "deb.debian.org",
    ];
    if trusted_registries.iter().any(|r| lower.contains(r) || dest.contains(r)) {
        return true;
    }
    let has_loop = lower.contains("127.0.0.1") || lower.contains("localhost") || lower.contains("::1");
    has_loop && (dest.is_empty() || dest == "127.0.0.1" || dest == "localhost" || dest == "::1")
}

#[tauri::command(rename_all = "snake_case")]
pub fn evaluate_command(
    command: Option<String>,
    process_name: Option<String>,
    parent_name: Option<String>,
    cmdline: Option<Vec<String>>,
    destination: Option<String>,
) -> Res<serde_json::Value> {
    let cmd_str = command.unwrap_or_else(|| cmdline.unwrap_or_default().join(" "));
    let lower = cmd_str.to_lowercase();
    let proc_n = process_name.unwrap_or_default().to_lowercase();
    let parent_n = parent_name.unwrap_or_default().to_lowercase();
    let dest = destination.unwrap_or_default().to_lowercase();

    let mut risk = 0.0;
    let mut rules = Vec::new();
    let mut tactics = Vec::new();

    if lower.contains("base64 -d") || lower.contains("base64 --decode") || lower.contains("frombase64string") || lower.contains("encodedcommand") || lower.contains("-enc ") {
        risk += 45.0;
        rules.push("ARG-001: Encoded/Base64 Command Execution");
        tactics.push("Defense Evasion (T1027)");
    }
    let has_dl = lower.contains("downloadstring") || lower.contains("curl ") || lower.contains("wget ") || lower.contains("iwr ") || lower.contains("invoke-webrequest");
    if has_dl && !is_loopback_or_trusted_registry_cmd(&lower, &dest) {
        let piped = lower.contains("| sh") || lower.contains("| bash") || lower.contains("|sh") || lower.contains("|bash") || lower.contains("| pwsh") || lower.contains("| powershell");
        risk += if piped { 55.0 } else { 30.0 };
        rules.push(if piped { "ARG-002: Remote Script Cradle Piped to Shell" } else { "ARG-002: Remote Ingress Tool Download" });
        tactics.push("Ingress Tool Transfer (T1105)");
    }
    if lower.contains("mimikatz") || lower.contains("procdump") || lower.contains("lsass") || lower.contains("sekurlsa") || lower.contains("/etc/shadow") || lower.contains("lazagne") {
        risk += 65.0;
        rules.push("ARG-003: Credential Access Tooling");
        tactics.push("Credential Access (T1003)");
    }
    if lower.contains("vssadmin delete shadows") || lower.contains("wbadmin delete catalog") || (lower.contains("bcdedit") && lower.contains("recoveryenabled no")) {
        risk += 85.0;
        rules.push("PAR-015: Ransomware Shadow/Recovery Deletion");
        tactics.push("Inhibit System Recovery (T1490)");
    }
    if lower.contains("certutil -urlcache") || lower.contains("mshta http") || lower.contains("regsvr32 /i:http") || lower.contains("rundll32") {
        risk += 55.0;
        rules.push("LOLBIN-001: Signed Binary Proxy Execution");
        tactics.push("System Binary Proxy Execution (T1218)");
    }
    if lower.contains("notify_on_release") || lower.contains("nsenter --target 1") || lower.contains("ld_preload=/dev/shm") || lower.contains("dyld_insert_libraries") {
        risk += 75.0;
        rules.push("PAR-013: Container Escape or Dynamic Linker Hijack");
        tactics.push("Privilege Escalation (T1611 / T1574)");
    }
    if lower.contains("nc -e") || lower.contains("mkfifo") || lower.contains("/dev/tcp/") {
        risk += 65.0;
        rules.push("NET-002: Reverse Shell Spawn");
        tactics.push("Command and Control (T1059)");
    }
    let is_office_parent = parent_n.contains("winword") || parent_n.contains("excel") || parent_n.contains("powerpnt") || parent_n.contains("soffice") || parent_n.contains("evince") || parent_n.contains("okular");
    let is_web_parent = parent_n.contains("nginx") || parent_n.contains("apache") || parent_n.contains("httpd") || parent_n.contains("php-fpm");
    let is_interp = matches!(proc_n.as_str(), "sh" | "bash" | "dash" | "zsh" | "powershell" | "powershell.exe" | "pwsh" | "cmd" | "cmd.exe" | "python" | "python3");
    if is_office_parent && is_interp {
        risk += 70.0;
        rules.push("PAR-003: Office/Document Reader Spawned Shell");
        tactics.push("Execution (T1204 / T1059)");
    } else if is_web_parent && is_interp {
        risk += 55.0;
        rules.push("PAR-001: Web Server Spawned Command Interpreter");
        tactics.push("Execution (T1059)");
    }
    if dest.ends_with(".onion") || lower.contains("169.254.169.254") {
        risk += 45.0;
        rules.push("NET-004: Darknet or Cloud Metadata SSRF Destination");
        tactics.push("Command and Control / Exfil (T1071)");
    }

    if risk > 100.0 {
        risk = 100.0;
    }
    let verdict = if risk >= 65.0 {
        "SUSPICIOUS_MALICIOUS"
    } else if risk >= 30.0 {
        "ELEVATED_RISK"
    } else {
        "BENIGN"
    };
    let explanation = if rules.is_empty() {
        "Standard execution syntax, no anomalous telemetry signatures detected.".into()
    } else {
        format!(
            "Triggered {} heuristic indicator(s): {}",
            rules.len(),
            rules.join(", ")
        )
    };

    Ok(serde_json::json!({
        "command": cmd_str,
        "risk_score": risk,
        "verdict": verdict,
        "matched_rules": rules,
        "mitre_tactics": tactics,
        "explanation": explanation,
    }))
}

fn calc_string_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = HashMap::<char, usize>::new();
    let mut total = 0usize;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    let n = total as f64;
    let h: f64 = counts.values().fold(0.0, |acc, &c| {
        let p = c as f64 / n;
        acc - p * p.log2()
    });
    (h * 1000.0).round() / 1000.0
}

fn normalize_homoglyphs(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.to_lowercase().chars() {
        let rep = match ch {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '5' => 's',
            '@' => 'a',
            '$' => 's',
            '\u{0430}' | '\u{03b1}' => 'a',
            '\u{0435}' | '\u{03b5}' => 'e',
            '\u{0456}' => 'i',
            '\u{043e}' | '\u{03bf}' => 'o',
            '\u{0440}' | '\u{03c1}' => 'p',
            '\u{0441}' => 'c',
            '\u{0445}' => 'x',
            '\u{0443}' => 'y',
            _ => ch,
        };
        out.push(rep);
    }
    out.replace("rn", "m").replace("vv", "w")
}

fn levenshtein_dist(a: &str, b: &str) -> usize {
    let va: Vec<char> = a.chars().collect();
    let vb: Vec<char> = b.chars().collect();
    let mut dp = vec![vec![0usize; vb.len() + 1]; va.len() + 1];
    for (i, row) in dp.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, val) in dp[0].iter_mut().enumerate() {
        *val = j;
    }
    for i in 1..=va.len() {
        for j in 1..=vb.len() {
            let cost = if va[i - 1] == vb[j - 1] { 0 } else { 1 };
            dp[i][j] = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
        }
    }
    dp[va.len()][vb.len()]
}

#[tauri::command]
pub fn analyze_url(url: String) -> Res<serde_json::Value> {
    let raw_input = url.clone();
    let trimmed = url.trim();
    let refanged = trimmed
        .replace("hxxps://", "https://")
        .replace("HXXPS://", "https://")
        .replace("hxxp://", "http://")
        .replace("HXXP://", "http://")
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("[:]", ":");
    let lower_raw = refanged.to_lowercase();

    if lower_raw.starts_with("javascript:")
        || lower_raw.starts_with("vbscript:")
        || lower_raw.starts_with("data:text/html")
    {
        let sch = lower_raw.split(':').next().unwrap_or("javascript");
        return Ok(serde_json::json!({
            "input": raw_input,
            "normalized_url": refanged,
            "scheme": sch,
            "host": "(inline-script-uri)",
            "port": serde_json::Value::Null,
            "path": "",
            "tld": "",
            "is_valid": true,
            "risk_score": 92,
            "verdict": "CRITICAL",
            "severity": "critical",
            "category": "ScriptInjectionURI",
            "mitre_technique": "Phishing / Drive-by Script Execution (T1189)",
            "flags": ["DANGEROUS_URI_SCHEME"],
            "factors": [{
                "name": "Executable URI Scheme",
                "impact": 92,
                "desc": format!("Scheme '{}:' can execute arbitrary script in browsers", sch),
            }],
            "threat_intel_match": serde_json::Value::Null,
            "brand_impersonation": serde_json::Value::Null,
            "punycode_decoded": serde_json::Value::Null,
            "entropy": calc_string_entropy(&refanged),
            "recommendation": "Block link immediately; never open inline executable javascript/data URI schemes.",
            "explanation": "Dangerous inline URI scheme detected targeting browser/client script execution.",
        }));
    }

    let with_scheme = if lower_raw.contains("://") {
        refanged.clone()
    } else {
        format!("https://{}", refanged)
    };
    let (scheme, after_scheme) = with_scheme
        .split_once("://")
        .map(|(s, r)| (s.to_lowercase(), r))
        .unwrap_or(("https".into(), refanged.as_str()));

    let (authority, path_q) = match after_scheme.find(|c| c == '/' || c == '?' || c == '#') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, "/"),
    };
    let (has_userinfo, host_port) = match authority.rfind('@') {
        Some(idx) => (true, &authority[idx + 1..]),
        None => (false, authority),
    };
    let (host_raw, port): (&str, Option<u16>) = if host_port.starts_with('[') {
        if let Some(end) = host_port.find(']') {
            let p = host_port[end + 1..].strip_prefix(':').and_then(|s| s.parse().ok());
            (&host_port[1..end], p)
        } else {
            (host_port, None)
        }
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        if let Ok(p) = p_str.parse::<u16>() {
            (h, Some(p))
        } else {
            (host_port, None)
        }
    } else {
        (host_port, None)
    };
    let host = host_raw.trim().to_lowercase();
    if host.is_empty() || host.contains(' ') {
        return Ok(serde_json::json!({
            "input": raw_input,
            "normalized_url": refanged,
            "scheme": "",
            "host": "",
            "port": serde_json::Value::Null,
            "path": "",
            "tld": "",
            "is_valid": false,
            "risk_score": 0,
            "verdict": "SAFE",
            "severity": "informational",
            "category": "InvalidURL",
            "mitre_technique": "None",
            "flags": ["INVALID_SYNTAX"],
            "factors": [],
            "threat_intel_match": serde_json::Value::Null,
            "brand_impersonation": serde_json::Value::Null,
            "punycode_decoded": serde_json::Value::Null,
            "entropy": 0.0,
            "recommendation": "Enter a valid URL, domain, or IP link (e.g. https://example.com/path).",
            "explanation": "Input could not be parsed as a valid URL or hostname.",
        }));
    }

    let is_ip = host.parse::<std::net::IpAddr>().is_ok();
    let labels: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    let tld = if !is_ip && labels.len() >= 2 {
        labels.last().copied().unwrap_or("")
    } else {
        ""
    };
    let root_domain = if labels.len() >= 2 {
        format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1])
    } else {
        host.clone()
    };
    let host_entropy = calc_string_entropy(&host.replace('.', ""));

    let mut score: i32 = 0;
    let mut flags: Vec<String> = Vec::new();
    let mut factors: Vec<serde_json::Value> = Vec::new();

    let mut ti_hit: Option<IocMatch> = None;
    if let Ok(matcher) = threat_intel::ThreatMatcher::new() {
        ti_hit = matcher
            .check_ip(&host, "url-analyzer")
            .or_else(|| matcher.check_domain(&host, "url-analyzer"));
        if ti_hit.is_none() && labels.len() > 2 {
            for i in 1..labels.len() - 1 {
                let sub = labels[i..].join(".");
                if let Some(m) = matcher.check_domain(&sub, "url-analyzer") {
                    ti_hit = Some(m);
                    break;
                }
            }
        }
    }
    if let Some(ref hit) = ti_hit {
        score += 85;
        flags.push("THREAT_INTEL_HIT".into());
        factors.push(serde_json::json!({
            "name": "Threat Intelligence Match",
            "impact": 85,
            "desc": format!("Matched known {} IOC '{}' in {} feed ({}% conf)", hit.threat_type, hit.ioc, hit.feed, hit.confidence),
        }));
    }

    let is_metadata = matches!(
        host.as_str(),
        "169.254.169.254" | "metadata.google.internal" | "100.100.100.200" | "fd00:ec2::254"
    );
    if is_metadata {
        score += 82;
        flags.push("CLOUD_METADATA_SSRF".into());
        factors.push(serde_json::json!({
            "name": "Cloud Metadata SSRF Target",
            "impact": 82,
            "desc": format!("Targets instance metadata endpoint '{}'", host),
        }));
    }

    if has_userinfo {
        score += 58;
        flags.push("USERINFO_SPOOFING".into());
        factors.push(serde_json::json!({
            "name": "Credential Trap (@ Spoof)",
            "impact": 58,
            "desc": "URL contains '@' userinfo before host to disguise destination domain",
        }));
    }

    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1");
    let is_obf_num_ip = (host.starts_with("0x") && host[2..].chars().all(|c| c.is_ascii_hexdigit()))
        || (host.len() >= 8 && host.len() <= 12 && host.chars().all(|c| c.is_ascii_digit()));
    if is_obf_num_ip {
        score += 55;
        flags.push("OBFUSCATED_IP_HOST".into());
        factors.push(serde_json::json!({
            "name": "Obfuscated Numeric/Hex IP",
            "impact": 55,
            "desc": format!("Hex/dword host '{}' evades naive URL filters", host),
        }));
    } else if is_ip && !is_loopback && !is_metadata {
        score += 36;
        flags.push("RAW_IP_HOST".into());
        factors.push(serde_json::json!({
            "name": "Direct IP Host",
            "impact": 36,
            "desc": format!("Link uses raw IP '{}' instead of verifiable domain", host),
        }));
    }

    let has_non_ascii = host.chars().any(|c| !c.is_ascii() && c.is_alphabetic());
    let has_ascii = host.chars().any(|c| c.is_ascii_alphabetic());
    let puny_decoded = if host.contains("xn--") { Some(host.clone()) } else { None };
    if has_non_ascii && has_ascii {
        score += 64;
        flags.push("HOMOGRAPH_MIXED_SCRIPT".into());
        factors.push(serde_json::json!({
            "name": "Mixed-Script Homograph Attack",
            "impact": 64,
            "desc": format!("Hostname '{}' mixes Latin & non-ASCII lookalike glyphs", host),
        }));
    } else if host.contains("xn--") {
        score += 50;
        flags.push("IDN_PUNYCODE".into());
        factors.push(serde_json::json!({
            "name": "Punycode Internationalized Domain",
            "impact": 50,
            "desc": format!("Domain uses Punycode xn-- encoding '{}' (homograph risk)", host),
        }));
    }

    let brands: &[(&str, &[&str])] = &[
        ("paypal", &["paypal.com", "paypalobjects.com"]),
        ("microsoft", &["microsoft.com", "live.com", "microsoftonline.com", "office.com", "azure.com", "windows.com"]),
        ("apple", &["apple.com", "icloud.com"]),
        ("google", &["google.com", "googleapis.com", "gstatic.com", "youtube.com", "gmail.com"]),
        ("amazon", &["amazon.com", "aws.amazon.com", "amzn.to"]),
        ("netflix", &["netflix.com"]),
        ("github", &["github.com", "githubusercontent.com", "github.io"]),
        ("metamask", &["metamask.io"]),
        ("coinbase", &["coinbase.com"]),
        ("binance", &["binance.com", "binance.us"]),
        ("cloudflare", &["cloudflare.com", "pages.dev", "workers.dev"]),
        ("dropbox", &["dropbox.com"]),
        ("docusign", &["docusign.com", "docusign.net"]),
        ("telegram", &["telegram.org", "t.me"]),
        ("discord", &["discord.com", "discord.gg", "discordapp.com"]),
    ];
    let mut impersonated_brand: Option<String> = None;
    let skel_host = normalize_homoglyphs(&host);
    for (brand, official_list) in brands {
        let is_official = official_list
            .iter()
            .any(|off| host == *off || host.ends_with(&format!(".{}", off)));
        if is_official {
            continue;
        }
        if skel_host.contains(brand) {
            impersonated_brand = Some((*brand).to_string());
            score += 48;
            flags.push("BRAND_IMPERSONATION".into());
            factors.push(serde_json::json!({
                "name": "Brand Impersonation Lure",
                "impact": 48,
                "desc": format!("Impersonates '{}' on unofficial domain '{}'", brand, host),
            }));
            break;
        }
        let main_label = if labels.len() >= 2 { labels[labels.len() - 2] } else { host.as_str() };
        let skel_label = normalize_homoglyphs(main_label);
        if skel_label.len() >= 5
            && (skel_label.len() as isize - brand.len() as isize).abs() <= 1
            && levenshtein_dist(&skel_label, brand) == 1
        {
            impersonated_brand = Some((*brand).to_string());
            score += 50;
            flags.push("TYPOSQUAT_HOMOGLYPH".into());
            factors.push(serde_json::json!({
                "name": "Brand Typosquat / Homoglyph",
                "impact": 50,
                "desc": format!("Label '{}' mimics '{}' via lookalike characters", main_label, brand),
            }));
            break;
        }
    }

    let high_risk_tlds = [
        "zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click",
        "work", "support", "cam", "loan", "country", "icu", "rest", "bar", "bad", "monster",
    ];
    if tld == "onion" {
        score += 55;
        flags.push("DARKNET_ONION".into());
        factors.push(serde_json::json!({
            "name": "Tor Hidden Service",
            "impact": 55,
            "desc": "Destination resolves over .onion darknet routing",
        }));
    } else if !tld.is_empty() && high_risk_tlds.contains(&tld) {
        score += 24;
        flags.push("HIGH_RISK_TLD".into());
        factors.push(serde_json::json!({
            "name": "High-Abuse Top-Level Domain",
            "impact": 24,
            "desc": format!("TLD '.{}' carries elevated phishing/malware abuse density", tld),
        }));
    }

    let shorteners = [
        "bit.ly", "tinyurl.com", "t.co", "is.gd", "rebrand.ly", "cutt.ly",
        "shorturl.at", "rb.gy", "ow.ly", "goo.gl", "v.gd", "s.id", "tiny.cc",
    ];
    if shorteners.contains(&host.as_str()) || shorteners.contains(&root_domain.as_str()) {
        score += 22;
        flags.push("URL_SHORTENER".into());
        factors.push(serde_json::json!({
            "name": "Redirect Shortener",
            "impact": 22,
            "desc": format!("Shortener '{}' obscures true final landing destination", root_domain),
        }));
    }

    let safe_roots = [
        "github.com", "githubusercontent.com", "google.com", "microsoft.com", "apple.com",
        "npmjs.org", "pypi.org", "crates.io", "mozilla.org", "wikipedia.org",
        "cloudflare.com", "debian.org", "ubuntu.com", "archlinux.org", "nodejs.org",
        "rust-lang.org", "go.dev", "docker.com", "kernel.org",
    ];
    let path_only = path_q.split(['?', '#']).next().unwrap_or("/").to_lowercase();
    let double_exts = [
        ".pdf.exe", ".doc.exe", ".docx.exe", ".jpg.exe", ".png.exe",
        ".doc.scr", ".txt.sh", ".pdf.sh", ".png.elf", ".pdf.bat",
    ];
    let exec_exts = [
        ".exe", ".msi", ".ps1", ".bat", ".cmd", ".vbs", ".hta", ".scr",
        ".apk", ".sh", ".elf", ".dmg", ".pkg", ".iso", ".lnk", ".jar",
    ];
    let has_double_ext = double_exts.iter().any(|e| path_only.ends_with(e));
    let has_exec_ext = exec_exts.iter().any(|e| path_only.ends_with(e));
    if has_double_ext {
        score += 58;
        flags.push("DOUBLE_EXT_PAYLOAD_URL".into());
        factors.push(serde_json::json!({
            "name": "Double-Extension Payload Lure",
            "impact": 58,
            "desc": format!("Path '{}' disguises executable with decoy document extension", path_only),
        }));
    } else if has_exec_ext && !safe_roots.contains(&root_domain.as_str()) {
        score += 34;
        flags.push("EXECUTABLE_PAYLOAD_LINK".into());
        factors.push(serde_json::json!({
            "name": "Direct Binary/Script Download",
            "impact": 34,
            "desc": format!("Path serves executable/script target '{}'", path_only),
        }));
    }

    let full_path_l = path_q.to_lowercase();
    let has_phish_lure = [
        "/login", "/signin", "/verify", "/wallet", "/seed",
        "/auth", "/reset-password", "/webscr", "update-security",
    ]
    .iter()
    .any(|kw| full_path_l.contains(kw));
    if scheme == "http" && !is_loopback {
        let imp = if has_phish_lure { 32 } else { 12 };
        score += imp;
        flags.push(if has_phish_lure { "CLEARTEXT_CREDENTIAL_LURE" } else { "CLEARTEXT_HTTP" }.into());
        factors.push(serde_json::json!({
            "name": if has_phish_lure { "Unencrypted Phishing Lure" } else { "Unencrypted HTTP Transport" },
            "impact": imp,
            "desc": if has_phish_lure { "Cleartext HTTP link containing login/wallet verification keywords" } else { "Traffic lacks TLS encryption" },
        }));
    } else if has_phish_lure && (flags.iter().any(|f| f == "HIGH_RISK_TLD" || f == "RAW_IP_HOST") || impersonated_brand.is_some()) {
        score += 18;
        flags.push("CREDENTIAL_HARVEST_PATH".into());
        factors.push(serde_json::json!({
            "name": "Credential Harvest Path",
            "impact": 18,
            "desc": "Suspicious domain combines authentication/wallet lure path",
        }));
    }

    let pct_count = refanged.match_indices('%').count();
    if pct_count >= 6 {
        score += 20;
        flags.push("HEAVY_PERCENT_ENCODING".into());
        factors.push(serde_json::json!({
            "name": "Heavy URL Encoding",
            "impact": 20,
            "desc": format!("Contains {} encoded sequences obscuring payload/target", pct_count),
        }));
    }
    if !is_ip && labels.len() >= 5 {
        score += 18;
        flags.push("DEEP_SUBDOMAIN_CHAIN".into());
        factors.push(serde_json::json!({
            "name": "Deep Subdomain Nesting",
            "impact": 18,
            "desc": format!("{} domain labels often used to spoof brand hierarchy", labels.len()),
        }));
    }
    if !is_ip && host_entropy >= 3.85 && !safe_roots.contains(&root_domain.as_str()) {
        score += 24;
        flags.push("HIGH_HOST_ENTROPY".into());
        factors.push(serde_json::json!({
            "name": "High Hostname Entropy (DGA)",
            "impact": 24,
            "desc": format!("Hostname entropy {}/5.0 suggests algorithmic/DGA domain", host_entropy),
        }));
    }
    if let Some(p) = port {
        if matches!(p, 4444 | 4445 | 1337 | 31337 | 6666 | 6667 | 8888 | 9001 | 5555) {
            score += 40;
            flags.push("NONSTANDARD_C2_PORT".into());
            factors.push(serde_json::json!({
                "name": "Non-Standard C2 Port",
                "impact": 40,
                "desc": format!("Connects over commonly abused C2 port :{}", p),
            }));
        }
    }

    if safe_roots.contains(&root_domain.as_str())
        && scheme == "https"
        && !has_userinfo
        && ti_hit.is_none()
        && !has_double_ext
    {
        score = (score - 20).max(0);
        flags.push("TRUSTED_KNOWN_DOMAIN".into());
        factors.push(serde_json::json!({
            "name": "Verified Official Domain",
            "impact": -20,
            "desc": format!("Authenticated HTTPS destination under '{}'", root_domain),
        }));
    }

    let final_score = score.clamp(0, 100);
    let (verdict, severity) = if final_score >= 80 {
        ("CRITICAL", "critical")
    } else if final_score >= 60 {
        ("MALICIOUS", "high")
    } else if final_score >= 30 {
        ("SUSPICIOUS", "medium")
    } else if final_score >= 12 {
        ("LOW_RISK", "low")
    } else {
        ("SAFE", "informational")
    };

    let category = if let Some(ref hit) = ti_hit {
        format!("ThreatIntel/{}", hit.threat_type)
    } else if is_metadata {
        "CloudMetadataSSRF".into()
    } else if flags.iter().any(|f| f == "HOMOGRAPH_MIXED_SCRIPT") || impersonated_brand.is_some() {
        "CredentialPhishing".into()
    } else if has_double_ext || has_exec_ext {
        "MalwareDropperURL".into()
    } else if final_score >= 30 {
        "SuspiciousLink".into()
    } else {
        "CleanDestination".into()
    };

    let mitre_technique = if impersonated_brand.is_some() || flags.iter().any(|f| f == "HOMOGRAPH_MIXED_SCRIPT") {
        "Phishing: Spearphishing Link (T1566.002)"
    } else if has_exec_ext || has_double_ext {
        "Ingress Tool Transfer (T1105)"
    } else if is_metadata {
        "Steal Application Access Token (T1528)"
    } else {
        "Application Layer Protocol (T1071.001)"
    };

    let recommendation = if final_score >= 60 {
        "BLOCK & DO NOT OPEN: High-confidence phishing, dropper, or Threat Intel C2 link."
    } else if final_score >= 30 {
        "CAUTION: Verify destination identity in sandbox before opening or downloading."
    } else {
        "Destination passes URL reputation, homograph, entropy, and Threat Intel checks."
    };

    let explanation = if !factors.is_empty() {
        format!(
            "Analyzed '{}' ({}) with {} heuristic/reputation signal(s). Risk score: {}/100.",
            host,
            scheme.to_uppercase(),
            factors.len(),
            final_score
        )
    } else {
        format!("No malicious URL indicators detected for '{}'.", host)
    };

    Ok(serde_json::json!({
        "input": raw_input,
        "normalized_url": refanged,
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path_only,
        "tld": tld,
        "is_valid": true,
        "risk_score": final_score,
        "verdict": verdict,
        "severity": severity,
        "category": category,
        "mitre_technique": mitre_technique,
        "flags": flags,
        "factors": factors,
        "threat_intel_match": ti_hit,
        "brand_impersonation": impersonated_brand,
        "punycode_decoded": puny_decoded,
        "entropy": host_entropy,
        "recommendation": recommendation,
        "explanation": explanation,
    }))
}

#[tauri::command]
pub fn simulate_movement_scenario(
    scenario_id: String,
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Res<serde_json::Value> {
    let now = chrono::Utc::now();
    let (name, rule, sev, reason) = match scenario_id.as_str() {
        "base64_script" => (
            "powershell.exe",
            "ARG-001",
            Severity::High,
            "Base64 encoded payload executed from temporary directory",
        ),
        "virus_xmrig" => (
            "xmrig.exe",
            "PAR-006",
            Severity::Critical,
            "Cryptominer binary spawned with maximum thread utilization",
        ),
        "ransomware_deadbolt" => (
            "deadbolt.bin",
            "ENT-001",
            Severity::Critical,
            "Mass encryption activity with high entropy delta detected",
        ),
        "rootkit_diamorphine" => (
            "insmod",
            "PAR-008",
            Severity::Critical,
            "Kernel module insertion attempt bypassing signature verification",
        ),
        "admin_audit" => (
            "sudo",
            "AUD-001",
            Severity::Low,
            "Routine administrative elevation query executed",
        ),
        _ => (
            "curl",
            "NET-001",
            Severity::Medium,
            "Outbound connection to unlisted external destination",
        ),
    };

    let incident = ThreatIncident {
        id: uuid::Uuid::new_v4().to_string(),
        kind: "movement_simulation".into(),
        severity: sev,
        risk_score: 75.0,
        pid: 7777,
        ppid: 1000,
        process: name.into(),
        cmdline: vec![name.into(), "--scenario".into(), scenario_id.clone()],
        exe_path: Some(format!("/tmp/{}", name)),
        rule: rule.into(),
        confidence: "high".into(),
        reason: reason.into(),
        ancestors: vec![],
        ts: now,
        resolved: false,
        digest: String::new(),
    };

    if let Ok(j) = state.journal.lock() {
        if let Ok(saved) = j.insert_incident(incident) {
            let _ = app.emit("anomaly", &saved);
        }
    }

    Ok(serde_json::json!({
        "status": "injected",
        "scenario_id": scenario_id,
        "process": name,
        "rule": rule,
        "message": format!("Scenario '{}' executed — real-time alert emitted to engine", scenario_id)
    }))
}

// ── Connected Devices & Removable Media Scanner ──────────────────────────────

fn sandbox_root(state: &AppState) -> std::path::PathBuf {
    let p = state.data_dir.join("sandbox");
    let _ = std::fs::create_dir_all(&p);
    p
}

fn device_scans_file(state: &AppState) -> std::path::PathBuf {
    state.data_dir.join("device_scans.json")
}

fn is_protected_mount(mp: &str) -> bool {
    let m = mp.trim().replace('\\', "/");
    matches!(
        m.as_str(),
        "/" | "/boot" | "/boot/efi" | "/home" | "/usr" | "/var" | "/etc" | "/opt" | "/sys" | "/proc" | "/dev" | "/run"
    ) || (m.len() <= 3 && m.to_lowercase().starts_with("c:"))
}

fn classify_bus(tran: &str, name: &str, fstype: &str) -> &'static str {
    let t = tran.to_lowercase();
    let n = name.to_lowercase();
    let fs = fstype.to_lowercase();
    if t.contains("usb") {
        "USB"
    } else if t.contains("nvme") || n.starts_with("nvme") {
        "NVMe"
    } else if t.contains("mmc") || n.starts_with("mmcblk") {
        "SD/MMC"
    } else if t.contains("thunderbolt") {
        "Thunderbolt"
    } else if t.contains("sata") || t.contains("ata") {
        "SATA"
    } else if fs.contains("cifs") || fs.contains("nfs") || fs.contains("smb") {
        "Network"
    } else {
        "Unknown"
    }
}

fn read_device_history_internal(state: &AppState) -> Vec<serde_json::Value> {
    let path = device_scans_file(state);
    if let Ok(raw) = std::fs::read_to_string(path) {
        if let Ok(v) = serde_json::from_str::<Vec<serde_json::Value>>(&raw) {
            return v;
        }
    }
    Vec::new()
}

fn discover_devices_internal(state: &AppState) -> Vec<serde_json::Value> {
    let history = read_device_history_internal(state);
    let mut devices = Vec::new();

    #[cfg(target_os = "linux")]
    {
        let mut mount_flags: HashMap<String, (bool, bool, bool)> = HashMap::new();
        if let Ok(raw_mounts) = std::fs::read_to_string("/proc/mounts") {
            for line in raw_mounts.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    let mp = parts[1].replace("\\040", " ");
                    let opts: Vec<&str> = parts[3].split(',').collect();
                    let ro = opts.iter().any(|o| *o == "ro");
                    let noexec = opts.iter().any(|o| *o == "noexec");
                    let nosuid = opts.iter().any(|o| *o == "nosuid");
                    mount_flags.insert(mp, (ro, noexec, nosuid));
                }
            }
        }

        if let Ok(out) = std::process::Command::new("lsblk")
            .args([
                "-J",
                "-o",
                "NAME,LABEL,FSTYPE,SIZE,RM,HOTPLUG,TRAN,VENDOR,MODEL,SERIAL,MOUNTPOINT,RO",
            ])
            .output()
        {
            if out.status.success() {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                    if let Some(arr) = val.get("blockdevices").and_then(|v| v.as_array()) {
                        let mut stack: Vec<(&serde_json::Value, String, bool, bool, String, String, String)> =
                            Vec::new();
                        for dev in arr {
                            let tran = dev.get("tran").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            let rm = dev.get("rm").and_then(|v| v.as_bool()).unwrap_or(false);
                            let hp = dev.get("hotplug").and_then(|v| v.as_bool()).unwrap_or(false);
                            let vendor = dev.get("vendor").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                            let model = dev.get("model").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                            let serial = dev.get("serial").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                            stack.push((dev, tran, rm, hp, vendor, model, serial));
                        }
                        while let Some((node, p_tran, p_rm, p_hp, p_vendor, p_model, p_serial)) =
                            stack.pop()
                        {
                            let name = node.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            let tran = node
                                .get("tran")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| p_tran.clone());
                            let rm = node.get("rm").and_then(|v| v.as_bool()).unwrap_or(p_rm) || p_rm;
                            let hp = node.get("hotplug").and_then(|v| v.as_bool()).unwrap_or(p_hp) || p_hp;
                            let vendor = node
                                .get("vendor")
                                .and_then(|v| v.as_str())
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| p_vendor.clone());
                            let model = node
                                .get("model")
                                .and_then(|v| v.as_str())
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| p_model.clone());
                            let serial = node
                                .get("serial")
                                .and_then(|v| v.as_str())
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| p_serial.clone());

                            if let Some(children) = node.get("children").and_then(|v| v.as_array()) {
                                if !children.is_empty() {
                                    for ch in children {
                                        stack.push((
                                            ch,
                                            tran.clone(),
                                            rm,
                                            hp,
                                            vendor.clone(),
                                            model.clone(),
                                            serial.clone(),
                                        ));
                                    }
                                    continue;
                                }
                            }
                            if name.starts_with("loop") || name.starts_with("ram") {
                                continue;
                            }
                            let mp = node
                                .get("mountpoint")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string());
                            let fstype = node
                                .get("fstype")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let size = node
                                .get("size")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let label = node
                                .get("label")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| {
                                    if !model.is_empty() {
                                        model.clone()
                                    } else {
                                        name.clone()
                                    }
                                });
                            let bus = classify_bus(&tran, &name, &fstype);
                            let (ro_flag, noexec, nosuid) = mp
                                .as_ref()
                                .and_then(|m| mount_flags.get(m).copied())
                                .unwrap_or((
                                    node.get("ro").and_then(|v| v.as_bool()).unwrap_or(false),
                                    false,
                                    false,
                                ));
                            let is_sys = mp.as_deref().map(is_protected_mount).unwrap_or(false);
                            let is_rem = rm || hp || bus == "USB" || bus == "SD/MMC" || bus == "Thunderbolt";
                            let mut risk_score = 0u32;
                            let mut reasons: Vec<&str> = Vec::new();
                            if is_rem {
                                risk_score += 30;
                                reasons.push("Removable/external hardware interface");
                            }
                            if is_rem && !ro_flag && !noexec && mp.is_some() {
                                risk_score += 30;
                                reasons.push("Mounted executable & writable (missing noexec)");
                            }
                            if is_rem && !nosuid && mp.is_some() {
                                risk_score += 10;
                                reasons.push("Missing nosuid mount hardening");
                            }
                            let risk_level = if risk_score >= 55 {
                                "HIGH"
                            } else if risk_score >= 25 {
                                "MEDIUM"
                            } else {
                                "LOW"
                            };
                            let dev_id = format!("dev-{}", name);
                            let last = history.iter().find(|h| {
                                h.get("device_id").and_then(|v| v.as_str()) == Some(dev_id.as_str())
                                    || (mp.is_some()
                                        && h.get("mount_point").and_then(|v| v.as_str())
                                            == mp.as_deref())
                            });

                            devices.push(serde_json::json!({
                                "id": dev_id,
                                "name": name,
                                "label": label,
                                "device_path": format!("/dev/{}", name),
                                "mount_point": mp,
                                "bus": bus,
                                "vendor": vendor,
                                "model": model,
                                "serial": serial,
                                "fstype": fstype,
                                "size": size,
                                "removable": rm,
                                "hotplug": hp,
                                "readonly": ro_flag,
                                "noexec": noexec,
                                "nosuid": nosuid,
                                "is_system_mount": is_sys,
                                "risk_level": risk_level,
                                "risk_reasons": reasons,
                                "last_scan_ts": last.and_then(|h| h.get("ts")).cloned().unwrap_or(serde_json::Value::Null),
                                "last_scan_status": last.and_then(|h| h.get("status").and_then(|v| v.as_str())).unwrap_or("unscanned"),
                                "last_infected_count": last.and_then(|h| h.get("infected_count").and_then(|v| v.as_u64())).unwrap_or(0),
                                "last_suspicious_count": last.and_then(|h| h.get("suspicious_count").and_then(|v| v.as_u64())).unwrap_or(0),
                                "last_files_scanned": last.and_then(|h| h.get("files_scanned").and_then(|v| v.as_u64())).unwrap_or(0),
                            }));
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(entries) = std::fs::read_dir("/Volumes") {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let mp = e.path().to_string_lossy().into_owned();
                let is_sys = name == "Macintosh HD";
                devices.push(serde_json::json!({
                    "id": format!("vol-{}", name.replace(' ', "_")),
                    "name": name,
                    "label": name,
                    "device_path": mp,
                    "mount_point": mp,
                    "bus": if is_sys { "NVMe" } else { "External" },
                    "vendor": "Apple/External",
                    "model": name,
                    "serial": "",
                    "fstype": "apfs/exfat",
                    "size": "",
                    "removable": !is_sys,
                    "hotplug": !is_sys,
                    "readonly": false,
                    "noexec": false,
                    "nosuid": false,
                    "is_system_mount": is_sys,
                    "risk_level": if is_sys { "LOW" } else { "MEDIUM" },
                    "risk_reasons": if is_sys { Vec::<&str>::new() } else { vec!["External mounted volume"] },
                    "last_scan_status": "unscanned",
                }));
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "Get-Volume | Where-Object {$_.DriveLetter} | Select-Object DriveLetter,FileSystemLabel,FileSystemType,DriveType,Size | ConvertTo-Json -Compress",
            ])
            .output()
        {
            if out.status.success() {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                    let list = if let Some(a) = val.as_array() {
                        a.clone()
                    } else if val.is_object() {
                        vec![val]
                    } else {
                        Vec::new()
                    };
                    for v in list {
                        let letter = v.get("DriveLetter").and_then(|x| x.as_str()).unwrap_or("");
                        if letter.is_empty() {
                            continue;
                        }
                        let mp = format!("{}:\\", letter);
                        let dt = v.get("DriveType").and_then(|x| x.as_str()).unwrap_or("");
                        let rem = dt.eq_ignore_ascii_case("Removable");
                        let is_sys = letter.eq_ignore_ascii_case("C");
                        let label = v
                            .get("FileSystemLabel")
                            .and_then(|x| x.as_str())
                            .filter(|s| !s.is_empty())
                            .unwrap_or(&mp);
                        devices.push(serde_json::json!({
                            "id": format!("win-{}", letter.to_lowercase()),
                            "name": mp,
                            "label": label,
                            "device_path": mp,
                            "mount_point": mp,
                            "bus": if rem { "USB" } else { "SATA" },
                            "vendor": "",
                            "model": dt,
                            "serial": "",
                            "fstype": v.get("FileSystemType").and_then(|x| x.as_str()).unwrap_or(""),
                            "size": "",
                            "removable": rem,
                            "hotplug": rem,
                            "readonly": false,
                            "noexec": false,
                            "nosuid": false,
                            "is_system_mount": is_sys,
                            "risk_level": if rem { "HIGH" } else { "LOW" },
                            "risk_reasons": if rem { vec!["Removable Windows volume"] } else { Vec::<&str>::new() },
                            "last_scan_status": "unscanned",
                        }));
                    }
                }
            }
        }
    }

    devices
}

#[tauri::command]
pub fn list_connected_devices(state: State<'_, Arc<AppState>>) -> Res<Vec<serde_json::Value>> {
    Ok(discover_devices_internal(&state))
}

#[tauri::command]
pub fn list_usb_peripherals() -> Res<Vec<serde_json::Value>> {
    let mut out_list = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = std::process::Command::new("lsusb").output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for (idx, line) in text.lines().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let low = trimmed.to_lowercase();
                    let hid_risk = low.contains("rubber ducky")
                        || low.contains("teensy")
                        || low.contains("flipper")
                        || low.contains("digispark")
                        || low.contains("malduino")
                        || low.contains("mass storage")
                        || low.contains("flash");
                    out_list.push(serde_json::json!({
                        "id": format!("usb-{}", idx),
                        "bus": "—",
                        "device": "—",
                        "vendor_product": trimmed.split_whitespace().nth(5).unwrap_or("—"),
                        "description": trimmed,
                        "hid_risk": hid_risk,
                    }));
                }
            }
        }
    }
    Ok(out_list)
}

#[tauri::command]
pub fn list_device_scan_history(state: State<'_, Arc<AppState>>) -> Res<Vec<serde_json::Value>> {
    Ok(read_device_history_internal(&state))
}

fn scan_device_path_internal(
    device_id: &str,
    device_label: &str,
    mount_point: &str,
    state: &Arc<AppState>,
    app: &AppHandle,
) -> Res<serde_json::Value> {
    let root = std::path::Path::new(mount_point);
    if !root.exists() {
        return Err(format!("Device path does not exist or is not mounted: {}", mount_point));
    }
    let started = Instant::now();
    let max_files = 250usize;
    let max_depth = 4usize;
    let mut files_scanned = 0usize;
    let mut skipped_count = 0usize;
    let mut findings: Vec<MalwareScanResult> = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];

    while let Some((dir, depth)) = stack.pop() {
        if files_scanned >= max_files {
            break;
        }
        if dir.is_file() {
            if let Some(bytes) = read_bounded_file(&dir, 8 * 1024 * 1024) {
                let pstr = dir.to_string_lossy().into_owned();
                let res = scan_bytes_internal(&pstr, &bytes, false);
                files_scanned += 1;
                if res.status != "clean" {
                    findings.push(res);
                }
            } else {
                skipped_count += 1;
            }
            continue;
        }
        if depth > max_depth {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            skipped_count += 1;
            continue;
        };
        for entry in entries.flatten() {
            if files_scanned >= max_files {
                break;
            }
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if p.is_dir() {
                if matches!(
                    name.as_str(),
                    "proc" | "sys" | "dev" | "run" | "node_modules" | ".git" | "target" | "lost+found"
                ) {
                    continue;
                }
                stack.push((p, depth + 1));
            } else if p.is_file() {
                if let Some(bytes) = read_bounded_file(&p, 8 * 1024 * 1024) {
                    let pstr = p.to_string_lossy().into_owned();
                    let res = scan_bytes_internal(&pstr, &bytes, false);
                    files_scanned += 1;
                    if res.status != "clean" {
                        findings.push(res);
                    }
                    if files_scanned % 10 == 0 {
                        let _ = app.emit(
                            "device-scan-progress",
                            &serde_json::json!({
                                "device_id": device_id,
                                "device_label": device_label,
                                "files_scanned": files_scanned,
                                "infected_count": findings.iter().filter(|f| f.is_infected).count(),
                                "suspicious_count": findings.iter().filter(|f| f.status == "suspicious").count(),
                                "current_file": name,
                            }),
                        );
                    }
                } else {
                    skipped_count += 1;
                }
            }
        }
    }

    if !findings.is_empty() {
        if let Ok(mut store) = state.malware_results.lock() {
            for f in findings.iter().rev() {
                store.insert(0, f.clone());
            }
            store.truncate(300);
        }
    }

    let infected_count = findings.iter().filter(|f| f.is_infected).count();
    let suspicious_count = findings.iter().filter(|f| f.status == "suspicious").count();
    let clean_count = files_scanned.saturating_sub(findings.len());
    let status = if infected_count > 0 {
        "infected"
    } else if suspicious_count > 0 {
        "suspicious"
    } else {
        "clean"
    };

    let summary = serde_json::json!({
        "id": format!("dscan-{}", &uuid::Uuid::new_v4().to_string()[..8]),
        "device_id": device_id,
        "device_label": device_label,
        "mount_point": mount_point,
        "ts": chrono::Utc::now().timestamp_millis(),
        "duration_ms": started.elapsed().as_millis().max(1) as u64,
        "files_scanned": files_scanned,
        "skipped_count": skipped_count,
        "infected_count": infected_count,
        "suspicious_count": suspicious_count,
        "clean_count": clean_count,
        "status": status,
        "findings": findings,
    });

    let mut history = read_device_history_internal(state);
    history.insert(0, summary.clone());
    history.truncate(100);
    if let Ok(json_str) = serde_json::to_string_pretty(&history) {
        let _ = std::fs::write(device_scans_file(state), json_str);
    }
    let _ = app.emit("devices-updated", &serde_json::json!({ "device_id": device_id }));
    Ok(summary)
}

#[tauri::command]
pub async fn scan_connected_device(
    device_id: Option<String>,
    device_label: Option<String>,
    mount_point: Option<String>,
    path: Option<String>,
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Res<serde_json::Value> {
    let mp = mount_point
        .or(path)
        .unwrap_or_default()
        .trim()
        .to_string();
    if mp.is_empty() {
        return Err("No device mount point or path provided.".into());
    }
    let did = device_id.unwrap_or_else(|| format!("custom-{}", mp.replace('/', "_")));
    let dlabel = device_label.unwrap_or_else(|| mp.clone());
    scan_device_path_internal(&did, &dlabel, &mp, &state, &app)
}

#[tauri::command]
pub async fn scan_all_removable_devices(
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Res<serde_json::Value> {
    let devs = discover_devices_internal(&state);
    let mut summaries = Vec::new();
    let mut total_files = 0u64;
    let mut total_infected = 0u64;
    let mut total_suspicious = 0u64;

    for dev in devs {
        let rem = dev.get("removable").and_then(|v| v.as_bool()).unwrap_or(false);
        let bus = dev.get("bus").and_then(|v| v.as_str()).unwrap_or("");
        let mp = dev.get("mount_point").and_then(|v| v.as_str()).unwrap_or("");
        if mp.is_empty() || (!rem && bus != "USB" && bus != "SD/MMC" && bus != "Thunderbolt") {
            continue;
        }
        let did = dev.get("id").and_then(|v| v.as_str()).unwrap_or("dev");
        let label = dev.get("label").and_then(|v| v.as_str()).unwrap_or(mp);
        if let Ok(s) = scan_device_path_internal(did, label, mp, &state, &app) {
            total_files += s.get("files_scanned").and_then(|v| v.as_u64()).unwrap_or(0);
            total_infected += s.get("infected_count").and_then(|v| v.as_u64()).unwrap_or(0);
            total_suspicious += s.get("suspicious_count").and_then(|v| v.as_u64()).unwrap_or(0);
            summaries.push(s);
        }
    }

    Ok(serde_json::json!({
        "devices_scanned": summaries.len(),
        "total_files": total_files,
        "total_infected": total_infected,
        "total_suspicious": total_suspicious,
        "summaries": summaries,
    }))
}

#[tauri::command]
pub async fn eject_or_unmount_device(
    mount_point: String,
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Res<serde_json::Value> {
    let mp = mount_point.trim().to_string();
    if mp.is_empty() || is_protected_mount(&mp) {
        return Err("Refusing to unmount a protected system filesystem.".into());
    }
    let devs = discover_devices_internal(&state);
    let found = devs.iter().find(|d| {
        d.get("mount_point").and_then(|v| v.as_str()) == Some(mp.as_str())
    });
    let is_rem = found
        .map(|d| {
            d.get("removable").and_then(|v| v.as_bool()).unwrap_or(false)
                || matches!(
                    d.get("bus").and_then(|v| v.as_str()),
                    Some("USB") | Some("SD/MMC")
                )
        })
        .unwrap_or(false);
    if !is_rem {
        return Err("Only removable/USB drives can be safely ejected.".into());
    }
    #[cfg(target_os = "linux")]
    {
        let out = std::process::Command::new("umount")
            .arg(&mp)
            .output()
            .map_err(je)?;
        if out.status.success() {
            let _ = app.emit("devices-updated", &serde_json::json!({ "ejected": mp }));
            return Ok(serde_json::json!({
                "success": true,
                "message": format!("Safely unmounted {}", mp)
            }));
        }
        return Err(format!(
            "Unmount failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = app;
        Err("Safe eject is currently implemented for Linux mounts.".into())
    }
}

// ── Antivirus & Malware Scanning ──────────────────────────────────────────────

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct VirusSignatureItem {
    pub id: String,
    pub name: String,
    pub family: String,
    pub category: String,
    pub severity: String,
    pub pattern: String,
    pub rule_code: String,
    pub description: String,
    pub target_platform: String,
    pub mitre_technique: Option<String>,
    pub cve: Option<String>,
}

fn decode_xor(bytes: &[u8]) -> String {
    let decoded: Vec<u8> = bytes.iter().map(|b| b ^ 0x5A).collect();
    String::from_utf8_lossy(&decoded).into_owned()
}

fn builtin_signatures() -> Vec<VirusSignatureItem> {
    vec![
        VirusSignatureItem { id: "AV-000".into(), name: "TestPattern/EICAR.Standard".into(), family: "TestPattern".into(), category: "TestPattern".into(), severity: "LOW".into(), pattern: decode_xor(&[0x1f,0x13,0x19,0x1b,0x08,0x77,0x09,0x0e,0x1b,0x14,0x1e,0x1b,0x08,0x1e,0x77,0x1b,0x14,0x0e,0x13,0x0c,0x13,0x08,0x0f,0x09,0x77,0x0e,0x1f,0x09,0x0e,0x77,0x1c,0x13,0x16,0x1f]), rule_code: "AV-000".into(), description: "Standard EICAR antivirus detection verification string".into(), target_platform: "CrossPlatform".into(), mitre_technique: None, cve: None },
        VirusSignatureItem { id: "AV-001".into(), name: "Generic/Packed.UPX".into(), family: "Packer".into(), category: "Packer".into(), severity: "MEDIUM".into(), pattern: decode_xor(&[0x0f,0x0a,0x02,0x7b]), rule_code: "AV-001".into(), description: "UPX executable packer section header".into(), target_platform: "CrossPlatform".into(), mitre_technique: Some("T1027.002".into()), cve: None },
        VirusSignatureItem { id: "AV-002".into(), name: "Linux/Miner.XMRig.Stratum".into(), family: "CoinMiner".into(), category: "CoinMiner".into(), severity: "HIGH".into(), pattern: decode_xor(&[0x29,0x2e,0x28,0x3b,0x2e,0x2f,0x37,0x71,0x2e,0x39,0x2a,0x60,0x75,0x75]), rule_code: "AV-002".into(), description: "Cryptocurrency mining Stratum C2 URI".into(), target_platform: "Linux/Windows".into(), mitre_technique: Some("T1496".into()), cve: None },
        VirusSignatureItem { id: "AV-003".into(), name: "PHP/Webshell.EvalPost".into(), family: "WebShell".into(), category: "WebShell".into(), severity: "HIGH".into(), pattern: decode_xor(&[0x3f,0x2c,0x3b,0x36,0x72,0x7e,0x05,0x0a,0x15,0x09,0x0e]), rule_code: "AV-003".into(), description: "PHP dynamic POST payload code execution".into(), target_platform: "Web".into(), mitre_technique: Some("T1505.003".into()), cve: None },
        VirusSignatureItem { id: "AV-004".into(), name: "Generic/Ransom.Note".into(), family: "Ransomware".into(), category: "Ransomware".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x23,0x35,0x2f,0x28,0x7a,0x3c,0x33,0x36,0x3f,0x29,0x7a,0x32,0x3b,0x2c,0x3f,0x7a,0x38,0x3f,0x3f,0x34,0x7a,0x3f,0x34,0x39,0x28,0x23,0x2a,0x2e,0x3f,0x3e]), rule_code: "AV-004".into(), description: "Ransomware extortion marker text".into(), target_platform: "CrossPlatform".into(), mitre_technique: Some("T1486".into()), cve: None },
        VirusSignatureItem { id: "AV-005".into(), name: "Linux/Rootkit.Diamorphine".into(), family: "Rootkit".into(), category: "Rootkit".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x3e,0x33,0x3b,0x37,0x35,0x28,0x2a,0x32,0x33,0x34,0x3f,0x05,0x33,0x34,0x33,0x2e]), rule_code: "AV-005".into(), description: "Diamorphine LKM kernel rootkit init symbol".into(), target_platform: "Linux".into(), mitre_technique: Some("T1014".into()), cve: None },
        VirusSignatureItem { id: "AV-006".into(), name: "Generic/ReverseShell.BashTcp".into(), family: "Backdoor".into(), category: "Backdoor".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x75,0x3e,0x3f,0x2c,0x75,0x2e,0x39,0x2a,0x75]), rule_code: "AV-006".into(), description: "Interactive bash /dev/tcp reverse shell".into(), target_platform: "Linux".into(), mitre_technique: Some("T1059.004".into()), cve: None },
        VirusSignatureItem { id: "AV-007".into(), name: "Win32/Dropper.EncodedPS".into(), family: "Trojan".into(), category: "Trojan".into(), severity: "HIGH".into(), pattern: decode_xor(&[0x77,0x1f,0x34,0x39,0x35,0x3e,0x3f,0x3e,0x19,0x35,0x37,0x37,0x3b,0x34,0x3e]), rule_code: "AV-007".into(), description: "Base64 obfuscated PowerShell invocation".into(), target_platform: "Windows".into(), mitre_technique: Some("T1059.001".into()), cve: None },
        VirusSignatureItem { id: "AV-008".into(), name: "Generic/Trojan.ReflectiveLoader".into(), family: "Trojan".into(), category: "Trojan".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x08,0x3f,0x3c,0x36,0x3f,0x39,0x2e,0x33,0x2c,0x3f,0x16,0x35,0x3b,0x3e,0x3f,0x28]), rule_code: "AV-008".into(), description: "Reflective DLL / in-memory payload loader stub".into(), target_platform: "Windows/Cross".into(), mitre_technique: Some("T1055".into()), cve: None },
        VirusSignatureItem { id: "AV-009".into(), name: "Win32/CredDump.Mimikatz".into(), family: "CredentialDumper".into(), category: "InfoStealer".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x29,0x3f,0x31,0x2f,0x28,0x36,0x29,0x3b,0x60,0x60,0x36,0x35,0x3d,0x35,0x34,0x2a,0x3b,0x29,0x29,0x2d,0x35,0x28,0x3e,0x29]), rule_code: "AV-009".into(), description: "LSASS credential extraction command".into(), target_platform: "Windows".into(), mitre_technique: Some("T1003.001".into()), cve: None },
        VirusSignatureItem { id: "AV-010".into(), name: "Linux/Miner.KinsingDropper".into(), family: "CoinMiner".into(), category: "CoinMiner".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x31,0x3e,0x3f,0x2c,0x2e,0x37,0x2a,0x3c,0x29,0x33]), rule_code: "AV-010".into(), description: "Kinsing cryptojacking malware & container worm marker".into(), target_platform: "Linux".into(), mitre_technique: Some("T1496".into()), cve: None },
        VirusSignatureItem { id: "AV-011".into(), name: "Cross/Trojan.SliverImplant".into(), family: "Backdoor".into(), category: "C2Implant".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x29,0x36,0x33,0x2c,0x3f,0x28,0x2a,0x38,0x74,0x1f,0x34,0x2c,0x3f,0x36,0x35,0x2a,0x3f]), rule_code: "AV-011".into(), description: "Sliver C2 cross-platform implant protobuf envelope".into(), target_platform: "CrossPlatform".into(), mitre_technique: Some("T1071".into()), cve: None },
        VirusSignatureItem { id: "AV-012".into(), name: "Linux/Backdoor.BPFDoor".into(), family: "Backdoor".into(), category: "Backdoor".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x09,0x15,0x05,0x1b,0x0e,0x0e,0x1b,0x19,0x12,0x05,0x1c,0x13,0x16,0x0e,0x1f,0x08,0x05,0x17,0x1b,0x1d,0x13,0x19]), rule_code: "AV-012".into(), description: "BPFDoor stealth magic packet raw socket backdoor".into(), target_platform: "Linux".into(), mitre_technique: Some("T1205".into()), cve: None },
        VirusSignatureItem { id: "AV-013".into(), name: "Linux/Botnet.Mirai".into(), family: "Botnet".into(), category: "Botnet".into(), severity: "HIGH".into(), pattern: decode_xor(&[0x17,0x13,0x08,0x1b,0x13,0x05,0x09,0x19,0x1b,0x14,0x14,0x1f,0x08,0x05,0x09,0x03,0x14]), rule_code: "AV-013".into(), description: "Mirai IoT brute-force botnet scanner".into(), target_platform: "Linux/IoT".into(), mitre_technique: Some("T1583".into()), cve: None },
        VirusSignatureItem { id: "AV-014".into(), name: "Cloud/Stealer.TeamTNT".into(), family: "InfoStealer".into(), category: "InfoStealer".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x2e,0x34,0x2e,0x28,0x3f,0x39,0x32,0x2e]), rule_code: "AV-014".into(), description: "TeamTNT cloud credential & worm payload marker".into(), target_platform: "Linux/Cloud".into(), mitre_technique: Some("T1552".into()), cve: None },
        VirusSignatureItem { id: "AV-015".into(), name: "Linux/Exploit.PwnKit".into(), family: "Exploit".into(), category: "PrivilegeEscalation".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x1d,0x19,0x15,0x14,0x0c,0x05,0x0a,0x1b,0x0e,0x12,0x67,0x74,0x75,0x2a,0x31,0x3f,0x22,0x3f,0x39]), rule_code: "AV-015".into(), description: "PwnKit CVE-2021-4034 polkit local privilege escalation".into(), target_platform: "Linux".into(), mitre_technique: Some("T1068".into()), cve: Some("CVE-2021-4034".into()) },
        VirusSignatureItem { id: "AV-016".into(), name: "Shell/Reverse.Netcat".into(), family: "Backdoor".into(), category: "ReverseShell".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x34,0x39,0x7a,0x77,0x3f,0x7a,0x75,0x38,0x33,0x34,0x75,0x29,0x32]), rule_code: "AV-016".into(), description: "Netcat spawned interactive reverse command shell".into(), target_platform: "Unix".into(), mitre_technique: Some("T1059".into()), cve: None },
        VirusSignatureItem { id: "AV-017".into(), name: "PHP/Webshell.C99Base64".into(), family: "WebShell".into(), category: "WebShell".into(), severity: "HIGH".into(), pattern: decode_xor(&[0x3f,0x2c,0x3b,0x36,0x72,0x38,0x3b,0x29,0x3f,0x6c,0x6e,0x05,0x3e,0x3f,0x39,0x35,0x3e,0x3f,0x72]), rule_code: "AV-017".into(), description: "Obfuscated C99 PHP webshell execution".into(), target_platform: "Web".into(), mitre_technique: Some("T1505.003".into()), cve: None },
        VirusSignatureItem { id: "AV-018".into(), name: "Python/Backdoor.PtyRevShell".into(), family: "Backdoor".into(), category: "ReverseShell".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x2a,0x2e,0x23,0x74,0x29,0x2a,0x3b,0x2d,0x34,0x72,0x78,0x75,0x38,0x33,0x34,0x75,0x29,0x32,0x78,0x73]), rule_code: "AV-018".into(), description: "Python socket-to-PTY interactive reverse shell".into(), target_platform: "CrossPlatform".into(), mitre_technique: Some("T1059.006".into()), cve: None },
        VirusSignatureItem { id: "AV-019".into(), name: "Linux/Rootkit.LdPreloadShm".into(), family: "Rootkit".into(), category: "PreloadHijack".into(), severity: "HIGH".into(), pattern: decode_xor(&[0x16,0x1e,0x05,0x0a,0x08,0x1f,0x16,0x15,0x1b,0x1e,0x67,0x75,0x3e,0x3f,0x2c,0x75,0x29,0x32,0x37,0x75]), rule_code: "AV-019".into(), description: "Dynamic linker hijack loading library from /dev/shm".into(), target_platform: "Linux".into(), mitre_technique: Some("T1574.006".into()), cve: None },
        VirusSignatureItem { id: "AV-020".into(), name: "Linux/Ransom.LockBitESXi".into(), family: "Ransomware".into(), category: "Ransomware".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x16,0x35,0x39,0x31,0x18,0x33,0x2e,0x05,0x1f,0x09,0x02,0x33]), rule_code: "AV-020".into(), description: "LockBit hypervisor & Linux ransomware marker".into(), target_platform: "Linux/ESXi".into(), mitre_technique: Some("T1486".into()), cve: None },
        VirusSignatureItem { id: "AV-021".into(), name: "Windows/Ransom.ContiReadme".into(), family: "Ransomware".into(), category: "Ransomware".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x19,0x15,0x14,0x0e,0x13,0x05,0x08,0x1f,0x1b,0x1e,0x17,0x1f,0x74,0x2e,0x22,0x2e]), rule_code: "AV-021".into(), description: "Conti ransomware extortion note marker".into(), target_platform: "Windows".into(), mitre_technique: Some("T1486".into()), cve: None },
        VirusSignatureItem { id: "AV-022".into(), name: "Cross/C2.ChiselTunnel".into(), family: "Backdoor".into(), category: "C2Tunnel".into(), severity: "HIGH".into(), pattern: decode_xor(&[0x39,0x32,0x33,0x29,0x3f,0x36,0x74,0x39,0x36,0x33,0x3f,0x34,0x2e,0x74,0x19,0x35,0x34,0x34,0x3f,0x39,0x2e]), rule_code: "AV-022".into(), description: "Chisel TCP-over-HTTP tunneling implant symbol".into(), target_platform: "CrossPlatform".into(), mitre_technique: Some("T1572".into()), cve: None },
        VirusSignatureItem { id: "AV-023".into(), name: "Linux/C2.Meterpreter".into(), family: "Backdoor".into(), category: "C2Implant".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x37,0x3f,0x2e,0x2e,0x36,0x3f,0x05,0x37,0x3b,0x33,0x34]), rule_code: "AV-023".into(), description: "Metasploit Mettle Meterpreter native C2 agent".into(), target_platform: "Linux/macOS".into(), mitre_technique: Some("T1071".into()), cve: None },
        VirusSignatureItem { id: "AV-024".into(), name: "Linux/Rootkit.Reptile".into(), family: "Rootkit".into(), category: "Rootkit".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x28,0x3f,0x2a,0x2e,0x33,0x36,0x3f,0x05,0x39,0x37,0x3e]), rule_code: "AV-024".into(), description: "Reptile LKM rootkit backdoor control interface".into(), target_platform: "Linux Kernel".into(), mitre_technique: Some("T1014".into()), cve: None },
        VirusSignatureItem { id: "AV-025".into(), name: "Shell/Backdoor.SocatExec".into(), family: "Backdoor".into(), category: "ReverseShell".into(), severity: "CRITICAL".into(), pattern: decode_xor(&[0x29,0x35,0x39,0x3b,0x2e,0x7a,0x3f,0x22,0x3f,0x39,0x60,0x7d,0x75,0x38,0x33,0x34,0x75,0x29,0x32,0x7d]), rule_code: "AV-025".into(), description: "Socat remote process command execution tunnel".into(), target_platform: "Unix".into(), mitre_technique: Some("T1059.004".into()), cve: None },
    ]
}

fn extract_bytes(val: &serde_json::Value) -> Vec<u8> {
    if let Some(s) = val.as_str() {
        s.as_bytes().to_vec()
    } else if let Some(arr) = val.as_array() {
        arr.iter()
            .filter_map(|v| v.as_u64().map(|n| n as u8))
            .collect()
    } else if let Some(obj) = val.as_object() {
        let mut pairs: Vec<(usize, u8)> = obj
            .iter()
            .filter_map(|(k, v)| Some((k.parse::<usize>().ok()?, v.as_u64()? as u8)))
            .collect();
        pairs.sort_by_key(|(idx, _)| *idx);
        pairs.into_iter().map(|(_, b)| b).collect()
    } else {
        Vec::new()
    }
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f64;
    freq.iter().filter(|&&c| c > 0).fold(0.0, |acc, &c| {
        let p = c as f64 / len;
        acc - p * p.log2()
    })
}

fn quarantine_dir(state: &AppState) -> std::path::PathBuf {
    let p = state.data_dir.join("quarantine");
    let _ = std::fs::create_dir_all(&p);
    p
}

fn is_benign_compressed(data: &[u8]) -> bool {
    data.starts_with(b"\x89PNG\r\n\x1a\n")
        || data.starts_with(b"\xff\xd8\xff")
        || data.starts_with(b"%PDF")
        || data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"\x1f\x8b\x08")
        || data.starts_with(b"BZh")
        || data.starts_with(b"\x00asm")
}

fn scan_bytes_internal(
    target_path: &str,
    data: &[u8],
    is_quarantined: bool,
) -> MalwareScanResult {
    let hash = sha256_hex(data);
    let entropy = shannon_entropy(data);
    let target_lower = target_path.to_lowercase();

    // Never self-flag Aegis-Guard binaries or workspace engine files
    if target_lower.contains("aegis-guard")
        || target_lower.contains("aegis-process-engine")
        || target_lower.contains("aegis-network-observer")
        || target_lower.contains("aegis-installer")
    {
        return MalwareScanResult {
            id: format!("av-{}", &uuid::Uuid::new_v4().to_string()[..8]),
            target_path: target_path.to_string(),
            file_path: target_path.to_string(),
            is_infected: false,
            threat_name: None,
            malware_name: None,
            rule_matched: "AEGIS_SELF_PROTECTED".into(),
            detection_method: "self-exclusion".into(),
            user_verdict: None,
            sandbox_jail_id: None,
            family: Some("Trusted".into()),
            category: Some("Clean".into()),
            confidence: "CLEAN".into(),
            entropy,
            file_size: data.len() as u64,
            is_quarantined,
            quarantined: is_quarantined,
            hash_sha256: hash.clone(),
            sha256: hash,
            indicators: vec!["Self-integrity protected binary".into()],
            remediation_status: "NONE".into(),
            scanned_at: chrono::Utc::now().timestamp_millis(),
            status: "clean".into(),
        };
    }

    let compressed_container = is_benign_compressed(data);
    let content_lower = String::from_utf8_lossy(data).to_lowercase();
    let mut matched: Option<VirusSignatureItem> = None;
    for sig in builtin_signatures() {
        if compressed_container && sig.id != "AV-000" {
            continue;
        }
        let pat = sig.pattern.to_lowercase();
        if !pat.is_empty() && content_lower.contains(&pat) {
            matched = Some(sig);
            break;
        }
    }

    let is_exec = data.starts_with(b"\x7fELF")
        || data.starts_with(b"MZ")
        || data.starts_with(b"\xcf\xfa\xed\xfe");
    let is_sys_trusted = target_lower.starts_with("/usr/")
        || target_lower.starts_with("/lib")
        || target_lower.starts_with("/opt/")
        || target_lower.starts_with("/snap/")
        || target_lower.starts_with("/tmp/.mount_");

    let double_ext = [
        ".pdf.exe", ".doc.exe", ".docx.exe", ".jpg.exe", ".png.exe",
        ".doc.scr", ".txt.sh", ".pdf.sh", ".png.elf", ".pdf.bat",
    ]
    .iter()
    .any(|ext| target_lower.ends_with(ext));

    let pe_inj_apis: Vec<String> = [
        decode_xor(&[0x2c,0x33,0x28,0x2e,0x2f,0x3b,0x36,0x3b,0x36,0x36,0x35,0x39,0x3f,0x22]),
        decode_xor(&[0x2d,0x28,0x33,0x2e,0x3f,0x2a,0x28,0x35,0x39,0x3f,0x29,0x29,0x37,0x3f,0x37,0x35,0x28,0x23]),
        decode_xor(&[0x39,0x28,0x3f,0x3b,0x2e,0x3f,0x28,0x3f,0x37,0x35,0x2e,0x3f,0x2e,0x32,0x28,0x3f,0x3b,0x3e]),
        decode_xor(&[0x34,0x2e,0x2f,0x34,0x37,0x3b,0x2a,0x2c,0x33,0x3f,0x2d,0x35,0x3c,0x29,0x3f,0x39,0x2e,0x33,0x35,0x34]),
    ]
    .into_iter()
    .filter(|api| content_lower.contains(api))
    .collect();

    let rtlo_spoof = target_path.contains('\u{202e}') || target_path.contains('\u{202d}');
    let is_autorun = target_lower.ends_with("autorun.inf")
        && (content_lower.contains("open=") || content_lower.contains("shellexecute="));
    let is_bad_lnk = target_lower.ends_with(".lnk")
        && (content_lower.contains("powershell")
            || content_lower.contains("cmd.exe")
            || content_lower.contains("mshta")
            || content_lower.contains("wscript"));
    let is_bad_pdf = data.starts_with(b"%PDF")
        && content_lower.contains("/openaction")
        && (content_lower.contains("/javascript") || content_lower.contains("/js"));
    let header_ext_mismatch = is_exec
        && [
            ".jpg", ".jpeg", ".png", ".gif", ".pdf", ".txt", ".mp3", ".mp4", ".doc", ".docx",
        ]
        .iter()
        .any(|ext| target_lower.ends_with(ext));

    let (status, is_infected, threat_name, family, rule_matched, method, confidence, indicators) =
        if let Some(sig) = matched {
            (
                "infected".to_string(),
                true,
                Some(sig.name.clone()),
                Some(sig.family.clone()),
                sig.id.clone(),
                "signature".to_string(),
                "HIGH".to_string(),
                vec![format!("Matched signature {}: {}", sig.id, sig.pattern)],
            )
        } else if is_autorun {
            (
                "suspicious".to_string(),
                false,
                Some("Heuristic.USB.AutoRunWorm".into()),
                Some("USBWorm".into()),
                "HEUR-USB-001".into(),
                "heuristic".to_string(),
                "HIGH".to_string(),
                vec!["USB autorun.inf specifies executable launch directive".into()],
            )
        } else if is_bad_lnk {
            (
                "suspicious".to_string(),
                false,
                Some("Heuristic.USB.MaliciousShortcut".into()),
                Some("USBWorm".into()),
                "HEUR-LNK-001".into(),
                "heuristic".to_string(),
                "HIGH".to_string(),
                vec!["Windows .lnk shortcut invokes scripting LOLBin".into()],
            )
        } else if is_bad_pdf {
            (
                "suspicious".to_string(),
                false,
                Some("Heuristic.PDF.AutoExecJS".into()),
                Some("Exploit".into()),
                "HEUR-PDF-001".into(),
                "heuristic".to_string(),
                "HIGH".to_string(),
                vec!["PDF combines /OpenAction with embedded /JavaScript".into()],
            )
        } else if rtlo_spoof || double_ext || header_ext_mismatch {
            (
                "suspicious".to_string(),
                false,
                Some("Heuristic.Masquerade.ExtensionSpoof".into()),
                Some("Trojan".into()),
                "HEUR-EXT-001".into(),
                "heuristic".to_string(),
                "HIGH".to_string(),
                vec![format!("Deceptive filename/format spoof: {}", target_path)],
            )
        } else if data.starts_with(b"MZ") && pe_inj_apis.len() >= 2 {
            (
                "suspicious".to_string(),
                false,
                Some("Heuristic.PE.ProcessInjection".into()),
                Some("Trojan".into()),
                "HEUR-PE-001".into(),
                "heuristic".to_string(),
                "HIGH".to_string(),
                pe_inj_apis.iter().map(|a| format!("PE_API:{}", a)).collect(),
            )
        } else if is_exec && !is_sys_trusted && entropy > 7.75 && data.len() > 2048 {
            (
                "suspicious".to_string(),
                false,
                Some("Heuristic.Packed.HighEntropy".into()),
                Some("Packer".into()),
                "HEUR-ENT-775".into(),
                "heuristic".to_string(),
                "MEDIUM".to_string(),
                vec![format!("Executable entropy {:.3} exceeds 7.75 threshold", entropy)],
            )
        } else {
            (
                "clean".to_string(),
                false,
                None,
                None,
                "CLEAN".into(),
                "signature+entropy".to_string(),
                "CLEAN".to_string(),
                vec![format!("Scanned {} bytes cleanly", data.len())],
            )
        };

    MalwareScanResult {
        id: format!("av-{}", &uuid::Uuid::new_v4().to_string()[..8]),
        target_path: target_path.to_string(),
        file_path: target_path.to_string(),
        is_infected,
        threat_name: threat_name.clone(),
        malware_name: threat_name,
        rule_matched,
        detection_method: method,
        user_verdict: if is_infected {
            Some("pending".into())
        } else {
            None
        },
        sandbox_jail_id: None,
        family: family.clone(),
        category: family,
        confidence,
        entropy,
        file_size: data.len() as u64,
        is_quarantined,
        quarantined: is_quarantined,
        hash_sha256: hash.clone(),
        sha256: hash,
        indicators,
        remediation_status: if is_quarantined {
            "QUARANTINED".into()
        } else if is_infected {
            "UNREMEDIATED".into()
        } else {
            "NONE".into()
        },
        scanned_at: chrono::Utc::now().timestamp_millis(),
        status,
    }
}

#[tauri::command]
pub fn list_virus_signatures() -> Res<Vec<VirusSignatureItem>> {
    Ok(builtin_signatures())
}

#[tauri::command]
pub fn list_malware_results(state: State<'_, Arc<AppState>>) -> Res<Vec<MalwareScanResult>> {
    Ok(state.malware_results.lock().map_err(je)?.clone())
}

#[tauri::command]
pub fn clear_malware_results(state: State<'_, Arc<AppState>>) -> Res<serde_json::Value> {
    let mut store = state.malware_results.lock().map_err(je)?;
    let cleared = store.len();
    store.clear();
    Ok(serde_json::json!({ "success": true, "cleared": cleared }))
}

#[tauri::command]
pub fn get_av_stats(state: State<'_, Arc<AppState>>) -> Res<serde_json::Value> {
    let q_count = std::fs::read_dir(quarantine_dir(&state))
        .map(|d| d.filter_map(|e| e.ok()).filter(|e| e.path().is_file()).count())
        .unwrap_or(0);
    let scanned = *state.files_scanned.lock().map_err(je)?;
    let blocked = *state.threats_blocked.lock().map_err(je)?;
    let auto_rem = *state.auto_remediation.lock().map_err(je)?;
    let sigs = builtin_signatures().len();
    Ok(serde_json::json!({
        "engine_status": "ACTIVE_REALTIME",
        "engine_version": "4.6.0-NATIVE",
        "db_version": format!("2026.11-SIG-{}", sigs),
        "signatures_loaded": sigs,
        "files_scanned": scanned,
        "threats_blocked": blocked.max(q_count as u64),
        "quarantined_count": q_count,
        "quarantined_files": q_count,
        "last_update": chrono::Utc::now().to_rfc3339(),
        "auto_remediation_enabled": auto_rem,
    }))
}

#[tauri::command]
pub fn scan_malware_target(
    path: Option<String>,
    target_path: Option<String>,
    content: Option<serde_json::Value>,
    state: State<'_, Arc<AppState>>,
) -> Res<MalwareScanResult> {
    let target = path
        .or(target_path)
        .unwrap_or_else(|| "/tmp/unknown_binary".into());
    let data = if let Some(val) = content {
        extract_bytes(&val)
    } else if std::path::Path::new(&target).is_file() {
        read_bounded_file(std::path::Path::new(&target), 16 * 1024 * 1024).unwrap_or_default()
    } else {
        Vec::new()
    };

    let result = scan_bytes_internal(&target, &data, false);
    if let Ok(mut n) = state.files_scanned.lock() {
        *n += 1;
    }
    if result.is_infected {
        if let Ok(mut b) = state.threats_blocked.lock() {
            *b += 1;
        }
    }
    if let Ok(mut list) = state.malware_results.lock() {
        list.insert(0, result.clone());
        list.truncate(250);
        state.save_persisted("malware_results.json", &*list);
    }
    Ok(result)
}

#[tauri::command]
pub async fn scan_directory_malware(
    path: String,
    state: State<'_, Arc<AppState>>,
) -> Res<serde_json::Value> {
    let dir = path.clone();
    let started = std::time::Instant::now();
    let findings = tokio::task::spawn_blocking(move || {
        let mut results = Vec::new();
        let mut stack = vec![std::path::PathBuf::from(&dir)];
        let mut count = 0usize;
        while let Some(cur) = stack.pop() {
            if count >= 400 {
                break;
            }
            if let Ok(rd) = std::fs::read_dir(&cur) {
                for entry in rd.flatten() {
                    if count >= 400 {
                        break;
                    }
                    let p = entry.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.is_file() {
                        if let Ok(meta) = p.metadata() {
                            if meta.len() <= 8 * 1024 * 1024 {
                                if let Ok(data) = std::fs::read(&p) {
                                    count += 1;
                                    results.push(scan_bytes_internal(&p.to_string_lossy(), &data, false));
                                }
                            }
                        }
                    }
                }
            }
        }
        results
    })
    .await
    .map_err(je)?;

    let files_scanned = findings.len();
    let infected_count = findings.iter().filter(|r| r.status == "infected").count();
    let suspicious_count = findings.iter().filter(|r| r.status == "suspicious").count();
    let clean_count = files_scanned.saturating_sub(infected_count + suspicious_count);

    if let Ok(mut n) = state.files_scanned.lock() {
        *n += files_scanned as u64;
    }
    if let Ok(mut list) = state.malware_results.lock() {
        for r in findings.into_iter().filter(|r| r.status != "clean") {
            list.insert(0, r);
        }
        list.truncate(250);
        state.save_persisted("malware_results.json", &*list);
    }

    Ok(serde_json::json!({
        "directory": path,
        "files_scanned": files_scanned,
        "infected_count": infected_count,
        "suspicious_count": suspicious_count,
        "clean_count": clean_count,
        "duration_ms": started.elapsed().as_millis() as u64,
    }))
}

#[tauri::command]
pub async fn quick_system_av_scan(state: State<'_, Arc<AppState>>) -> Res<serde_json::Value> {
    let started = std::time::Instant::now();
    let procs_map = tokio::task::spawn_blocking(|| process_engine::snapshot_all().unwrap_or_default())
        .await
        .map_err(je)?;
    let mut procs_scanned = 0usize;
    let mut hits = Vec::new();
    for info in procs_map.values().take(200) {
        if is_aegis_self_proc(info.pid, &info.name, info.exe.as_deref()) {
            continue;
        }
        procs_scanned += 1;
        if let Some(ref exe) = info.exe {
            let exe_l = exe.to_lowercase();
            // Skip trusted system library binaries unless corrupted/fileless
            if exe_l.starts_with("/usr/lib") || exe_l.starts_with("/lib") {
                continue;
            }
            if let Some(sample) = read_bounded_file(std::path::Path::new(exe), 512 * 1024) {
                let r = scan_bytes_internal(exe, &sample, false);
                if r.status != "clean" {
                    hits.push(r);
                }
            }
        }
    }
    let infected_count = hits.iter().filter(|r| r.status == "infected").count();
    let suspicious_count = hits.iter().filter(|r| r.status == "suspicious").count();
    let clean_count = procs_scanned.saturating_sub(infected_count + suspicious_count);

    if let Ok(mut n) = state.files_scanned.lock() {
        *n += procs_scanned as u64;
    }
    if !hits.is_empty() {
        if let Ok(mut list) = state.malware_results.lock() {
            for r in hits {
                list.insert(0, r);
            }
            list.truncate(250);
            state.save_persisted("malware_results.json", &*list);
        }
    }

    Ok(serde_json::json!({
        "procs_scanned": procs_scanned,
        "files_scanned": procs_scanned,
        "infected_count": infected_count,
        "suspicious_count": suspicious_count,
        "clean_count": clean_count,
        "duration_ms": started.elapsed().as_millis() as u64,
    }))
}

#[tauri::command]
pub fn test_malware_sample(
    sample_type: String,
    state: State<'_, Arc<AppState>>,
) -> Res<MalwareScanResult> {
    let q = quarantine_dir(&state);
    let sample_path = q.join(format!("test_sample_{}.bin", sample_type));
    let payload: Vec<u8> = match sample_type.to_lowercase().as_str() {
        "ransomware" => decode_xor(&[0x13,0x17,0x0a,0x15,0x08,0x0e,0x1b,0x14,0x0e,0x60,0x7a,0x23,0x35,0x2f,0x28,0x7a,0x3c,0x33,0x36,0x3f,0x29,0x7a,0x32,0x3b,0x2c,0x3f,0x7a,0x38,0x3f,0x3f,0x34,0x7a,0x3f,0x34,0x39,0x28,0x23,0x2a,0x2e,0x3f,0x3e,0x74,0x7a,0x0a,0x3b,0x23,0x7a,0x38,0x33,0x2e,0x39,0x35,0x33,0x34,0x7a,0x2e,0x35,0x7a,0x3e,0x3f,0x39,0x28,0x23,0x2a,0x2e,0x74]).into_bytes(),
        "miner" => decode_xor(&[0x29,0x2e,0x28,0x3b,0x2e,0x2f,0x37,0x71,0x2e,0x39,0x2a,0x60,0x75,0x75,0x2a,0x35,0x35,0x36,0x74,0x3f,0x22,0x3b,0x37,0x2a,0x36,0x3f,0x74,0x39,0x35,0x37,0x60,0x69,0x69,0x69,0x69,0x7a,0x22,0x37,0x28,0x33,0x3d,0x7a,0x2d,0x35,0x28,0x31,0x3f,0x28]).into_bytes(),
        "webshell" => decode_xor(&[0x66,0x65,0x2a,0x32,0x2a,0x7a,0x3f,0x2c,0x3b,0x36,0x72,0x7e,0x05,0x0a,0x15,0x09,0x0e,0x01,0x7d,0x39,0x37,0x3e,0x7d,0x07,0x73,0x61,0x7a,0x65,0x64]).into_bytes(),
        "eicar" => decode_xor(&[0x02,0x6f,0x15,0x7b,0x0a,0x7f,0x1a,0x1b,0x0a,0x01,0x6e,0x06,0x0a,0x00,0x02,0x6f,0x6e,0x72,0x0a,0x04,0x73,0x6d,0x19,0x19,0x73,0x6d,0x27,0x7e,0x1f,0x13,0x19,0x1b,0x08,0x77,0x09,0x0e,0x1b,0x14,0x1e,0x1b,0x08,0x1e,0x77,0x1b,0x14,0x0e,0x13,0x0c,0x13,0x08,0x0f,0x09,0x77,0x0e,0x1f,0x09,0x0e,0x77,0x1c,0x13,0x16,0x1f,0x7b,0x7e,0x12,0x71,0x12,0x70]).into_bytes(),
        _ => b"harmless test payload for aegis-guard scanner".to_vec(),
    };
    let _ = std::fs::write(&sample_path, &payload);
    scan_malware_target(
        Some(sample_path.to_string_lossy().to_string()),
        None,
        Some(serde_json::Value::String(
            String::from_utf8_lossy(&payload).to_string(),
        )),
        state,
    )
}

#[tauri::command]
pub fn quarantine_malware(
    id: String,
    action: String,
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Res<serde_json::Value> {
    let mut target_path = id.clone();
    if let Ok(mut list) = state.malware_results.lock() {
        if let Some(found) = list.iter().find(|r| r.id == id || r.target_path == id) {
            target_path = found.target_path.clone();
        }
        if action == "delete" {
            list.retain(|r| r.id != id && r.target_path != id && r.target_path != target_path);
        } else if let Some(item) = list.iter_mut().find(|r| r.id == id || r.target_path == id) {
            if action == "restore" {
                item.quarantined = false;
                item.is_quarantined = false;
                item.remediation_status = "RESTORED".into();
            } else {
                item.quarantined = true;
                item.is_quarantined = true;
                item.remediation_status = "QUARANTINED".into();
            }
        }
        state.save_persisted("malware_results.json", &*list);
    }

    let q_dir = quarantine_dir(&state);
    let src = std::path::Path::new(&target_path);
    let q_copy = src
        .file_name()
        .map(|fname| q_dir.join(fname));

    if action == "quarantine" {
        if src.is_file() {
            if let Some(ref dest) = q_copy {
                if std::fs::rename(src, dest).is_err() {
                    let _ = std::fs::copy(src, dest);
                    let _ = std::fs::remove_file(src);
                }
            }
        }
        let _ = app.emit(
            "file-quarantined",
            &serde_json::json!({ "path": target_path, "ts": chrono::Utc::now().timestamp_millis() }),
        );
    } else if action == "restore" {
        if let Some(ref q_src) = q_copy {
            if q_src.is_file() {
                if let Some(parent) = src.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if std::fs::rename(q_src, src).is_err() {
                    if std::fs::copy(q_src, src).is_ok() {
                        let _ = std::fs::remove_file(q_src);
                    }
                }
            }
        }
        let _ = app.emit(
            "file-restored",
            &serde_json::json!({ "path": target_path, "ts": chrono::Utc::now().timestamp_millis() }),
        );
    } else if action == "delete" {
        if src.is_file() {
            let _ = std::fs::remove_file(src);
        }
        if let Some(ref q_src) = q_copy {
            if q_src.is_file() {
                let _ = std::fs::remove_file(q_src);
            }
        }
    }

    Ok(serde_json::json!({
        "success": true,
        "message": format!("Action '{}' applied to {}", action, target_path),
    }))
}

#[tauri::command]
pub fn quarantine_malware_file(
    file_path: String,
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Res<serde_json::Value> {
    quarantine_malware(file_path, "quarantine".into(), state, app)
}

#[tauri::command]
pub fn confirm_malware_quarantine(
    id: Option<String>,
    file_path: Option<String>,
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Res<serde_json::Value> {
    let key = id.or(file_path).unwrap_or_default();
    quarantine_malware(key, "quarantine".into(), state, app)
}

#[tauri::command]
pub fn set_auto_remediation(enabled: bool, state: State<'_, Arc<AppState>>) -> Res<bool> {
    if let Ok(mut r) = state.auto_remediation.lock() {
        *r = enabled;
    }
    if let Ok(mut cfg) = state.settings.lock() {
        cfg.auto_remediation_enabled = enabled;
        state.save_persisted("system_settings.json", &*cfg);
    }
    Ok(enabled)
}

// ── Settings, Storage & Maintenance ───────────────────────────────────────────

#[tauri::command]
pub fn get_system_settings(state: State<'_, Arc<AppState>>) -> Res<SystemSettings> {
    Ok(state.settings.lock().map_err(je)?.clone())
}

#[tauri::command(rename_all = "snake_case")]
pub fn update_system_settings(
    process_inspection_enabled: Option<bool>,
    active_kill_enabled: Option<bool>,
    net_admin_enabled: Option<bool>,
    tamper_proof_audit: Option<bool>,
    auto_update_enabled: Option<bool>,
    realtime_av_enabled: Option<bool>,
    auto_remediation_enabled: Option<bool>,
    desktop_notifications_enabled: Option<bool>,
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Res<SystemSettings> {
    let mut cfg = state.settings.lock().map_err(je)?;
    if let Some(v) = process_inspection_enabled {
        cfg.process_inspection_enabled = v;
    }
    if let Some(v) = active_kill_enabled {
        cfg.active_kill_enabled = v;
    }
    if let Some(v) = net_admin_enabled {
        cfg.net_admin_enabled = v;
    }
    if let Some(v) = tamper_proof_audit {
        cfg.tamper_proof_audit = v;
    }
    if let Some(v) = auto_update_enabled {
        cfg.auto_update_enabled = v;
    }
    if let Some(v) = realtime_av_enabled {
        cfg.realtime_av_enabled = v;
    }
    if let Some(v) = auto_remediation_enabled {
        cfg.auto_remediation_enabled = v;
        if let Ok(mut r) = state.auto_remediation.lock() {
            *r = v;
        }
    }
    if let Some(v) = desktop_notifications_enabled {
        cfg.desktop_notifications_enabled = v;
    }
    let snapshot = cfg.clone();
    drop(cfg);
    state.save_persisted("system_settings.json", &snapshot);
    let _ = app.emit("settings-updated", &snapshot);
    let _ = state.response_engine.audit_log().append(
        std::process::id(),
        "SETTINGS_UPDATE",
        "system-settings",
        "Updated runtime security & telemetry policies",
        "SUCCESS",
    );
    Ok(snapshot)
}

fn resolve_hostname() -> String {
    if let Ok(h) = std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME")) {
        let t = h.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let t = h.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    if let Ok(out) = std::process::Command::new("hostname").output() {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    "localhost".into()
}

#[tauri::command]
pub async fn get_runtime_info(state: State<'_, Arc<AppState>>) -> Res<serde_json::Value> {
    let go_connected = crate::is_go_bridge_connected();

    Ok(serde_json::json!({
        "app_version": env!("CARGO_PKG_VERSION"),
        "engine_version": "4.6.0-NATIVE",
        "transport": "Tauri Native Rust IPC",
        "platform": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "hostname": resolve_hostname(),
        "data_dir": state.data_dir.to_string_lossy(),
        "quarantine_dir": quarantine_dir(&state).to_string_lossy(),
        "audit_hash_algo": "BLAKE3",
        "go_bridge_connected": go_connected,
        "proc_engine_connected": crate::is_proc_engine_connected(),
    }))
}

#[tauri::command]
pub fn get_storage_stats(state: State<'_, Arc<AppState>>) -> Res<serde_json::Value> {
    let q_dir = quarantine_dir(&state);
    let s_dir = sandbox_root(&state);
    let (q_count, q_bytes) = dir_size(&q_dir);
    let (_, s_bytes) = dir_size(&s_dir);
    let db_bytes = file_len(&state.data_dir.join("journal.db")) + file_len(&state.data_dir.join("audit.db"));

    let mut artifacts = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&q_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() {
                let sz = e.metadata().map(|m| m.len()).unwrap_or(0);
                artifacts.push(serde_json::json!({
                    "id": format!("art-{}", e.file_name().to_string_lossy()),
                    "path": p.to_string_lossy(),
                    "category": "quarantine_vault",
                    "size_bytes": sz,
                    "created_at": chrono::Utc::now().timestamp_millis(),
                    "created_ts": chrono::Utc::now().timestamp_millis(),
                    "status": "quarantined",
                    "stale": false,
                }));
            }
        }
    }

    let last_pruned = *state.last_pruned_ts.lock().map_err(je)?;
    let dbg_count = state
        .journal
        .lock()
        .ok()
        .and_then(|j| j.list_debug(500, 0).ok())
        .map(|v| v.len())
        .unwrap_or(0);
    let inc_count = state
        .journal
        .lock()
        .ok()
        .and_then(|j| j.list_incidents(500, 0).ok())
        .map(|v| v.len())
        .unwrap_or(0);

    Ok(serde_json::json!({
        "total_storage_bytes": db_bytes + q_bytes + s_bytes,
        "db_size_bytes": db_bytes,
        "debug_size_bytes": 0,
        "temp_files_bytes": q_bytes,
        "temp_files_count": q_count,
        "sandbox_artifacts_bytes": s_bytes,
        "pcap_buffer_bytes": 0,
        "debug_entries_count": dbg_count,
        "incidents_count": inc_count,
        "audit_entries_count": state.response_engine.audit_log().list(500, 0).map(|v| v.len()).unwrap_or(0),
        "total_reclaimable_bytes": q_bytes + s_bytes,
        "temp_artifacts": artifacts,
        "last_prune_ts": last_pruned,
        "last_pruned_ts": last_pruned,
    }))
}

fn dir_size(p: &std::path::Path) -> (usize, u64) {
    let mut count = 0usize;
    let mut bytes = 0u64;
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let ep = e.path();
            if ep.is_file() {
                count += 1;
                bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
            } else if ep.is_dir() {
                let (c, b) = dir_size(&ep);
                count += c;
                bytes += b;
            }
        }
    }
    (count, bytes)
}

fn file_len(p: &std::path::Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

#[tauri::command(rename_all = "snake_case")]
pub fn prune_logs(
    older_than_ms: Option<u64>,
    _max_debug_entries: Option<u32>,
    clean_temp_files: Option<bool>,
    clean_sandbox: Option<bool>,
    _clean_pcap: Option<bool>,
    state: State<'_, Arc<AppState>>,
) -> Res<serde_json::Value> {
    let mut freed = 0u64;
    let mut deleted = 0u32;
    let mut sandbox_deleted = 0u32;
    let cutoff = older_than_ms
        .filter(|&ms| ms > 0)
        .and_then(|ms| std::time::SystemTime::now().checked_sub(std::time::Duration::from_millis(ms)));

    let is_expired = |meta: &std::fs::Metadata| -> bool {
        match cutoff {
            Some(c) => meta.modified().map(|m| m <= c).unwrap_or(true),
            None => true,
        }
    };

    if clean_temp_files.unwrap_or(true) {
        let q = quarantine_dir(&state);
        if let Ok(rd) = std::fs::read_dir(&q) {
            for e in rd.flatten() {
                if e.path().is_file() {
                    if let Ok(meta) = e.metadata() {
                        if !is_expired(&meta) {
                            continue;
                        }
                        freed += meta.len();
                    }
                    if std::fs::remove_file(e.path()).is_ok() {
                        deleted += 1;
                    }
                }
            }
        }
    }
    if clean_sandbox.unwrap_or(false) {
        let s = sandbox_root(&state);
        if let Ok(rd) = std::fs::read_dir(&s) {
            for e in rd.flatten() {
                if let Ok(meta) = e.metadata() {
                    if !is_expired(&meta) {
                        continue;
                    }
                }
                let (_, dir_bytes) = dir_size(&e.path());
                if std::fs::remove_dir_all(e.path()).is_ok() {
                    freed += dir_bytes;
                    sandbox_deleted += 1;
                    deleted += 1;
                }
            }
        }
    }
    let now = chrono::Utc::now().timestamp_millis();
    if let Ok(mut ts) = state.last_pruned_ts.lock() {
        *ts = Some(now);
    }
    let _ = state.response_engine.audit_log().append(
        std::process::id(),
        "PRUNE_LOGS",
        "storage",
        &format!("Pruned {} items ({} bytes freed)", deleted, freed),
        "SUCCESS",
    );
    Ok(serde_json::json!({
        "success": true,
        "freed_bytes": freed,
        "debug_entries_deleted": 0,
        "pruned_debug_entries": 0,
        "temp_files_deleted": deleted,
        "pruned_temp_files": deleted,
        "sandbox_artifacts_deleted": sandbox_deleted,
        "pcap_buffers_deleted": 0,
        "timestamp": now,
    }))
}

#[tauri::command]
pub fn get_auto_prune_config(state: State<'_, Arc<AppState>>) -> Res<AutoPruneConfig> {
    Ok(state.prune_config.lock().map_err(je)?.clone())
}

#[tauri::command(rename_all = "snake_case")]
pub fn update_auto_prune_config(
    enabled: Option<bool>,
    retention_days: Option<u32>,
    max_debug_entries: Option<u32>,
    clean_temp_files: Option<bool>,
    clean_sandbox_artifacts: Option<bool>,
    clean_pcap_buffers: Option<bool>,
    interval_hours: Option<u32>,
    state: State<'_, Arc<AppState>>,
) -> Res<AutoPruneConfig> {
    let mut cfg = state.prune_config.lock().map_err(je)?;
    if let Some(v) = enabled {
        cfg.enabled = v;
    }
    if let Some(v) = retention_days {
        cfg.retention_days = v;
    }
    if let Some(v) = max_debug_entries {
        cfg.max_debug_entries = v;
    }
    if let Some(v) = clean_temp_files {
        cfg.clean_temp_files = v;
    }
    if let Some(v) = clean_sandbox_artifacts {
        cfg.clean_sandbox_artifacts = v;
    }
    if let Some(v) = clean_pcap_buffers {
        cfg.clean_pcap_buffers = v;
    }
    if let Some(v) = interval_hours {
        cfg.interval_hours = v;
    }
    let snap = cfg.clone();
    drop(cfg);
    state.save_persisted("auto_prune_config.json", &snap);
    Ok(snap)
}

#[tauri::command]
pub fn list_temp_artifacts(state: State<'_, Arc<AppState>>) -> Res<Vec<String>> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(quarantine_dir(&state)) {
        for e in rd.flatten() {
            out.push(e.path().to_string_lossy().to_string());
        }
    }
    Ok(out)
}

#[tauri::command]
pub fn trigger_canary_test(
    id: Option<String>,
    token_id: Option<String>,
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Res<serde_json::Value> {
    let tid = id.or(token_id).unwrap_or_else(|| "canary-test".into());
    let now = chrono::Utc::now();
    let incident = ThreatIncident {
        id: uuid::Uuid::new_v4().to_string(),
        kind: "canary_tripped".into(),
        severity: Severity::Critical,
        risk_score: 92.0,
        pid: std::process::id(),
        ppid: 0,
        process: "canary_trip_agent".into(),
        cmdline: vec!["--token-id".into(), tid.clone()],
        exe_path: None,
        rule: "CANARY-TRIP-001".into(),
        confidence: "high".into(),
        reason: format!(
            "Decoy token '{}' accessed by test probe — honeypot tripwire verified!",
            tid
        ),
        ancestors: vec![],
        ts: now,
        resolved: false,
        digest: String::new(),
    };
    if let Ok(j) = state.journal.lock() {
        let saved = j.insert_incident(incident).map_err(je)?;
        let _ = app.emit("anomaly", &saved);
    }
    Ok(serde_json::json!({
        "status": "tripped",
        "token_id": tid,
        "message": "Canary trip simulated successfully. Security incident recorded."
    }))
}
