use std::{collections::HashMap, time::Duration};
use anyhow::Result;
use tokio::sync::mpsc;
use tracing::{debug, info, trace, warn};

use crate::models::{ProcEvent, ProcEventKind, ProcInfo};
use crate::rules::RuleEngine;
use crate::rules_path::PathRuleEngine;

const POLL_INTERVAL_MS: u64 = 250;
const CHANNEL_CAPACITY: usize = 512;

pub fn start(rules: RuleEngine, path_rules: PathRuleEngine) -> mpsc::Receiver<ProcEvent> {
    let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
    tokio::spawn(run_scanner(tx, rules, path_rules));
    rx
}

async fn run_scanner(tx: mpsc::Sender<ProcEvent>, rules: RuleEngine, path_rules: PathRuleEngine) {
    let mut known: HashMap<u32, ProcInfo> = HashMap::new();

    match snapshot_all() {
        Ok(initial) => {
            let count = initial.len();
            for (pid, info) in initial { known.insert(pid, info); }
            info!(count, "initial process table seeded");
        }
        Err(e) => warn!("failed to seed process table: {e}"),
    }

    let mut prev_total_cpu = read_total_cpu_ticks();
    let interval = Duration::from_millis(POLL_INTERVAL_MS);
    loop {
        tokio::time::sleep(interval).await;
        let now_total_cpu = read_total_cpu_ticks();
        let cpu_delta = now_total_cpu.saturating_sub(prev_total_cpu).max(1);
        prev_total_cpu = now_total_cpu;

        let mut current = match snapshot_all() {
            Ok(m)  => m,
            Err(e) => { warn!("snapshot failed: {e}"); continue; }
        };

        for (pid, info) in current.iter_mut() {
            if let Some(prev) = known.get(pid) {
                if info.cpu_ticks > 0 || prev.cpu_ticks > 0 {
                    let proc_delta = info.cpu_ticks.saturating_sub(prev.cpu_ticks);
                    info.cpu_pct = ((proc_delta as f64 / cpu_delta as f64) * 100.0) as f32;
                }
                if prev.state != info.state && (info.state == 'Z' || info.state == 'T') {
                    let ev = ProcEvent::from_proc(info, ProcEventKind::StateChanged, None);
                    let _ = tx.send(ev).await;
                }
            }
        }

        for (pid, info) in &current {
            if known.contains_key(pid) { continue; }
            debug!(pid, name = %info.name, state = %info.state_label, "new process");
            let anomaly = rules.evaluate(info, &known)
                .or_else(|| path_rules.evaluate(info, &known));
            let kind = if anomaly.is_some() { ProcEventKind::Anomaly } else { ProcEventKind::Spawned };
            let event = ProcEvent::from_proc(info, kind, anomaly);
            if tx.send(event).await.is_err() {
                warn!("event channel closed for pid {pid}");
            }
        }

        let dead: Vec<u32> = known.keys().filter(|pid| !current.contains_key(*pid)).copied().collect();
        for pid in dead {
            if let Some(info) = known.get(&pid) {
                trace!(pid, name = %info.name, "process exited");
                let event = ProcEvent::from_proc(info, ProcEventKind::Exited, None);
                let _ = tx.send(event).await;
            }
            known.remove(&pid);
        }
        known = current;
    }
}

fn read_total_cpu_ticks() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/stat") {
            if let Some(first) = raw.lines().next() {
                return first
                    .split_whitespace()
                    .skip(1)
                    .take(8)
                    .filter_map(|s| s.parse::<u64>().ok())
                    .sum();
            }
        }
    }
    0
}

pub fn snapshot_all() -> Result<HashMap<u32, ProcInfo>> {
    #[cfg(target_os = "linux")]
    {
        snapshot_linux()
    }
    #[cfg(windows)]
    {
        snapshot_windows()
    }
    #[cfg(all(not(target_os = "linux"), not(windows)))]
    {
        snapshot_fallback()
    }
}

#[cfg(target_os = "linux")]
fn snapshot_linux() -> Result<HashMap<u32, ProcInfo>> {
    let mut map = HashMap::new();
    for entry in std::fs::read_dir("/proc")? {
        let entry = match entry { Ok(e) => e, Err(_) => continue };
        let pid: u32 = match entry.file_name().to_str().and_then(|s| s.parse().ok()) {
            Some(p) => p, None => continue,
        };
        if let Some(info) = read_proc_info(pid) { map.insert(pid, info); }
    }
    Ok(map)
}

#[cfg(windows)]
fn snapshot_windows() -> Result<HashMap<u32, ProcInfo>> {
    if let Ok(map) = snapshot_windows_wmic() {
        if !map.is_empty() {
            return Ok(map);
        }
    }
    snapshot_windows_tasklist()
}

#[cfg(windows)]
fn snapshot_windows_wmic() -> Result<HashMap<u32, ProcInfo>> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = std::process::Command::new("wmic")
        .args(["process", "get", "ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,WorkingSetSize", "/FORMAT:LIST"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if !output.status.success() {
        anyhow::bail!("wmic failed");
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut map = HashMap::new();
    let mut name = String::new();
    let mut cmdline = String::new();
    let mut exe = String::new();
    let mut pid = 0u32;
    let mut ppid = 0u32;
    let mut wss_bytes = 0u64;
    let flush = |map: &mut HashMap<u32, ProcInfo>, name: &str, cmdline: &str, exe: &str, pid: u32, ppid: u32, wss_bytes: u64| {
        if pid == 0 || name.is_empty() { return; }
        let cmd_vec = if cmdline.is_empty() { vec![name.to_string()] }
            else { cmdline.split_whitespace().map(|s| s.to_string()).collect() };
        map.insert(pid, ProcInfo {
            pid,
            ppid,
            name: name.to_string(),
            state: 'R',
            state_label: "Running".to_string(),
            cpu_pct: 0.0,
            cpu_ticks: 0,
            mem_rss_kb: wss_bytes / 1024,
            threads: 1,
            cmdline: cmd_vec,
            exe: if exe.is_empty() { Some(name.to_string()) } else { Some(exe.to_string()) },
            cwd: None,
            uid: 1000,
            gid: 1000,
            start_time: 0,
        });
    };
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            flush(&mut map, &name, &cmdline, &exe, pid, ppid, wss_bytes);
            name.clear(); cmdline.clear(); exe.clear(); pid = 0; ppid = 0; wss_bytes = 0;
            continue;
        }
        if let Some(v) = line.strip_prefix("CommandLine=") { cmdline = v.trim().to_string(); }
        else if let Some(v) = line.strip_prefix("ExecutablePath=") { exe = v.trim().to_string(); }
        else if let Some(v) = line.strip_prefix("Name=") { name = v.trim().to_string(); }
        else if let Some(v) = line.strip_prefix("ParentProcessId=") { ppid = v.trim().parse().unwrap_or(0); }
        else if let Some(v) = line.strip_prefix("ProcessId=") { pid = v.trim().parse().unwrap_or(0); }
        else if let Some(v) = line.strip_prefix("WorkingSetSize=") { wss_bytes = v.trim().parse().unwrap_or(0); }
    }
    flush(&mut map, &name, &cmdline, &exe, pid, ppid, wss_bytes);
    Ok(map)
}

#[cfg(windows)]
fn snapshot_windows_tasklist() -> Result<HashMap<u32, ProcInfo>> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut map = HashMap::new();
    if let Ok(output) = std::process::Command::new("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let fields: Vec<&str> = line.split("\",\"").collect();
            if fields.len() >= 2 {
                let name = fields[0].trim_matches('"').to_string();
                let pid_str = fields[1].trim_matches('"').replace(',', "");
                let mem_rss_kb = fields
                    .get(4)
                    .map(|raw| {
                        raw.chars()
                            .filter(|c| c.is_ascii_digit())
                            .collect::<String>()
                            .parse::<u64>()
                            .unwrap_or(0)
                    })
                    .unwrap_or(0);
                if let Ok(pid) = pid_str.parse::<u32>() {
                    if pid == 0 { continue; }
                    map.insert(pid, ProcInfo {
                        pid,
                        ppid: 0,
                        name: name.clone(),
                        state: 'R',
                        state_label: "Running".to_string(),
                        cpu_pct: 0.0,
                        cpu_ticks: 0,
                        mem_rss_kb,
                        threads: 1,
                        cmdline: vec![name.clone()],
                        exe: Some(name),
                        cwd: None,
                        uid: 1000,
                        gid: 1000,
                        start_time: 0,
                    });
                }
            }
        }
    }
    Ok(map)
}

#[cfg(all(not(target_os = "linux"), not(windows)))]
fn snapshot_fallback() -> Result<HashMap<u32, ProcInfo>> {
    let mut map = HashMap::new();
    if let Ok(output) = std::process::Command::new("ps")
        .args(["-axo", "pid=,ppid=,uid=,gid=,state=,rss=,%cpu=,comm="])
        .output()
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 8 {
                    continue;
                }
                let pid: u32 = parts[0].parse().unwrap_or(0);
                if pid == 0 {
                    continue;
                }
                let ppid: u32 = parts[1].parse().unwrap_or(0);
                let uid: u32 = parts[2].parse().unwrap_or(0);
                let gid: u32 = parts[3].parse().unwrap_or(0);
                let state = parts[4].chars().next().unwrap_or('S');
                let mem_rss_kb: u64 = parts[5].parse().unwrap_or(0);
                let cpu_pct: f32 = parts[6].parse().unwrap_or(0.0);
                let exe_path = parts[7..].join(" ");
                let name = std::path::Path::new(&exe_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&exe_path)
                    .to_string();
                let state_label = match state {
                    'R' => "Running",
                    'Z' => "Zombie",
                    'T' => "Stopped",
                    'U' | 'D' => "Disk Wait",
                    _ => "Sleeping",
                }
                .to_string();
                map.insert(
                    pid,
                    ProcInfo {
                        pid,
                        ppid,
                        name: name.clone(),
                        state,
                        state_label,
                        cpu_pct,
                        cpu_ticks: 0,
                        mem_rss_kb,
                        threads: 1,
                        cmdline: vec![exe_path.clone()],
                        exe: Some(exe_path),
                        cwd: None,
                        uid,
                        gid,
                        start_time: 0,
                    },
                );
            }
        }
    }
    Ok(map)
}

#[cfg(target_os = "linux")]
fn state_char_to_label(c: char) -> String {
    match c {
        'R' => "Running".to_string(),
        'S' => "Sleeping".to_string(),
        'D' => "Disk Wait".to_string(),
        'Z' => "Zombie".to_string(),
        'T' | 't' => "Stopped".to_string(),
        'I' => "Idle".to_string(),
        _ => format!("State({})", c),
    }
}

#[cfg(target_os = "linux")]
fn read_proc_info(pid: u32) -> Option<ProcInfo> {
    let base = format!("/proc/{}", pid);
    let status_raw = std::fs::read_to_string(format!("{}/status", base)).ok()?;
    let (name, ppid, uid, gid, state, mem_rss_kb, threads) = parse_status(&status_raw)?;
    let cmdline_raw = std::fs::read(format!("{}/cmdline", base)).ok()?;
    let cmdline = parse_cmdline(&cmdline_raw);
    let exe = std::fs::read_link(format!("{}/exe", base)).ok().map(|p| p.to_string_lossy().into_owned());
    let cwd = std::fs::read_link(format!("{}/cwd", base)).ok().map(|p| p.to_string_lossy().into_owned());
    let (start_time, cpu_ticks) = read_stat_metrics(pid).unwrap_or((0, 0));
    Some(ProcInfo {
        pid, ppid, name, state, state_label: state_char_to_label(state),
        cpu_pct: 0.0, cpu_ticks, mem_rss_kb, threads,
        cmdline, exe, cwd, uid, gid, start_time,
    })
}

#[cfg(target_os = "linux")]
fn parse_status(raw: &str) -> Option<(String, u32, u32, u32, char, u64, u32)> {
    let (mut name, mut ppid, mut uid, mut gid) = (String::new(), 0u32, 0u32, 0u32);
    let (mut state, mut rss_kb, mut threads) = ('S', 0u64, 1u32);
    for line in raw.lines() {
        if      let Some(r) = line.strip_prefix("Name:\t")    { name = r.trim().into(); }
        else if let Some(r) = line.strip_prefix("State:\t")   { state = r.trim().chars().next().unwrap_or('S'); }
        else if let Some(r) = line.strip_prefix("PPid:\t")    { ppid = r.trim().parse().unwrap_or(0); }
        else if let Some(r) = line.strip_prefix("Uid:\t")     { uid  = r.split_whitespace().next()?.parse().unwrap_or(0); }
        else if let Some(r) = line.strip_prefix("Gid:\t")     { gid  = r.split_whitespace().next()?.parse().unwrap_or(0); }
        else if let Some(r) = line.strip_prefix("VmRSS:\t")   { rss_kb = r.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0); }
        else if let Some(r) = line.strip_prefix("Threads:\t") { threads = r.trim().parse().unwrap_or(1); }
    }
    if name.is_empty() { return None; }
    Some((name, ppid, uid, gid, state, rss_kb, threads))
}

#[cfg(target_os = "linux")]
fn parse_cmdline(raw: &[u8]) -> Vec<String> {
    raw.split(|&b| b == 0).filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned()).collect()
}

#[cfg(target_os = "linux")]
fn read_stat_metrics(pid: u32) -> Option<(u64, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    let after_comm = stat.rfind(')')?;
    let fields: Vec<&str> = stat[after_comm + 2..].split_whitespace().collect();
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    let start_time: u64 = fields.get(19)?.parse().ok()?;
    Some((start_time, utime.saturating_add(stime)))
}
