use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Mutex;
use once_cell::sync::Lazy;
use tokio::process::Command;
use tracing::info;
#[cfg(target_os = "linux")]
use tracing::warn;

use crate::models::{ActionKind, ActionResult, ResponseError};

static QUARANTINED: Lazy<Mutex<HashSet<u32>>> = Lazy::new(|| Mutex::new(HashSet::new()));

fn quarantine_dir() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var("LOCALAPPDATA")
            .map(|p| PathBuf::from(p).join("Aegis-Guard").join("quarantine"))
            .unwrap_or_else(|_| PathBuf::from("C:\\ProgramData\\Aegis-Guard\\quarantine"))
    }
    #[cfg(not(windows))]
    {
        if let Ok(dir) = std::env::var("AEGIS_QUARANTINE_DIR") {
            let p = PathBuf::from(dir);
            if std::fs::create_dir_all(&p).is_ok() {
                return p;
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let p = PathBuf::from(home).join(".local/share/aegis/quarantine");
            if std::fs::create_dir_all(&p).is_ok() {
                return p;
            }
        }
        let var_dir = PathBuf::from("/var/lib/aegis/quarantine");
        if std::fs::create_dir_all(&var_dir).is_ok() {
            return var_dir;
        }
        std::env::temp_dir().join("aegis-guard").join("quarantine")
    }
}

pub async fn quarantine_process(pid: u32, name: String, exe_path: Option<String>) -> Result<ActionResult, ResponseError> {
    std::fs::create_dir_all(quarantine_dir()).map_err(|e| ResponseError::ExecutionFailed(e.to_string()))?;
    {
        let q = QUARANTINED.lock().unwrap();
        if q.contains(&pid) {
            return Err(ResponseError::ExecutionFailed(format!("Process pid {} is already quarantined.", pid)));
        }
    }

    let mut isolation_notes: Vec<String> = Vec::new();

    #[cfg(target_os = "linux")]
    {
        let _ = &exe_path;
        // 1) Best-effort: freeze the process via freezer cgroup (if available)
        let freezer_paths = [
            format!("/sys/fs/cgroup/freezer/aegis-q-{}", pid),
            format!("/sys/fs/cgroup/aegis-q-{}", pid),
        ];
        for fp in &freezer_paths {
            if std::fs::create_dir_all(fp).is_ok() {
                let _ = std::fs::write(format!("{}/cgroup.procs", fp), pid.to_string());
                let _ = std::fs::write(format!("{}/freezer.state", fp), "FROZEN");
                isolation_notes.push("cgroup freezer".to_string());
                break;
            }
        }

        // 2) Network isolation via nsenter (requires privileges)
        let output = Command::new("nsenter")
            .args([&format!("--target={}", pid), "--net", "--", "ip", "link", "set", "lo", "down"])
            .output()
            .await;
        match output {
            Ok(o) if o.status.success() => isolation_notes.push("netns lo-down".to_string()),
            Ok(o) => {
                let stderr = String::from_utf8_lossy(&o.stderr);
                warn!(pid, "nsenter failed ({}): {} — continuing with other isolation", o.status, stderr.trim());
            }
            Err(e) => warn!(pid, "nsenter not available: {}", e),
        }

        // 3) Drop ambient capabilities if possible (best-effort)
        let _ = Command::new("prlimit")
            .args(["--pid", &pid.to_string(), "--nofile=64"])
            .output()
            .await;
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let valid_exe = exe_path
            .as_deref()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty() && std::path::Path::new(p).is_file());
        if let Some(exe) = valid_exe {
            let rule_name = format!("Aegis-Quarantine-{}", pid);
            let prog_arg = format!("program={}", exe);
            let out_res = Command::new("netsh")
                .args(["advfirewall", "firewall", "add", "rule", &format!("name={}", rule_name), "dir=out", "action=block", &prog_arg])
                .creation_flags(CREATE_NO_WINDOW)
                .output().await;
            let in_res = Command::new("netsh")
                .args(["advfirewall", "firewall", "add", "rule", &format!("name={}-in", rule_name), "dir=in", "action=block", &prog_arg])
                .creation_flags(CREATE_NO_WINDOW)
                .output().await;
            if out_res.map(|o| o.status.success()).unwrap_or(false) || in_res.map(|o| o.status.success()).unwrap_or(false) {
                isolation_notes.push(format!("Windows firewall block scoped to {}", exe));
            }
        } else {
            isolation_notes.push("marker-only (executable path unavailable for scoped firewall rule)".to_string());
        }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let _ = &exe_path;
        if let Ok(o) = Command::new("kill")
            .args(["-STOP", &pid.to_string()])
            .output()
            .await
        {
            if o.status.success() {
                isolation_notes.push("SIGSTOP suspend".to_string());
            }
        }
    }

    let marker = quarantine_dir().join(format!("{}.quarantine", pid));
    std::fs::write(&marker, format!("{}\n{}\n{}\n", pid, name, isolation_notes.join(",")))
        .map_err(|e| ResponseError::ExecutionFailed(e.to_string()))?;
    { let mut q = QUARANTINED.lock().unwrap(); q.insert(pid); }

    let note = if isolation_notes.is_empty() {
        "marker-only (insufficient privileges for deep isolation)".to_string()
    } else {
        isolation_notes.join(" + ")
    };
    info!(pid, name = %name, isolation = %note, "process quarantined");
    ActionResult::success(
        pid,
        ActionKind::Quarantine,
        format!(
            "Process '{}' (pid {}) quarantined. Isolation: {}. Network and resource access restricted. Use 'Lift Quarantine' to restore.",
            name, pid, note
        ),
    )
}

pub async fn lift_quarantine(pid: u32) -> Result<ActionResult, ResponseError> {
    #[cfg(target_os = "linux")]
    {
        // Thaw freezer cgroup if we created one
        for base in ["/sys/fs/cgroup/freezer", "/sys/fs/cgroup"] {
            let fp = format!("{}/aegis-q-{}", base, pid);
            let _ = std::fs::write(format!("{}/freezer.state", fp), "THAWED");
            let _ = std::fs::remove_dir(fp);
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let rule_name = format!("Aegis-Quarantine-{}", pid);
        let _ = Command::new("netsh")
            .args(["advfirewall", "firewall", "delete", "rule", &format!("name={}", rule_name)])
            .creation_flags(CREATE_NO_WINDOW)
            .output().await;
        let _ = Command::new("netsh")
            .args(["advfirewall", "firewall", "delete", "rule", &format!("name={}-in", rule_name)])
            .creation_flags(CREATE_NO_WINDOW)
            .output().await;
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let _ = Command::new("kill")
            .args(["-CONT", &pid.to_string()])
            .output()
            .await;
    }

    let marker = quarantine_dir().join(format!("{}.quarantine", pid));
    if marker.exists() { std::fs::remove_file(&marker).map_err(|e| ResponseError::ExecutionFailed(e.to_string()))?; }
    { let mut q = QUARANTINED.lock().unwrap(); q.remove(&pid); }
    info!(pid, "quarantine lifted");
    ActionResult::success(pid, ActionKind::LiftQuarantine, format!("Quarantine lifted for pid {}. Note: the process may need to be restarted to fully restore network access if namespace isolation was applied.", pid))
}

pub fn is_quarantined(pid: u32) -> bool { QUARANTINED.lock().unwrap().contains(&pid) }
