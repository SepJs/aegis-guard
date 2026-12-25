//! Native Windows Setup Wizard launcher — invokes the zero-dependency Windows Forms wizard
//! bundled in `installers/install-windows.ps1` without requiring GTK3 DLLs on Windows.

use std::path::PathBuf;
use std::process::Command;

use crate::ops::InstallMode;

fn find_windows_wizard_script() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("install-windows.ps1"));
            candidates.push(dir.join("installers").join("install-windows.ps1"));
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join("installers").join("install-windows.ps1"));
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("installers").join("install-windows.ps1"));
        candidates.push(cwd.join("install-windows.ps1"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

pub fn run_windows_wizard(mode: InstallMode) -> anyhow::Result<()> {
    if let Some(script) = find_windows_wizard_script() {
        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-STA",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ]);
        cmd.arg(&script);
        if mode == InstallMode::Console {
            cmd.arg("-ConsoleOnly");
        }
        let status = cmd.status()?;
        if !status.success() {
            anyhow::bail!("Windows Setup Wizard exited with status {}", status);
        }
        return Ok(());
    }

    // Fallback to unified CLI installer when wizard script is absent
    crate::cli::run_cli(false, mode == InstallMode::Console)
}
