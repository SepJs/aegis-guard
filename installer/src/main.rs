#![cfg_attr(all(target_os = "windows", not(debug_assertions)), windows_subsystem = "windows")]

mod cli;
#[cfg(not(target_os = "windows"))]
mod gui;
mod ops;
#[cfg(target_os = "windows")]
mod win_wizard;

use ops::InstallMode;

fn has_graphical_display() -> bool {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        true
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some()
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        false
    }
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let force_cli = args.iter().any(|a| a == "--cli" || a == "--headless" || a == "--silent");
    let force_gui = args.iter().any(|a| a == "--gui" || a == "--wizard");
    let auto_yes = args.iter().any(|a| a == "--yes" || a == "-y" || a == "--silent");
    let force_console = args.iter().any(|a| a == "--console");

    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("Aegis-Guard v1.3.1 Unified Cross-Platform Installer");
        println!("  Linux/macOS : GTK3 Visual Wizard (default) or --cli");
        println!("  Windows     : Native Setup Wizard (default) or --cli / --silent");
        println!("Usage: aegis-installer [--wizard | --gui | --cli | --silent] [--desktop | --console] [--yes]");
        return Ok(());
    }

    if !force_cli && (force_gui || has_graphical_display()) {
        let mode = if force_console {
            InstallMode::Console
        } else {
            InstallMode::Desktop
        };
        #[cfg(target_os = "windows")]
        {
            return win_wizard::run_windows_wizard(mode);
        }
        #[cfg(not(target_os = "windows"))]
        {
            return gui::run_gui(mode);
        }
    }

    cli::run_cli(auto_yes, force_console)
}
