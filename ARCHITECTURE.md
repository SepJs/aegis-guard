# Aegis-Guard Architecture (Hybrid Native Core — v1.3.1 / Engine 6.1.0-ENTERPRISE)

Aegis-Guard assigns each layer to the language best suited for reliability, memory safety, and datacenter scale.

## Language Boundaries

| Layer | Language | Location | Responsibility |
| --- | --- | --- | --- |
| **Desktop & Web UI** | TypeScript (React + Vite) | `tauri-app/src/` | Operator console, Threat Journal, Forensics, Device Guard, Settings, and Update Banner. |
| **Core Endpoint & AV Engine** | **Rust** | `crates/process-engine/`, `crates/entropy/`, `crates/threat-intel/`, `crates/active-defense/`, `crates/behavioral/`, `crates/deception/`, `crates/journal/`, `crates/self-protect/`, `crates/updater/` | Live process/lineage rules (`PAR-*`, `SRV-001`–`SRV-006`), ELF/Mach-O/XOR inspection, LRU scan cache, storm circuit breaker, kill-chain correlation, SQLite WAL journal, SHA-256 audit chain, deterministic versioning, and SHA-256 auto-updater verification. |
| **Network IDS & Future Fleet Plane** | **Go** | `network-observer/` | Packet inspection, C2 port detection, `BeaconTracker` jitter analysis (`NET-010`), DNS DGA & tunneling detection (`NET-009`), gRPC/JSON bridge. |
| **Desktop Shell** | **Rust (Tauri v2)** | `tauri-app/src-tauri/` | Native windowing, capability-scoped IPC bridge, NSIS Windows Setup Wizard hooks. |
| **Unified Cross-Platform Installer** | **Rust + Native OS UI** | `installer/` + `installers/` + `tauri-app/src-tauri/installer/windows-hooks.nsh` | Single unified flow: **Windows** uses the native Setup Wizard (NSIS `.exe` or zero-dependency WinForms wizard via `install-windows.ps1`); **Linux/macOS** use the GTK3 visual wizard (`gui.rs`) or headless `--cli` mode. |
| **Web Preview / Dev Bridge** | Node.js / TypeScript | `server.ts`, `server-security.ts` | Browser preview & local HTTP+SSE mirror of the Rust/Go engine APIs when running outside Tauri. |

## Installer Entrypoints

- **Windows**: `Aegis-Guard_1.3.1_win64-setup.exe` / `win32-setup.exe` (Tauri NSIS Setup Wizard with `windows-hooks.nsh`), or `installers/install-windows.bat` -> native Windows Forms Setup Wizard (`-Silent` / `-ConsoleOnly` supported for automation).
- **Linux**: `AppImage`, `.deb` (APT), `.rpm` (RPM), `.pkg.tar.zst` (Arch), or `aegis-installer` (GTK3 wizard / `--cli`).
- **macOS**: Universal `.dmg` or `aegis-installer` (`--gui` / `--cli`).
