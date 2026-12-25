# Aegis-Guard v1.3.1

**Aegis-Guard v1.3.1** upgrades the detection engine to **6.1.0-ENTERPRISE**, hardens cross-OS false-positive protection across Linux, Windows, and macOS, introduces a deterministic `MAJOR.MINOR.PATCH` versioning policy, adds a cross-platform SHA-256 auto-update staging system, fixes every Settings policy toggle for real enforcement, unifies the cross-platform installer with a native Windows Setup Wizard, and adds beta **eBPF** and **YARA/Sigma** hot-reloadable foundations.

## Highlights

- **Enterprise Detection Core (Rust + Go Hybrid — Engine `6.1.0-ENTERPRISE`)**
  - Ported core enterprise detection primitives to Rust (`crates/process-engine/`): `SRV-001`–`SRV-006` server rules (container escape, ESXi VM termination, `ld.so.preload` tampering, cloud IMDS harvesting, Kubernetes token theft, Log4Shell/JNDI), ELF32/ELF64 RWX segment & Mach-O inspection, single-byte XOR payload recovery, bounded LRU scan cache, O(1) storm circuit breaker, and MITRE kill-chain correlation.
  - Added pure-Go DNS DGA and tunneling detection (`NET-009`) plus unit tests alongside `BeaconTracker` jitter analysis (`NET-010`) in `network-observer/`.
- **Cross-OS False-Positive Hardening**
  - Expanded trusted system paths and benign OS daemon allowlists for **Linux** (`chronyd`, `ntpd`, `rsyslogd`, docs/headers), **Windows** (`svchost`, `explorer`, `lsass`, `dwm`, `SysWOW64`, `WinSxS`, `Microsoft.NET`), and **macOS** (`launchd`, `WindowServer`, `mds`, `trustd`, Homebrew, Developer tools).
  - Tightened `UPX!` (requires executable header + high entropy, flags `suspicious` instead of `infected`), `TCPSocket.open(` (requires shell/exec context), and `memfd_create` / `PIPE_BUF_FLAG_CAN_MERGE` (exempt on docs/source and trusted paths).
- **Deterministic Versioning Policy (`MAJOR.MINOR.PATCH`)**
  - Published `VERSIONING.md` and synced every crate, manifest, installer, and UI surface to **v1.3.1** (`App 1.3.1` · `Engine 6.1.0-ENTERPRISE` · `Signature DB 2026.12.25.1-ENT`).
- **Cross-Platform Auto-Update & SHA-256 Verification**
  - Added update channels (`stable`, `lts`, `canary`), configurable check intervals, HTTPS GitHub release checks, timing-safe `SHA256SUMS.txt` verification, atomic staging, and OS-specific install plans (`AppImage`, `.deb`, `.rpm`, `pacman`, `NSIS`, `DMG`) in both Rust (`crates/updater/`) and the live console.
- **Settings Enforcement Fixes**
  - `tamper_proof_audit`, `net_admin_enabled`, and `clean_pcap` packet buffer pruning are now actively enforced by the backend, and toggles save immediately on click.
- **Unified Cross-Platform Installer & Native Windows Setup Wizard**
  - Added Tauri NSIS Windows Setup Wizard hooks (`tauri-app/src-tauri/installer/windows-hooks.nsh`) for clean loopback firewall rules and uninstall cleanup.
  - Replaced the terminal-only PowerShell script with a native **Windows Forms Setup Wizard** (`installers/install-windows.ps1`) with Welcome, folder/options, live progress, and Finish pages (plus `-Silent` / `-ConsoleOnly` modes), and gated GTK3 dependencies in `installer/Cargo.toml` to non-Windows targets.
- **Beta Datacenter Foundations (eBPF & Dynamic YARA/Sigma)**
  - Added a beta Linux eBPF CO-RE kernel sensor skeleton (`ebpf/aegis_sensor.bpf.c` + `Makefile`) with safe `/proc` fallback and OS capability probes for Windows ETW and macOS EndpointSecurity.
  - Added hot-reloadable YARA-lite and Sigma-lite rule packs (`/rules/aegis-core.yar`, `/rules/aegis-server.sigma.yml`) with live reload (`reload_rule_packs`).
- **Bug Fixes & Cleanup**
  - Fixed duplicate React key warnings (`tel-c2-...`) in `TelemetryLogPanel` with monotonic unique telemetry IDs and reducer-side deduplication.
  - Removed unused legacy sandbox TypeScript definitions and aligned all workspace crate versions to `1.3.1`.

## Downloads

| Platform | Package | Install / Run |
| --- | --- | --- |
| **Linux Universal** | `Aegis-Guard_1.3.1_amd64.AppImage` | `chmod +x Aegis-Guard_1.3.1_amd64.AppImage && ./Aegis-Guard_1.3.1_amd64.AppImage` |
| **Debian / Ubuntu / Mint / Kali** | `Aegis-Guard_1.3.1_amd64.deb` | `sudo apt install ./Aegis-Guard_1.3.1_amd64.deb` |
| **Fedora / RHEL / openSUSE** | `Aegis-Guard_1.3.1_x86_64.rpm` | `sudo dnf install ./Aegis-Guard_1.3.1_x86_64.rpm` |
| **Arch / Manjaro / EndeavourOS** | `aegis-guard-1.3.1-1-x86_64.pkg.tar.zst` | `sudo pacman -U ./aegis-guard-1.3.1-1-x86_64.pkg.tar.zst` |
| **Windows 64-bit** | `Aegis-Guard_1.3.1_win64-setup.exe` | Run the 64-bit Setup Wizard |
| **Windows 32-bit** | `Aegis-Guard_1.3.1_win32-setup.exe` | Run the 32-bit Setup Wizard |
| **macOS Universal (Apple Silicon & Intel)** | `Aegis-Guard_1.3.1_macos-universal.dmg` | Open `.dmg` and drag **Aegis-Guard** to Applications |

Verify downloads:

```bash
sha256sum -c SHA256SUMS.txt
```
