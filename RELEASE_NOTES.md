# Aegis-Guard v1.3.0

**Aegis-Guard v1.3.0** brings a cleaner multi-platform release matrix, sharper process and application threat detection, upgraded Network IDS inspection, and a built-in Deep Link & URL Security Analyzer.

## Highlights

- **Streamlined Release Artifacts (7 Clean Targets + SHA-256)**
  - Linux Universal (`AppImage`), Debian/Ubuntu (`APT .deb`), Fedora/RHEL/openSUSE (`RPM .rpm`), Arch/Manjaro (`.pkg.tar.zst`), Windows 64-bit (`win64-setup.exe`), Windows 32-bit (`win32-setup.exe`), and macOS Universal (`.dmg`) — plus `SHA256SUMS.txt`.
- **Stronger Process & App Detection (Fewer False Positives)**
  - Expanded allowlists for benign desktop daemons, developer toolchains, Snap/Flatpak/AppImage/Nix paths, and loopback traffic.
  - Added and tightened high-confidence rules for office-to-shell spawning (`PAR-003`), ransomware shadow/recovery deletion (`PAR-015`), credential dumping (`ARG-003`), LOLBins, `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES` hijacking, and piped remote script cradles (`PAR-013`).
- **Upgraded Network IDS & Packet Inspector**
  - Detects lateral movement (`445/3389/5985/5986/135`), cloud metadata SSRF (`169.254.169.254`), unencrypted legacy protocols (`21/23`), elevated TCP retransmission spikes, and multi-label DNS tunneling heuristics.
  - Added Threat Intel IOC matching directly on active sockets and Linux `/proc/<pid>/fd` socket-to-process attribution.
  - Fixed IPv6 handling in the Go firewall bridge (`ip6tables` vs `iptables`) and hardened macOS ARP parsing.
- **Deep Link / URL Security Analyzer**
  - Built-in URL inspector in **Threat Intel** and **Network & IDS → DNS & URLs** with defanged IOC refanging (`hxxp://`, `[.]`), Punycode/IDN homograph detection, brand impersonation scoring, SSRF checks, double-extension payload detection, and `@` userinfo spoofing detection (fixed false positives when `@` appears in paths or query strings).
- **Bug Fixes & Cleanup**
  - Resolved TypeScript strict check error in `quick_system_av_scan` (`server.ts`).
  - Fixed uint16 port bounds check and path/query `@` parsing bugs across TS, Go, and Rust analyzers.
  - Unified `tauri` and `@tauri-apps/*` versions on `~2.13.0` and removed stale duplicate lockfiles.
  - Updated responsive wrapping in the URL analyzer and DNS/URLs table.

## Downloads

| Platform | Package | Install / Run |
| --- | --- | --- |
| **Linux Universal** | `Aegis-Guard_1.3.0_amd64.AppImage` | `chmod +x Aegis-Guard_1.3.0_amd64.AppImage && ./Aegis-Guard_1.3.0_amd64.AppImage` |
| **Debian / Ubuntu / Mint / Kali** | `Aegis-Guard_1.3.0_amd64.deb` | `sudo apt install ./Aegis-Guard_1.3.0_amd64.deb` |
| **Fedora / RHEL / openSUSE** | `Aegis-Guard_1.3.0_x86_64.rpm` | `sudo dnf install ./Aegis-Guard_1.3.0_x86_64.rpm` |
| **Arch / Manjaro / EndeavourOS** | `aegis-guard-1.3.0-1-x86_64.pkg.tar.zst` | `sudo pacman -U ./aegis-guard-1.3.0-1-x86_64.pkg.tar.zst` |
| **Windows 64-bit** | `Aegis-Guard_1.3.0_win64-setup.exe` | Run the 64-bit installer |
| **Windows 32-bit** | `Aegis-Guard_1.3.0_win32-setup.exe` | Run the 32-bit installer |
| **macOS Universal (Apple Silicon & Intel)** | `Aegis-Guard_1.3.0_macos-universal.dmg` | Open `.dmg` and drag **Aegis-Guard** to Applications |

Verify downloads:

```bash
sha256sum -c SHA256SUMS.txt
```
