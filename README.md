# Aegis-Guard

[![Version](https://img.shields.io/badge/Version-1.3.1-0d9488?style=flat-square)](https://github.com/SepJs/aegis-guard/releases)
[![Core Engine](https://img.shields.io/badge/Engine-v4.6.0-6366f1?style=flat-square)](https://github.com/SepJs/aegis-guard)
[![License](https://img.shields.io/badge/License-MIT%20%7C%20Apache--2.0-blue?style=flat-square)](LICENSE)
[![Platforms](https://img.shields.io/badge/OS-Linux%20%7C%20macOS%20%7C%20Windows-orange?style=flat-square)](https://github.com/SepJs/aegis-guard/releases)

**Aegis-Guard** is a cross-platform endpoint security, antivirus, and network intrusion detection suite built with **Rust, Go, TypeScript, and React (Tauri v2)**.

## Key Features

- **Process & Behavioral Detection** — Live `/proc` lineage tracking with tuned allowlists for desktop/dev tools and high-signal rules for LOLBins, macro-to-shell chains, credential dumping, `LD_PRELOAD` injection, and ransomware behavior.
- **Antivirus & Entropy Forensics** — 24 built-in signatures (`AV-000`–`AV-023`), bounded live-process binary scanning, Shannon entropy analysis, read-only byte sandbox, and `chmod 000` quarantine.
- **Network IDS & Packet Inspector** — Real-time L3/L4 monitoring via the Go observer daemon (with `/proc/net/snmp` fallback) covering port sweeps, SYN floods, lateral movement, cloud metadata SSRF, cleartext protocols, ARP spoofing, and DNS tunneling.
- **Deep Link / URL Analyzer** — Instant phishing, homograph/Punycode, brand impersonation, defanged IOC, double-extension payload, and Threat Intel reputation checks inside **Threat Intel** and **Network & IDS**.
- **Tamper-Evident Audit Chain** — Hash-chained remediation logs (SHA-256 / BLAKE3) with strict kernel/system PID protection.

## Downloads (v1.3.1)

Get the latest release from [GitHub Releases](https://github.com/SepJs/aegis-guard/releases):

| Platform | Artifact | Install |
| --- | --- | --- |
| **Linux (Universal)** | `Aegis-Guard_1.3.1_amd64.AppImage` | `chmod +x Aegis-Guard_1.3.1_amd64.AppImage && ./Aegis-Guard_1.3.1_amd64.AppImage` |
| **Debian / Ubuntu / Mint / Kali** | `Aegis-Guard_1.3.1_amd64.deb` | `sudo apt install ./Aegis-Guard_1.3.1_amd64.deb` |
| **Fedora / RHEL / openSUSE** | `Aegis-Guard_1.3.1_x86_64.rpm` | `sudo dnf install ./Aegis-Guard_1.3.1_x86_64.rpm` |
| **Arch / Manjaro / EndeavourOS** | `aegis-guard-1.3.1-1-x86_64.pkg.tar.zst` | `sudo pacman -U ./aegis-guard-1.3.1-1-x86_64.pkg.tar.zst` |
| **Windows 64-bit** | `Aegis-Guard_1.3.1_win64-setup.exe` | Run the installer |
| **Windows 32-bit** | `Aegis-Guard_1.3.1_win32-setup.exe` | Run the installer |
| **macOS Universal** | `Aegis-Guard_1.3.1_macos-universal.dmg` | Open `.dmg` and drag to **Applications** |

Verify integrity with `sha256sum -c SHA256SUMS.txt`. For source builds and service setup, see [INSTALLATION.md](./INSTALLATION.md).

## Run from Source

```bash
git clone https://github.com/SepJs/aegis-guard.git
cd aegis-guard
npm install
npm run build
npm start        # Console & web dashboard on http://localhost:3000
```

Run tests:

```bash
npx tsx --test server-security.test.ts
```

## Architecture

- **`crates/`** — Native Rust security crates (process engine, entropy, deception, active defense, threat intel, audit journal, updater).
- **`network-observer/`** — Go L3/L4 packet inspection daemon (`127.0.0.1:50053`).
- **`tauri-app/`** — React 18 dashboard + Tauri v2 desktop wrapper.
- **`server.ts` / `server-security.ts`** — Express + SSE backend for console/web deployments.

## License

Dual-licensed under **MIT** or **Apache-2.0**.
