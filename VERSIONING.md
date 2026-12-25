# Aegis-Guard Versioning Policy (`MAJOR.MINOR.PATCH`)

Every version number in Aegis-Guard has a strict, deterministic meaning for **App**, **Detection Engine**, and **Signature DB**.

## 1. App Version (`1.3.1`)
- **`MAJOR` (`X.0.0`)**: Breaking architecture change, IPC schema overhaul, or multi-node datacenter cluster control plane launch.
- **`MINOR` (`0.Y.0`)**: New user-facing module or major platform capability (e.g., Connected Devices scanner, new OS installer target).
- **`PATCH` (`0.0.Z`)**: Bug fixes, settings persistence fixes, updater fixes, or UI/performance polish.

## 2. Detection Engine Version (`6.1.0-ENTERPRISE`)
- **`MAJOR` (`X.0.0`)**: New engine generation or fundamental architecture shift (e.g., cluster-wide eBPF/XDP telemetry core).
- **`MINOR` (`0.Y.0`)**: Backward-compatible new detection layer, rule family, binary parser, or auto-update verification pipeline.
- **`PATCH` (`0.0.Z`)**: Cross-OS false-positive tuning, heuristic threshold refinements, or engine bug/performance fixes.

## 3. Signature Database Version (`2026.12.25.1-ENT`)
- Format: `YYYY.MM.DD.<REVISION>-ENT`
- Incremented whenever new malware signatures or threat intelligence IOCs are added without changing engine logic.

## 4. Roadmap Alignment
- **Current Stage**: Hardened single-host endpoint & server core (desktop + Linux server ready, zero false positives across Linux/Windows/macOS).
- **Next Major Target (`2.0.0` App / `7.0.0` Engine)**: Multi-node datacenter fleet management, centralized policy sync, and high-throughput telemetry aggregation.
