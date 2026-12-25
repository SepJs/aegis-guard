#!/usr/bin/env bash
# install-gui.sh — Unified Cross-Platform Visual Installer Launcher for Aegis-Guard v1.3.1
# Linux/macOS: GTK3 Visual Wizard | Windows: Native Setup Wizard (WinForms / NSIS)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "${SCRIPT_DIR}/installers/launch-gtk-installer.sh" "$@"
