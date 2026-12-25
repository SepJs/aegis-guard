; Aegis-Guard v1.3.1 — Tauri NSIS Windows Setup Wizard Hooks
; Adds localhost IPC firewall rules and cleans up safely on uninstall.

!macro NSIS_HOOK_POSTINSTALL
  ; Allow loopback IPC only for Rust Process Engine (50054) and Go Network Observer (50053)
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="Aegis-Guard IPC Process Engine"'
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="Aegis-Guard IPC Process Engine" dir=in action=allow protocol=TCP localport=50054 remoteip=127.0.0.1'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="Aegis-Guard IPC Network Observer"'
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="Aegis-Guard IPC Network Observer" dir=in action=allow protocol=TCP localport=50053 remoteip=127.0.0.1'

  ; Ensure runtime vault exists for quarantine, audit logs, and canary files
  CreateDirectory "$COMMONAPPDATA\Aegis-Guard"
  CreateDirectory "$COMMONAPPDATA\Aegis-Guard\quarantine"
  CreateDirectory "$COMMONAPPDATA\Aegis-Guard\logs"
  CreateDirectory "$COMMONAPPDATA\Aegis-Guard\canaries"
  CreateDirectory "$COMMONAPPDATA\Aegis-Guard\updates"
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Stop running Aegis-Guard processes before removing binaries
  nsExec::ExecToLog 'taskkill /F /IM Aegis-Guard.exe /T'
  nsExec::ExecToLog 'taskkill /F /IM aegis-process-engine.exe /T'
  nsExec::ExecToLog 'taskkill /F /IM aegis-network-observer.exe /T'
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; Remove firewall rules created by installer
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="Aegis-Guard IPC Process Engine"'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="Aegis-Guard IPC Network Observer"'
!macroend
