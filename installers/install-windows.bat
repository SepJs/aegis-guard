@echo off
title Aegis-Guard v1.3.1 Setup Wizard
setlocal
cd /d "%~dp0"

net session >nul 2>&1
if %errorLevel% neq 0 (
    powershell -NoProfile -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

if exist "%~dp0install-windows.ps1" (
    powershell -NoProfile -STA -ExecutionPolicy Bypass -File "%~dp0install-windows.ps1" %*
) else (
    powershell -NoProfile -STA -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/SepJs/aegis-guard/main/installers/install-windows.ps1 | iex"
)

endlocal
