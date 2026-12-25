<#
.SYNOPSIS
    Aegis-Guard v1.3.1 — Unified Windows Setup Wizard & Silent Installer
    - Interactive mode (default): Native Windows Forms Setup Wizard (Welcome -> Options -> Install -> Finish).
    - Headless / CI mode (-ConsoleOnly or -Silent): Zero-UI automated installation.
    Requires zero external DLLs or GTK dependencies.
#>

[CmdletBinding()]
param(
    [switch]$ConsoleOnly = $false,
    [switch]$Silent = $false,
    [switch]$NoLaunch = $false,
    [string]$InstallDir = ""
)

$ErrorActionPreference = "Stop"
$AppVersion = "1.3.1"
$EngineVersion = "6.1.0-ENTERPRISE"

# 1. Require Administrative Privileges (UAC Elevation)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    if ($PSCommandPath) {
        $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"")
        if ($ConsoleOnly) { $argList += "-ConsoleOnly" }
        if ($Silent) { $argList += "-Silent" }
        if ($NoLaunch) { $argList += "-NoLaunch" }
        if ($InstallDir) { $argList += @("-InstallDir", "`"$InstallDir`"") }
        Start-Process powershell.exe -Verb RunAs -ArgumentList ($argList -join " ")
    } else {
        Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"irm https://raw.githubusercontent.com/SepJs/aegis-guard/main/installers/install-windows.ps1 | iex`""
    }
    exit
}

function Invoke-AegisInstall {
    param(
        [string]$TargetDir,
        [bool]$DesktopMode,
        [bool]$CreateShortcuts,
        [bool]$ConfigureFirewall,
        [bool]$AddToPath,
        [scriptblock]$OnLog,
        [scriptblock]$OnProgress
    )

    $Log = {
        param([string]$msg)
        if ($OnLog) { & $OnLog $msg } else { Write-Host $msg }
    }
    $Prog = {
        param([int]$pct, [string]$status)
        if ($OnProgress) { & $OnProgress $pct $status }
    }

    & $Prog 5 "Provisioning runtime directories..."
    $DataRoot      = "$env:ProgramData\Aegis-Guard"
    $QuarantineDir = "$DataRoot\quarantine"
    $LogDir        = "$DataRoot\logs"
    $CanaryDir     = "$DataRoot\canaries"
    $UpdatesDir    = "$DataRoot\updates"

    foreach ($dir in @($TargetDir, $DataRoot, $QuarantineDir, $LogDir, $CanaryDir, $UpdatesDir)) {
        if (-not (Test-Path $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
    }
    try {
        icacls $DataRoot /grant "Users:(OI)(CI)M" /T /Q | Out-Null
    } catch {}
    & $Log "[+] Runtime vault ready: $DataRoot"

    # Locate local source or prebuilt release folder
    & $Prog 15 "Locating Aegis-Guard package files..."
    $SourceRoot = $PSScriptRoot
    if ($SourceRoot -and (Test-Path "$SourceRoot\..\package.json")) {
        $SourceRoot = (Resolve-Path "$SourceRoot\..").Path
    } elseif (Test-Path ".\package.json") {
        $SourceRoot = (Resolve-Path ".").Path
    } else {
        $repoDir = "$TargetDir\src"
        if (Get-Command git -ErrorAction SilentlyContinue) {
            & $Log "[*] Fetching Aegis-Guard repository..."
            if (Test-Path "$repoDir\.git") {
                git -C $repoDir pull --ff-only 2>&1 | Out-Null
            } else {
                if (Test-Path $repoDir) { Remove-Item -Path $repoDir -Recurse -Force }
                git clone --depth 1 https://github.com/SepJs/aegis-guard.git $repoDir 2>&1 | Out-Null
            }
            $SourceRoot = $repoDir
        } else {
            $SourceRoot = $TargetDir
        }
    }
    & $Log "[+] Source root: $SourceRoot"

    # Copy prebuilt native executables if present (Rust core + Go observer + Tauri desktop)
    & $Prog 35 "Installing native Rust & Go engines..."
    foreach ($exe in @("Aegis-Guard.exe", "aegis-process-engine.exe", "aegis-network-observer.exe", "aegis-installer.exe")) {
        foreach ($cand in @("$SourceRoot\$exe", "$SourceRoot\target\release\$exe", "$SourceRoot\target\$exe")) {
            if (Test-Path $cand) {
                Copy-Item $cand "$TargetDir\$exe" -Force
                & $Log "[+] Installed native binary: $exe"
                break
            }
        }
    }
    if (Test-Path "$SourceRoot\dist\index.html") {
        Copy-Item "$SourceRoot\dist" "$TargetDir\dist" -Recurse -Force
        & $Log "[+] Installed web dashboard bundle."
    }

    # Build missing pieces if compilers exist
    $hasNode  = [bool](Get-Command node -ErrorAction SilentlyContinue)
    $hasNpm   = [bool](Get-Command npm -ErrorAction SilentlyContinue)
    $hasGo    = [bool](Get-Command go -ErrorAction SilentlyContinue)
    $hasCargo = [bool](Get-Command cargo -ErrorAction SilentlyContinue)

    & $Prog 55 "Checking local runtimes and building components..."
    if ($hasGo -and -not (Test-Path "$TargetDir\aegis-network-observer.exe") -and (Test-Path "$SourceRoot\network-observer")) {
        Push-Location "$SourceRoot\network-observer"
        try {
            $env:CGO_ENABLED = "0"
            go build -ldflags="-s -w" -o "$TargetDir\aegis-network-observer.exe" ./cmd/observer 2>&1 | Out-Null
            & $Log "[+] Built Go Network Observer (IDS)."
        } catch {
            & $Log "[!] Go build skipped: $_"
        } finally {
            Pop-Location
        }
    }

    if ($DesktopMode -and $hasCargo -and (Test-Path "$SourceRoot\Cargo.toml")) {
        Push-Location $SourceRoot
        try {
            if (-not (Test-Path "$TargetDir\aegis-process-engine.exe")) {
                cargo build --release -p process-engine 2>&1 | Out-Null
                if (Test-Path "$SourceRoot\target\release\aegis-process-engine.exe") {
                    Copy-Item "$SourceRoot\target\release\aegis-process-engine.exe" "$TargetDir\aegis-process-engine.exe" -Force
                    & $Log "[+] Built Rust Process Engine."
                }
            }
            if (-not (Test-Path "$TargetDir\Aegis-Guard.exe")) {
                cargo build --release -p aegis-guard 2>&1 | Out-Null
                if (Test-Path "$SourceRoot\target\release\Aegis-Guard.exe") {
                    Copy-Item "$SourceRoot\target\release\Aegis-Guard.exe" "$TargetDir\Aegis-Guard.exe" -Force
                    & $Log "[+] Built Aegis-Guard Desktop Shell."
                }
            }
        } catch {
            & $Log "[!] Rust build skipped: $_"
        } finally {
            Pop-Location
        }
    }

    if ($hasNode -and $hasNpm -and (Test-Path "$SourceRoot\package.json")) {
        Push-Location $SourceRoot
        try {
            if (-not (Test-Path "$SourceRoot\node_modules")) {
                & $Log "[*] Installing dashboard runtime dependencies..."
                cmd /c "npm install --no-audit --no-fund" 2>&1 | Out-Null
            }
            if (-not (Test-Path "$SourceRoot\dist\index.html")) {
                cmd /c "npm run build" 2>&1 | Out-Null
            }
            & $Log "[+] Dashboard runtime ready."
        } finally {
            Pop-Location
        }
    }

    & $Prog 75 "Creating launchers and configuring system..."
    $ConsoleCmd = "$TargetDir\aegis-guard.cmd"
    $consoleScript = @"
@echo off
cd /d "$SourceRoot"
set "AEGIS_DATA_DIR=$DataRoot"
if exist "$TargetDir\aegis-network-observer.exe" (
    start "Aegis-Network-Observer" /min "$TargetDir\aegis-network-observer.exe"
)
set NODE_ENV=production
start "" /B powershell -NoProfile -Command "for(`$i=0;`$i -lt 30;`$i++){try{`$c=New-Object Net.Sockets.TcpClient('127.0.0.1',3000);`$c.Close();Start-Process 'http://127.0.0.1:3000';break}catch{Start-Sleep -Milliseconds 400}}"
call npm start
"@
    Set-Content -Path $ConsoleCmd -Value $consoleScript -Encoding ASCII

    $LauncherCmd = "$TargetDir\Aegis-Guard-Desktop.cmd"
    $desktopScript = @"
@echo off
set "AEGIS_SOCKET=127.0.0.1:50054"
set "AEGIS_NET=1"
set "AEGIS_DATA_DIR=$DataRoot"
if exist "%~dp0Aegis-Guard.exe" (
    start "" "%~dp0Aegis-Guard.exe"
) else (
    if exist "%~dp0aegis-process-engine.exe" start "Aegis-Process-Engine" /min "%~dp0aegis-process-engine.exe"
    if exist "%~dp0aegis-network-observer.exe" start "Aegis-Network-Observer" /min "%~dp0aegis-network-observer.exe"
    call "%~dp0aegis-guard.cmd"
)
"@
    Set-Content -Path $LauncherCmd -Value $desktopScript -Encoding ASCII

    if ($AddToPath) {
        $machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
        if ($machinePath -notlike "*$TargetDir*") {
            [Environment]::SetEnvironmentVariable("Path", "$machinePath;$TargetDir", "Machine")
            & $Log "[+] Added $TargetDir to System PATH."
        }
    }

    if ($ConfigureFirewall) {
        try {
            netsh advfirewall firewall delete rule name="Aegis-Guard IPC Process Engine" 2>$null | Out-Null
            netsh advfirewall firewall add rule name="Aegis-Guard IPC Process Engine" dir=in action=allow protocol=TCP localport=50054 remoteip=127.0.0.1 | Out-Null
            netsh advfirewall firewall delete rule name="Aegis-Guard IPC Network Observer" 2>$null | Out-Null
            netsh advfirewall firewall add rule name="Aegis-Guard IPC Network Observer" dir=in action=allow protocol=TCP localport=50053 remoteip=127.0.0.1 | Out-Null
            & $Log "[+] Configured loopback firewall rules (50053/50054)."
        } catch {}
    }

    if ($CreateShortcuts) {
        $IconSrc = "$SourceRoot\tauri-app\src-tauri\icons\icon.ico"
        $IconDst = "$TargetDir\aegis-guard.ico"
        if (Test-Path $IconSrc) { Copy-Item $IconSrc $IconDst -Force }
        try {
            $WshShell = New-Object -ComObject WScript.Shell
            foreach ($lnkPath in @(
                "$([Environment]::GetFolderPath('Desktop'))\Aegis-Guard.lnk",
                "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Aegis-Guard.lnk"
            )) {
                $sc = $WshShell.CreateShortcut($lnkPath)
                $sc.TargetPath = $LauncherCmd
                $sc.WorkingDirectory = $TargetDir
                $sc.Description = "Aegis-Guard Endpoint Security & Network IDS (v$AppVersion)"
                if (Test-Path $IconDst) { $sc.IconLocation = $IconDst }
                $sc.Save()
            }
            & $Log "[+] Created Desktop & Start Menu shortcuts."
        } catch {}
    }

    # Uninstaller script
    $UninstallCmd = "$TargetDir\Uninstall-Aegis-Guard.cmd"
    $uninstallScript = @"
@echo off
taskkill /F /IM Aegis-Guard.exe /T >nul 2>&1
taskkill /F /IM aegis-process-engine.exe /T >nul 2>&1
taskkill /F /IM aegis-network-observer.exe /T >nul 2>&1
netsh advfirewall firewall delete rule name="Aegis-Guard IPC Process Engine" >nul 2>&1
netsh advfirewall firewall delete rule name="Aegis-Guard IPC Network Observer" >nul 2>&1
del "%USERPROFILE%\Desktop\Aegis-Guard.lnk" >nul 2>&1
del "%ProgramData%\Microsoft\Windows\Start Menu\Programs\Aegis-Guard.lnk" >nul 2>&1
echo Aegis-Guard removed cleanly. Runtime logs remain in %ProgramData%\Aegis-Guard.
"@
    Set-Content -Path $UninstallCmd -Value $uninstallScript -Encoding ASCII

    & $Prog 100 "Installation completed successfully."
    & $Log "[+] Aegis-Guard v$AppVersion ($EngineVersion) installed to $TargetDir"
    return $LauncherCmd
}

$DefaultDir = if ($InstallDir) { $InstallDir } else { "$env:ProgramFiles\Aegis-Guard" }

# --- Headless / Silent CLI Mode ---
if ($ConsoleOnly -or $Silent) {
    Write-Host "Aegis-Guard v$AppVersion Setup (Silent/Console Mode)" -ForegroundColor Cyan
    $launcher = Invoke-AegisInstall `
        -TargetDir $DefaultDir `
        -DesktopMode (-not $ConsoleOnly) `
        -CreateShortcuts $true `
        -ConfigureFirewall $true `
        -AddToPath $true `
        -OnLog $null `
        -OnProgress $null
    if (-not $NoLaunch -and $launcher -and (Test-Path $launcher)) {
        Start-Process -FilePath $launcher
    }
    exit 0
}

# --- Native Windows Forms Setup Wizard GUI (Zero external dependencies) ---
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$form = New-Object System.Windows.Forms.Form
$form.Text = "Aegis-Guard v$AppVersion Setup"
$form.Size = New-Object System.Drawing.Size(580, 420)
$form.StartPosition = "CenterScreen"
$form.FormBorderStyle = "FixedDialog"
$form.MaximizeBox = $false
$form.MinimizeBox = $true
$form.BackColor = [System.Drawing.Color]::FromArgb(245, 246, 248)
$form.Font = New-Object System.Drawing.Font("Segoe UI", 9)

# Header Banner (Classic Windows Setup Wizard top strip)
$header = New-Object System.Windows.Forms.Panel
$header.Dock = "Top"
$header.Height = 68
$header.BackColor = [System.Drawing.Color]::FromArgb(18, 22, 34)
$form.Controls.Add($header)

$lblHeaderTitle = New-Object System.Windows.Forms.Label
$lblHeaderTitle.Text = "Aegis-Guard Setup Wizard"
$lblHeaderTitle.ForeColor = [System.Drawing.Color]::White
$lblHeaderTitle.Font = New-Object System.Drawing.Font("Segoe UI", 13, [System.Drawing.FontStyle]::Bold)
$lblHeaderTitle.Location = New-Object System.Drawing.Point(20, 12)
$lblHeaderTitle.AutoSize = $true
$header.Controls.Add($lblHeaderTitle)

$lblHeaderSub = New-Object System.Windows.Forms.Label
$lblHeaderSub.Text = "Version $AppVersion  ·  Engine $EngineVersion  ·  Rust Core + Go IDS"
$lblHeaderSub.ForeColor = [System.Drawing.Color]::FromArgb(167, 179, 204)
$lblHeaderSub.Location = New-Object System.Drawing.Point(21, 39)
$lblHeaderSub.AutoSize = $true
$header.Controls.Add($lblHeaderSub)

# Footer Navigation Bar (Back / Next / Cancel)
$footer = New-Object System.Windows.Forms.Panel
$footer.Dock = "Bottom"
$footer.Height = 52
$footer.BackColor = [System.Drawing.Color]::FromArgb(236, 238, 242)
$form.Controls.Add($footer)

$btnBack = New-Object System.Windows.Forms.Button
$btnBack.Text = "< Back"
$btnBack.Size = New-Object System.Drawing.Size(88, 30)
$btnBack.Location = New-Object System.Drawing.Point(280, 11)
$footer.Controls.Add($btnBack)

$btnNext = New-Object System.Windows.Forms.Button
$btnNext.Text = "Next >"
$btnNext.Size = New-Object System.Drawing.Size(92, 30)
$btnNext.Location = New-Object System.Drawing.Point(374, 11)
$btnNext.BackColor = [System.Drawing.Color]::FromArgb(99, 68, 212)
$btnNext.ForeColor = [System.Drawing.Color]::White
$btnNext.FlatStyle = "Flat"
$footer.Controls.Add($btnNext)

$btnCancel = New-Object System.Windows.Forms.Button
$btnCancel.Text = "Cancel"
$btnCancel.Size = New-Object System.Drawing.Size(82, 30)
$btnCancel.Location = New-Object System.Drawing.Point(474, 11)
$footer.Controls.Add($btnCancel)

# Wizard Pages
$pageHost = New-Object System.Windows.Forms.Panel
$pageHost.Location = New-Object System.Drawing.Point(0, 68)
$pageHost.Size = New-Object System.Drawing.Size(564, 260)
$form.Controls.Add($pageHost)

# Page 0: Welcome
$pWelcome = New-Object System.Windows.Forms.Panel
$pWelcome.Dock = "Fill"
$lblW1 = New-Object System.Windows.Forms.Label
$lblW1.Text = "Welcome to the Aegis-Guard v$AppVersion Setup Wizard"
$lblW1.Font = New-Object System.Drawing.Font("Segoe UI", 12, [System.Drawing.FontStyle]::Bold)
$lblW1.Location = New-Object System.Drawing.Point(26, 28)
$lblW1.Size = New-Object System.Drawing.Size(510, 28)
$pWelcome.Controls.Add($lblW1)

$lblW2 = New-Object System.Windows.Forms.Label
$lblW2.Text = "This wizard will install Aegis-Guard Endpoint Security & Network IDS on your computer.`r`n`r`nWhat will be configured:`r`n  •  Rust Core Process & Enterprise Antivirus Engine (v$EngineVersion)`r`n  •  Go Network Observer & DNS DGA / C2 Beacon IDS`r`n  •  Desktop Console, SHA-256 Auto-Updater & Runtime Vault`r`n`r`nClick Next to choose your installation folder and options."
$lblW2.Location = New-Object System.Drawing.Point(28, 70)
$lblW2.Size = New-Object System.Drawing.Size(505, 160)
$pWelcome.Controls.Add($lblW2)

# Page 1: Folder & Options
$pOptions = New-Object System.Windows.Forms.Panel
$pOptions.Dock = "Fill"
$pOptions.Visible = $false

$lblDir = New-Object System.Windows.Forms.Label
$lblDir.Text = "Destination Folder:"
$lblDir.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
$lblDir.Location = New-Object System.Drawing.Point(26, 20)
$lblDir.AutoSize = $true
$pOptions.Controls.Add($lblDir)

$txtDir = New-Object System.Windows.Forms.TextBox
$txtDir.Text = $DefaultDir
$txtDir.Location = New-Object System.Drawing.Point(26, 44)
$txtDir.Size = New-Object System.Drawing.Size(418, 24)
$pOptions.Controls.Add($txtDir)

$btnBrowse = New-Object System.Windows.Forms.Button
$btnBrowse.Text = "Browse..."
$btnBrowse.Location = New-Object System.Drawing.Point(452, 42)
$btnBrowse.Size = New-Object System.Drawing.Size(84, 27)
$btnBrowse.Add_Click({
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    $dlg.Description = "Select Aegis-Guard Installation Folder"
    $dlg.SelectedPath = $txtDir.Text
    if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        $txtDir.Text = $dlg.SelectedPath
    }
})
$pOptions.Controls.Add($btnBrowse)

$rbDesktop = New-Object System.Windows.Forms.RadioButton
$rbDesktop.Text = "Full Desktop Suite + Native Engines (Recommended)"
$rbDesktop.Checked = $true
$rbDesktop.Location = New-Object System.Drawing.Point(26, 86)
$rbDesktop.Size = New-Object System.Drawing.Size(480, 22)
$pOptions.Controls.Add($rbDesktop)

$rbConsole = New-Object System.Windows.Forms.RadioButton
$rbConsole.Text = "Lightweight Server / Console Mode (Headless)"
$rbConsole.Location = New-Object System.Drawing.Point(26, 110)
$rbConsole.Size = New-Object System.Drawing.Size(480, 22)
$pOptions.Controls.Add($rbConsole)

$chkShortcuts = New-Object System.Windows.Forms.CheckBox
$chkShortcuts.Text = "Create Desktop and Start Menu shortcuts"
$chkShortcuts.Checked = $true
$chkShortcuts.Location = New-Object System.Drawing.Point(26, 146)
$chkShortcuts.Size = New-Object System.Drawing.Size(480, 22)
$pOptions.Controls.Add($chkShortcuts)

$chkFirewall = New-Object System.Windows.Forms.CheckBox
$chkFirewall.Text = "Configure loopback Windows Firewall rules (ports 50053 / 50054)"
$chkFirewall.Checked = $true
$chkFirewall.Location = New-Object System.Drawing.Point(26, 172)
$chkFirewall.Size = New-Object System.Drawing.Size(480, 22)
$pOptions.Controls.Add($chkFirewall)

$chkPath = New-Object System.Windows.Forms.CheckBox
$chkPath.Text = "Add Aegis-Guard CLI to System PATH"
$chkPath.Checked = $true
$chkPath.Location = New-Object System.Drawing.Point(26, 198)
$chkPath.Size = New-Object System.Drawing.Size(480, 22)
$pOptions.Controls.Add($chkPath)

# Page 2: Installing Progress
$pProgress = New-Object System.Windows.Forms.Panel
$pProgress.Dock = "Fill"
$pProgress.Visible = $false

$lblStatus = New-Object System.Windows.Forms.Label
$lblStatus.Text = "Preparing installation..."
$lblStatus.Location = New-Object System.Drawing.Point(26, 22)
$lblStatus.Size = New-Object System.Drawing.Size(510, 22)
$pProgress.Controls.Add($lblStatus)

$bar = New-Object System.Windows.Forms.ProgressBar
$bar.Location = New-Object System.Drawing.Point(26, 48)
$bar.Size = New-Object System.Drawing.Size(510, 22)
$bar.Minimum = 0
$bar.Maximum = 100
$pProgress.Controls.Add($bar)

$txtLog = New-Object System.Windows.Forms.TextBox
$txtLog.Multiline = $true
$txtLog.ReadOnly = $true
$txtLog.ScrollBars = "Vertical"
$txtLog.Location = New-Object System.Drawing.Point(26, 82)
$txtLog.Size = New-Object System.Drawing.Size(510, 152)
$txtLog.Font = New-Object System.Drawing.Font("Consolas", 8.5)
$txtLog.BackColor = [System.Drawing.Color]::FromArgb(15, 19, 28)
$txtLog.ForeColor = [System.Drawing.Color]::FromArgb(204, 214, 232)
$pProgress.Controls.Add($txtLog)

# Page 3: Finish
$pFinish = New-Object System.Windows.Forms.Panel
$pFinish.Dock = "Fill"
$pFinish.Visible = $false

$lblF1 = New-Object System.Windows.Forms.Label
$lblF1.Text = "Completing the Aegis-Guard Setup Wizard"
$lblF1.Font = New-Object System.Drawing.Font("Segoe UI", 12, [System.Drawing.FontStyle]::Bold)
$lblF1.Location = New-Object System.Drawing.Point(26, 30)
$lblF1.Size = New-Object System.Drawing.Size(510, 28)
$pFinish.Controls.Add($lblF1)

$lblF2 = New-Object System.Windows.Forms.Label
$lblF2.Text = "Aegis-Guard v$AppVersion has been installed on your computer.`r`nClick Finish to close Setup."
$lblF2.Location = New-Object System.Drawing.Point(28, 72)
$lblF2.Size = New-Object System.Drawing.Size(505, 54)
$pFinish.Controls.Add($lblF2)

$chkLaunch = New-Object System.Windows.Forms.CheckBox
$chkLaunch.Text = "Launch Aegis-Guard now"
$chkLaunch.Checked = (-not $NoLaunch)
$chkLaunch.Location = New-Object System.Drawing.Point(28, 138)
$chkLaunch.Size = New-Object System.Drawing.Size(320, 24)
$pFinish.Controls.Add($chkLaunch)

$pageHost.Controls.AddRange(@($pWelcome, $pOptions, $pProgress, $pFinish))

$script:step = 0
$script:launcherPath = ""

function Update-WizardPage {
    $pWelcome.Visible  = ($script:step -eq 0)
    $pOptions.Visible  = ($script:step -eq 1)
    $pProgress.Visible = ($script:step -eq 2)
    $pFinish.Visible   = ($script:step -eq 3)

    switch ($script:step) {
        0 { $btnBack.Enabled = $false; $btnNext.Enabled = $true;  $btnNext.Text = "Next >";  $btnCancel.Enabled = $true }
        1 { $btnBack.Enabled = $true;  $btnNext.Enabled = $true;  $btnNext.Text = "Install"; $btnCancel.Enabled = $true }
        2 { $btnBack.Enabled = $false; $btnNext.Enabled = $false; $btnNext.Text = "Installing..."; $btnCancel.Enabled = $false }
        3 { $btnBack.Enabled = $false; $btnNext.Enabled = $true;  $btnNext.Text = "Finish";  $btnCancel.Enabled = $false }
    }
}

$btnBack.Add_Click({
    if ($script:step -eq 1) {
        $script:step = 0
        Update-WizardPage
    }
})

$btnCancel.Add_Click({ $form.Close() })

$btnNext.Add_Click({
    if ($script:step -eq 0) {
        $script:step = 1
        Update-WizardPage
    } elseif ($script:step -eq 1) {
        $script:step = 2
        Update-WizardPage
        [System.Windows.Forms.Application]::DoEvents()
        try {
            $script:launcherPath = Invoke-AegisInstall `
                -TargetDir $txtDir.Text.Trim() `
                -DesktopMode $rbDesktop.Checked `
                -CreateShortcuts $chkShortcuts.Checked `
                -ConfigureFirewall $chkFirewall.Checked `
                -AddToPath $chkPath.Checked `
                -OnLog {
                    param($m)
                    $txtLog.AppendText("$m`r`n")
                    [System.Windows.Forms.Application]::DoEvents()
                } `
                -OnProgress {
                    param($p, $s)
                    $bar.Value = [Math]::Min(100, [Math]::Max(0, $p))
                    $lblStatus.Text = $s
                    [System.Windows.Forms.Application]::DoEvents()
                }
            $script:step = 3
            Update-WizardPage
        } catch {
            [System.Windows.Forms.MessageBox]::Show("Installation error: $_", "Aegis-Guard Setup", "OK", "Error") | Out-Null
            $script:step = 1
            Update-WizardPage
        }
    } elseif ($script:step -eq 3) {
        if ($chkLaunch.Checked -and $script:launcherPath -and (Test-Path $script:launcherPath)) {
            Start-Process -FilePath $script:launcherPath
        }
        $form.Close()
    }
})

Update-WizardPage
[void]$form.ShowDialog()
