# SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Sets up Passport Prime Helper for this Windows account. No admin, no service, no firewall change,
# no remote login. It puts the tray app (passport-prime-helper.exe, checked against -TraySha256) and
# the USB helper it runs (ql-usb-relay.exe, checked against -ExeSha256) in your user folder, adds
# "Passport Prime Helper" to your Start menu, and starts it. Its icon in the notification area shows
# whether the Prime is plugged in and whether your agent is connected; right-click it for
# "Start with Windows" (off unless you tick it) and Quit. Each Windows account that uses the Prime
# runs this once.
#
# While it runs, the helper listens on 127.0.0.1 only and asks your Tailscale to forward one tailnet
# port to it (tailnet only, never the internet). When you switch to another Windows account it lets
# go of the port, and that account's helper takes it.
#
# Earlier versions started a hidden helper at every sign-in from the Startup folder; this removes
# that entry and that helper.
#
#   -Uninstall   quit the tray app and remove it, its Start menu and sign-in entries and (when no
#                other account's helper runs) the tailnet forward
param(
    [string]$Base,
    [string]$ExeSha256,
    [string]$TraySha256,
    [switch]$Uninstall,
    [int]$Port = 19876,
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Foundation\PrimeHelper'),
    [string]$StartupDir = [Environment]::GetFolderPath('Startup'),
    [string]$ProgramsDir = [Environment]::GetFolderPath('Programs')
)
$ErrorActionPreference = 'Stop'
# pwsh on Linux (tests) has no Startup or Start menu folder
if (-not $StartupDir) { $StartupDir = Join-Path $env:LOCALAPPDATA 'Startup' }
if (-not $ProgramsDir) { $ProgramsDir = Join-Path $env:LOCALAPPDATA 'Programs' }
$exe = Join-Path $InstallDir 'ql-usb-relay.exe'
$tray = Join-Path $InstallDir 'passport-prime-helper.exe'
$log = Join-Path $InstallDir 'ql-usb-relay.log'
$oldEntry = Join-Path $StartupDir 'Passport Prime helper.lnk'
$menuEntry = Join-Path $ProgramsDir 'Passport Prime Helper.lnk'
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$session = (Get-Process -Id $PID).SessionId
# Only Windows runs this for real. The test harness runs it under pwsh on Linux, where there is no
# shortcut or explorer: there the Start menu entry is a text file and the tray starts directly.
$onWindows = -not $IsLinux

function Find-Tailscale {
    $cmd = Get-Command tailscale -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($p in "$env:ProgramFiles\Tailscale\tailscale.exe", "${env:ProgramFiles(x86)}\Tailscale\tailscale.exe") {
        if (Test-Path $p) { return $p }
    }
    return $null
}
function Ts { $ErrorActionPreference = 'Continue'; & $script:ts @args 2>&1 | ForEach-Object { "$_" } }
# This account's tray and helpers only: another account's can't be stopped from here and don't need to be.
function Stop-Mine {
    Get-Process -ErrorAction SilentlyContinue | Where-Object {
        $_.SessionId -eq $session -and ($_.Name -in 'passport-prime-helper', 'ql-usb-relay' -or $_.Path -in $exe, $tray)
    } | Stop-Process -Force
    Start-Sleep -Milliseconds 500
}
function Get-Checked([string]$Name, [string]$Sha, [string]$To) {
    $download = "$To.download"
    Invoke-WebRequest "$Base/$Name" -OutFile $download -UseBasicParsing
    if ((Get-FileHash -Algorithm SHA256 $download).Hash -ne $Sha.ToUpper()) {
        Remove-Item $download -Force
        throw "The downloaded $Name does not match its checksum. Nothing was installed."
    }
    return $download
}
$ts = Find-Tailscale

if ($Uninstall) {
    Stop-Mine
    Remove-Item $oldEntry, $menuEntry -Force -ErrorAction SilentlyContinue
    if ($onWindows) { Remove-ItemProperty -Path $runKey -Name 'Passport Prime Helper' -ErrorAction SilentlyContinue }
    if ($ts -and -not (Get-Process ql-usb-relay -ErrorAction SilentlyContinue)) { [void](Ts serve "--tcp=$Port" off) }
    Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host 'Removed Passport Prime Helper from this Windows account.'
    exit 0
}

if (-not $TraySha256) { throw 'This setup line is from an older plugin version. Ask your agent for the setup line again.' }
if (-not $ts) { throw 'Tailscale is not installed on this computer. Install it from tailscale.com, sign in, then run this again.' }
$state = ((Ts status --json) -join "`n" | ConvertFrom-Json).BackendState
if ($state -ne 'Running') { throw "Tailscale is not connected on this computer (state: $state). Open Tailscale and sign in, then run this again." }

New-Item -ItemType Directory -Force $InstallDir | Out-Null
$newExe = Get-Checked 'ql-usb-relay-windows-x86_64.exe' $ExeSha256 $exe
$newTray = Get-Checked 'passport-prime-helper-windows-x86_64.exe' $TraySha256 $tray
Stop-Mine # an earlier version of this account's tray or hidden helper
Remove-Item $oldEntry -Force -ErrorAction SilentlyContinue
Move-Item $newExe $exe -Force
Move-Item $newTray $tray -Force
Remove-Item $log -Force -ErrorAction SilentlyContinue
if ($PSCommandPath) { Copy-Item $PSCommandPath (Join-Path $InstallDir 'setup-helper.ps1') -Force }

New-Item -ItemType Directory -Force $ProgramsDir | Out-Null
if ($onWindows) {
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($menuEntry)
    $link.TargetPath = $tray
    $link.WorkingDirectory = $InstallDir
    $link.Description = 'Lets your agent reach your Passport Prime over USB (Passport Passwords for Agents)'
    $link.Save()
    # A "Start with Windows" ticked earlier still points at the same path, so it carries over.
    # Started the way the Start menu starts it, so it runs in this account's desktop whatever window
    # this script runs in.
    Start-Process explorer.exe -ArgumentList "`"$menuEntry`""
} else {
    Set-Content $menuEntry $tray
    chmod +x $exe $tray
    $start = [System.Diagnostics.ProcessStartInfo]::new('/bin/sh')
    foreach ($a in @('-c', 'exec "$0" </dev/null >/dev/null 2>&1', $tray)) { $start.ArgumentList.Add($a) }
    [void][System.Diagnostics.Process]::Start($start)
}

$listening = $false
foreach ($i in 1..40) {
    Start-Sleep -Milliseconds 250
    if ((Test-Path $log) -and (Select-String -Path $log -Pattern 'listening on|leaves the port' -Quiet)) { $listening = $true; break }
}
if (-not $listening) {
    if ((Test-Path $log) -and (Select-String -Path $log -Pattern 'still held' -Quiet)) {
        throw "Another program holds port $Port on this computer (for example a helper started by hand in another Windows account). Close it, or restart the computer, then run this again. Passport Prime Helper keeps trying meanwhile."
    }
    throw "Passport Prime Helper did not start. Its log: $log"
}
$prime = Join-Path $InstallDir 'usb-devices.txt'
$p = Start-Process $exe -ArgumentList '--list' -NoNewWindow -Wait -PassThru -RedirectStandardError $prime
Write-Host 'Passport Prime Helper is set up for this Windows account and running. Your agent can reach it now.'
Write-Host 'Its icon is in the notification area (it may be under the ^ arrow). Right-click it to tick'
Write-Host '"Start with Windows", or to Quit. To start it again later: Start menu, Passport Prime Helper.'
if ($p.ExitCode -eq 0) { Write-Host 'Your Passport Prime is plugged in and visible.' }
else { Write-Host 'Your Passport Prime is not visible yet: plug it in and unlock it.' }
Write-Host "To remove it: powershell -ExecutionPolicy Bypass -File `"$InstallDir\setup-helper.ps1`" -Uninstall"
