# SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Sets up the Passport Prime USB helper for this Windows account. No admin, no service, no firewall
# change, no remote login. It puts ql-usb-relay.exe (checked against -ExeSha256) in your user folder,
# adds "Passport Prime helper" to your Startup folder so it starts, without a window, whenever you
# sign in to this account, and starts it now. Each Windows account that uses the Prime runs this once.
#
# While it runs, the helper listens on 127.0.0.1 only and asks your Tailscale to forward one tailnet
# port to it (tailnet only, never the internet). When you switch to another Windows account it lets
# go of the port, and that account's helper takes it.
#
#   -Uninstall   stop this account's helper and remove it, its Startup entry and (when no other
#                account's helper runs) the tailnet forward
param(
    [string]$Base,
    [string]$ExeSha256,
    [switch]$Uninstall,
    [int]$Port = 19876,
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Foundation\PrimeHelper'),
    [string]$StartupDir = [Environment]::GetFolderPath('Startup')
)
$ErrorActionPreference = 'Stop'
if (-not $StartupDir) { $StartupDir = Join-Path $env:LOCALAPPDATA 'Startup' } # pwsh on Linux (tests) has none
$exe = Join-Path $InstallDir 'ql-usb-relay.exe'
$log = Join-Path $InstallDir 'ql-usb-relay.log'
$entry = Join-Path $StartupDir 'Passport Prime helper.lnk'
$session = (Get-Process -Id $PID).SessionId
# Only Windows runs this for real. The test harness runs it under pwsh on Linux, where there is no
# Startup folder shortcut or explorer: there the entry is a text file and the helper starts directly.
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
# This account's helpers only: another account's helper can't be stopped from here and doesn't need to be.
function Stop-Mine {
    Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session -and ($_.Name -eq 'ql-usb-relay' -or $_.Path -eq $exe) } | Stop-Process -Force
    Start-Sleep -Milliseconds 500
}
$ts = Find-Tailscale

if ($Uninstall) {
    Stop-Mine
    Remove-Item $entry -Force -ErrorAction SilentlyContinue
    if ($ts -and -not (Get-Process ql-usb-relay -ErrorAction SilentlyContinue)) { [void](Ts serve "--tcp=$Port" off) }
    Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host 'Removed the Passport Prime helper from this Windows account.'
    exit 0
}

if (-not $ts) { throw 'Tailscale is not installed on this computer. Install it from tailscale.com, sign in, then run this again.' }
$state = ((Ts status --json) -join "`n" | ConvertFrom-Json).BackendState
if ($state -ne 'Running') { throw "Tailscale is not connected on this computer (state: $state). Open Tailscale and sign in, then run this again." }

New-Item -ItemType Directory -Force $InstallDir | Out-Null
$download = "$exe.download"
Invoke-WebRequest "$Base/ql-usb-relay-windows-x86_64.exe" -OutFile $download -UseBasicParsing
if ((Get-FileHash -Algorithm SHA256 $download).Hash -ne $ExeSha256.ToUpper()) {
    Remove-Item $download -Force
    throw 'The downloaded helper does not match its checksum. Nothing was installed.'
}
Stop-Mine # an earlier version of this account's helper
Move-Item $download $exe -Force
Remove-Item $log -Force -ErrorAction SilentlyContinue
if ($PSCommandPath) { Copy-Item $PSCommandPath (Join-Path $InstallDir 'setup-helper.ps1') -Force }

$arguments = "--listen 127.0.0.1:$Port --tailnet-serve --log `"$log`""
if ($onWindows) {
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($entry)
    $link.TargetPath = $exe
    $link.Arguments = $arguments
    $link.WorkingDirectory = $InstallDir
    $link.Description = 'Passport Prime USB helper (Passport Passwords for Agents)'
    $link.Save()
    # Started the way Windows starts it at sign-in, so it runs in this account's desktop whatever
    # window this script runs in.
    Start-Process explorer.exe -ArgumentList "`"$entry`""
} else {
    New-Item -ItemType Directory -Force $StartupDir | Out-Null
    Set-Content $entry "$exe $arguments"
    chmod +x $exe
    # Its output must outlive this script, so it goes straight to the log, not through a pipe.
    $start = [System.Diagnostics.ProcessStartInfo]::new('/bin/sh')
    foreach ($a in @('-c', 'exec "$0" --listen "$1" --tailnet-serve <"/dev/null" >"/dev/null" 2>>"$2"', $exe, "127.0.0.1:$Port", $log)) { $start.ArgumentList.Add($a) }
    [void][System.Diagnostics.Process]::Start($start)
}

$listening = $false
foreach ($i in 1..40) {
    Start-Sleep -Milliseconds 250
    if ((Test-Path $log) -and (Select-String -Path $log -Pattern 'listening on|leaves the port' -Quiet)) { $listening = $true; break }
}
if (-not $listening) {
    if ((Test-Path $log) -and (Select-String -Path $log -Pattern 'still held' -Quiet)) {
        throw "Another program holds port $Port on this computer (for example a helper started by hand in another Windows account). Close it, or restart the computer, then run this again. The helper keeps trying meanwhile."
    }
    throw "The helper did not start. Its log: $log"
}
$prime = Join-Path $InstallDir 'usb-devices.txt'
$p = Start-Process $exe -ArgumentList '--list' -NoNewWindow -Wait -PassThru -RedirectStandardError $prime
Write-Host 'The Passport Prime helper is set up for this Windows account and running in the background.'
Write-Host 'It starts by itself whenever you sign in to this account. Your agent can reach it now.'
if ($p.ExitCode -eq 0) { Write-Host 'Your Passport Prime is plugged in and visible.' }
else { Write-Host 'Your Passport Prime is not visible yet: plug it in and unlock it.' }
Write-Host "Its log: $log"
Write-Host "To remove it: powershell -ExecutionPolicy Bypass -File `"$InstallDir\setup-helper.ps1`" -Uninstall"
