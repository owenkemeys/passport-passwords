# SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Runs the Passport Prime USB helper. The launcher starts it in a hidden window with -LogFile (this
# script's lines go there, the helper's own to ql-usb-relay.log beside it); stop it
# with `Stop-Process -Name ql-usb-relay` (run in a window of its own, Ctrl+C works too). Either way it
# removes its tailnet forward on the way out. Nothing is installed as a service and no firewall rule
# is touched.
#
# Default ("serve" mode): the helper listens on 127.0.0.1 only. Your own Tailscale publishes that one
# port to your tailnet (tailnet only, never the internet) while it runs, and removes it
# when it stops. Your bot's computer then dials in by your computer's Tailscale name.
#
#   -Test       check the network path only: no USB and no Prime prompt
#   -Direct     skip `tailscale serve` and listen on this computer's Tailscale address instead
#               (Windows may then ask once to allow the program through its firewall)
#   -ConnectTo  dial out to host:port instead (only when your bot's computer accepts inbound connections)
param(
    [int]$Port = 19876,
    [switch]$Test,
    [switch]$Direct,
    [string]$ConnectTo,
    [string]$LogFile
)
$ErrorActionPreference = 'Stop'
# Started hidden: keep what the window would have shown in a log instead.
if ($LogFile) { Start-Transcript -Path $LogFile -Force | Out-Null }
$helper = Join-Path $PSScriptRoot 'ql-usb-relay.exe'
if (-not (Test-Path $helper)) { throw "ql-usb-relay.exe is not next to this script ($PSScriptRoot)" }

function Find-Tailscale {
    $cmd = Get-Command tailscale -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($p in "$env:ProgramFiles\Tailscale\tailscale.exe", "${env:ProgramFiles(x86)}\Tailscale\tailscale.exe") {
        if (Test-Path $p) { return $p }
    }
    throw 'Tailscale is not installed on this computer.'
}
$ts = Find-Tailscale

# tailscale reports errors on stderr; PowerShell must not turn that into a stop.
function Ts {
    $ErrorActionPreference = 'Continue'
    & $ts @args 2>&1 | ForEach-Object { "$_" }
}
$status = (Ts status --json) -join "`n" | ConvertFrom-Json
if ($status.BackendState -ne 'Running') { throw "Tailscale is not connected (state: $($status.BackendState)). Connect it first." }
$name = $status.Self.DNSName.TrimEnd('.')
$ip = $status.Self.TailscaleIPs | Where-Object { $_ -notmatch ':' } | Select-Object -First 1
Write-Host "This computer on your tailnet: $name ($ip)"

$flags = @()
if ($Test) { $flags += '--dial-only' }

# The helper reports on stderr; that is output here, not an error.
function Run-Helper {
    if ($LogFile) {
        # Windows PowerShell holds a piped program's stderr back until it exits, so when hidden the
        # helper writes straight to a log of its own, line by line.
        $helperLog = Join-Path (Split-Path $LogFile) 'ql-usb-relay.log'
        Write-Host "The helper's own output goes to $helperLog"
        $p = Start-Process $helper -ArgumentList $args -NoNewWindow -Wait -PassThru -RedirectStandardError $helperLog
        $global:LASTEXITCODE = $p.ExitCode
        return
    }
    $ErrorActionPreference = 'Continue'
    & $helper @args 2>&1 | ForEach-Object { "$_" }
}

if ($ConnectTo) {
    Run-Helper @flags --connect $ConnectTo
    exit $LASTEXITCODE
}
if ($Direct) {
    Run-Helper @flags --listen "${ip}:$Port"
    exit $LASTEXITCODE
}

# Serve mode. Clear a leftover entry from a window that was closed without cleaning up.
[void](Ts serve "--tcp=$Port" off)
Ts serve --bg --tcp $Port "tcp://127.0.0.1:$Port"
if ($LASTEXITCODE -ne 0) { throw "tailscale serve failed (exit $LASTEXITCODE); try -Direct" }
Write-Host "Tailscale now forwards tailnet port $Port to this helper. Your bot reaches it as ${name}:$Port"
try {
    Run-Helper @flags --listen "127.0.0.1:$Port"
} finally {
    [void](Ts serve "--tcp=$Port" off)
    Write-Host "Removed the tailnet forward for port $Port."
}
