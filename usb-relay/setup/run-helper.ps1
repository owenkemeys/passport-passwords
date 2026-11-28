# SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Runs the Passport Prime USB helper in a visible window. Close the window (or press Ctrl+C) to stop.
# Nothing is installed as a service and no firewall rule is touched.
#
# Default ("serve" mode): the helper listens on 127.0.0.1 only. Your own Tailscale publishes that one
# port to your tailnet (tailnet only, never the internet) while this window is open, and removes it
# when you close it. Your bot's computer then dials in by your computer's Tailscale name.
#
#   -Test       check the network path only: no USB and no Prime prompt
#   -Direct     skip `tailscale serve` and listen on this computer's Tailscale address instead
#               (Windows may then ask once to allow the program through its firewall)
#   -ConnectTo  dial out to host:port instead (only when your bot's computer accepts inbound connections)
param(
    [int]$Port = 19876,
    [switch]$Test,
    [switch]$Direct,
    [string]$ConnectTo
)
$ErrorActionPreference = 'Stop'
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
$status = & $ts status --json | ConvertFrom-Json
if ($status.BackendState -ne 'Running') { throw "Tailscale is not connected (state: $($status.BackendState)). Connect it first." }
$name = $status.Self.DNSName.TrimEnd('.')
$ip = $status.Self.TailscaleIPs | Where-Object { $_ -notmatch ':' } | Select-Object -First 1
Write-Host "This computer on your tailnet: $name ($ip)"

$flags = @()
if ($Test) { $flags += '--dial-only' }

# The helper reports on stderr; that is output here, not an error.
function Run-Helper {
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
& $ts serve "--tcp=$Port" off 2>$null | Out-Null
& $ts serve --bg --tcp $Port "tcp://127.0.0.1:$Port"
if ($LASTEXITCODE -ne 0) { throw "tailscale serve failed (exit $LASTEXITCODE); try -Direct" }
Write-Host "Tailscale now forwards tailnet port $Port to this helper. Your bot reaches it as ${name}:$Port"
try {
    Run-Helper @flags --listen "127.0.0.1:$Port"
} finally {
    & $ts serve "--tcp=$Port" off 2>$null | Out-Null
    Write-Host "Removed the tailnet forward for port $Port."
}
