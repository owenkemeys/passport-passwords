# SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Puts the Passport Prime USB helper in your user folder. No service, no firewall change, no admin.
# It copies ql-usb-relay.exe (checked against -Sha256) and run-helper.ps1 and checks that Windows
# sees the Prime. Nothing is started.
param(
    [Parameter(Mandatory)][string]$Exe,
    [string]$Sha256,
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Foundation\PrimeHelper')
)
$ErrorActionPreference = 'Stop'
if ($Sha256) {
    $actual = (Get-FileHash -Algorithm SHA256 $Exe).Hash
    if ($actual -ne $Sha256.ToUpper()) { throw "ql-usb-relay.exe checksum does not match ($actual)" }
}
New-Item -ItemType Directory -Force $InstallDir | Out-Null
Copy-Item $Exe (Join-Path $InstallDir 'ql-usb-relay.exe') -Force
Copy-Item (Join-Path $PSScriptRoot 'run-helper.ps1') $InstallDir -Force
Write-Host "Installed to $InstallDir"
# The helper reports on stderr; that is output here, not an error.
$ErrorActionPreference = 'Continue'
& (Join-Path $InstallDir 'ql-usb-relay.exe') --list 2>&1 | ForEach-Object { "$_" }
exit $LASTEXITCODE
