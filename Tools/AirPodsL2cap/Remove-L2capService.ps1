#Requires -RunAsAdministrator
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Service-Common.ps1')
Assert-ServiceDirectory
$existing = Get-OwnedService
if (-not $existing -and -not (Test-Path -LiteralPath $serviceStatePath)) {
    Write-Host 'No managed L2CAP service installation found.'
    return
}
if ($existing) {
    Stop-OwnedService
    & sc.exe delete $serviceName | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'SCM removal failed; retained installation files.' }
}
# Delete only the known files in the verified fixed installation directory.
foreach ($name in @('AirPodsDesktopL2capService.exe', 'Previous.exe', 'ServiceState.json')) {
    $file = Join-Path $installDirectory $name
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
}
if ((Test-Path -LiteralPath $installDirectory) -and
    -not (Get-ChildItem -LiteralPath $installDirectory -Force | Select-Object -First 1)) {
    Remove-Item -LiteralPath $installDirectory
}
Write-Host 'L2CAP service removed. Driver package, certificate trust and boot settings are unchanged.'
