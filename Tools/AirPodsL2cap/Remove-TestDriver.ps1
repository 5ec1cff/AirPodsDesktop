#Requires -RunAsAdministrator
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if (Get-Service -Name AirPodsDesktopL2cap -ErrorAction SilentlyContinue) {
    throw 'Remove the Windows L2CAP service with Remove-L2capService.ps1 before removing its driver.'
}
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$outputRoot = Join-Path $repoRoot 'Build\AirPodsL2cap'
$statePath = Join-Path $outputRoot 'InstallState.json'
$state = Get-Content -LiteralPath $statePath -Encoding UTF8 -Raw | ConvertFrom-Json
$restartRequired = $false
if ($state.LocalService) {
    & (Join-Path $outputRoot 'Client\AirPodsL2capClient.exe') --unregister-local-service
    if ($LASTEXITCODE -ne 0) { throw 'Local service removal failed; installation state was preserved.' }
    $state.LocalService = $false
    $state | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding UTF8
}
if ($state.PublishedInf) {
    if ($state.PublishedInf -notmatch '^oem\d+\.inf$') { throw 'Invalid published INF name.' }
    & pnputil.exe /delete-driver $state.PublishedInf /uninstall
    if ($LASTEXITCODE -notin @(0,3010)) { throw 'Driver package removal failed; installation state was preserved.' }
    $restartRequired = $LASTEXITCODE -eq 3010
    $state.PublishedInf = $null
    $state | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding UTF8
}
if ($state.CertificateThumbprint -notmatch '^[0-9A-Fa-f]{40}$') { throw 'Invalid certificate thumbprint.' }
foreach ($store in $state.AddedStores) {
    if ($store -notin @('Root','TrustedPublisher')) { throw 'Unexpected certificate store.' }
    $certificatePath = "Cert:\LocalMachine\$store\$($state.CertificateThumbprint)"
    if (Test-Path -LiteralPath $certificatePath) {
        $certificate = Get-Item -LiteralPath $certificatePath
        if ($certificate.Subject -ne 'CN=AirPodsDesktop L2CAP Development') { throw 'Unexpected certificate subject.' }
        Remove-Item -LiteralPath $certificatePath
    }
}
Remove-Item -LiteralPath $statePath
Write-Host 'Test driver and trust added by this installation were removed.'
Write-Host 'The build certificate in CurrentUser\My and system boot settings were preserved.'
if ($restartRequired) { Write-Host 'PnP reported that a restart is required to complete removal.' }
