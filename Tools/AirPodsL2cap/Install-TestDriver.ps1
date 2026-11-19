#Requires -RunAsAdministrator
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$outputRoot = Join-Path $repoRoot 'Build\AirPodsL2cap'
$package = Join-Path $outputRoot 'TestPackage'
$client = Join-Path $outputRoot 'Client\AirPodsL2capClient.exe'
$statePath = Join-Path $outputRoot 'InstallState.json'
if (Test-Path -LiteralPath $statePath) {
    throw 'An installation state already exists. Remove the previous test installation first.'
}
$platformOutput = & $client --platform
if ($LASTEXITCODE -ne 0) { throw 'Cannot read platform signing policy.' }
$platform = $platformOutput | ConvertFrom-Json
if ($platform.secure_boot -eq 1 -or $platform.test_signing_active -ne 1) {
    throw 'Test-signed loading is not enabled. This script does not change Secure Boot or BCD settings.'
}
$manifest = Get-Content -LiteralPath (Join-Path $package 'Manifest.json') -Encoding UTF8 -Raw | ConvertFrom-Json
if (@($manifest.Sha256.PSObject.Properties).Count -ne 4) { throw 'Incomplete package manifest.' }
foreach ($property in $manifest.Sha256.PSObject.Properties) {
    if ($property.Name -notin @('AirPodsL2cap.inf', 'AirPodsL2cap.sys', 'airpodsl2cap.cat', 'Development.cer')) {
        throw 'Unexpected file in package manifest.'
    }
    if ((Get-FileHash -LiteralPath (Join-Path $package $property.Name) -Algorithm SHA256).Hash -ne $property.Value) {
        throw "Package changed after signing: $($property.Name)"
    }
}
$certificatePath = Join-Path $package 'Development.cer'
$certificate = New-Object Security.Cryptography.X509Certificates.X509Certificate2($certificatePath)
if ($certificate.Subject -ne 'CN=AirPodsDesktop L2CAP Development' -or
    $certificate.Thumbprint -ne $manifest.CertificateThumbprint) {
    throw 'Unexpected test certificate.'
}
$addedStores = @()
$state = [ordered]@{ CertificateThumbprint=$certificate.Thumbprint; AddedStores=@(); PublishedInf=$null; LocalService=$false }
$state | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding UTF8
foreach ($store in @('Root', 'TrustedPublisher')) {
    if (-not (Test-Path -LiteralPath "Cert:\LocalMachine\$store\$($certificate.Thumbprint)")) {
        Import-Certificate -FilePath $certificatePath -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
        $addedStores += $store
        $state.AddedStores = $addedStores
        $state | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding UTF8
    }
}
$result = & pnputil.exe /add-driver (Join-Path $package 'AirPodsL2cap.inf') /install 2>&1
$installExit = $LASTEXITCODE
$result | ForEach-Object { Write-Host $_ }
$publishedNames = @([regex]::Matches(($result -join "`n"), '\boem\d+\.inf\b') | ForEach-Object { $_.Value } | Select-Object -Unique)
if ($publishedNames.Count -eq 1) {
    $state.PublishedInf = $publishedNames[0]
    $state | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding UTF8
}
if ($installExit -notin @(0,3010)) { throw "Driver package staging failed ($installExit). Use Remove-TestDriver.ps1 to undo added trust." }
if (-not $state.PublishedInf) { throw 'Cannot identify the staged OEM INF. Local service was not enabled.' }
$state.LocalService = $true
$state | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding UTF8
& $client --register-local-service
if ($LASTEXITCODE -ne 0) { throw 'Local Bluetooth service registration failed.' }
$interfaceReady = $false
for ($attempt = 0; $attempt -lt 20; ++$attempt) {
    $interfaces = & $client --interfaces
    if ($LASTEXITCODE -ne 0) { throw 'Interface enumeration failed.' }
    if ($interfaces -eq 'driver_interfaces=1') { $interfaceReady = $true; break }
    Start-Sleep -Milliseconds 500
}
if (-not $interfaceReady) { throw 'Driver interface did not appear. Inspect PnP/CodeIntegrity logs; installation state was preserved for removal.' }
& $client --status
if ($LASTEXITCODE -ne 0) { throw 'Driver status query failed.' }
Write-Host 'Test driver interface is available. Ready for --connect.'
if ($installExit -eq 3010) { Write-Host 'PnP installation reported that a restart is required.' }
