[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$outputRoot = Join-Path $repoRoot 'Build\AirPodsL2cap'
$sourcePackage = Join-Path $outputRoot 'Driver\AirPodsL2cap'
$package = Join-Path $outputRoot 'TestPackage'
$signTool = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\10.0.28000.0\x64\signtool.exe'
$inf2cat = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\10.0.28000.0\x86\Inf2Cat.exe'
if (-not (Test-Path -LiteralPath (Join-Path $sourcePackage 'AirPodsL2cap.sys'))) {
    throw 'Run Build-Driver.ps1 before preparing the test package.'
}
New-Item -ItemType Directory -Path $package -Force | Out-Null
foreach ($name in @('AirPodsL2cap.inf', 'AirPodsL2cap.sys')) {
    Copy-Item -LiteralPath (Join-Path $sourcePackage $name) -Destination (Join-Path $package $name) -Force
}
$subject = 'CN=AirPodsDesktop L2CAP Development'
$certificate = Get-ChildItem Cert:\CurrentUser\My | Where-Object {
    $_.Subject -eq $subject -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date).AddMonths(1)
} | Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $certificate) {
    # Build credential only: this does not add trust to Root/TrustedPublisher stores.
    $certificate = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject `
        -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA -KeyLength 3072 `
        -KeyExportPolicy NonExportable -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(1)
}
Export-Certificate -Cert $certificate -FilePath (Join-Path $package 'Development.cer') -Force | Out-Null
& $signTool sign /fd SHA256 /s My /sha1 $certificate.Thumbprint (Join-Path $package 'AirPodsL2cap.sys')
if ($LASTEXITCODE -ne 0) { throw 'Driver test signing failed.' }
# Recreate the catalog AFTER signing the SYS, because signing changes its hash.
& $inf2cat "/driver:$package" /os:10_RS5_X64,10_VB_X64,10_CO_X64,10_NI_X64,10_GE_X64 /uselocaltime
if ($LASTEXITCODE -ne 0) { throw 'Signed package catalog generation failed.' }
& $signTool sign /fd SHA256 /s My /sha1 $certificate.Thumbprint (Join-Path $package 'airpodsl2cap.cat')
if ($LASTEXITCODE -ne 0) { throw 'Catalog test signing failed.' }
$hashes = @{}
foreach ($name in @('AirPodsL2cap.inf', 'AirPodsL2cap.sys', 'airpodsl2cap.cat', 'Development.cer')) {
    $hashes[$name] = (Get-FileHash -LiteralPath (Join-Path $package $name) -Algorithm SHA256).Hash
}
[pscustomobject]@{ CertificateThumbprint=$certificate.Thumbprint; Sha256=$hashes } |
    ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $package 'Manifest.json') -Encoding UTF8
Write-Host "Test package prepared: $package"
Write-Host 'Private signing key remains non-exportable in CurrentUser\My.'
Write-Host 'No machine trust, boot policy, PnP registration, or driver loading was changed.'
