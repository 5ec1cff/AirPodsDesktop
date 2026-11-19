[CmdletBinding()]
param([switch]$Analyze)
$ErrorActionPreference = 'Stop'
$vsWhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vsPath = & $vsWhere -latest -products '*' -version '[18.0,19.0)' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 Component.Microsoft.Windows.DriverKit -property installationPath
if (-not $vsPath) { throw 'Install VS 2026 C++ tools and the Windows Driver Kit component first.' }
# WDK 28000 package verification requires a 64-bit MSBuild host.
$msBuild = Join-Path $vsPath 'MSBuild\Current\Bin\amd64\MSBuild.exe'
$buildArgs = @('/m', '/nologo', '/v:minimal', '/p:Configuration=RelWithDebInfo', '/p:Platform=x64')
if ($Analyze) { $buildArgs += @('/p:RunCodeAnalysis=true', '/t:Rebuild') }
foreach ($relativeProject in @('Driver\AirPodsL2cap.vcxproj', 'Client\AirPodsL2capClient.vcxproj', 'Service\AirPodsDesktopL2capService.vcxproj')) {
    & $msBuild (Join-Path $PSScriptRoot $relativeProject) @buildArgs
    if ($LASTEXITCODE -ne 0) { throw "Build failed: $relativeProject (exit $LASTEXITCODE)" }
}
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$client = Join-Path $repoRoot 'Build\AirPodsL2cap\Client\AirPodsL2capClient.exe'
& $client --self-test
if ($LASTEXITCODE -ne 0) { throw 'Protocol self-test failed.' }
$service = Join-Path $repoRoot 'Build\AirPodsL2cap\Service\AirPodsDesktopL2capService.exe'
& $service --self-test
if ($LASTEXITCODE -ne 0) { throw 'Service protocol self-test failed.' }
Write-Host 'Unsigned driver package: Build\AirPodsL2cap\Driver\AirPodsL2cap\'
Write-Host 'Client: Build\AirPodsL2cap\Client\AirPodsL2capClient.exe'
Write-Host 'No driver installation, certificate trust, or boot settings were changed.'
