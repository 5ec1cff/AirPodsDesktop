#Requires -RunAsAdministrator
[CmdletBinding()]
param([string]$ServiceBinary)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Service-Common.ps1')
if (-not $ServiceBinary) {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $ServiceBinary = Join-Path $repoRoot 'Build\AirPodsL2cap\Service\AirPodsDesktopL2capService.exe'
}
$source = (Resolve-Path -LiteralPath $ServiceBinary).Path
if ($source -eq $installedExe) { throw 'Supply a separate built service binary.' }
& $source --self-test
if ($LASTEXITCODE -ne 0) { throw 'Service binary protocol self-test failed.' }
$protocol = & $source --protocol-version
if ($LASTEXITCODE -ne 0 -or "$protocol".Trim() -cne '1') {
    throw 'Service binary is incompatible with this installer and GUI (IPC v1 required).'
}
Assert-ServiceDirectory
$existing = Get-OwnedService
if (-not $existing -and (Test-Path -LiteralPath $installDirectory)) {
    throw 'An orphaned installation directory exists; inspect it before installing.'
}
$backup = Join-Path $installDirectory 'Previous.exe'
$oldState = if ($existing) { Get-Content -LiteralPath $serviceStatePath -Encoding UTF8 -Raw } else { $null }
$created = $false
try {
    if ($existing) {
        Stop-OwnedService
        Copy-Item -LiteralPath $installedExe -Destination $backup -Force
    }
    else { New-Item -ItemType Directory -Path $installDirectory | Out-Null }
    Set-ServiceDirectorySecurity
    Copy-Item -LiteralPath $source -Destination $installedExe -Force
    # Reset an existing file's ACL as well as its directory's ACL.
    $fileAcl = Get-Acl -LiteralPath $installedExe
    $fileAcl.SetAccessRuleProtection($false, $false)
    foreach ($rule in @($fileAcl.Access | Where-Object { -not $_.IsInherited })) {
        [void]$fileAcl.RemoveAccessRuleSpecific($rule)
    }
    Set-Acl -LiteralPath $installedExe -AclObject $fileAcl
    if (-not $existing) {
        & $installedExe --configure-service
        if ($LASTEXITCODE -ne 0) { throw 'SCM registration failed.' }
        $created = $true
    }
    Start-Service -Name $serviceName
    $controller = Get-Service -Name $serviceName
    try { $controller.WaitForStatus('Running', [TimeSpan]::FromSeconds(10)) }
    finally { $controller.Dispose() }
    Start-Sleep -Milliseconds 300
    if ((Get-Service $serviceName).Status -ne 'Running') { throw 'Service exited after startup.' }
    [pscustomobject]@{
        ProtocolVersion=1
        BinarySha256=(Get-FileHash -LiteralPath $installedExe -Algorithm SHA256).Hash
        InstalledUtc=[DateTime]::UtcNow.ToString('o')
    } | ConvertTo-Json | Set-Content -LiteralPath $serviceStatePath -Encoding UTF8
    Write-Host 'L2CAP service installed/running as LocalService with a dedicated service SID.'
    Write-Host 'The driver must separately be installed with the matching service SID ACL (0.3.1.0+).'
}
catch {
    $failure = $_
    Stop-OwnedService
    if ($existing -and (Test-Path -LiteralPath $backup)) {
        Copy-Item -LiteralPath $backup -Destination $installedExe -Force
        $oldState | Set-Content -LiteralPath $serviceStatePath -Encoding UTF8
        if ($existing.State -eq 'Running') { Start-Service -Name $serviceName }
    }
    elseif (-not $existing) {
        if ($created) {
            & sc.exe delete $serviceName | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Installation failed and SCM rollback failed: $failure" }
        }
        foreach ($file in @($installedExe, $serviceStatePath)) {
            if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
        }
        if (Test-Path -LiteralPath $installDirectory) { Remove-Item -LiteralPath $installDirectory }
    }
    throw $failure
}
