# Shared by the elevated installer/remover. Never called by the ordinary desktop client.
$serviceName = 'AirPodsDesktopL2cap'
$serviceSid = 'S-1-5-80-1590985163-1611103868-1861650344-3846635912-949339025'
# NSIS has a 32-bit bootstrapper. Use the native x64 directory from either PowerShell host.
$nativeProgramFiles = $env:ProgramW6432
if (-not $nativeProgramFiles) { throw 'The L2CAP service requires Windows x64.' }
$installDirectory = Join-Path $nativeProgramFiles 'AirPodsDesktopL2cap'
$installedExe = Join-Path $installDirectory 'AirPodsDesktopL2capService.exe'
$serviceStatePath = Join-Path $installDirectory 'ServiceState.json'

function Assert-ServiceDirectory {
    foreach ($path in @($nativeProgramFiles, $installDirectory, $installedExe, $serviceStatePath,
                         (Join-Path $installDirectory 'Previous.exe'))) {
        if ((Test-Path -LiteralPath $path) -and
            ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Refusing a reparse point: $path"
        }
    }
}
function Get-OwnedService {
    $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($service -and ($service.PathName -cne ('"' + $installedExe + '"') -or
        $service.StartName -ne 'NT AUTHORITY\LocalService' -or -not
        (Test-Path -LiteralPath $serviceStatePath))) {
        throw 'The service name is already in use by a different installation.'
    }
    return $service
}
function Stop-OwnedService {
    $controller = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($controller) {
        try {
            if ($controller.Status -ne 'Stopped') {
                $controller.Stop()
                $controller.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(25))
            }
        }
        finally { $controller.Dispose() }
    }
}
function Set-ServiceDirectorySecurity {
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach ($entry in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'),
                         @('S-1-5-32-545', 'ReadAndExecute'), @($serviceSid, 'ReadAndExecute'))) {
        $identity = [Security.Principal.SecurityIdentifier]::new($entry[0])
        $rule = [Security.AccessControl.FileSystemAccessRule]::new($identity, $entry[1],
            'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $installDirectory -AclObject $acl
}
