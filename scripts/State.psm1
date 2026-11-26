Set-StrictMode -Version Latest

$script:ProductNames = @('KetaminProject', 'KetaminProtect')
$script:ProductGroups = @('Ketamin Project', 'Ketamin Protect')

function Test-KetaminOwnedFirewallRule {
    param([Parameter(Mandatory)][object]$Rule)
    return $Rule.Group -in $script:ProductGroups -or $Rule.Name -match '^Ketamin(Project|Protect)(\.|-|$)'
}

function Test-KetaminOwnedScheduledTask {
    param([Parameter(Mandatory)][object]$Task)
    return $Task.TaskPath -in @('\KetaminProject\', '\KetaminProtect\') -or $Task.TaskName -match '^Ketamin(Project|Protect)(\.|-|$)'
}

function Get-KetaminInstallRoots {
    param([string[]]$ProgramRoots = @(
        [Environment]::GetFolderPath('ProgramFiles'),
        [Environment]::GetFolderPath('ProgramFilesX86')
    ))
    foreach ($base in ($ProgramRoots | Where-Object { $_ } | Select-Object -Unique)) {
        foreach ($name in @('Ketamin Project', 'Ketamin Protect')) {
            $path = Join-Path $base $name
            if (Test-Path -LiteralPath $path) {
                Get-Item -LiteralPath $path -Force | Select-Object @{n='Type';e={'InstallDirectory'}}, FullName, Attributes
            }
        }
    }
}

function Test-KetaminInstallManifest {
    param(
        [Parameter(Mandatory)][string]$InstallRoot,
        [Parameter(Mandatory)][string]$ExpectedProgramRoot
    )
    $resolvedRoot = [IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
    $allowed = @('Ketamin Project', 'Ketamin Protect') | ForEach-Object {
        [IO.Path]::GetFullPath((Join-Path $ExpectedProgramRoot $_)).TrimEnd('\')
    }
    if ($resolvedRoot -notin $allowed) { return $false }
    try {
        if ((Get-Item -LiteralPath $resolvedRoot -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    } catch { return $false }
    $manifestPath = Join-Path $resolvedRoot 'installation.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { return $false }
    if ((Get-Item -LiteralPath $manifestPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    try { $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json } catch { return $false }
    if ($manifest.schema -ne 1 -or $manifest.service -notin $script:ProductNames) { return $false }
    $expectedExe = if ($manifest.service -eq 'KetaminProject') { 'ketamin-project.exe' } else { 'ketamin-protect.exe' }
    $exePath = Join-Path $resolvedRoot $expectedExe
    $expectedBinary = '^"' + [regex]::Escape($exePath) + '" --service --owner-sid S-1-5-21-\d+-\d+-\d+-\d+$'
    if ($manifest.binary -notmatch $expectedBinary) { return $false }
    if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) { return $false }
    if ((Get-Item -LiteralPath $exePath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    try { return (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash -eq $manifest.sha256 } catch { return $false }
}

function Get-KetaminSystemInventory {
    $items = [Collections.Generic.List[object]]::new()
    try {
        foreach ($service in Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.Name -in $script:ProductNames }) {
            $items.Add([pscustomobject]@{Type='Service';Name=$service.Name;State=$service.State;Path=$service.PathName;Owned=$true})
        }
    } catch { $items.Add([pscustomobject]@{Type='InventoryError';Name='Services';Details=$_.Exception.Message;Owned=$false}) }
    try {
        foreach ($rule in Get-NetFirewallRule -ErrorAction Stop | Where-Object { Test-KetaminOwnedFirewallRule $_ }) {
            $items.Add([pscustomobject]@{Type='FirewallRule';Name=$rule.Name;DisplayName=$rule.DisplayName;Group=$rule.Group;Enabled=$rule.Enabled;Direction=$rule.Direction;Action=$rule.Action;Owned=$true})
        }
    } catch { $items.Add([pscustomobject]@{Type='InventoryError';Name='Firewall';Details=$_.Exception.Message;Owned=$false}) }
    try {
        foreach ($task in Get-ScheduledTask -ErrorAction Stop | Where-Object { Test-KetaminOwnedScheduledTask $_ }) {
            $items.Add([pscustomobject]@{Type='ScheduledTask';Name=$task.TaskName;Path=$task.TaskPath;State=$task.State;Owned=$true})
        }
    } catch { $items.Add([pscustomobject]@{Type='InventoryError';Name='ScheduledTasks';Details=$_.Exception.Message;Owned=$false}) }
    foreach ($directory in Get-KetaminInstallRoots) {
        $items.Add([pscustomobject]@{Type=$directory.Type;Name=Split-Path $directory.FullName -Leaf;Path=$directory.FullName;Attributes=[string]$directory.Attributes;ManifestValid=(Test-KetaminInstallManifest -InstallRoot $directory.FullName -ExpectedProgramRoot (Split-Path $directory.FullName -Parent));Owned=$true})
    }
    foreach ($base in @([Environment]::GetFolderPath('LocalApplicationData'), [Environment]::GetFolderPath('CommonApplicationData')) | Where-Object { $_ }) {
        foreach ($name in @('KetaminProject', 'KetaminProtect')) {
            $path = Join-Path $base $name
            if (Test-Path -LiteralPath $path) {
                $items.Add([pscustomobject]@{Type='UserData';Name=$name;Path=$path;Cleanup='manual review';Owned=$false})
            }
        }
    }
    return $items.ToArray()
}

function Assert-KetaminFreshInstallState {
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Inventory)
    if ($Inventory | Where-Object Type -eq 'InventoryError') {
        throw 'Inventario incompleto; instalacao recusada.'
    }
    $unknown = @($Inventory | Where-Object { $_.Type -notin @('UserData','Service','InstallDirectory','FirewallRule','ScheduledTask') })
    if ($unknown.Count) {
        throw 'Tipo de estado desconhecido no inventario; instalacao recusada.'
    }
    $stale = @($Inventory | Where-Object { $_.Type -in @('FirewallRule','ScheduledTask','InstallDirectory','Service') })
    if ($stale.Count) {
        throw 'Estado Ketamin antigo/ativo detectado. Execute Inspect-State.ps1 e Clean-State.ps1 na VM com snapshot antes de instalar.'
    }
}

Export-ModuleMember -Function Test-KetaminOwnedFirewallRule, Test-KetaminOwnedScheduledTask, Get-KetaminInstallRoots, Test-KetaminInstallManifest, Get-KetaminSystemInventory, Assert-KetaminFreshInstallState

