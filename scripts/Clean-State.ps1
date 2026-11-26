[CmdletBinding()]
param(
    [switch]$Apply,
    [Guid]$ExpectedVmUuid = [Guid]::Empty,
    [switch]$SnapshotConfirmed
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'State.psm1') -Force

function Set-VerifiedPathAccess {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$InstallRoot, [string]$ExpectedHash = '')
    $full = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
    $allowed = @($root, (Join-Path $root 'installation.json'), (Join-Path $root 'ketamin-project.exe'), (Join-Path $root 'ketamin-protect.exe')) | ForEach-Object { [IO.Path]::GetFullPath($_) }
    if ($full -notin $allowed) { throw "Recuperacao de acesso fora dos arquivos validados: $full" }
    $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Redirecionamento rejeitado: $full" }
    if (-not $item.PSIsContainer -and (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash -ne $ExpectedHash) { throw "Hash mudou desde a validacao; acesso nao sera alterado: $full" }
    if ($item.PSIsContainer -and $full -ne $root) { throw "Diretorio fora da raiz de instalacao rejeitado: $full" }
    & "$env:SystemRoot\System32\takeown.exe" /F $full /A | Out-Null
    if ($LASTEXITCODE) { throw "takeown falhou em $full (codigo $LASTEXITCODE)." }
    & "$env:SystemRoot\System32\icacls.exe" $full /grant '*S-1-5-32-544:(F)' /C | Out-Null
    if ($LASTEXITCODE) { throw "icacls falhou em $full (codigo $LASTEXITCODE)." }
    if (-not $item.PSIsContainer) { [IO.File]::SetAttributes($full, [IO.FileAttributes]::Normal) }
}

function Remove-VerifiedFile {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$InstallRoot, [Parameter(Mandatory)][string]$ExpectedHash)
    try { Remove-Item -LiteralPath $Path -ErrorAction Stop }
    catch {
        Write-Warning "Remocao negada; ajustando acesso apenas ao arquivo validado $Path."
        Set-VerifiedPathAccess -Path $Path -InstallRoot $InstallRoot -ExpectedHash $ExpectedHash
        Remove-Item -LiteralPath $Path -ErrorAction Stop
    }
}

$inventory = @(Get-KetaminSystemInventory)
$blockingErrors = @($inventory | Where-Object Type -eq 'InventoryError')
if ($blockingErrors.Count) { throw 'Inventario incompleto. Nada foi removido; consulte Inspect-State.ps1 com -Json.' }
$installations = @($inventory | Where-Object Type -eq 'InstallDirectory')
$services = @($inventory | Where-Object Type -eq 'Service')
$rules = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object { Test-KetaminOwnedFirewallRule $_ })
$tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { Test-KetaminOwnedScheduledTask $_ })

# Preflight every service/install before the first mutation.
foreach ($installation in $installations) {
    if (-not $installation.ManifestValid) { throw "Manifesto/hash nao validado em $($installation.Path). Preserve os arquivos para revisao manual." }
    $manifest = Get-Content -LiteralPath (Join-Path $installation.Path 'installation.json') -Raw | ConvertFrom-Json
    $manifestHash = (Get-FileHash -LiteralPath (Join-Path $installation.Path 'installation.json') -Algorithm SHA256).Hash
    $exeName = if ($manifest.service -eq 'KetaminProject') { 'ketamin-project.exe' } else { 'ketamin-protect.exe' }
    $expectedFiles = @('installation.json', $exeName) | Sort-Object
    $actualFiles = @(Get-ChildItem -LiteralPath $installation.Path -Force | ForEach-Object {
        if ($_.PSIsContainer -or $_.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Conteudo inesperado/redirecionado em $($installation.Path)." }
        $_.Name
    } | Sort-Object)
    if (Compare-Object $expectedFiles $actualFiles) { throw "Arquivos extras ou ausentes em $($installation.Path). Preserve para revisao manual." }
    $exePath = Join-Path $installation.Path $exeName
    $running = @(Get-CimInstance Win32_Process -Filter ("Name='{0}'" -f $exeName.Replace("'", "''")) -ErrorAction Stop | Where-Object { $_.ExecutablePath -eq $exePath })
    if ($running.Count) { throw "O executavel esta em uso ($exePath). Feche o processo e repita a simulacao; nada foi removido." }
    $service = @($services | Where-Object Name -eq $manifest.service)
    if ($service.Count -gt 1) { throw "Mais de um servico encontrado para $($installation.Path)." }
    if ($service.Count -eq 1 -and $service[0].Path -ne $manifest.binary) { throw "Caminho do servico diverge do manifesto em $($installation.Path)." }
}
foreach ($service in $services) {
    if (-not ($installations | Where-Object { $_.ManifestValid -and $service.Path -eq ((Get-Content -LiteralPath (Join-Path $_.Path 'installation.json') -Raw | ConvertFrom-Json).binary) })) {
        throw "Servico $($service.Name) sem instalacao/manifesto correspondente. Preservado para revisao manual."
    }
}

$inventory | Format-Table -AutoSize | Out-String -Width 240 | Write-Output
Write-Output "DIFF: servicos=$($services.Count), regras_firewall=$($rules.Count), tarefas=$($tasks.Count), instalacoes_verificadas=$($installations.Count). UserData nao sera apagado."
if (-not $Apply) {
    Write-Output 'SIMULACAO: nenhuma alteracao. Para aplicar, use -ExpectedVmUuid UUID -SnapshotConfirmed -Apply dentro da VM descartavel.'
    return
}
if ($ExpectedVmUuid -eq [Guid]::Empty -or -not $SnapshotConfirmed) { throw 'Aplicacao exige UUID explicito da VM e snapshot confirmado.' }
$machine = Get-CimInstance Win32_ComputerSystem
$product = Get-CimInstance Win32_ComputerSystemProduct
if ($machine.Model -ne 'VirtualBox' -or [Guid]$product.UUID -ne $ExpectedVmUuid) { throw 'VM/UUID divergente. Nenhuma limpeza aplicada.' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Execute como administrador DENTRO da VM.' }

foreach ($service in $services) {
    if ($service.State -ne 'Stopped') {
        Stop-Service -Name $service.Name -ErrorAction Stop
        (Get-Service -Name $service.Name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
    & "$env:SystemRoot\System32\sc.exe" delete $service.Name | Out-Null
    if ($LASTEXITCODE) { throw "Falha ao remover registro de $($service.Name). Restaure snapshot se necessario." }
}
foreach ($rule in $rules) { Remove-NetFirewallRule -InputObject $rule -ErrorAction Stop }
foreach ($task in $tasks) { Unregister-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -Confirm:$false -ErrorAction Stop }
foreach ($installation in $installations) {
    $manifest = Join-Path $installation.Path 'installation.json'
    $data = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
    $exe = if ($data.service -eq 'KetaminProject') { Join-Path $installation.Path 'ketamin-project.exe' } else { Join-Path $installation.Path 'ketamin-protect.exe' }
    Remove-VerifiedFile -Path $exe -InstallRoot $installation.Path -ExpectedHash $data.sha256
    Remove-VerifiedFile -Path $manifest -InstallRoot $installation.Path -ExpectedHash $manifestHash
    if (@(Get-ChildItem -LiteralPath $installation.Path -Force).Count -ne 0) { throw "Arquivos extras encontrados em $($installation.Path); preservados para revisao." }
    try { [IO.Directory]::Delete($installation.Path) }
    catch {
        Write-Warning "Remocao do diretorio negada; ajustando acesso somente na pasta validada."
        Set-VerifiedPathAccess -Path $installation.Path -InstallRoot $installation.Path
        [IO.Directory]::Delete($installation.Path)
    }
}
Write-Output 'Limpeza concluida. Dados de usuario/perfis e qualquer estado sem manifesto continuam preservados.'
