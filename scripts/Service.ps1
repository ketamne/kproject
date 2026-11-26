[CmdletBinding()]
param(
    [ValidateSet('Install','Remove')][string]$Action = 'Install',
    [switch]$Apply,
    [Guid]$ExpectedVmUuid = [Guid]::Empty,
    [switch]$SnapshotConfirmed,
    [string]$OwnerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
)
$ErrorActionPreference = 'Stop'
$project = Split-Path $PSScriptRoot -Parent
$serviceName = 'KetaminProject'
$installRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Ketamin Project'
$target = Join-Path $installRoot 'ketamin-project.exe'
$manifest = Join-Path $installRoot 'installation.json'
$source = Join-Path $project 'ketamin-project.exe'
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { $source = Join-Path $project 'target/release/ketamin-project.exe' }
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { $source = Join-Path $project 'target/x86_64-pc-windows-msvc/release/ketamin-project.exe' }
if ($OwnerSid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$') { throw 'Informe o SID da conta Windows autorizada, obtido com --sid.' }
[void][Security.Principal.SecurityIdentifier]::new($OwnerSid)
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
$legacyRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Ketamin Protect'
$legacyService = Get-Service -Name 'KetaminProtect' -ErrorAction SilentlyContinue
function Assert-LabTarget {
    if ($ExpectedVmUuid -eq [Guid]::Empty -or -not $SnapshotConfirmed) { throw 'Apply exige -ExpectedVmUuid e -SnapshotConfirmed.' }
    $machine = Get-CimInstance Win32_ComputerSystem
    $product = Get-CimInstance Win32_ComputerSystemProduct
    if ($machine.Model -ne 'VirtualBox' -or [Guid]$product.UUID -ne $ExpectedVmUuid) { throw 'Apply recusado: VM/UUID divergente.' }
}
function Resolve-VerifiedArtifactPath {
    # Access recovery is limited to the two files this product installs; nothing else is ever touched.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$InstallRoot)
    $full = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
    $allowed = @($root, (Join-Path $root 'installation.json'), (Join-Path $root 'ketamin-project.exe')) |
        ForEach-Object { [IO.Path]::GetFullPath($_) }
    if ($full -notin $allowed) { throw "Recuperacao de acesso fora dos arquivos validados: $full" }
    return $full
}
function Remove-VerifiedArtifact {
    # The lab media is read-only optical, so Copy-Item preserves ReadOnly on every installed file and
    # Remove-Item without -Force refuses it even for an elevated administrator.
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$InstallRoot,
        [string]$ExpectedHash = ''
    )
    $full = Resolve-VerifiedArtifactPath -Path $Path -InstallRoot $InstallRoot
    $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Redirecionamento rejeitado: $full" }
    $isFile = -not $item.PSIsContainer
    if ($isFile -and -not $ExpectedHash) { throw "Hash esperado ausente; artefato nao sera removido: $full" }
    if ($isFile) {
        if ((Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash -ne $ExpectedHash) { throw "Hash mudou desde a validacao; $full nao sera removido." }
    }
    if ($isFile) { [IO.File]::SetAttributes($full, [IO.FileAttributes]::Normal) }
    try {
        Remove-Item -LiteralPath $full -Force -ErrorAction Stop
        return
    } catch {
        $firstFailure = $_.Exception.Message
    }
    if (-not $isFile) { throw "Falha ao remover diretorio de instalacao sem alterar ACL: $firstFailure" }
    Write-Warning "Remocao negada em $full ($firstFailure); ajustando acesso apenas neste artefato validado."
    $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Artefato mudou ou virou redirecionamento; remocao recusada: $full" }
    if ((Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash -ne $ExpectedHash) { throw "Hash mudou antes da recuperacao de acesso; nada sera alterado: $full" }
    & "$env:SystemRoot\System32\takeown.exe" /F $full /A | Out-Null
    if ($LASTEXITCODE) { throw "takeown falhou em $full (codigo $LASTEXITCODE). Nada mais sera removido." }
    & "$env:SystemRoot\System32\icacls.exe" $full /grant '*S-1-5-32-544:(F)' /C | Out-Null
    if ($LASTEXITCODE) { throw "icacls falhou em $full (codigo $LASTEXITCODE). Nada mais sera removido." }
    $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Artefato mudou ou virou redirecionamento durante recuperacao; remocao recusada: $full" }
    if ((Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash -ne $ExpectedHash) { throw "Hash mudou durante recuperacao de acesso; remocao recusada: $full" }
    [IO.File]::SetAttributes($full, [IO.FileAttributes]::Normal)
    Remove-Item -LiteralPath $full -Force -ErrorAction Stop
}
if ($Action -eq 'Install') {
    Import-Module (Join-Path $PSScriptRoot 'State.psm1') -Force
    $inventory = @(Get-KetaminSystemInventory)
    Assert-KetaminFreshInstallState -Inventory $inventory
    if ($legacyService -or (Test-Path -LiteralPath $legacyRoot)) { throw 'Instalacao antiga encontrada; inspecione e remova manualmente antes de instalar esta versao.' }
    if ($existing -or (Test-Path -LiteralPath $installRoot)) { throw 'Instalacao existente: nao sera sobrescrita. Consulte a documentacao.' }
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw 'Compile ou extraia o pacote Windows primeiro.' }
    $hash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    Write-Output "DIFF: criar $installRoot; copiar executavel SHA256 $hash; registrar servico MANUAL para SID $OwnerSid. Nenhuma regra de rede. O servico nao sera iniciado."
    Write-Output 'Reversao: Service.ps1 -Action Remove; conferir diff; repetir com -Apply.'
    if (-not $Apply) { return }
    Assert-LabTarget
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'A instalacao exige um PowerShell elevado. A TUI deve continuar sem elevacao.' }
    $binary = '"{0}" --service --owner-sid {1}' -f $target, $OwnerSid
    # Create a fresh protected directory. Never install SYSTEM code from a user-writable path.
    [void](New-Item -ItemType Directory -Path $installRoot)
    try {
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)')
        Set-Acl -LiteralPath $installRoot -AclObject $acl
        Copy-Item -LiteralPath $source -Destination $target
        # Media de laboratorio (ISO/DVD) e somente leitura, e Copy-Item preserva o atributo ReadOnly.
        # Sem limpar aqui, a remocao posterior falha com "direitos de acesso insuficientes".
        [IO.File]::SetAttributes($target, [IO.FileAttributes]::Normal)
        @{sha256=$hash;ownerSid=$OwnerSid;binary=$binary;service=$serviceName;schema=1} | ConvertTo-Json | Set-Content -LiteralPath $manifest -Encoding UTF8
        [void](New-Service -Name $serviceName -BinaryPathName $binary -DisplayName 'Ketamin Project (diagnostico)' -StartupType Manual -Description 'Consulta local e IPC. Nao aplica protecao de rede.')
    } catch {
        # Roll back only the exact files created by this attempt; never recurse.
        if (-not (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) {
            foreach ($path in @($manifest, $target)) {
                if (Test-Path -LiteralPath $path) {
                    $expected = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
                    Remove-VerifiedArtifact -Path $path -InstallRoot $installRoot -ExpectedHash $expected
                }
            }
            if (Test-Path -LiteralPath $installRoot) { [IO.Directory]::Delete($installRoot) }
        }
        throw
    }
    Write-Output 'Instalado, sem iniciar. Teste de servico real deve ser feito em VM. Use o executavel instalado para consultar o servico.'
} else {
    if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { throw 'Manifesto de instalacao ausente; nenhuma remocao automatica.' }
    if ((Get-Item -LiteralPath $installRoot).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Diretorio redirecionado rejeitado.' }
    $saved = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
    if ($saved.schema -ne 1 -or $saved.service -ne $serviceName) { throw 'Manifesto invalido.' }
    if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $saved.sha256) { throw 'Executavel mudou. Remocao automatica recusada.' }
    if ($existing -and $existing.Status -ne 'Stopped') { throw 'Pare o servico na VM antes de remover.' }
    Write-Output "DIFF: remover registro de servico $serviceName e somente executavel/manifesto da instalacao. Nenhuma outra configuracao sera alterada."
    if (-not $Apply) { return }
    Assert-LabTarget
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'A remocao exige PowerShell elevado.' }
    if ($existing) {
        $configuration = Get-CimInstance Win32_Service -Filter "Name='KetaminProject'"
        if ($configuration.PathName -ne $saved.binary) { throw 'Configuracao do servico mudou; remocao recusada.' }
        & "$env:SystemRoot\System32\sc.exe" delete $serviceName
        if ($LASTEXITCODE) { throw 'Falha removendo registro do servico. Arquivos preservados.' }
    }
    $manifestHash = (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash
    try { Remove-VerifiedArtifact -Path $target -InstallRoot $installRoot -ExpectedHash $saved.sha256 }
    catch { throw "Falha ao remover o executavel instalado: $($_.Exception.Message)" }
    try { Remove-VerifiedArtifact -Path $manifest -InstallRoot $installRoot -ExpectedHash $manifestHash }
    catch { throw "Falha ao remover o manifesto da instalacao: $($_.Exception.Message)" }
    if (@(Get-ChildItem -LiteralPath $installRoot -Force).Count -eq 0) {
        try { [IO.Directory]::Delete($installRoot) }
        catch { throw "Falha ao remover o diretorio vazio: $($_.Exception.Message)" }
    }
    Write-Output 'Instalacao revertida.'
}
