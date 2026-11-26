$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\State.psm1') -Force
$passed = 0
function Assert([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    $script:passed++
}

Assert (Test-KetaminOwnedFirewallRule ([pscustomobject]@{Name='x';Group='Ketamin Project'})) 'detecta grupo de regra do produto'
Assert (Test-KetaminOwnedFirewallRule ([pscustomobject]@{Name='KetaminProtect-Old';Group='Other'})) 'detecta regra legada pelo prefixo reservado'
Assert (-not (Test-KetaminOwnedFirewallRule ([pscustomobject]@{Name='WindowsUpdate';Group='Microsoft'}))) 'preserva regra externa'
Assert (Test-KetaminOwnedScheduledTask ([pscustomobject]@{TaskName='Updater';TaskPath='\KetaminProject\'})) 'detecta tarefa no caminho reservado'
Assert (Test-KetaminOwnedScheduledTask ([pscustomobject]@{TaskName='KetaminProtect-Old';TaskPath='\'})) 'detecta tarefa legada pelo prefixo reservado'
Assert (-not (Test-KetaminOwnedScheduledTask ([pscustomobject]@{TaskName='WindowsUpdate';TaskPath='\Microsoft\Windows\'}))) 'preserva tarefa externa'
$cleanAllowed = $true
try { Assert-KetaminFreshInstallState -Inventory @([pscustomobject]@{Type='UserData';Owned=$false}) }
catch { $cleanAllowed = $false }
Assert $cleanAllowed 'permite instalacao limpa preservando UserData'
foreach ($type in @('Service','InstallDirectory','FirewallRule','ScheduledTask')) {
    $blocked = $false
    try { Assert-KetaminFreshInstallState -Inventory @([pscustomobject]@{Type=$type}) }
    catch { $blocked = $_.Exception.Message -match 'Estado Ketamin antigo/ativo' }
    Assert $blocked "bloqueia instalação sobre estado $type"
}
$blockedIncomplete = $false
try { Assert-KetaminFreshInstallState -Inventory @([pscustomobject]@{Type='InventoryError'}) }
catch { $blockedIncomplete = $_.Exception.Message -match 'Inventario incompleto' }
Assert $blockedIncomplete 'bloqueia instalação com inventário incompleto'
$blockedUnknown = $false
try { Assert-KetaminFreshInstallState -Inventory @([pscustomobject]@{Type='UnclassifiedState'}) }
catch { $blockedUnknown = $_.Exception.Message -match 'Tipo de estado desconhecido' }
Assert $blockedUnknown 'bloqueia instalação quando aparece categoria desconhecida'

$temp = Join-Path ([IO.Path]::GetTempPath()) ('KetaminStateTest-' + [Guid]::NewGuid().ToString('N'))
try {
    $root = Join-Path $temp 'Program Files'
    $install = Join-Path $root 'Ketamin Project'
    [void](New-Item -ItemType Directory -Path $install -Force)
    $exe = Join-Path $install 'ketamin-project.exe'
    [IO.File]::WriteAllBytes($exe, [byte[]](1,2,3,4))
    $hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    @{schema=1;service='KetaminProject';binary=('"{0}" --service --owner-sid {1}' -f $exe,$sid);sha256=$hash} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $install 'installation.json') -Encoding UTF8
    Assert (Test-KetaminInstallManifest -InstallRoot $install -ExpectedProgramRoot $root) 'aceita manifesto, caminho e hash correspondentes'
    [IO.File]::AppendAllText($exe, 'tamper')
    Assert (-not (Test-KetaminInstallManifest -InstallRoot $install -ExpectedProgramRoot $root)) 'recusa executavel alterado'
    Assert (-not (Test-KetaminInstallManifest -InstallRoot $install -ExpectedProgramRoot $temp)) 'recusa caminho fora da raiz autorizada'
} finally {
    $manifestPath = Join-Path $install 'installation.json'
    if (Test-Path -LiteralPath $manifestPath) { Remove-Item -LiteralPath $manifestPath -Force }
    if (Test-Path -LiteralPath $exe) { Remove-Item -LiteralPath $exe -Force }
    if (Test-Path -LiteralPath $install) { [IO.Directory]::Delete($install) }
    if (Test-Path -LiteralPath $root) { [IO.Directory]::Delete($root) }
    if (Test-Path -LiteralPath $temp) { [IO.Directory]::Delete($temp) }
}

# Exercise the service cleanup helpers only against temporary files. No service,
# privileged ACL command, firewall, WFP or network operation is run by this test.
$servicePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'Service.ps1'
$serviceTokens = $null
$serviceErrors = $null
$serviceAst = [Management.Automation.Language.Parser]::ParseFile($servicePath, [ref]$serviceTokens, [ref]$serviceErrors)
foreach ($functionName in @('Resolve-VerifiedArtifactPath','Remove-VerifiedArtifact')) {
    $functionAst = $serviceAst.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $functionName }, $true)
    if (-not $functionAst) { throw "FAIL: funcao $functionName nao encontrada no Service.ps1" }
    . ([ScriptBlock]::Create($functionAst.Extent.Text))
}
$artifactTemp = Join-Path ([IO.Path]::GetTempPath()) ('KetaminServiceArtifactTest-' + [Guid]::NewGuid().ToString('N'))
$artifactInstall = Join-Path $artifactTemp 'Ketamin Project'
[void](New-Item -ItemType Directory -Path $artifactInstall -Force)
$artifact = Join-Path $artifactInstall 'ketamin-project.exe'
try {
    [IO.File]::WriteAllBytes($artifact, [byte[]](9,8,7,6))
    $artifactHash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash
    [IO.File]::SetAttributes($artifact, [IO.FileAttributes]::ReadOnly -bor [IO.FileAttributes]::Archive)
    Remove-VerifiedArtifact -Path $artifact -InstallRoot $artifactInstall -ExpectedHash $artifactHash
    Assert (-not (Test-Path -LiteralPath $artifact)) 'remove artefato ReadOnly validado em fixture temporaria'
    Assert (Test-Path -LiteralPath $artifactInstall) 'mantem diretorio de instalacao durante remocao do executavel'

    [IO.File]::WriteAllBytes($artifact, [byte[]](1,3,3,7))
    $missingHashRejected = $false
    try { Remove-VerifiedArtifact -Path $artifact -InstallRoot $artifactInstall }
    catch { $missingHashRejected = $_.Exception.Message -match 'Hash esperado ausente' }
    Assert $missingHashRejected 'exige hash para remover um arquivo instalado'
    Assert (Test-Path -LiteralPath $artifact) 'preserva artefato sem hash esperado'

    $tamperedHash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash
    [IO.File]::AppendAllText($artifact, 'alterado')
    $hashRejected = $false
    try { Remove-VerifiedArtifact -Path $artifact -InstallRoot $artifactInstall -ExpectedHash $tamperedHash }
    catch { $hashRejected = $_.Exception.Message -match 'Hash mudou' }
    Assert $hashRejected 'recusa remover artefato cujo hash diverge'
    Assert (Test-Path -LiteralPath $artifact) 'preserva artefato com hash divergente'

    $outsideArtifact = Join-Path $artifactTemp 'fora.exe'
    [IO.File]::WriteAllBytes($outsideArtifact, [byte[]](4,2))
    $outsideHash = (Get-FileHash -LiteralPath $outsideArtifact -Algorithm SHA256).Hash
    $pathRejected = $false
    try { Remove-VerifiedArtifact -Path $outsideArtifact -InstallRoot $artifactInstall -ExpectedHash $outsideHash }
    catch { $pathRejected = $_.Exception.Message -match 'fora dos arquivos validados' }
    Assert $pathRejected 'recusa remover artefato fora da raiz autorizada'
    Assert (Test-Path -LiteralPath $outsideArtifact) 'preserva artefato externo a raiz'
} finally {
    foreach ($path in @($artifact, (Join-Path $artifactTemp 'fora.exe'))) {
        if (Test-Path -LiteralPath $path) {
            [IO.File]::SetAttributes($path, [IO.FileAttributes]::Normal)
            Remove-Item -LiteralPath $path -Force
        }
    }
    if (Test-Path -LiteralPath $artifactInstall) { [IO.Directory]::Delete($artifactInstall) }
    if (Test-Path -LiteralPath $artifactTemp) { [IO.Directory]::Delete($artifactTemp) }
}

foreach ($file in @('State.psm1','Inspect-State.ps1','Clean-State.ps1','Service.ps1','Validate-VM.ps1')) {
    $tokens = $null
    $errors = $null
    $scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) $file
    [void][Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
    Assert ($errors.Count -eq 0) "sintaxe PowerShell de $file"
}
Write-Output "PASS: $passed testes de inventario/ownership/bloqueio de instalacao; somente fixtures temporarias foram criadas e removidas."
