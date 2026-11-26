[CmdletBinding()]
param(
    [Guid]$ExpectedVmUuid = [Guid]::Empty,
    [switch]$SnapshotConfirmed,
    [switch]$Apply
)
$ErrorActionPreference = 'Stop'
$project = Split-Path $PSScriptRoot -Parent
$source = Join-Path $project 'ketamin-project.exe'
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { $source = Join-Path $project 'target/release/ketamin-project.exe' }
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { $source = Join-Path $project 'target/x86_64-pc-windows-msvc/release/ketamin-project.exe' }
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw 'Executavel release nao encontrado.' }
Write-Output 'DIFF DE LABORATORIO: instalar servico manual, iniciar, consultar IPC duas vezes, parar e remover a instalacao criada. Sem mudancas de firewall/DNS.'
Write-Output 'Reversao: finally tenta parar/remover o servico. Se houver falha, restaurar o snapshot da VM.'
if (-not $Apply) {
    Write-Output 'SIMULACAO: nenhuma alteracao. Para aplicar, informe -ExpectedVmUuid UUID -SnapshotConfirmed -Apply dentro da VM.'
    return
}
if ($ExpectedVmUuid -eq [Guid]::Empty -or -not $SnapshotConfirmed) { throw 'Exige UUID explicito da VM e confirmacao de snapshot.' }
$machine = Get-CimInstance Win32_ComputerSystem
$product = Get-CimInstance Win32_ComputerSystemProduct
if ($machine.Model -ne 'VirtualBox' -or [Guid]$product.UUID -ne $ExpectedVmUuid) { throw 'Ambiente/UUID nao corresponde a VM autorizada. Nenhuma instalacao.' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Execute este teste em PowerShell como administrador DENTRO da VM.' }
$installRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Ketamin Project'
$legacyRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Ketamin Protect'
if ((Get-Service KetaminProject -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $installRoot) -or (Get-Service KetaminProtect -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $legacyRoot)) { throw 'Ja existe instalacao atual ou antiga; teste recusado para preservar estado anterior.' }
$reportFolder = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) ('KetaminProject\Lab\' + [Guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $reportFolder)
$reportPath = Join-Path $reportFolder 'validation.json'
$report = [ordered]@{ schema=1; dateUtc=[DateTime]::UtcNow.ToString('o'); version=$null; stages=@(); success=$false; cleanup=$false; networkChanged=$false; leakTestPerformed=$false; errors=@() }

function Invoke-LocalCheck([string]$Executable, [string]$Argument) {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $Executable
    $info.Arguments = $Argument
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $child = [Diagnostics.Process]::new()
    $child.StartInfo = $info
    try {
        [void]$child.Start()
        $outputTask = $child.StandardOutput.ReadToEndAsync()
        $errorTask = $child.StandardError.ReadToEndAsync()
        if (-not $child.WaitForExit(20000)) { $child.Kill(); throw "Timeout em $Argument" }
        $output = $outputTask.GetAwaiter().GetResult()
        $errorText = $errorTask.GetAwaiter().GetResult()
        if ($child.ExitCode -ne 0) { throw "Falha em ${Argument}: $errorText" }
        return $output
    } finally { $child.Dispose() }
}

$installed = $false
try {
    $report.version = (Invoke-LocalCheck $source '--version').Trim()
    [void](Invoke-LocalCheck $source '--ipc-self-test')
    [void](Invoke-LocalCheck $source '--network-self-test')
    $report.stages += 'self-tests'
    $ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & (Join-Path $PSScriptRoot 'Service.ps1') -OwnerSid $ownerSid -ExpectedVmUuid $ExpectedVmUuid -SnapshotConfirmed
    & (Join-Path $PSScriptRoot 'Service.ps1') -OwnerSid $ownerSid -ExpectedVmUuid $ExpectedVmUuid -SnapshotConfirmed -Apply
    $installed = $true
    $report.stages += 'installed'
    Start-Service KetaminProject
    (Get-Service KetaminProject).WaitForStatus('Running', [TimeSpan]::FromSeconds(10))
    $report.stages += 'running'
    $installedExe = Join-Path $installRoot 'ketamin-project.exe'
    foreach ($attempt in 1..2) {
        $reply = Invoke-LocalCheck $installedExe '--service-status' | ConvertFrom-Json
        if ($reply.version -ne 2 -or $reply.payload.kind -ne 'status' -or $reply.payload.data.protected -ne $false) { throw 'Resposta IPC inesperada.' }
        $report.stages += "authenticated-query-$attempt"
    }
    $report.success = $true
} catch {
    $report.errors += "$($_.Exception.GetType().Name): $($_.Exception.Message)"
} finally {
    if ($installed) {
        try {
            Stop-Service KetaminProject
            (Get-Service KetaminProject).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(10))
            & (Join-Path $PSScriptRoot 'Service.ps1') -Action Remove -ExpectedVmUuid $ExpectedVmUuid -SnapshotConfirmed
            & (Join-Path $PSScriptRoot 'Service.ps1') -Action Remove -ExpectedVmUuid $ExpectedVmUuid -SnapshotConfirmed -Apply
            if ((Get-Service KetaminProject -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $installRoot)) { throw 'Instalacao ainda presente apos remover.' }
            $report.cleanup = $true
            $report.stages += 'stopped-and-removed'
        } catch {
            $report.errors += "$($_.Exception.GetType().Name): $($_.Exception.Message)"
            $report.success = $false
        }
    }
    $report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $reportPath -Encoding UTF8
}
Write-Output "Relatorio local: $reportPath"
if (-not $report.success -or -not $report.cleanup) { throw 'Validacao incompleta. Preserve o relatorio e restaure o snapshot da VM.' }
Write-Output 'PASS: ciclo SCM e consultas autenticadas. Teste multiusuario, servidor falso e WFP ainda pendentes.'
