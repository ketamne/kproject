<#
.SYNOPSIS
    LimpaRastros: manutencao conservadora e verificacao de seguranca.
.DESCRIPTION
    Limpa apenas arquivos .tmp antigos da pasta Temp do usuario.
    Nao altera servicos, rede, credenciais, backups ou registros de seguranca.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3)][int]$Nivel = 2,
    [switch]$DryRun,
    [switch]$Executar,
    [switch]$Hardening,
    [ValidateRange(1, 7)][int]$OverwritePasses = 3,
    [switch]$Relatorio,
    [ValidateRange(7, 365)][int]$DiasMinimos = 30,
    [ValidateSet('Conservador', 'Classico')][string]$Perfil = 'Conservador',
    [string[]]$Opcoes = @()
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Este programa requer Windows.' }
if ($Executar -and $DryRun) { throw 'Use -Executar ou -DryRun, nunca os dois juntos.' }
$DryRun = -not $Executar
foreach ($variable in @('LOCALAPPDATA', 'APPDATA')) {
    $value = [Environment]::GetEnvironmentVariable($variable)
    if ([string]::IsNullOrWhiteSpace($value) -or -not [IO.Path]::IsPathRooted($value) -or
        $value.StartsWith('\\') -or -not (Test-Path -LiteralPath $value -PathType Container)) {
        throw "Pasta de perfil local invalida: $variable"
    }
}
$script:Stats = @{ Arquivos = 0; Bytes = 0; BytesCandidatos = 0; Registros = 0; Erros = 0; Ignorados = 0; Candidatos = 0 }
$script:Log = New-Object 'System.Collections.Generic.List[string]'

. (Join-Path $PSScriptRoot 'Core.ps1')

. (Join-Path $PSScriptRoot 'Opcoes-Classicas.ps1')
if ($Perfil -eq 'Conservador' -and $Opcoes.Count) { throw 'Opcoes extras exigem -Perfil Classico.' }
foreach ($optionId in $Opcoes) {
    if ($optionId -notin @(Get-Classicas).Id) { throw "Opcao desconhecida: $optionId" }
}
Log "LIMPA RASTROS // PERFIL $($Perfil.ToUpperInvariant())"
if ($Perfil -eq 'Conservador') {
Log "Somente .tmp do usuario sem datas recentes ha $DiasMinimos dias; arquivos em uso sao ignorados."
Log 'Navegadores, recentes, lixeira, clipboard, busca e configuracoes de aplicativos preservados.'
if ($DryRun) { Log 'SIMULACAO: nenhum arquivo ou ajuste sera alterado.' }
if ($Nivel -ne 2 -or $Hardening -or $PSBoundParameters.ContainsKey('OverwritePasses')) {
    Log 'Nivel/Hardening/OverwritePasses sao parametros legados. Use Perfil e Opcoes para escolher as operacoes.'
}
Write-Progress -Activity 'LimpaRastros' -Status 'Etapa 1/3: procurando temporarios antigos' -PercentComplete 0
$cutoff = (Get-Date).AddDays(-$DiasMinimos)
try {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { throw 'LOCALAPPDATA indisponivel.' }
    $tempRoot = Join-Path $env:LOCALAPPDATA 'Temp'
    $files = @(Get-OldTemporaryFile -Root $tempRoot -Cutoff $cutoff)
    Log "$($files.Count) candidatos encontrados."
    $processed = 0
    foreach ($file in $files) {
        Write-Progress -Activity 'LimpaRastros' -Status "Etapa 2/3: temporarios ($processed/$($files.Count))" -PercentComplete (10 + [int](70 * $processed / [Math]::Max(1, $files.Count)))
        Remove-OldTemporaryFile -Path $file.FullName -Root $tempRoot -Cutoff $cutoff
        $processed++
    }
} catch { $script:Stats.Erros++; Log "Limpeza interrompida: $($_.Exception.Message)" 'ERROR' }
} else {
    if ($DryRun) { Log 'SIMULACAO: nenhuma alteracao sera feita.' }
    if ($Opcoes.Count -eq 0) { Log 'Nenhuma opcao classica selecionada; nenhuma limpeza sera feita.' }
    Invoke-Classicas -Ids $Opcoes
}
Write-Progress -Activity 'LimpaRastros' -Status 'Etapa 3/3: verificando protecoes' -PercentComplete 85
Show-SecurityStatus
if ($script:Stats.Ignorados) { Log "$($script:Stats.Ignorados) itens/acessos ignorados por uso, permissao ou protecao." 'WARN' }
Log "Removidos: $($script:Stats.Arquivos) arquivos; registros: $($script:Stats.Registros); $([math]::Round($script:Stats.Bytes / 1MB, 2)) MB. Erros: $($script:Stats.Erros)."
if ($DryRun) { Log "SIMULACAO concluida: $($script:Stats.Candidatos) arquivos candidatos ($([math]::Round($script:Stats.BytesCandidatos / 1MB, 2)) MB); nada apagado. Itens bloqueados podem ser contados na simulacao." }
else { Log "Perfil $Perfil concluido. Isto nao garante anonimato ou apagamento irrecuperavel." }
if ($Relatorio -and -not $DryRun) {
    try {
        $reportPath = Join-Path (Split-Path $PSScriptRoot -Parent) ('LimpaRastros_{0}.log' -f (Get-Date -Format 'yyyyMMdd_HHmmss_fff'))
        $script:Log | Out-File -LiteralPath $reportPath -Encoding UTF8 -ErrorAction Stop
        Log "Relatorio salvo: $reportPath"
    } catch { $script:Stats.Erros++; Log 'Nao foi possivel salvar o relatorio.' 'ERROR' }
}
Write-Information -Tags 'LimpaRastros.Result' -MessageData $script:Stats -InformationAction Continue
Write-Progress -Activity 'LimpaRastros' -Completed

if ($script:Stats.Erros -gt 0) { throw 'Execucao concluida com erros; consulte o resumo.' }
