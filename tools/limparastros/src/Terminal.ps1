[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Opcoes-Classicas.ps1')
$catalog = @(Get-Classicas)
$selection = New-Object 'System.Collections.Generic.HashSet[string]'
$cursor = 0
$classic = $false
$message = 'Simulacao: nenhuma limpeza sera executada nesta interface M1.'
$oldColor = [Console]::ForegroundColor
try {
    while ($true) {
        Clear-Host
        [Console]::ForegroundColor = 'Cyan'
        Write-Host '  LIMPARASTROS | KETAMIN PROJECT'
        [Console]::ForegroundColor = 'Gray'
        Write-Host '  ------------------------------------------------------------'
        Write-Host ('  Perfil: ' + $(if ($classic) { 'Classico / selecao explicita' } else { 'Conservador / .tmp antigos' }))
        Write-Host '  M1 | Somente simulacao | Sem rollback para exclusao definitiva'
        Write-Host ''
        $rows = @('Trocar perfil') + @($catalog | ForEach-Object { $(if ($selection.Contains($_.Id)) { '[x] ' } else { '[ ] ' }) + $_.Nome }) + @('INICIAR SIMULACAO', 'Sair')
        for ($i = 0; $i -lt $rows.Count; $i++) {
            [Console]::ForegroundColor = if ($i -eq $cursor) { 'Cyan' } else { 'Gray' }
            Write-Host ('  ' + $(if ($i -eq $cursor) { '> ' } else { '  ' }) + $rows[$i])
        }
        [Console]::ForegroundColor = 'Gray'
        Write-Host ''
        if ($cursor -ge 1 -and $cursor -le $catalog.Count) { Write-Host ('  Impacto: ' + $catalog[$cursor - 1].Impacto) }
        Write-Host "`n  $message"
        Write-Host '  Setas: navegar | Enter/Espaco: selecionar | Esc: sair'
        $key = [Console]::ReadKey($true)
        switch ($key.Key) {
            'Escape' { return }
            'UpArrow' { $cursor = [Math]::Max(0, $cursor - 1) }
            'DownArrow' { $cursor = [Math]::Min($rows.Count - 1, $cursor + 1) }
            { $_ -in @('Enter','Spacebar') } {
                if ($cursor -eq 0) { $classic = -not $classic }
                elseif ($cursor -le $catalog.Count) {
                    $id = $catalog[$cursor - 1].Id
                    if (-not $selection.Remove($id)) { [void]$selection.Add($id) }
                    $classic = $true
                } elseif ($cursor -eq $rows.Count - 1) { return }
                else {
                    Clear-Host
                    $params = @{DryRun=$true;Perfil=$(if ($classic) { 'Classico' } else { 'Conservador' })}
                    if ($classic) { $params.Opcoes = @($selection) }
                    try { & (Join-Path $PSScriptRoot 'Invoke-LimpaRastros.ps1') @params }
                    catch { Write-Host $_.Exception.Message -ForegroundColor Yellow }
                    Write-Host "`n  Simulacao encerrada. Pressione uma tecla para voltar."
                    [void][Console]::ReadKey($true)
                }
            }
        }
    }
} finally { [Console]::ForegroundColor = $oldColor }
