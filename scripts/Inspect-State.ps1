[CmdletBinding()]
param([switch]$Json)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'State.psm1') -Force
$inventory = @(Get-KetaminSystemInventory)
if ($Json) {
    $inventory | ConvertTo-Json -Depth 5
} elseif ($inventory.Count -eq 0) {
    Write-Output 'Nenhum servico, regra, tarefa ou diretorio conhecido do Ketamin Project foi encontrado.'
} else {
    $inventory | Format-Table -AutoSize | Out-String -Width 240 | Write-Output
    Write-Output 'Inventario somente leitura. UserData exige revisao manual; regras/tarefas desconhecidas nao sao removidas.'
}
