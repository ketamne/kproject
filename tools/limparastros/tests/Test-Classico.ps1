$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../src/Core.ps1')
. (Join-Path $PSScriptRoot '../src/Opcoes-Classicas.ps1')
$script:Stats = @{ BytesCandidatos=0; Arquivos=0; Bytes=0; Registros=0; Erros=0; Ignorados=0; Candidatos=0 }
$script:Log = New-Object 'System.Collections.Generic.List[string]'
$script:calls = New-Object 'System.Collections.Generic.List[string]'
# Mock every external mutation/access used by the classic dispatcher.
function Clear-ClassicFolder { param($Root, $Filter); $script:calls.Add("folder:$Root") }
function Clear-ClassicRegistry { param($Path, [switch]$Tree); $script:calls.Add("registry:$Path") }
function Clear-RecycleBin { throw 'DryRun attempted to clear recycle bin' }
function Add-Type { throw 'DryRun attempted to access clipboard' }
$DryRun = $true
$ProgressPreference = 'SilentlyContinue'
Invoke-Classicas -Ids @('Recentes')
if ($script:calls.Count -ne 1 -or $script:calls[0] -notlike '*\Recent') { throw 'Selection isolation failed' }
$script:calls.Clear()
Invoke-Classicas -Ids @(Get-Classicas).Id
if ($script:Stats.Erros -ne 0 -or $script:calls.Count -lt 12) { throw 'Classic simulation failed' }
$countBefore = $script:calls.Count
try { Invoke-Classicas -Ids @('Recentes', 'unknown'); throw 'Unknown option accepted' }
catch { if ($_.Exception.Message -notlike '*Opcao desconhecida*') { throw } }
if ($script:calls.Count -ne $countBefore) { throw 'Validation ran after mutations' }
'PASS: classic selection isolation, all 12 options simulated, unknown options rejected before execution.'
