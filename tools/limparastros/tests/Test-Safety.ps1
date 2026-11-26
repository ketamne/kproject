$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot '../src/Core.ps1')
. (Join-Path $PSScriptRoot '../src/Opcoes-Classicas.ps1')
function Assert($Condition, $Message) { if (-not $Condition) { throw $Message } }
$root = Join-Path $PSScriptRoot ('test-fixture-' + [guid]::NewGuid().ToString('N'))
$temp = Join-Path $root 'Temp'
$outside = Join-Path $root 'Temp-other'
[void][IO.Directory]::CreateDirectory($temp)
[void][IO.Directory]::CreateDirectory($outside)
$savedLocal = $env:LOCALAPPDATA
$savedRoaming = $env:APPDATA
$locked = $null
$link = Join-Path $temp 'redirect'
try {
    $env:LOCALAPPDATA = $root
    $env:APPDATA = $root
    $old = Join-Path $temp 'old.tmp'
    $keep = Join-Path $outside 'keep.tmp'
    foreach ($path in @($old, $keep)) {
        [IO.File]::WriteAllText($path, 'fixture')
        [IO.File]::SetCreationTime($path, (Get-Date).AddDays(-60))
        [IO.File]::SetLastWriteTime($path, (Get-Date).AddDays(-60))
        [IO.File]::SetLastAccessTime($path, (Get-Date).AddDays(-60))
    }
    # Read-only status calls are mocked too, to keep the test independent of the host.
    function Get-NetFirewallProfile { [pscustomobject]@{Enabled=$true} }
    function Get-MpComputerStatus { [pscustomobject]@{AntivirusEnabled=$true;RealTimeProtectionEnabled=$true} }
    $engine = Join-Path $PSScriptRoot '../src/Invoke-LimpaRastros.ps1'
    & $engine
    Assert (Test-Path -LiteralPath $old) 'Default invocation deleted data'
    $failed = $false
    try { & $engine -Executar -DryRun } catch { $failed = $true }
    Assert $failed 'Contradictory flags accepted'
    $failed = $false
    try { & $engine -Perfil Classico -Opcoes Temporarios,unknown -Executar } catch { $failed = $true }
    Assert $failed 'Unknown option accepted'
    Assert (Test-Path -LiteralPath $old) 'Validation happened after deletion'
    $script:Stats = @{Arquivos=0;Bytes=0;BytesCandidatos=0;Candidatos=0;Ignorados=0;Registros=0;Erros=0}
    $DryRun = $false
    $failed = $false
    try { Remove-ClassicFile -Path $keep -Root $temp } catch { $failed = $true }
    Assert $failed 'Sibling prefix bypassed boundary'
    $failed = $false
    try { Clear-ClassicRegistry 'HKCU:\Software' -Tree } catch { $failed = $true }
    Assert $failed 'Broad registry target accepted'
    $failed = $false
    try { Clear-ClassicRegistry 'HKCU:\Software\UnrelatedApplication' -Tree } catch { $failed = $true }
    Assert $failed 'Unrelated registry target accepted'
    [void](New-Item -ItemType Junction -Path $link -Target $outside)
    Assert (-not (Test-PlainPath $link)) 'Junction accepted as plain path'
    Assert (@(Get-ClassicFiles $temp).Count -eq 1) 'Traversal followed a junction'
    Remove-ClassicFile -Path (Join-Path $link 'keep.tmp') -Root $temp
    Assert (Test-Path -LiteralPath $keep) 'Junction target deleted'
    $locked = [IO.File]::Open($old, 'Open', 'ReadWrite', 'None')
    Remove-ClassicFile -Path $old -Root $temp
    Assert (Test-Path -LiteralPath $old) 'Classic deleted a locked file'
    $locked.Dispose(); $locked = $null
    & $engine -Perfil Classico -Opcoes Temporarios -Executar
    Assert (-not (Test-Path -LiteralPath $old)) 'Explicit cleanup failed in fixture'
    Assert (Test-Path -LiteralPath $keep) 'Cleanup escaped fixture target'
    $env:LOCALAPPDATA = 'relative-profile'
    $failed = $false
    try { & $engine } catch { $failed = $true }
    Assert $failed 'Relative profile accepted'
    'PASS: default simulation, explicit execution, validation, sibling boundary, junctions and locks.'
} finally {
    $env:LOCALAPPDATA = $savedLocal
    $env:APPDATA = $savedRoaming
    if ($null -ne $locked) { $locked.Dispose() }
    # Delete only the junction itself and known artificial files; never recurse.
    if (Test-Path -LiteralPath $link) { [IO.Directory]::Delete($link) }
    foreach ($path in @((Join-Path $temp 'old.tmp'), (Join-Path $outside 'keep.tmp'))) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    }
    [IO.Directory]::Delete($temp)
    [IO.Directory]::Delete($outside)
    [IO.Directory]::Delete($root)
}
