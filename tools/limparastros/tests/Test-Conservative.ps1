$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../src/Core.ps1')
. (Join-Path $PSScriptRoot '../src/Opcoes-Classicas.ps1')
$script:Stats = @{ BytesCandidatos = 0; Arquivos = 0; Bytes = 0; Ignorados = 0; Candidatos = 0 }
$DryRun = $false
$root = Join-Path $PSScriptRoot ('test-fixture-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($root)
$locked = $null
try {
    foreach ($name in @('old.tmp', 'recent.tmp', 'locked.tmp', 'keep.txt', 'readonly.tmp', 'simulate.tmp')) {
        $path = Join-Path $root $name
        [IO.File]::WriteAllText($path, 'fixture')
        [IO.File]::SetCreationTime($path, (Get-Date).AddDays(-60))
        [IO.File]::SetLastWriteTime($path, (Get-Date).AddDays(-60))
        [IO.File]::SetLastAccessTime($path, (Get-Date).AddDays(-60))
    }
    [IO.File]::SetLastWriteTime((Join-Path $root 'recent.tmp'), (Get-Date))
    [IO.File]::SetAttributes((Join-Path $root 'readonly.tmp'), [IO.FileAttributes]::ReadOnly)
    $cutoff = (Get-Date).AddDays(-30)
    $files = @(Get-OldTemporaryFile -Root $root -Cutoff $cutoff)
    if ($files.Count -ne 3) { throw "Unexpected candidate count: $($files.Count)" }
    $locked = [IO.File]::Open((Join-Path $root 'locked.tmp'), 'Open', 'ReadWrite', 'None')
    Remove-OldTemporaryFile -Path (Join-Path $root 'locked.tmp') -Root $root -Cutoff $cutoff
    if (-not (Test-Path -LiteralPath (Join-Path $root 'locked.tmp'))) { throw 'Locked file deleted' }
    $DryRun = $true
    Remove-OldTemporaryFile -Path (Join-Path $root 'simulate.tmp') -Root $root -Cutoff $cutoff
    if (-not (Test-Path -LiteralPath (Join-Path $root 'simulate.tmp'))) { throw 'DryRun deleted data' }
    $DryRun = $false
    Remove-OldTemporaryFile -Path (Join-Path $root 'old.tmp') -Root $root -Cutoff $cutoff
    if (Test-Path -LiteralPath (Join-Path $root 'old.tmp')) { throw 'Old fixture not deleted' }
    if ($script:Stats.Arquivos -ne 1) { throw 'Incorrect success count' }
    $rejected = $false
    try { Remove-OldTemporaryFile -Path (Join-Path $PSScriptRoot 'outside.tmp') -Root $root -Cutoff $cutoff } catch { $rejected = $true }
    if (-not $rejected) { throw 'Outside path accepted' }
    foreach ($name in @('recent.tmp', 'keep.txt', 'readonly.tmp')) {
        Remove-OldTemporaryFile -Path (Join-Path $root $name) -Root $root -Cutoff $cutoff
        if (-not (Test-Path -LiteralPath (Join-Path $root $name))) { throw "Protected file deleted: $name" }
    }
    'PASS: candidates, recent files, readonly, extension, locked files, dry run, deletion counts, path boundary.'
} finally {
    if ($null -ne $locked) { $locked.Dispose() }
    # Only generated fixture files, with literal paths; no recursive deletion.
    foreach ($name in @('old.tmp', 'recent.tmp', 'locked.tmp', 'keep.txt', 'readonly.tmp', 'simulate.tmp')) {
        $path = Join-Path $root $name
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    }
    [IO.Directory]::Delete($root)
}
