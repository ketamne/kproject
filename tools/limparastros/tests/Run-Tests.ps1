$ErrorActionPreference = 'Stop'
$project = Split-Path $PSScriptRoot -Parent
foreach ($file in Get-ChildItem -LiteralPath $project -Filter '*.ps1' -Recurse -File) {
    $tokens = $null
    $problems = $null
    [void][Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$problems)
    if ($problems.Count) { throw "$($file.Name): $($problems -join '; ')" }
}
foreach ($test in @('Test-Conservative.ps1', 'Test-Classico.ps1', 'Test-Safety.ps1', 'Test-PrivacyStatus.ps1')) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot $test)
    if ($LASTEXITCODE -ne 0) { throw "Falha: $test" }
}
'PASS: all scripts parsed and all isolated tests passed.'
