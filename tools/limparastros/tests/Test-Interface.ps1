# UI smoke test: demonstration only, never invokes the cleanup engine.
$ErrorActionPreference = 'Stop'
$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../src/Interface.ps1') -Raw
$ending = $source.LastIndexOf('$timer.Start()')
if ($ending -lt 0) { throw 'Interface entry point not found' }
$source = $source.Substring(0, $ending)
# Preserve script-relative paths when evaluating the form construction.
$source = $source.Replace('$PSScriptRoot', "(Join-Path '$($PSScriptRoot.Replace("'", "''"))' '../src')")
. ([scriptblock]::Create($source)) -Demo
try {
    $form.Show()
    [System.Windows.Forms.Application]::DoEvents()
    if (-not $button.Visible -or -not $button.Enabled) { throw 'Start button unavailable' }
    if (-not $simulateBox.Checked) { throw 'Simulation is not the default' }
    if ($button.Bottom -gt $layout.ClientSize.Height) { throw 'Start button outside the layout' }
    $bitmap = New-Object System.Drawing.Bitmap($form.Width, $form.Height)
    try {
        $form.DrawToBitmap($bitmap, (New-Object System.Drawing.Rectangle(0, 0, $form.Width, $form.Height)))
        $preview = Join-Path $env:TEMP 'LimpaRastros-interface.png'
        $bitmap.Save($preview, [System.Drawing.Imaging.ImageFormat]::Png)
        Write-Output "Preview: $preview"
    } finally { $bitmap.Dispose() }
    $timer.Start()
    $button.PerformClick()
    $deadline = (Get-Date).AddSeconds(15)
    while (-not $script:finished -and (Get-Date) -lt $deadline) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 50
    }
    if (-not $script:finished -or $script:hadWarning) { throw 'Demo failed to complete' }
    if ($status.Text -ne 'Demonstracao concluida. Nada foi apagado.') { throw $status.Text }
    'PASS: visible start button, simulation default and complete demonstration.'
} finally {
    $script:running = $false
    $timer.Stop()
    $timer.Dispose()
    if ($null -ne $script:worker) { $script:worker.Dispose() }
    $form.Close()
    $form.Dispose()
}
