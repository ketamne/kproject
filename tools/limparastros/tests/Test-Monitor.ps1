# Interactive smoke test: local read-only queries only.
$ErrorActionPreference = 'Stop'
$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../src/Monitor.ps1') -Raw
$ending = $source.LastIndexOf('$timer.Start()')
if ($ending -lt 0) { throw 'Monitor entry point not found' }
$source = $source.Substring(0, $ending).Replace('$PSScriptRoot', "(Join-Path '$($PSScriptRoot.Replace("'", "''"))' '../src')")
. ([scriptblock]::Create($source))
try {
    $form.Show()
    $timer.Start()
    $deadline = (Get-Date).AddSeconds(45)
    while ($null -eq $script:latest -and (Get-Date) -lt $deadline) {
        [Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 100
    }
    if ($null -eq $script:latest) { throw 'Monitor did not produce a snapshot' }
    if ($output.Text -notmatch 'MEMORIA|Memoria') { throw 'Status not rendered' }
    $hide.PerformClick()
    if ($form.Visible -or -not $tray.Visible) { throw 'Tray mode failed' }
    $openItem.PerformClick()
    if (-not $form.Visible) { throw 'Restore failed' }
    $bitmap = New-Object Drawing.Bitmap($form.Width, $form.Height)
    try {
        $form.DrawToBitmap($bitmap, (New-Object Drawing.Rectangle(0, 0, $form.Width, $form.Height)))
        $bitmap.Save((Join-Path $env:TEMP 'LimpaRastros-monitor.png'), [Drawing.Imaging.ImageFormat]::Png)
    } finally { $bitmap.Dispose() }
    $process = [Diagnostics.Process]::GetCurrentProcess()
    try { "Observed working set: $([math]::Round($process.WorkingSet64 / 1MB, 1)) MB" } finally { $process.Dispose() }
    'PASS: asynchronous local snapshot, rendered status, tray and restore.'
} finally {
    $timer.Stop(); $timer.Dispose()
    $tray.Visible = $false; $tray.Dispose(); $menu.Dispose()
    if ($null -ne $script:job) { $script:job.Stop(); $script:job.Dispose() }
    $form.Close(); $form.Dispose()
}
