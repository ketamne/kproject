[CmdletBinding()]
param([ValidateRange(15, 300)][int]$IntervaloSegundos = 60)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'PrivacyStatus.ps1')
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()
$form = New-Object Windows.Forms.Form
$form.Text = 'LimpaRastros | Monitor de privacidade'
$form.ClientSize = New-Object Drawing.Size(740, 490)
$form.MinimumSize = New-Object Drawing.Size(650, 450)
$form.StartPosition = 'CenterScreen'
$form.BackColor = [Drawing.Color]::FromArgb(12, 18, 16)
$form.ForeColor = [Drawing.Color]::FromArgb(90, 240, 150)
$form.Font = New-Object Drawing.Font('Segoe UI', 10)
$layout = New-Object Windows.Forms.TableLayoutPanel
$layout.Dock = 'Fill'
$layout.Padding = New-Object Windows.Forms.Padding(18)
$layout.RowCount = 5
$layout.ColumnCount = 1
foreach ($height in @(55, 38, 0, 55, 42)) {
    $style = New-Object Windows.Forms.RowStyle
    $style.SizeType = if ($height) { 'Absolute' } else { 'Percent' }
    $style.Height = if ($height) { $height } else { 100 }
    [void]$layout.RowStyles.Add($style)
}
$form.Controls.Add($layout)
$heading = New-Object Windows.Forms.Label
$heading.Text = "MONITOR LOCAL | somente leitura`nEscolha o adaptador da sua VPN ou use a consulta nativa do Windows."
$heading.Dock = 'Fill'
$layout.Controls.Add($heading, 0, 0)
$selector = New-Object Windows.Forms.ComboBox
$selector.DropDownStyle = 'DropDownList'
$selector.Dock = 'Fill'
$selector.DisplayMember = 'Label'
[void]$selector.Items.Add([pscustomobject]@{ Id=''; Label='Automatico: VPN nativa do Windows' })
$selector.SelectedIndex = 0
$layout.Controls.Add($selector, 0, 1)
$output = New-Object Windows.Forms.TextBox
$output.Multiline = $true
$output.ReadOnly = $true
$output.ScrollBars = 'Vertical'
$output.Dock = 'Fill'
$output.BackColor = $form.BackColor
$output.ForeColor = $form.ForeColor
$output.Text = 'Consultando o Windows...'
$layout.Controls.Add($output, 0, 2)
$limit = New-Object Windows.Forms.Label
$limit.Dock = 'Fill'
$limit.Text = 'Nao bloqueia trafego, nao testa vazamentos e nao garante anonimato. Use o kill switch da VPN. Alertas podem atrasar ou nao aparecer.'
$layout.Controls.Add($limit, 0, 3)
$actions = New-Object Windows.Forms.FlowLayoutPanel
$actions.Dock = 'Fill'
$refresh = New-Object Windows.Forms.Button
$refresh.Text = 'Atualizar agora'
$refresh.AutoSize = $true
$hide = New-Object Windows.Forms.Button
$hide.Text = 'Ir para bandeja'
$hide.AutoSize = $true
$actions.Controls.AddRange(@($refresh, $hide))
$layout.Controls.Add($actions, 0, 4)
$tray = New-Object Windows.Forms.NotifyIcon
$tray.Icon = [Drawing.SystemIcons]::Information
$tray.Text = 'LimpaRastros: monitor local'
$tray.Visible = $true
$menu = New-Object Windows.Forms.ContextMenuStrip
$openItem = $menu.Items.Add('Abrir monitor')
$exitItem = $menu.Items.Add('Sair')
$tray.ContextMenuStrip = $menu
$openItem.Add_Click({ $form.Show(); $form.WindowState = 'Normal'; $form.Activate() })
$tray.Add_DoubleClick({ $form.Show(); $form.WindowState = 'Normal'; $form.Activate() })
$exitItem.Add_Click({ $form.Close() })
$hide.Add_Click({ $form.Hide() })
$script:job = $null
$script:latest = $null
$script:previous = $null
$script:next = Get-Date
$script:queryStarted = $null
$collector = Join-Path $PSScriptRoot 'PrivacyStatus.ps1'

function Show-MonitorSnapshot {
    $observation = Get-VpnObservation -Snapshot $script:latest -AdapterId $selector.SelectedItem.Id
    if ($script:previous -eq $true -and $observation.Signal -ne $true) {
        $tray.ShowBalloonTip(5000, 'Confira sua VPN', 'O sinal acompanhado deixou de estar ativo. O monitor nao bloqueia a rede.', [Windows.Forms.ToolTipIcon]::Warning)
    }
    $script:previous = $observation.Signal
    $process = [Diagnostics.Process]::GetCurrentProcess()
    try { $memory = [math]::Round($process.WorkingSet64 / 1MB, 1) } finally { $process.Dispose() }
    $output.Text = @(
        "OBSERVACAO DA VPN`r`n$($observation.Text)"
        "FIREWALL`r`n$($script:latest.Firewall)"
        "MICROSOFT DEFENDER`r`n$($script:latest.Defender)"
        "Atualizado: $($script:latest.Time.ToString('HH:mm:ss')) | intervalo: ${IntervaloSegundos}s"
        "Memoria deste processo: $memory MB | sem historico salvo em disco"
    ) -join "`r`n`r`n"
}
$selector.Add_SelectedIndexChanged({
    $script:previous = $null
    if ($null -ne $script:latest) { Show-MonitorSnapshot }
})
$refresh.Add_Click({ $script:next = Get-Date })
$timer = New-Object Windows.Forms.Timer
$timer.Interval = 1000
$timer.Add_Tick({
    if ($null -ne $script:job) {
        if (-not $script:pending.IsCompleted) {
            if (((Get-Date) - $script:queryStarted).TotalSeconds -gt 30) {
                $output.Text = 'Consulta demorada. Estado atual desconhecido; dados anteriores nao devem ser considerados atuais.'
                $script:latest = $null
                $script:previous = $null
            }
            return
        }
        try {
            $result = @($script:job.EndInvoke($script:pending))
            if ($script:job.HadErrors -or $result.Count -ne 1) { throw 'Consulta incompleta' }
            $script:latest = $result[0]
            foreach ($adapter in $script:latest.Adapters) {
                if ($adapter.Id -notin @($selector.Items | ForEach-Object { $_.Id })) {
                    [void]$selector.Items.Add([pscustomobject]@{ Id=$adapter.Id; Label="$($adapter.Name) | $($adapter.Description)" })
                }
            }
            Show-MonitorSnapshot
        } catch {
            $output.Text = 'Consulta indisponivel. Estado atual desconhecido. Tente atualizar novamente.'
            $script:latest = $null
            $script:previous = $null
        } finally {
            $script:job.Dispose()
            $script:job = $null
            $script:next = (Get-Date).AddSeconds($IntervaloSegundos)
            $refresh.Enabled = $true
        }
    }
    if ((Get-Date) -lt $script:next) { return }
    $refresh.Enabled = $false
    $script:job = [PowerShell]::Create()
    [void]$script:job.AddScript('param($path); . $path; Get-PrivacySnapshot').AddArgument($collector)
    $script:queryStarted = Get-Date
    $script:pending = $script:job.BeginInvoke()
})
$timer.Start()
try { [void]$form.ShowDialog() }
finally {
    $timer.Stop(); $timer.Dispose()
    $tray.Visible = $false; $tray.Dispose(); $menu.Dispose()
    if ($null -ne $script:job) { $script:job.Stop(); $script:job.Dispose() }
    $form.Dispose()
}
