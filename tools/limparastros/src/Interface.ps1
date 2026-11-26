[CmdletBinding()]
param(
    [ValidateRange(1, 3)][int]$Nivel = 2,
    [switch]$DryRun,
    [switch]$Hardening,
    [ValidateRange(1, 7)][int]$OverwritePasses = 3,
    [switch]$Relatorio,
    [switch]$Demo
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Opcoes-Classicas.ps1')
$catalog = @(Get-Classicas)
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
$green = [System.Drawing.Color]::FromArgb(55, 255, 120)
$background = [System.Drawing.Color]::FromArgb(5, 10, 7)
$form = New-Object System.Windows.Forms.Form
$form.Text = 'LimpaRastros // Matrix'
$form.ClientSize = New-Object System.Drawing.Size(980, 680)
$form.MinimumSize = New-Object System.Drawing.Size(820, 580)
$form.AutoScaleMode = 'Dpi'
$form.StartPosition = 'CenterScreen'
$form.BackColor = $background
$form.ForeColor = $green
$form.Font = New-Object System.Drawing.Font('Consolas', 11)

$layout = New-Object System.Windows.Forms.TableLayoutPanel
$layout.Dock = 'Fill'
$layout.Padding = New-Object System.Windows.Forms.Padding(16)
$layout.ColumnCount = 1
$layout.RowCount = 8
foreach ($height in @(30, 46, 30, 230, 0, 28, 30, 52)) {
    $style = New-Object System.Windows.Forms.RowStyle
    if ($height -eq 0) { $style.SizeType = 'Percent'; $style.Height = 100 }
    else { $style.SizeType = 'Absolute'; $style.Height = $height }
    [void]$layout.RowStyles.Add($style)
}
$form.Controls.Add($layout)

$rain = New-Object System.Windows.Forms.Label
$rain.Dock = 'Fill'
$rain.ForeColor = [System.Drawing.Color]::FromArgb(20, 115, 52)
$rain.Font = New-Object System.Drawing.Font('Consolas', 10)
$layout.Controls.Add($rain, 0, 0)
$title = New-Object System.Windows.Forms.Label
$title.Text = '> LIMPA RASTROS_'
$title.Font = New-Object System.Drawing.Font('Consolas', 25, [System.Drawing.FontStyle]::Bold)
$title.Dock = 'Fill'
$layout.Controls.Add($title, 0, 1)
$mode = New-Object System.Windows.Forms.Label
$mode.Dock = 'Fill'
$mode.Text = 'MATRIX // PERFIL CONSERVADOR // ' + $(if ($Demo) { 'DEMONSTRACAO' } else { 'SIMULACAO POR PADRAO' })
$layout.Controls.Add($mode, 0, 2)
$settings = New-Object System.Windows.Forms.TableLayoutPanel
$settings.Dock = 'Fill'
$settings.ColumnCount = 2
$settings.RowCount = 3
[void]$settings.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 48)))
[void]$settings.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 52)))
[void]$settings.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Absolute', 36)))
[void]$settings.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Percent', 100)))
[void]$settings.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Absolute', 38)))
$profile = New-Object System.Windows.Forms.ComboBox
$profile.DropDownStyle = 'DropDownList'
$profile.Dock = 'Fill'
$profile.BackColor = $background
$profile.ForeColor = $green
[void]$profile.Items.Add('Conservador - temporarios antigos')
[void]$profile.Items.Add('Classico - privacidade personalizada')
$profile.SelectedIndex = 0
$settings.Controls.Add($profile, 0, 0)
$simulateBox = New-Object System.Windows.Forms.CheckBox
$simulateBox.Text = 'Simular (nao altera nada)'
$simulateBox.Checked = $true
$simulateBox.Dock = 'Fill'
$settings.Controls.Add($simulateBox, 1, 0)
$choices = New-Object System.Windows.Forms.CheckedListBox
$choices.Dock = 'Fill'
$choices.CheckOnClick = $true
$choices.BackColor = $background
$choices.ForeColor = $green
$choices.BorderStyle = 'FixedSingle'
$choices.Enabled = $false
foreach ($option in $catalog) { [void]$choices.Items.Add($option.Nome) }
$settings.Controls.Add($choices, 0, 1)
$impact = New-Object System.Windows.Forms.RichTextBox
$impact.Dock = 'Fill'
$impact.ReadOnly = $true
$impact.BackColor = $background
$impact.ForeColor = $green
$impact.BorderStyle = 'None'
$impact.Text = 'CONSERVADOR: somente .tmp com mais de 30 dias. Preserva as configuracoes e historicos dos aplicativos. No perfil Classico, marque apenas o que deseja limpar; selecione uma linha para ler seu impacto.'
$settings.Controls.Add($impact, 1, 1)
$acknowledge = New-Object System.Windows.Forms.CheckBox
$acknowledge.Text = 'Li os impactos das opcoes marcadas'
$acknowledge.Dock = 'Fill'
$acknowledge.Enabled = $false
$settings.Controls.Add($acknowledge, 0, 2)
$guide = New-Object System.Windows.Forms.Button
$guide.Text = 'Ler beneficios, riscos e limites'
$guide.Dock = 'Fill'
$guide.FlatStyle = 'Flat'
$settings.Controls.Add($guide, 1, 2)
$guide.Add_Click({
    $help = New-Object System.Windows.Forms.Form
    $help.Text = 'Beneficios, riscos e limites'
    $help.Size = New-Object System.Drawing.Size(800, 620)
    $help.StartPosition = 'CenterParent'
    $text = New-Object System.Windows.Forms.RichTextBox
    $text.Dock = 'Fill'; $text.ReadOnly = $true
    $text.Font = New-Object System.Drawing.Font('Consolas', 11)
    $text.BackColor = $background; $text.ForeColor = $green
    $text.Text = [IO.File]::ReadAllText((Join-Path (Split-Path $PSScriptRoot -Parent) 'docs/IMPACTOS.md'))
    $help.Controls.Add($text)
    [void]$help.ShowDialog($form)
    $help.Dispose()
})
$profile.Add_SelectedIndexChanged({
    $classic = $profile.SelectedIndex -eq 1
    $choices.Enabled = $classic
    $acknowledge.Enabled = $classic
    $acknowledge.Checked = $false
    $mode.Text = if ($classic) { 'MATRIX // CLASSICO PERSONALIZADO' } else { 'MATRIX // CONSERVADOR' }
    $impact.Text = if ($classic) { 'Selecione uma linha para ler o impacto. Marque somente as operacoes desejadas. Nada vem marcado. Os dois perfis verificam as protecoes do Windows.' } else { 'CONSERVADOR: limpa apenas .tmp antigos. As opcoes classicas marcadas nao serao executadas neste perfil.' }
})
$choices.Add_SelectedIndexChanged({
    if ($choices.SelectedIndex -ge 0) {
        $option = $catalog[$choices.SelectedIndex]
        $impact.Text = $option.Nome + "`r`n`r`n" + $option.Impacto
    }
})
$choices.Add_ItemCheck({ $acknowledge.Checked = $false })
$layout.Controls.Add($settings, 0, 3)
$terminal = New-Object System.Windows.Forms.RichTextBox
$terminal.Dock = 'Fill'
$terminal.BackColor = $background
$terminal.ForeColor = $green
$terminal.BorderStyle = 'None'
$terminal.ReadOnly = $true
$terminal.DetectUrls = $false
$terminal.Font = New-Object System.Drawing.Font('Consolas', 10)
$terminal.Text = "> Limpeza conservadora + verificacao de seguranca.`n> Somente temporarios .tmp antigos (30 dias). Arquivos em uso sao ignorados.`n> Busca, rede, backups, credenciais e aplicativos preservados.`n> Clique em INICIAR para continuar.`n"
$layout.Controls.Add($terminal, 0, 4)
$status = New-Object System.Windows.Forms.Label
$status.Dock = 'Fill'
$status.TextAlign = 'MiddleLeft'
$status.Text = 'Aguardando comando...'
$layout.Controls.Add($status, 0, 5)
$bar = New-Object System.Windows.Forms.ProgressBar
$bar.Dock = 'Fill'
$bar.Margin = New-Object System.Windows.Forms.Padding(0, 6, 0, 12)
$layout.Controls.Add($bar, 0, 6)
$button = New-Object System.Windows.Forms.Button
$button.Dock = 'Right'
$button.Width = 310
$button.Text = 'INICIAR SIMULACAO'
$button.FlatStyle = 'Flat'
$button.BackColor = [System.Drawing.Color]::FromArgb(10, 35, 19)
$button.ForeColor = $green
$footer = New-Object System.Windows.Forms.Panel
$footer.Dock = 'Fill'
$monitorButton = New-Object System.Windows.Forms.Button
$monitorButton.Text = 'MONITOR DE PRIVACIDADE'
$monitorButton.Dock = 'Left'
$monitorButton.Width = 280
$monitorButton.FlatStyle = 'Flat'
$monitorButton.Add_Click({
    $path = Join-Path $PSScriptRoot 'Monitor.ps1'
    Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -ArgumentList ('-NoProfile -STA -ExecutionPolicy Bypass -File "{0}"' -f $path)
})
$footer.Controls.Add($monitorButton)
$footer.Controls.Add($button)
$layout.Controls.Add($footer, 0, 7)
$simulateBox.Add_CheckedChanged({
    $button.Text = if ($simulateBox.Checked) { 'INICIAR SIMULACAO' } else { 'INICIAR LIMPEZA' }
})
$form.AcceptButton = $button
$script:running = $false
$script:finished = $false
$script:worker = $null
$script:seenInfo = 0
$script:seenProgress = 0
$script:hadWarning = $false
$script:clock = New-Object System.Diagnostics.Stopwatch
$script:random = New-Object System.Random

function Add-TerminalLine([string]$Text) {
    if ($Text -match '\[(WARN|ERROR)\]') { $script:hadWarning = $true }
    $terminal.AppendText($Text + [Environment]::NewLine)
    $terminal.SelectionStart = $terminal.TextLength
    $terminal.ScrollToCaret()
}

function Receive-TerminalRecord($Record) {
    if ($Record.Tags -contains 'LimpaRastros.Result') {
        if ($Record.MessageData.Erros -gt 0) { $script:hadWarning = $true }
        return
    }
    $message = $Record.MessageData
    if ([string]$message -match '\[(WARN|ERROR)\]') { $script:hadWarning = $true }
    $suffix = if ($message -is [System.Management.Automation.HostInformationMessage] -and $message.NoNewLine) { '' } else { [Environment]::NewLine }
    $terminal.AppendText([string]$message + $suffix)
    $terminal.SelectionStart = $terminal.TextLength
    $terminal.ScrollToCaret()
}

$button.Add_Click({
    if ($script:finished) { $form.Close(); return }
    $script:chosenProfile = if ($profile.SelectedIndex -eq 1) { 'Classico' } else { 'Conservador' }
    $ids = @()
    if ($script:chosenProfile -eq 'Classico') {
        $ids = @($choices.CheckedIndices | ForEach-Object { $catalog[$_].Id })
        if ($ids.Count -eq 0) { $status.Text = 'Marque ao menos uma opcao classica.'; return }
        if (-not $simulateBox.Checked -and -not $Demo -and -not $acknowledge.Checked) {
            $status.Text = 'Leia os impactos e marque a confirmacao antes de iniciar.'; return
        }
    }
    $script:isSimulation = $simulateBox.Checked
    $settings.Enabled = $false
    $button.Enabled = $false
    $button.Text = '[ EXECUTANDO... ]'
    $script:running = $true
    $script:clock.Start()
    $bar.Style = 'Marquee'
    $status.Text = 'Iniciando...'
    $script:worker = [PowerShell]::Create()
    $script:uiRunspace = [runspacefactory]::CreateRunspace()
    $script:uiRunspace.ApartmentState = 'STA'
    $script:uiRunspace.ThreadOptions = 'ReuseThread'
    $script:uiRunspace.Open()
    $script:worker.Runspace = $script:uiRunspace
    [void]$script:worker.AddScript({
        param($path, $level, $simulate, $harden, $passes, $report, $demo, $chosenProfile, $ids)
        $InformationPreference = 'Continue'
        $ProgressPreference = 'Continue'
        if ($demo) {
            foreach ($step in 1..4) {
                Write-Progress -Activity 'Demonstracao da interface' -Status "Etapa $step de 4" -PercentComplete (($step - 1) * 25)
                Write-Host "[DEMO] Visualizando etapa $step de 4. Nenhum arquivo sera alterado."
                Start-Sleep -Milliseconds 450
            }
            return
        }
        & $path -Nivel $level -DryRun:$simulate -Executar:(-not $simulate) -Hardening:$harden -OverwritePasses $passes -Relatorio:$report -Perfil $chosenProfile -Opcoes $ids
    }).AddArgument((Join-Path $PSScriptRoot 'Invoke-LimpaRastros.ps1')).AddArgument($Nivel).AddArgument([bool]$script:isSimulation).AddArgument([bool]$Hardening).AddArgument($OverwritePasses).AddArgument([bool]$Relatorio).AddArgument([bool]$Demo).AddArgument($script:chosenProfile).AddArgument($ids)
    $script:pending = $script:worker.BeginInvoke()
})

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 200
$timer.Add_Tick({
    $lines = foreach ($row in 1..3) {
        -join (1..100 | ForEach-Object { '01.:     ABCDEF'[$script:random.Next(14)] })
    }
    $rain.Text = $lines -join "`n"
    if (-not $script:running) { return }
    $info = $script:worker.Streams.Information
    while ($script:seenInfo -lt $info.Count) {
        Receive-TerminalRecord $info[$script:seenInfo]
        $script:seenInfo++
    }
    $progress = $script:worker.Streams.Progress
    while ($script:seenProgress -lt $progress.Count) {
        $record = $progress[$script:seenProgress]
        if ($record.PercentComplete -ge 0) {
            $bar.Style = 'Continuous'
            $bar.Value = [Math]::Min(100, $record.PercentComplete)
        }
        $script:stage = $record.StatusDescription
        $script:seenProgress++
    }
    $status.Text = "$($script:stage)  //  $($script:clock.Elapsed.ToString('mm\:ss'))"
    if (-not $script:pending.IsCompleted) { return }
    $failure = $null
    try { [void]$script:worker.EndInvoke($script:pending) }
    catch { $failure = $_.Exception.Message }
    if ($script:worker.Streams.Error.Count -gt 0) {
        foreach ($problem in $script:worker.Streams.Error) { Add-TerminalLine "[ERROR] $problem" }
        $script:hadWarning = $true
    }
    # Drain final messages written between the last poll and completion.
    while ($script:seenInfo -lt $info.Count) {
        Receive-TerminalRecord $info[$script:seenInfo]
        $script:seenInfo++
    }
    $script:running = $false
    $script:finished = $true
    $script:clock.Stop()
    $bar.Style = 'Continuous'
    if ($failure) {
        Add-TerminalLine "[ERROR] $failure"
        $status.Text = 'Execucao interrompida. Confira os detalhes acima.'
    } else {
        $bar.Value = 100
        $status.Text = if ($Demo) { 'Demonstracao concluida. Nada foi apagado.' }
            elseif ($script:isSimulation -and $script:hadWarning) { 'Simulacao com avisos. Confira os detalhes acima.' }
            elseif ($script:isSimulation) { 'Simulacao concluida. Nada foi apagado.' }
            elseif ($script:hadWarning) { 'Limpeza concluida com avisos. Confira os detalhes acima.' }
            else { "Limpeza concluida: $script:chosenProfile." }
    }
    $button.Text = '[ CLIQUE PARA SAIR ]'
    $button.Enabled = $true
    $button.Focus()
    $script:worker.Dispose()
    $script:uiRunspace.Dispose()
    $script:worker = $null
})
$form.Add_FormClosing({
    param($sender, $eventArgs)
    if ($script:running) {
        $eventArgs.Cancel = $true
        $status.Text = 'Aguarde a etapa em andamento terminar para sair.'
    }
})
$timer.Start()
try { [void]$form.ShowDialog() }
finally { $timer.Stop(); $timer.Dispose(); $form.Dispose() }
