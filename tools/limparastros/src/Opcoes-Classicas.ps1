# Catalog shared by the UI and execution engine. Loading this file does not clean anything.
function Get-Classicas {
    @(
        [pscustomobject]@{ Id='Recentes'; Nome='Recentes e Jump Lists'; Impacto='Apaga listas de arquivos recentes e pode remover itens fixados nas Jump Lists. Os documentos originais permanecem.' }
        [pscustomobject]@{ Id='MRU'; Nome='Historicos do Explorer e Executar'; Impacto='Remove sugestoes de caminhos, buscas e comandos do Win+R. Voce precisara digita-los novamente.' }
        [pscustomobject]@{ Id='ShellBags'; Nome='Preferencias de pastas (ShellBags)'; Impacto='Redefine visualizacao, ordenacao e outras preferencias de pastas do Explorer.' }
        [pscustomobject]@{ Id='Temporarios'; Nome='Temporarios amplos do usuario'; Impacto='Remove arquivos de qualquer extensao em Temp, sem limite de idade. Pode prejudicar instalacoes e recuperacao de trabalho nao salvo. Feche os aplicativos.' }
        [pscustomobject]@{ Id='Lixeira'; Nome='Esvaziar lixeira'; Impacto='Remove os itens da lixeira. A restauracao normal pela lixeira deixa de ser possivel.' }
        [pscustomobject]@{ Id='Clipboard'; Nome='Limpar conteudo atual do clipboard'; Impacto='O conteudo copiado deixa de poder ser colado. Nao limpa o historico Win+V nem dados sincronizados.' }
        [pscustomobject]@{ Id='Miniaturas'; Nome='Cache de miniaturas e icones'; Impacto='O Explorer pode carregar imagens e icones mais lentamente enquanto recria o cache. Arquivos em uso serao ignorados.' }
        [pscustomobject]@{ Id='RDP'; Nome='Historico e cache do cliente RDP'; Impacto='Remove a lista de servidores e imagens em cache. Pode exigir digitar os enderecos de novo; nao desativa o acesso remoto nem apaga senhas.' }
        [pscustomobject]@{ Id='HistoricoPS'; Nome='Historico de comandos do PowerShell'; Impacto='Remove o historico persistido do usuario; comandos deixam de aparecer nas sugestoes. Sessoes abertas podem grava-lo novamente. Os logs de seguranca sao preservados.' }
        [pscustomobject]@{ Id='WER'; Nome='Relatorios de erros do usuario'; Impacto='Remove relatorios locais de falhas. Isso pode dificultar o diagnostico de problemas pelos aplicativos e pelo suporte.' }
        [pscustomobject]@{ Id='Dumps'; Nome='Crash dumps do usuario'; Impacto='Remove arquivos usados para investigar travamentos. Pode impedir a analise de falhas antigas.' }
        [pscustomobject]@{ Id='WebCache'; Nome='Cache web compartilhado do Windows'; Impacto='Pode afetar sessoes e conteudo offline de aplicativos que usam componentes web do Windows. Nao ha garantia de preservar todos os logins desses aplicativos.' }
    )
}

function Get-ClassicFiles {
    param([string]$Root)
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { return }
    if (-not (Test-PlainPath $Root)) { throw 'Caminho redirecionado: operacao ignorada.' }
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push([IO.Path]::GetFullPath($Root))
    while ($pending.Count) {
        $directory = $pending.Pop()
        try {
            if (-not (Test-PlainPath $directory)) { continue }
            foreach ($item in Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop) {
                if ($item.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::System -bor [IO.FileAttributes]::ReadOnly)) { continue }
                if ($item.PSIsContainer) { $pending.Push($item.FullName) } else { $item }
            }
        } catch { $script:Stats.Ignorados++ }
    }
}

function Remove-ClassicFile {
    param([string]$Path, [string]$Root)
    $full = [IO.Path]::GetFullPath($Path)
    $boundary = [IO.Path]::GetFullPath($Root).TrimEnd('\') + '\'
    if (-not $full.StartsWith($boundary, [StringComparison]::OrdinalIgnoreCase)) { throw 'Arquivo fora do alvo selecionado.' }
    $handle = $null
    try {
        if (-not (Test-PlainPath $full)) { $script:Stats.Ignorados++; return }
        $item = Get-Item -LiteralPath $full -Force
        if ($item.PSIsContainer -or ($item.Attributes -band ([IO.FileAttributes]::ReadOnly -bor [IO.FileAttributes]::System))) { $script:Stats.Ignorados++; return }
        $script:Stats.Candidatos++
        $script:Stats.BytesCandidatos += $item.Length
        if ($DryRun) { return }
        $handle = [IO.FileStream]::new($full, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite,
            [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
        $bytes = $handle.Length
        $handle.Dispose(); $handle = $null
        $script:Stats.Arquivos++; $script:Stats.Bytes += $bytes
    } catch { $script:Stats.Ignorados++ }
    finally { if ($null -ne $handle) { $handle.Dispose() } }
}

function Clear-ClassicFolder {
    param([string]$Root, [string]$Filter = '*')
    foreach ($file in Get-ClassicFiles $Root) {
        if ($file.Name -like $Filter) { Remove-ClassicFile -Path $file.FullName -Root $Root }
    }
}

function Clear-ClassicRegistry {
    param([string]$Path, [switch]$Tree)
    $allowed = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths'
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery'
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU'
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU'
        'HKCU:\Software\Microsoft\Windows\Shell\Bags'
        'HKCU:\Software\Microsoft\Windows\Shell\BagMRU'
        'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags'
        'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU'
        'HKCU:\Software\Microsoft\Terminal Server Client\Servers'
        'HKCU:\Software\Microsoft\Terminal Server Client\Default'
    )
    if ($Path -notin $allowed) { throw 'Registro fora dos alvos explicitamente permitidos.' }
    if (-not (Test-Path -LiteralPath $Path)) { return }
    if ($DryRun) { Log '[SIMULACAO] Historico/preferencia selecionado seria removido.'; return }
    if ($Tree) {
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
        $script:Stats.Registros++
    } else {
        foreach ($name in (Get-Item -LiteralPath $Path).Property) {
            Remove-ItemProperty -LiteralPath $Path -Name $name -Force -ErrorAction Stop
            $script:Stats.Registros++
        }
    }
}

function Invoke-Classicas {
    param([string[]]$Ids)
    $catalog = @(Get-Classicas)
    foreach ($id in $Ids) { if ($id -notin $catalog.Id) { throw "Opcao desconhecida: $id" } }
    $selected = @($catalog | Where-Object { $_.Id -in $Ids })
    $index = 0
    foreach ($option in $selected) {
        Write-Progress -Activity 'LimpaRastros' -Status "Classico: $($option.Nome)" -PercentComplete ([int](80 * $index / [Math]::Max(1, $selected.Count)))
        Log "$($option.Nome): $($option.Impacto)"
        try {
            switch ($option.Id) {
                'Recentes' { Clear-ClassicFolder (Join-Path $env:APPDATA 'Microsoft\Windows\Recent') }
                'MRU' {
                    foreach ($key in @('RunMRU', 'TypedPaths', 'WordWheelQuery')) {
                        Clear-ClassicRegistry "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\$key"
                    }
                    foreach ($key in @('LastVisitedPidlMRU', 'OpenSavePidlMRU')) {
                        Clear-ClassicRegistry "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\$key" -Tree
                    }
                }
                'ShellBags' {
                    foreach ($base in @('HKCU:\Software\Microsoft\Windows\Shell', 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell')) {
                        foreach ($key in @('Bags', 'BagMRU')) { Clear-ClassicRegistry "$base\$key" -Tree }
                    }
                }
                'Temporarios' { Clear-ClassicFolder (Join-Path $env:LOCALAPPDATA 'Temp') }
                'Lixeira' { if (-not $DryRun) { Clear-RecycleBin -Force -ErrorAction Stop } }
                'Clipboard' {
                    if (-not $DryRun) { Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::Clear() }
                }
                'Miniaturas' {
                    $root = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\Explorer'
                    Clear-ClassicFolder $root 'thumbcache_*.db'
                    Clear-ClassicFolder $root 'iconcache_*.db'
                }
                'RDP' {
                    Clear-ClassicFolder (Join-Path $env:LOCALAPPDATA 'Microsoft\Terminal Server Client\Cache')
                    Clear-ClassicRegistry 'HKCU:\Software\Microsoft\Terminal Server Client\Servers' -Tree
                    Clear-ClassicRegistry 'HKCU:\Software\Microsoft\Terminal Server Client\Default'
                }
                'HistoricoPS' {
                    $root = Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine'
                    Clear-ClassicFolder $root '*_history.txt'
                }
                'WER' { Clear-ClassicFolder (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\WER') }
                'Dumps' { Clear-ClassicFolder (Join-Path $env:LOCALAPPDATA 'CrashDumps') }
                'WebCache' {
                    foreach ($folder in @('INetCache', 'WebCache')) { Clear-ClassicFolder (Join-Path $env:LOCALAPPDATA "Microsoft\Windows\$folder") }
                }
            }
            if ($DryRun) { Log "[SIMULACAO] $($option.Nome): nenhuma alteracao." }
            else { Log "$($option.Nome): etapa encerrada; veja os itens ignorados no resumo." }
        } catch { $script:Stats.Erros++; Log "$($option.Nome): $($_.Exception.Message)" 'ERROR' }
        $index++
    }
}
