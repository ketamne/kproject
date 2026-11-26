# Shared functions only: importing this file performs no cleanup.
function Log {
    param([string]$Msg, [string]$T = 'INFO')
    $line = '[{0}][{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $T, $Msg
    $color = if ($T -eq 'WARN') { 'Yellow' } elseif ($T -eq 'ERROR') { 'Red' } else { 'Green' }
    Write-Host $line -ForegroundColor $color
    $script:Log.Add($line)
}

function Test-PlainPath {
    param([string]$Path)
    # Check every existing ancestor, including the selected root.
    $current = [IO.Path]::GetFullPath($Path)
    while ($current) {
        $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
        $parent = [IO.Directory]::GetParent($current)
        if ($null -eq $parent) { break }
        $current = $parent.FullName
    }
    return $true
}

function Get-OldTemporaryFile {
    param([string]$Root, [datetime]$Cutoff)
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { return }
    if (-not (Test-PlainPath $Root)) { throw 'Pasta temporaria redirecionada: limpeza ignorada.' }
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push([IO.Path]::GetFullPath($Root))
    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        try {
            if (-not (Test-PlainPath $directory)) { continue }
            foreach ($item in Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop) {
                if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                if ($item.Attributes -band ([IO.FileAttributes]::System -bor [IO.FileAttributes]::ReadOnly)) { continue }
                if ($item.PSIsContainer) { $pending.Push($item.FullName); continue }
                if ($item.Extension -ine '.tmp') { continue }
                if ($item.LastWriteTime -lt $Cutoff -and $item.CreationTime -lt $Cutoff -and $item.LastAccessTime -lt $Cutoff) { $item }
            }
        } catch { $script:Stats.Ignorados++ }
    }
}

function Remove-OldTemporaryFile {
    param([string]$Path, [string]$Root, [datetime]$Cutoff)
    $full = [IO.Path]::GetFullPath($Path)
    $boundary = [IO.Path]::GetFullPath($Root).TrimEnd('\') + '\'
    if (-not $full.StartsWith($boundary, [StringComparison]::OrdinalIgnoreCase)) { throw 'Arquivo fora da pasta autorizada.' }
    $handle = $null
    try {
        if (-not (Test-PlainPath $full)) { $script:Stats.Ignorados++; return }
        $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
        if ($item.PSIsContainer -or $item.Extension -ine '.tmp' -or
            ($item.Attributes -band ([IO.FileAttributes]::System -bor [IO.FileAttributes]::ReadOnly)) -or
            $item.LastWriteTime -ge $Cutoff -or $item.CreationTime -ge $Cutoff -or $item.LastAccessTime -ge $Cutoff) {
            $script:Stats.Ignorados++; return
        }
        $script:Stats.Candidatos++
        $script:Stats.BytesCandidatos += $item.Length
        if ($DryRun) { return }
        # Exclusive handle: skip files held open by applications. Delete the same
        # handle on close, with no overwrite and no path-based recursive deletion.
        $handle = [IO.FileStream]::new($full, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite,
            [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
        $bytes = $handle.Length
        $handle.Dispose()
        $handle = $null
        $script:Stats.Arquivos++
        $script:Stats.Bytes += $bytes
    } catch {
        $script:Stats.Ignorados++
    } finally { if ($null -ne $handle) { $handle.Dispose() } }
}

function Show-SecurityStatus {
    Log 'Verificacao somente de leitura; nenhuma protecao sera reconfigurada.'
    try {
        $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
        if ($profiles.Count -eq 0) { throw 'Sem dados' }
        if (@($profiles | Where-Object { -not $_.Enabled }).Count) { Log 'Ha perfil de firewall desativado. Confira Seguranca do Windows.' 'WARN' }
        else { Log 'Firewall habilitado nos perfis consultados.' 'OK' }
    } catch { Log 'Nao foi possivel verificar o firewall nesta sessao.' 'WARN' }
    try {
        $defender = Get-MpComputerStatus -ErrorAction Stop
        if ($defender.AntivirusEnabled -and $defender.RealTimeProtectionEnabled) { Log 'Microsoft Defender com protecao em tempo real habilitada.' 'OK' }
        else { Log 'Defender nao esta ativo por completo; confira se outro antivirus esta protegendo o computador.' 'WARN' }
    } catch { Log 'Status do antivirus indisponivel nesta sessao.' 'WARN' }
    Log 'Privacidade: revise o ID de publicidade e os dados de diagnostico opcionais nas Configuracoes do Windows.'
    Log 'Criptografia do dispositivo e atualizacoes devem ser conferidas nas Configuracoes; nao foram alteradas.'
}

