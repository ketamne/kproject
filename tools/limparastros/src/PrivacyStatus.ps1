# Read-only local observations. No traffic interception or external requests.
function Get-PrivacySnapshot {
    $adapters = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object {
        [pscustomobject]@{ Id=$_.Id; Name=$_.Name; Description=$_.Description; Up=($_.OperationalStatus -eq 'Up') }
    })
    $vpns = @()
    $vpnQueries = 0
    foreach ($allUsers in @($false, $true)) {
        try {
            $vpns += @(Get-VpnConnection -AllUserConnection:$allUsers -ErrorAction Stop | ForEach-Object {
                [pscustomobject]@{ Name=$_.Name; Connected=($_.ConnectionStatus -eq 'Connected'); Split=[bool]$_.SplitTunneling }
            })
            $vpnQueries++
        } catch { }
    }
    $firewall = 'Indisponivel'
    try {
        $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
        if ($profiles.Count) {
            $firewall = if (@($profiles | Where-Object { -not $_.Enabled }).Count) { 'Ha perfil desativado' } else { 'Perfis consultados habilitados' }
        }
    } catch { }
    $defender = 'Indisponivel; confira o antivirus instalado'
    try {
        $state = Get-MpComputerStatus -ErrorAction Stop
        $defender = if ($state.AntivirusEnabled -and $state.RealTimeProtectionEnabled) { 'Protecao em tempo real habilitada' } else { 'Protecao incompleta; confira se usa outro antivirus' }
    } catch { }
    [pscustomobject]@{ Time=Get-Date; Adapters=$adapters; Vpns=$vpns; VpnQueries=$vpnQueries; Firewall=$firewall; Defender=$defender }
}

function Get-VpnObservation {
    param($Snapshot, [string]$AdapterId)
    if ($AdapterId) {
        $adapter = @($Snapshot.Adapters | Where-Object { $_.Id -eq $AdapterId })
        if ($adapter.Count -eq 0) {
            return [pscustomobject]@{ Signal=$false; Text='Adaptador selecionado ausente. Confira a VPN.' }
        }
        if ($adapter[0].Up) {
            return [pscustomobject]@{ Signal=$true; Text='Adaptador selecionado ativo. Isso nao confirma tunel ou trafego protegido.' }
        }
        return [pscustomobject]@{ Signal=$false; Text='Adaptador selecionado inativo. Confira a VPN.' }
    }
    $connected = @($Snapshot.Vpns | Where-Object { $_.Connected })
    if ($connected.Count) {
        $text = 'Windows informa VPN nativa conectada; cobertura do trafego nao verificada.'
        if (@($connected | Where-Object { $_.Split }).Count) { $text += ' Split tunneling habilitado em uma conexao.' }
        return [pscustomobject]@{ Signal=$true; Text=$text }
    }
    $text = 'Nenhuma VPN nativa conectada observada. Para outro cliente, selecione seu adaptador.'
    if ($Snapshot.VpnQueries -lt 2) { $text += ' Consulta nativa incompleta ou indisponivel.' }
    [pscustomobject]@{ Signal=$null; Text=$text }
}
