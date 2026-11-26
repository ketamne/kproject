$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../src/PrivacyStatus.ps1')
function Assert($Condition, $Message) { if (-not $Condition) { throw $Message } }
$snapshot = [pscustomobject]@{ Adapters=@(); Vpns=@(); VpnQueries=2 }
$result = Get-VpnObservation $snapshot
Assert ($null -eq $result.Signal) 'No evidence incorrectly considered connected or disconnected'
$snapshot.Adapters = @([pscustomobject]@{Id='vpn';Up=$true})
$result = Get-VpnObservation $snapshot 'vpn'
Assert ($result.Signal -and $result.Text -match 'nao confirma') 'Adapter up falsely guarantees protection'
$snapshot.Adapters[0].Up = $false
Assert ((Get-VpnObservation $snapshot 'vpn').Signal -eq $false) 'Down transition missed'
Assert ((Get-VpnObservation $snapshot 'missing').Signal -eq $false) 'Missing selected adapter not detected'
$snapshot.Vpns = @([pscustomobject]@{Connected=$true;Split=$true})
$result = Get-VpnObservation $snapshot
Assert ($result.Signal -and $result.Text -match 'Split tunneling') 'Split tunnel warning missing'
$snapshot.Vpns = @()
$snapshot.VpnQueries = 0
Assert ((Get-VpnObservation $snapshot).Text -match 'indisponivel') 'Unavailable query hidden'
function Get-VpnConnection { throw 'unavailable' }
function Get-NetFirewallProfile { throw 'unavailable' }
function Get-MpComputerStatus { throw 'unavailable' }
$result = Get-PrivacySnapshot
Assert ($result.VpnQueries -eq 0 -and $result.Firewall -eq 'Indisponivel') 'Probe failures reported as healthy'
'PASS: VPN observations, adapter loss, split tunneling and unavailable probes.'
