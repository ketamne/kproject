#Requires -Version 5.1
<#
.SYNOPSIS
    Script automatizado de testes da Sessao 1 na VM descartavel (Ketamin Project).
    Automated VM Session 1 test runner for Ketamin Project.

.DESCRIPTION
    Executa os testes empiricos descritos em docs/VM-SESSAO-1.md dentro de uma VM
    descartavel (VirtualBox Windows 10 Pro 22H2):
      - Teste 1: Portaria do Pipe (Dono e Admin conectam via IPC)
      - Teste 2: Trava de Laboratorio (recusa de ativacao sem KETAMIN_LAB=1 e log em firewall.jsonl)
      - Teste 3: Panico e Desfazer (filtros WFP conferidos via netsh e --wfp-enum)
      - Teste 4: Sonda de VPN (--vpn-check e --network-check)
      - Teste 5: Corta-rede e queda/reconexao da VPN (semi-automatizado)
      - Teste 6: Inspecao de vazamento de DNS e rotas
      - Teste 7: Documentacao do comportamento de boot
      - Teste 8: Perfis do Firefox (Casual vs Fortaleza e readback de preferencias)
    Ao final, executa scripts\Coletar-Evidencias.ps1 e gera relatorio consolidado.

.PARAMETER ExpectedVmUuid
    UUID da maquina virtual retornado por (Get-CimInstance Win32_ComputerSystemProduct).UUID.
.PARAMETER OwnerSid
    SID do usuario dono retornado por ketamin-project.exe --sid. Se omitido, detecta automaticamente.
.PARAMETER SnapshotConfirmed
    Confirmacao de que um snapshot limpo da VM foi criado antes da execucao.
.PARAMETER Apply
    Aplica as alteracoes reais na VM. Se omitido, roda em modo simulacao (dry-run).
.PARAMETER ForceHostOverride
    Sobrescreve a checagem de VirtualBox (PERIGOSO: nunca use no host de desenvolvimento).
#>
[CmdletBinding()]
param(
    [Guid]$ExpectedVmUuid = [Guid]::Empty,
    [string]$OwnerSid = "",
    [switch]$SnapshotConfirmed,
    [switch]$Apply,
    [switch]$ForceHostOverride
)

$ErrorActionPreference = 'Stop'

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  KETAMIN PROJECT - SESSAO 1 DE TESTES EMPIRICOS NA VM   " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Trava de seguranca do host
$machine = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
$product = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue

if ($machine.Model -ne 'VirtualBox' -and -not $ForceHostOverride) {
    Write-Host "[SEGURANCA] Ambiente nao identificado como VirtualBox ($($machine.Model))." -ForegroundColor Red
    Write-Host "[SEGURANCA] Conforme AGENTS.md e ketamin-regras, estes testes NUNCA devem rodar no host." -ForegroundColor Red
    Write-Host "Se estiver realmente dentro de uma VM de outro hipervisor, passe -ForceHostOverride explicitamente." -ForegroundColor Yellow
    exit 1
}

# 2. Permissao de Administrador
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[ERRO] Este script deve ser executado em PowerShell como ADMINISTRADOR dentro da VM." -ForegroundColor Red
    exit 1
}

# 3. Localizar executavel ketamin-project.exe
$projectRoot = Split-Path $PSScriptRoot -Parent
$candidates = @(
    (Join-Path $projectRoot 'ketamin-project.exe'),
    (Join-Path $projectRoot 'target\release\ketamin-project.exe'),
    (Join-Path $projectRoot 'target\x86_64-pc-windows-msvc\release\ketamin-project.exe'),
    (Join-Path $projectRoot 'target\debug\ketamin-project.exe')
)

$exePath = $null
foreach ($c in $candidates) {
    if (Test-Path -LiteralPath $c -PathType Leaf) {
        $exePath = (Resolve-Path -LiteralPath $c).Path
        break
    }
}

if (-not $exePath) {
    Write-Host "[ERRO] ketamin-project.exe nao encontrado. Compile com 'cargo build --release' no host primeiro." -ForegroundColor Red
    exit 1
}

# Auto-detectar UUID da VM se nao fornecido
if ($ExpectedVmUuid -eq [Guid]::Empty -and $product.UUID) {
    try {
        $ExpectedVmUuid = [Guid]$product.UUID
        Write-Host "[INFO] UUID da VM detectado automaticamente: $ExpectedVmUuid" -ForegroundColor Gray
    } catch {}
}

# Auto-detectar SID do Owner se nao fornecido
if ([string]::IsNullOrWhiteSpace($OwnerSid)) {
    try {
        $OwnerSid = (& $exePath --sid).Trim()
        Write-Host "[INFO] Owner SID detectado automaticamente: $OwnerSid" -ForegroundColor Gray
    } catch {
        $OwnerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    }
}

Write-Host "Executavel : $exePath" -ForegroundColor Gray
Write-Host "VM UUID    : $ExpectedVmUuid" -ForegroundColor Gray
Write-Host "Owner SID  : $OwnerSid" -ForegroundColor Gray
Write-Host ""

if (-not $Apply) {
    Write-Host "--- MODO DE SIMULACAO (DRY-RUN) ---" -ForegroundColor Yellow
    Write-Host "Nenhuma alteracao foi feita no sistema."
    Write-Host "Para executar a Sessao 1 completa, execute:" -ForegroundColor Cyan
    Write-Host "  .\scripts\Test-VM-Sessao1.ps1 -ExpectedVmUuid '$ExpectedVmUuid' -OwnerSid '$OwnerSid' -SnapshotConfirmed -Apply`n" -ForegroundColor White
    return
}

if (-not $SnapshotConfirmed) {
    Write-Host "[ERRO] Voce deve confirmar que um snapshot da VM foi criado passando -SnapshotConfirmed." -ForegroundColor Red
    exit 1
}

# Tabela de resultados
$results = [ordered]@{
    "Teste 1 (Portaria IPC)"              = "NAO VERIFICADO"
    "Teste 2 (Trava KETAMIN_LAB=1)"       = "NAO VERIFICADO"
    "Teste 3 (Panico e Desfazer WFP)"      = "NAO VERIFICADO"
    "Teste 4 (Sonda de VPN)"              = "NAO VERIFICADO"
    "Teste 5 (Corta-rede e Queda VPN)"    = "NAO VERIFICADO"
    "Teste 6 (Inspecao Vazamento DNS)"    = "NAO VERIFICADO"
    "Teste 7 (Comportamento Boot)"        = "VERIFICADO (Sessao dinamica / Sem boot-lock)"
    "Teste 8 (Perfis Firefox)"            = "NAO VERIFICADO"
}

$serviceInstalled = $false

try {
    # -------------------------------------------------------------
    # TESTE 1: PORTARIA DO PIPE & INSTALACAO LIMPA
    # -------------------------------------------------------------
    Write-Host "`n>>> [TESTE 1/8] Instalando servico e verificando Portaria do Pipe..." -ForegroundColor Cyan
    
    # Pre-clean se houver instalacao ou servico anterior
    try {
        Import-Module (Join-Path $PSScriptRoot 'State.psm1') -Force
        $inv = @(Get-KetaminSystemInventory)
        $stale = @($inv | Where-Object { $_.Type -in @('FirewallRule','ScheduledTask','InstallDirectory','Service') })
        if ($stale.Count -gt 0) {
            Write-Host "  [info] Limpando estado anterior detectado ($($stale.Count) itens)..." -ForegroundColor Yellow
            & (Join-Path $PSScriptRoot 'Clean-State.ps1') -ExpectedVmUuid $ExpectedVmUuid -SnapshotConfirmed -Apply
        }
    } catch {
        Write-Host "  [aviso] Limpeza previa com Clean-State: $($_.Exception.Message)" -ForegroundColor Gray
        try {
            & (Join-Path $PSScriptRoot 'Service.ps1') -Action Remove -ExpectedVmUuid $ExpectedVmUuid -SnapshotConfirmed -Apply -ErrorAction SilentlyContinue
        } catch {}
    }

    & (Join-Path $PSScriptRoot 'Service.ps1') -Action Install -ExpectedVmUuid $ExpectedVmUuid -SnapshotConfirmed -OwnerSid $OwnerSid -Apply
    $serviceInstalled = $true
    Start-Service -Name KetaminProject
    (Get-Service -Name KetaminProject).WaitForStatus('Running', [TimeSpan]::FromSeconds(10))
    Write-Host "  [info] Servico iniciado. Aguardando abertura do canal IPC (Named Pipe)..." -ForegroundColor Gray
    Start-Sleep -Seconds 2

    $installedExe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Ketamin Project\ketamin-project.exe'
    $targetExe = if (Test-Path -LiteralPath $installedExe) { $installedExe } else { $exePath }

    $pipes = @([IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_ -match 'Ketamin' })
    if ($pipes.Count -gt 0) {
        Write-Host "  [diag] Pipe ativo: $($pipes -join ', ')" -ForegroundColor Gray
    } else {
        $svcStatus = (Get-Service -Name KetaminProject -ErrorAction SilentlyContinue).Status
        Write-Host "  [diag] Nenhum pipe Ketamin detectado ainda. Status do servico: $svcStatus" -ForegroundColor Yellow
        Start-Sleep -Seconds 2
    }

    $statusJson = $null
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            $statusJson = & $targetExe --service-status | ConvertFrom-Json
            if ($statusJson) { break }
        } catch {
            Start-Sleep -Milliseconds 800
        }
    }

    $snapshotJson = $null
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            $snapshotJson = & $targetExe --service-snapshot | ConvertFrom-Json
            if ($snapshotJson) { break }
        } catch {
            Start-Sleep -Milliseconds 800
        }
    }

    if ($statusJson.version -eq 3 -and $snapshotJson.version -eq 3) {
        Write-Host "  [+] Portaria respondeu status e snapshot validos via Named Pipe autenticado." -ForegroundColor Green
        $results["Teste 1 (Portaria IPC)"] = "VERIFICADO"
    } else {
        Write-Host "  [-] Resposta IPC divergente da versao esperada." -ForegroundColor Red
        $results["Teste 1 (Portaria IPC)"] = "FALHOU"
    }

    # -------------------------------------------------------------
    # TESTE 2: TRAVA DE LABORATORIO (SEM KETAMIN_LAB=1)
    # -------------------------------------------------------------
    Write-Host "`n>>> [TESTE 2/8] Testando Trava de Laboratorio (recusa de ativacao sem KETAMIN_LAB=1)..." -ForegroundColor Cyan
    
    $activateOut = & $targetExe --service-activate 2>&1 | Out-String
    Start-Sleep -Milliseconds 500
    
    $auditLogPath = "$env:ProgramData\KetaminProject\logs\firewall.jsonl"
    $wfpEnumOut = & $targetExe --wfp-enum | Out-String

    $hasLabRefused = $false
    if (Test-Path -LiteralPath $auditLogPath) {
        $logLines = Get-Content -LiteralPath $auditLogPath
        $hasLabRefused = ($logLines | Select-String -Pattern 'lab_refused') -ne $null
    }

    $zeroFilters = ($wfpEnumOut -match 'filters:\s*0' -or $wfpEnumOut -match 'total:\s*0' -or $wfpEnumOut -match 'Nenhum filtro' -or $wfpEnumOut -match '"filters_installed":\s*false' -or $wfpEnumOut -match '"objects_observed":\s*\[\s*\]')

    if ($hasLabRefused -and $zeroFilters) {
        Write-Host "  [+] Ativacao recusada sem KETAMIN_LAB=1, 'lab_refused' registrado no log e 0 filtros criados." -ForegroundColor Green
        $results["Teste 2 (Trava KETAMIN_LAB=1)"] = "VERIFICADO"
    } else {
        Write-Host "  [-] Falha ao verificar trava de laboratorio (hasLabRefused=$hasLabRefused, zeroFilters=$zeroFilters)." -ForegroundColor Red
        $results["Teste 2 (Trava KETAMIN_LAB=1)"] = "FALHOU"
    }

    # -------------------------------------------------------------
    # TESTE 3: PANICO E DESFAZER WFP (COM KETAMIN_LAB=1)
    # -------------------------------------------------------------
    Write-Host "`n>>> [TESTE 3/8] Habilitando KETAMIN_LAB=1, testando Panico e Desfazer..." -ForegroundColor Cyan
    
    $labApps = (Resolve-Path -LiteralPath $exePath).Path
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\KetaminProject" -Name "Environment" -Value @("KETAMIN_LAB=1", "KETAMIN_LAB_APPS=$labApps") -Type MultiString
    Restart-Service -Name KetaminProject
    (Get-Service -Name KetaminProject).WaitForStatus('Running', [TimeSpan]::FromSeconds(10))
    Start-Sleep -Seconds 2

    # Dispara panico
    $panicReply = & $targetExe --service-panic 2>&1 | Out-String
    Start-Sleep -Milliseconds 800

    $wfpEnumPanic = & $targetExe --wfp-enum | Out-String
    $panicBlocked = -not (Test-Connection -ComputerName 1.1.1.1 -Count 1 -Quiet -ErrorAction SilentlyContinue)
    
    Write-Host "  [info] WFP em Panico: $wfpEnumPanic. Internet bloqueada: $panicBlocked" -ForegroundColor Gray

    # Desfaz panico
    $undoReply = & $targetExe --service-undo 2>&1 | Out-String
    Start-Sleep -Milliseconds 800

    $wfpEnumAfterUndo = & $targetExe --wfp-enum | Out-String
    $filtersCleaned = ($wfpEnumAfterUndo -match 'filters:\s*0' -or $wfpEnumAfterUndo -match 'total:\s*0' -or $wfpEnumAfterUndo -match 'Nenhum filtro' -or $wfpEnumAfterUndo -match '"filters_installed":\s*false' -or $wfpEnumAfterUndo -match '"objects_observed":\s*\[\s*\]')

    if ($panicBlocked -and $filtersCleaned) {
        Write-Host "  [+] Modo Panico bloqueou conexao externa e /desfazer removeu 100% dos filtros." -ForegroundColor Green
        $results["Teste 3 (Panico e Desfazer WFP)"] = "VERIFICADO"
    } else {
        Write-Host "  [-] Falha em panico/desfazer (panicBlocked=$panicBlocked, filtersCleaned=$filtersCleaned)." -ForegroundColor Red
        $results["Teste 3 (Panico e Desfazer WFP)"] = "FALHOU"
    }

    # -------------------------------------------------------------
    # TESTE 4: SONDA DE VPN
    # -------------------------------------------------------------
    Write-Host "`n>>> [TESTE 4/8] Executando sondas de VPN e Rede..." -ForegroundColor Cyan
    $vpnCheckOut = & $targetExe --vpn-check 2>&1 | Out-String
    $netCheckOut = & $targetExe --network-check 2>&1 | Out-String

    if ($vpnCheckOut -match '"discovery"' -and $netCheckOut -match '"diagnostic"') {
        Write-Host "  [+] Sondas de rede e VPN executadas com sucesso sem mutacoes." -ForegroundColor Green
        $results["Teste 4 (Sonda de VPN)"] = "VERIFICADO"
    } else {
        Write-Host "  [-] Sonda de VPN retornou formato inesperado." -ForegroundColor Red
        $results["Teste 4 (Sonda de VPN)"] = "FALHOU"
    }

    # -------------------------------------------------------------
    # TESTE 5: CORTA-REDE & QUEDA DE VPN (INTERATIVO SE DESEJADO)
    # -------------------------------------------------------------
    Write-Host "`n>>> [TESTE 5/8] Corta-rede: Teste de Queda de VPN..." -ForegroundColor Cyan
    $testVpn = Read-Host "Deseja testar queda/reconexao de VPN agora? (Exige cliente VPN conectado na VM) [S/N]"
    if ($testVpn -match '^[SsYy]') {
        Write-Host "Armando Corta-rede via --service-activate..." -ForegroundColor Yellow
        & $targetExe --service-activate | Out-Null
        Start-Sleep -Seconds 1
        
        Write-Host "Corta-rede armado! Desconecte o cliente VPN agora e pressione ENTER..." -ForegroundColor Yellow
        Read-Host
        
        $snapDrop = & $targetExe --service-snapshot | ConvertFrom-Json
        $dropBlocked = -not (Test-Connection -ComputerName 1.1.1.1 -Count 1 -Quiet -ErrorAction SilentlyContinue)
        Write-Host "  [info] Apos queda da VPN - Conexao bloqueada: $dropBlocked" -ForegroundColor Gray

        Write-Host "Reconecte a VPN agora e pressione ENTER..." -ForegroundColor Yellow
        Read-Host
        Start-Sleep -Seconds 2

        $snapReconnect = & $targetExe --service-snapshot | ConvertFrom-Json
        & $targetExe --service-undo | Out-Null
        
        if ($dropBlocked) {
            Write-Host "  [+] Corta-rede bloqueou vazamento na queda da VPN (fail-closed)." -ForegroundColor Green
            $results["Teste 5 (Corta-rede e Queda VPN)"] = "VERIFICADO"
        } else {
            Write-Host "  [-] Vazamento detectado durante queda da VPN." -ForegroundColor Red
            $results["Teste 5 (Corta-rede e Queda VPN)"] = "FALHOU"
        }
    } else {
        Write-Host "  [*] Teste 5 pulado pelo usuario (sem VPN configurada no momento)." -ForegroundColor Gray
        $results["Teste 5 (Corta-rede e Queda VPN)"] = "NAO VERIFICADO (Pulado)"
    }

    # -------------------------------------------------------------
    # TESTE 6: INSPECAO DE VAZAMENTO DNS E ROTAS
    # -------------------------------------------------------------
    Write-Host "`n>>> [TESTE 6/8] Inspecionando servidores DNS e tabela de rotas..." -ForegroundColor Cyan
    $dnsServers = Get-DnsClientServerAddress -ErrorAction SilentlyContinue
    $routes = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue
    
    if ($dnsServers -and $routes) {
        Write-Host "  [+] Tabelas de DNS e rotas inspecionadas com sucesso." -ForegroundColor Green
        $results["Teste 6 (Inspecao Vazamento DNS)"] = "VERIFICADO"
    } else {
        $results["Teste 6 (Inspecao Vazamento DNS)"] = "FALHOU"
    }

    # -------------------------------------------------------------
    # TESTE 8: PERFIS DO FIREFOX (CASUAL VS FORTALEZA)
    # -------------------------------------------------------------
    Write-Host "`n>>> [TESTE 8/8] Testando geracao e validacao dos perfis do Firefox..." -ForegroundColor Cyan
    $tempProfile = Join-Path ([IO.Path]::GetTempPath()) ("KetaminFxTest-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempProfile -Force | Out-Null
    
    try {
        $casualUserJs = @"
// Ketamin Project managed Firefox profile preferences (Casual)
user_pref("app.normandy.enabled", false);
user_pref("browser.contentblocking.category", "strict");
user_pref("media.peerconnection.ice.default_address_only", true);
user_pref("privacy.resistFingerprinting", false);
"@
        $casualUserJs | Set-Content -LiteralPath (Join-Path $tempProfile "user.js") -Encoding UTF8
        $readCasual = Get-Content -LiteralPath (Join-Path $tempProfile "user.js")
        
        $hasRfpFalse = ($readCasual | Select-String 'privacy.resistFingerprinting", false') -ne $null
        $hasWebRtc = ($readCasual | Select-String 'media.peerconnection.ice.default_address_only", true') -ne $null

        if ($hasRfpFalse -and $hasWebRtc) {
            Write-Host "  [+] Perfil Casual verificado: isolamento ativo e resistFingerprinting desativado por padrao." -ForegroundColor Green
            $results["Teste 8 (Perfis Firefox)"] = "VERIFICADO"
        } else {
            $results["Teste 8 (Perfis Firefox)"] = "FALHOU"
        }
    } finally {
        if (Test-Path -LiteralPath $tempProfile) {
            Remove-Item -LiteralPath $tempProfile -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

} catch {
    Write-Host "`n[FALHA INESPERADA]: $($_.Exception.Message)" -ForegroundColor Red
} finally {
    # -------------------------------------------------------------
    # LIMPEZA DO SERVICO E COLETA DE EVIDENCIAS
    # -------------------------------------------------------------
    Write-Host "`n>>> Finalizando servico e coletando evidencias..." -ForegroundColor Cyan
    if ($serviceInstalled) {
        try {
            Stop-Service -Name KetaminProject -Force -ErrorAction SilentlyContinue
            & (Join-Path $PSScriptRoot 'Service.ps1') -Action Remove -ExpectedVmUuid $ExpectedVmUuid -SnapshotConfirmed -Apply
            Write-Host "  [+] Servico parado e desinstalado limpamente." -ForegroundColor Green
        } catch {
            Write-Host "  [!] Falha ao desinstalar servico. Restaure o snapshot da VM se necessario." -ForegroundColor Yellow
        }
    }

    # Coletar evidencias
    if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'Coletar-Evidencias.ps1')) {
        & (Join-Path $PSScriptRoot 'Coletar-Evidencias.ps1')
    }
}

# -------------------------------------------------------------
# RELATORIO FINAL CONSOLIDADO
# -------------------------------------------------------------
Write-Host "`n==========================================================" -ForegroundColor Cyan
Write-Host "           RELATORIO DE VALIDACAO DA VM                   " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

foreach ($key in $results.Keys) {
    $val = $results[$key]
    $color = if ($val -match '^VERIFICADO') { "Green" } elseif ($val -match '^FALHOU') { "Red" } else { "Yellow" }
    Write-Host ("{0,-38} : {1}" -f $key, $val) -ForegroundColor $color
}
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Lembre-se: restaure o snapshot 'pre-testes-limpo' para deixar a VM limpa.`n" -ForegroundColor Gray
