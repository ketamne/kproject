#Requires -Version 5.1
<#
.SYNOPSIS
    Coleta somente-leitura de evidencias da Sessao 1 na VM para o Ketamin Project.
    Read-only evidence collection script for VM Session 1 (Ketamin Project).

.DESCRIPTION
    Este script NAO altera nada no sistema (nao modifica firewall, WFP, BFE, DNS,
    rotas, servicos ou Registro). Ele apenas copia logs e salva a saida de comandos
    de diagnostico somente-leitura em uma pasta de saida.
#>
[CmdletBinding()]
param(
    [string]$OutputDir = (Join-Path $PSScriptRoot ("..\evidencias-vm-" + (Get-Date -Format "yyyyMMdd-HHmmss"))),
    [string]$ExePath = ""
)

$ErrorActionPreference = 'Continue'

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
$OutputDir = (Resolve-Path $OutputDir).Path

function Protect-EvidenceText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $out = $Text
    if ($env:USERNAME) {
        $out = $out -replace ([regex]::Escape("C:\Users\$env:USERNAME")), 'C:\Users\<VM_USER>'
        $out = $out -replace ([regex]::Escape($env:USERNAME)), '<VM_USER>'
    }
    if ($env:COMPUTERNAME) {
        $out = $out -replace ([regex]::Escape($env:COMPUTERNAME)), '<VM_HOST>'
    }
    $out = [regex]::Replace($out, 'S-1-5-21-\d+-\d+-\d+-\d+', '<OWNER_SID>')
    return $out
}

function Save-SanitizedText {
    param(
        [Parameter(Mandatory)][string]$Path,
        [AllowEmptyString()][string]$Content
    )
    (Protect-EvidenceText -Text $Content) | Set-Content -LiteralPath $Path -Encoding UTF8
}

# Localiza ketamin-project.exe somente para leitura
if ([string]::IsNullOrWhiteSpace($ExePath)) {
    $candidates = @(
        (Join-Path $PSScriptRoot "..\ketamin-project.exe"),
        "C:\Program Files\Ketamin Project\ketamin-project.exe",
        (Join-Path $PSScriptRoot "..\target\x86_64-pc-windows-msvc\release\ketamin-project.exe")
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            $ExePath = (Resolve-Path -LiteralPath $candidate).Path
            break
        }
    }
}

# 1. Copia somente-leitura de firewall.jsonl
$AuditLog = Join-Path $env:ProgramData "KetaminProject\logs\firewall.jsonl"
if (Test-Path -LiteralPath $AuditLog) {
    Copy-Item -LiteralPath $AuditLog -Destination (Join-Path $OutputDir "firewall.jsonl") -Force
} else {
    "firewall.jsonl nao encontrado em: $AuditLog" | Set-Content -Path (Join-Path $OutputDir "firewall-missing.txt") -Encoding UTF8
}

# 2. Estado do servico Windows (somente-leitura)
Get-Service -Name "KetaminProject" -ErrorAction SilentlyContinue |
    Format-List * |
    Out-File -FilePath (Join-Path $OutputDir "service-status-win.txt") -Encoding UTF8

Get-CimInstance -ClassName Win32_Service -Filter "Name='KetaminProject'" -ErrorAction SilentlyContinue |
    Format-List * |
    Out-File -FilePath (Join-Path $OutputDir "service-cim.txt") -Encoding UTF8

# 3. Rotas, adaptadores e DNS do Windows (somente-leitura)
Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
    Format-Table -AutoSize |
    Out-File -FilePath (Join-Path $OutputDir "net-adapters.txt") -Width 240 -Encoding UTF8

Get-DnsClientServerAddress -ErrorAction SilentlyContinue |
    Format-Table -AutoSize |
    Out-File -FilePath (Join-Path $OutputDir "dns-servers.txt") -Width 240 -Encoding UTF8

Get-NetRoute -ErrorAction SilentlyContinue |
    Format-Table -AutoSize |
    Out-File -FilePath (Join-Path $OutputDir "net-routes.txt") -Width 240 -Encoding UTF8

# 4. Sondas somente-leitura do ketamin-project.exe
if (-not [string]::IsNullOrWhiteSpace($ExePath) -and (Test-Path -LiteralPath $ExePath)) {
    & $ExePath --version *> (Join-Path $OutputDir "ketamin-version.txt")
    & $ExePath --sid *> (Join-Path $OutputDir "ketamin-sid.txt")
    & $ExePath --service-status *> (Join-Path $OutputDir "ketamin-service-status.txt")
    & $ExePath --service-snapshot *> (Join-Path $OutputDir "ketamin-service-snapshot.json")
    & $ExePath --wfp-check *> (Join-Path $OutputDir "ketamin-wfp-check.txt")
    & $ExePath --wfp-enum *> (Join-Path $OutputDir "ketamin-wfp-enum.txt")
    & $ExePath --wfp-plan *> (Join-Path $OutputDir "ketamin-wfp-plan.txt")
    & $ExePath --network-check *> (Join-Path $OutputDir "ketamin-network-check.txt")
    & $ExePath --vpn-check *> (Join-Path $OutputDir "ketamin-vpn-check.txt")
    & $ExePath --browser-check *> (Join-Path $OutputDir "ketamin-browser-check.txt")
} else {
    "ketamin-project.exe nao localizado." | Set-Content -Path (Join-Path $OutputDir "ketamin-exe-missing.txt") -Encoding UTF8
}

# 5. Exportacao somente-leitura dos filtros WFP via netsh
$WfpXml = Join-Path $OutputDir "netsh-wfp-filters.xml"
$WfpSummary = Join-Path $OutputDir "netsh-wfp-ketamin-matches.txt"
& netsh.exe wfp show filters file="$WfpXml" *> (Join-Path $OutputDir "netsh-wfp-stdout.txt")
if (Test-Path -LiteralPath $WfpXml) {
    Select-String -Path $WfpXml -Pattern "Ketamin" -Context 2,6 |
        Out-File -FilePath $WfpSummary -Width 240 -Encoding UTF8
}

# 6. Conferencia somente-leitura dos manifestos em browsers\ (sem copiar binarios)
$ManifestReport = [System.Collections.Generic.List[string]]::new()
foreach ($relManifest in @(
    "browsers\firefox\ketamin-firefox-manifest.json",
    "browsers\tor\ketamin-tor-manifest.json"
)) {
    $baseDir = Split-Path -Path (Split-Path -Path $ExePath -Parent) -Parent
    $candidatesManifest = @(
        (Join-Path $PSScriptRoot ("..\" + $relManifest)),
        (Join-Path (Split-Path -Path $ExePath -Parent) $relManifest),
        (Join-Path $baseDir $relManifest)
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    $hit = $candidatesManifest | Select-Object -First 1
    if ($hit) {
        $ManifestReport.Add("=== $relManifest ===")
        $ManifestReport.Add((Get-Content -LiteralPath $hit -Raw))
    } else {
        $ManifestReport.Add("=== $relManifest === AUSENTE")
    }
}
Save-SanitizedText -Path (Join-Path $OutputDir "browsers-manifests.txt") -Content ($ManifestReport -join "`r`n")

# 7. Higienizacao de usuario/hostname/SID nos arquivos de texto coletados
Get-ChildItem -LiteralPath $OutputDir -File | Where-Object { $_.Extension -in @('.txt', '.json', '.jsonl') } | ForEach-Object {
    $raw = Get-Content -LiteralPath $_.FullName -Raw -ErrorAction SilentlyContinue
    if ($null -ne $raw) {
        Save-SanitizedText -Path $_.FullName -Content $raw
    }
}

Write-Host "Evidencias (somente-leitura e higienizadas) salvas em: $OutputDir"
