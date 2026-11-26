#Requires -Version 5.1
<#
.SYNOPSIS
    Prepara os navegadores portateis (Firefox ESR e Tor Browser) em browsers\ e gera os manifestos SHA-256.
    Prepares portable browsers (Firefox ESR and Tor Browser) under browsers\ and writes SHA-256 manifests.

.DESCRIPTION
    Baixa os pacotes oficiais (Windows x64), confere SHA-256 oficial (e Authenticode / GPG quando disponivel),
    extrai em browsers\firefox\ e browsers\tor\ sem alterar o sistema do host, valida que nao ha
    symlinks/reparse points e gera:
      - browsers\firefox\ketamin-firefox-manifest.json
      - browsers\tor\ketamin-tor-manifest.json

    Nenhum binario pesado e versionado no Git (coberto pelo .gitignore).
#>
[CmdletBinding()]
param(
    [string]$FirefoxVersion = "",
    [string]$TorVersion = "",
    [string]$FirefoxLang = "pt-BR",
    [switch]$SkipFirefox,
    [switch]$SkipTor,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BrowsersRoot = Join-Path $RepoRoot "browsers"
$TempWork = Join-Path ([System.IO.Path]::GetTempPath()) ("ketamin-browsers-" + [guid]::NewGuid().ToString("N"))

New-Item -ItemType Directory -Path $BrowsersRoot -Force | Out-Null
New-Item -ItemType Directory -Path $TempWork -Force | Out-Null

function Assert-NoReparsePoints {
    param([Parameter(Mandatory)][string]$TargetPath)
    $resolved = (Resolve-Path -LiteralPath $TargetPath).Path
    $cur = $resolved
    while (-not [string]::IsNullOrEmpty($cur)) {
        $item = Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue
        if ($null -ne $item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Reparse point/symlink detectado no caminho: $cur"
        }
        $parent = Split-Path -Path $cur -Parent
        if ($parent -eq $cur) { break }
        $cur = $parent
    }
}

function Get-SevenZipPath {
    $candidates = @(
        (Get-Command "7z.exe" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
        "$env:ProgramFiles\7-Zip\7z.exe",
        "${env:ProgramFiles(x86)}\7-Zip\7z.exe"
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    return ($candidates | Select-Object -First 1)
}

function Get-LatestFirefoxEsrVersion {
    $json = Invoke-RestMethod -Uri "https://product-details.mozilla.org/1.0/firefox_versions.json" -UseBasicParsing
    if ($json.FIREFOX_ESR) {
        return [string]$json.FIREFOX_ESR
    }
    throw "Nao foi possivel descobrir a versao mais recente do Firefox ESR em product-details.mozilla.org."
}

function Get-LatestTorVersion {
    $html = (Invoke-WebRequest -Uri "https://dist.torproject.org/torbrowser/" -UseBasicParsing).Content
    $matches = [regex]::Matches($html, 'href="(\d+\.\d+(?:\.\d+)?)/"')
    $versions = $matches | ForEach-Object {
        $raw = $_.Groups[1].Value
        try { [PSCustomObject]@{ Raw = $raw; Ver = [version]$raw } } catch { $null }
    } | Where-Object { $_ -ne $null } | Sort-Object Ver -Descending

    foreach ($entry in $versions) {
        $probeUrl = "https://dist.torproject.org/torbrowser/$($entry.Raw)/sha256sums-signed-build.txt"
        try {
            $head = Invoke-WebRequest -Uri $probeUrl -Method Head -UseBasicParsing -ErrorAction Stop
            if ($head.StatusCode -eq 200) {
                return $entry.Raw
            }
        } catch {
            continue
        }
    }
    throw "Nao foi possivel localizar uma release estavel do Tor Browser em dist.torproject.org."
}

function Try-VerifyGpg {
    param(
        [Parameter(Mandatory)][string]$SigPath,
        [Parameter(Mandatory)][string]$DataPath
    )
    $gpg = Get-Command "gpg.exe" -ErrorAction SilentlyContinue
    if (-not $gpg) {
        return "NAO VERIFICADO (gpg.exe ausente no ambiente)"
    }
    $out = & $gpg.Source --batch --verify $SigPath $DataPath 2>&1
    if ($LASTEXITCODE -eq 0) {
        return "VERIFICADO (gpg)"
    }
    return "NAO VERIFICADO (chave publica ausente ou falha GPG)"
}

try {
    $sevenZip = Get-SevenZipPath

    if (-not $SkipFirefox) {
        $ffDir = Join-Path $BrowsersRoot "firefox"
        $ffExe = Join-Path $ffDir "firefox.exe"
        $ffManifest = Join-Path $ffDir "ketamin-firefox-manifest.json"

        if ((Test-Path -LiteralPath $ffExe) -and -not $Force) {
            Write-Host "[Firefox] Binario ja presente em browsers\firefox\firefox.exe; atualizando manifesto SHA-256..."
            $detectedVer = if (-not [string]::IsNullOrWhiteSpace($FirefoxVersion)) {
                $FirefoxVersion
            } else {
                (Get-Item -LiteralPath $ffExe).VersionInfo.ProductVersion
            }
        } else {
            if ([string]::IsNullOrWhiteSpace($FirefoxVersion)) {
                $FirefoxVersion = Get-LatestFirefoxEsrVersion
            }
            Write-Host "[Firefox] Baixando Firefox ESR $FirefoxVersion ($FirefoxLang, win64)..."
            $baseUrl = "https://archive.mozilla.org/pub/firefox/releases/$FirefoxVersion"
            $installerName = "Firefox Setup $FirefoxVersion.exe"
            $installerPath = Join-Path $TempWork $installerName
            $sumsPath = Join-Path $TempWork "firefox-SHA256SUMS"
            $sumsAscPath = Join-Path $TempWork "firefox-SHA256SUMS.asc"

            Invoke-WebRequest -Uri "$baseUrl/win64/$FirefoxLang/$([uri]::EscapeDataString($installerName))" -OutFile $installerPath -UseBasicParsing
            Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS" -OutFile $sumsPath -UseBasicParsing
            try {
                Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.asc" -OutFile $sumsAscPath -UseBasicParsing
            } catch {}

            $expectedLine = Get-Content -LiteralPath $sumsPath | Where-Object {
                $_ -match "win64/$FirefoxLang/$([regex]::Escape($installerName))$"
            } | Select-Object -First 1
            if (-not $expectedLine) {
                throw "Entrada win64/$FirefoxLang/$installerName nao encontrada em SHA256SUMS."
            }
            $expectedInstallerHash = ($expectedLine -split '\s+')[0].ToLowerInvariant()
            $actualInstallerHash = (Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($expectedInstallerHash -ne $actualInstallerHash) {
                throw "SHA-256 divergente no instalador do Firefox: esperado=$expectedInstallerHash atual=$actualInstallerHash"
            }

            $auth = Get-AuthenticodeSignature -LiteralPath $installerPath
            if ($auth.Status -ne 'Valid' -or ($auth.SignerCertificate.Subject -notmatch 'Mozilla Corporation')) {
                throw "Assinatura Authenticode invalida para o instalador do Firefox ($($auth.Status))."
            }

            $extractDir = Join-Path $TempWork "firefox-extract"
            New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
            if ($sevenZip) {
                & $sevenZip x $installerPath "-o$extractDir" -y | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "Falha ao extrair instalador do Firefox com 7z." }
            } else {
                $proc = Start-Process -FilePath $installerPath -ArgumentList "/ExtractDir=`"$extractDir`"" -Wait -PassThru -NoNewWindow
                if ($proc.ExitCode -ne 0) { throw "Falha ao extrair instalador do Firefox (/ExtractDir)." }
            }

            $coreSrc = Join-Path $extractDir "core"
            if (-not (Test-Path -LiteralPath (Join-Path $coreSrc "firefox.exe"))) {
                throw "Estrutura esperada (core\firefox.exe) nao encontrada apos extracao."
            }

            if (Test-Path -LiteralPath $ffDir) {
                Remove-Item -LiteralPath $ffDir -Recurse -Force
            }
            New-Item -ItemType Directory -Path $ffDir -Force | Out-Null
            Copy-Item -Path (Join-Path $coreSrc "*") -Destination $ffDir -Recurse -Force
            $detectedVer = $FirefoxVersion
            Write-Host "[Firefox] SHA-256 + Authenticode (Mozilla Corporation) verificados e extraidos em browsers\firefox\."
        }

        Assert-NoReparsePoints -TargetPath $ffExe
        $ffHash = (Get-FileHash -LiteralPath $ffExe -Algorithm SHA256).Hash.ToLowerInvariant()
        @{
            version         = $detectedVer
            relative_path   = "browsers\firefox\firefox.exe"
            expected_sha256 = $ffHash
        } | ConvertTo-Json | Set-Content -LiteralPath $ffManifest -Encoding UTF8
        Write-Host "[Firefox] Manifesto gerado: browsers\firefox\ketamin-firefox-manifest.json ($ffHash)"
    }

    if (-not $SkipTor) {
        $torDir = Join-Path $BrowsersRoot "tor"
        $torBrowserExe = Join-Path $torDir "Browser\firefox.exe"
        $torDaemonExe = Join-Path $torDir "Browser\TorBrowser\Tor\tor.exe"
        $torManifest = Join-Path $torDir "ketamin-tor-manifest.json"

        if ((Test-Path -LiteralPath $torBrowserExe) -and (Test-Path -LiteralPath $torDaemonExe) -and -not $Force) {
            Write-Host "[Tor] Binarios ja presentes em browsers\tor\; atualizando manifesto SHA-256..."
            $torVer = if (-not [string]::IsNullOrWhiteSpace($TorVersion)) {
                $TorVersion
            } else {
                "local-verified"
            }
        } else {
            if ([string]::IsNullOrWhiteSpace($TorVersion)) {
                $TorVersion = Get-LatestTorVersion
            }
            Write-Host "[Tor] Baixando Tor Browser $TorVersion (windows-x86_64 portable)..."
            $baseUrl = "https://dist.torproject.org/torbrowser/$TorVersion"
            $torPkgName = "tor-browser-windows-x86_64-portable-$TorVersion.exe"
            $torPkgPath = Join-Path $TempWork $torPkgName
            $torSumsPath = Join-Path $TempWork "tor-sha256sums.txt"
            $torSumsAscPath = Join-Path $TempWork "tor-sha256sums.txt.asc"

            Invoke-WebRequest -Uri "$baseUrl/$torPkgName" -OutFile $torPkgPath -UseBasicParsing
            Invoke-WebRequest -Uri "$baseUrl/sha256sums-signed-build.txt" -OutFile $torSumsPath -UseBasicParsing
            $gpgStatus = "NAO VERIFICADO"
            try {
                Invoke-WebRequest -Uri "$baseUrl/sha256sums-signed-build.txt.asc" -OutFile $torSumsAscPath -UseBasicParsing
                $gpgStatus = Try-VerifyGpg -SigPath $torSumsAscPath -DataPath $torSumsPath
            } catch {}

            $expectedTorLine = Get-Content -LiteralPath $torSumsPath | Where-Object {
                $_ -match [regex]::Escape($torPkgName)
            } | Select-Object -First 1
            if (-not $expectedTorLine) {
                throw "Entrada $torPkgName nao encontrada em sha256sums-signed-build.txt."
            }
            $expectedTorHash = ($expectedTorLine -split '\s+')[0].ToLowerInvariant()
            $actualTorHash = (Get-FileHash -LiteralPath $torPkgPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($expectedTorHash -ne $actualTorHash) {
                throw "SHA-256 divergente no pacote do Tor Browser: esperado=$expectedTorHash atual=$actualTorHash"
            }

            if (Test-Path -LiteralPath $torDir) {
                Remove-Item -LiteralPath $torDir -Recurse -Force
            }
            New-Item -ItemType Directory -Path $torDir -Force | Out-Null

            # Pacote portatil oficial do Tor Browser: extrai sem instalar servicos/atalhos no sistema
            $torProc = Start-Process -FilePath $torPkgPath -ArgumentList "/S", "/D=$torDir" -Wait -PassThru -NoNewWindow
            if ($torProc.ExitCode -ne 0) {
                throw "Falha ao extrair pacote portatil do Tor Browser (codigo $($torProc.ExitCode))."
            }

            # Remove atalho Desktop opcional se o auto-extrator portatil criar um na raiz de torDir
            Get-ChildItem -LiteralPath $torDir -Filter "*.lnk" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
            $torVer = $TorVersion
            Write-Host "[Tor] SHA-256 verificado (GPG: $gpgStatus) e extraido em browsers\tor\."
        }

        if (-not (Test-Path -LiteralPath $torBrowserExe) -or -not (Test-Path -LiteralPath $torDaemonExe)) {
            throw "Estrutura esperada (browsers\tor\Browser\firefox.exe e Tor\tor.exe) nao encontrada."
        }

        Assert-NoReparsePoints -TargetPath $torBrowserExe
        Assert-NoReparsePoints -TargetPath $torDaemonExe

        $torFfHash = (Get-FileHash -LiteralPath $torBrowserExe -Algorithm SHA256).Hash.ToLowerInvariant()
        $torExeHash = (Get-FileHash -LiteralPath $torDaemonExe -Algorithm SHA256).Hash.ToLowerInvariant()
        @{
            version = $torVer
            entries = @(
                @{
                    relative_path   = "browsers\tor\Browser\firefox.exe"
                    expected_sha256 = $torFfHash
                },
                @{
                    relative_path   = "browsers\tor\Browser\TorBrowser\Tor\tor.exe"
                    expected_sha256 = $torExeHash
                }
            )
        } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $torManifest -Encoding UTF8
        Write-Host "[Tor] Manifesto gerado: browsers\tor\ketamin-tor-manifest.json"
    }

    Write-Host ""
    Write-Host "Preparacao concluida. Confira no projeto com: .\target\release\ketamin-project.exe --browser-check"
}
finally {
    if (Test-Path -LiteralPath $TempWork) {
        Remove-Item -LiteralPath $TempWork -Recurse -Force -ErrorAction SilentlyContinue
    }
}
