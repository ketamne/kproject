[CmdletBinding()]
param(
    [switch]$Test,
    [ValidateSet('x86_64-pc-windows-msvc','x86_64-pc-windows-gnu')]
    [string]$Target = 'x86_64-pc-windows-msvc'
)
$ErrorActionPreference = 'Stop'
$project = Split-Path $PSScriptRoot -Parent
$previousGnuLinker = $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER
Push-Location $project
try {
    . (Join-Path $PSScriptRoot 'Environment.ps1')
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'Instale Rust pelo site rustup.rs e reabra o terminal.' }
    $installedTargets = @(& rustup target list --installed)
    if ($LASTEXITCODE -or $Target -notin $installedTargets) { throw "Instale o alvo Rust $Target com: rustup target add $Target" }
    if ($Target -eq 'x86_64-pc-windows-msvc' -and -not (Get-Command link.exe -ErrorAction SilentlyContinue)) {
        $vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
        if (-not (Test-Path -LiteralPath $vswhere)) { throw 'Instale Visual Studio Build Tools com C++ ou execute em Developer PowerShell x64.' }
        $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if (-not $vs) { throw 'Visual C++ Build Tools x64 nao encontrados.' }
        $devCmd = Join-Path $vs 'Common7\Tools\VsDevCmd.bat'
        $tempBase = [IO.Path]::GetTempFileName()
        Remove-Item -LiteralPath $tempBase -Force
        $runner = $tempBase + '.cmd'
        try {
            "@echo off`r`ncall `"$devCmd`" -arch=amd64 >nul`r`nif errorlevel 1 exit /b %errorlevel%`r`nset`r`n" | Set-Content -LiteralPath $runner -Encoding Ascii
            $environmentLines = @(& $env:ComSpec /d /c $runner)
            if ($LASTEXITCODE) { throw 'Visual Studio nao conseguiu preparar o ambiente de compilacao x64.' }
            foreach ($line in $environmentLines) {
                $separator = $line.IndexOf('=')
                if ($separator -gt 0) {
                    [Environment]::SetEnvironmentVariable($line.Substring(0, $separator), $line.Substring($separator + 1), 'Process')
                }
            }
        } finally { Remove-Item -LiteralPath $runner -Force -ErrorAction SilentlyContinue }
    }
    $targetArgs = @('--target', $Target)
    if ($Target -eq 'x86_64-pc-windows-msvc') {
        # Environment.ps1 configures the optional GNU linker; host build scripts still
        # run for the Rust host, so leave linker selection to the native toolchain here.
        Remove-Item Env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER -ErrorAction SilentlyContinue
    }
    $binary = Join-Path $project "target/$Target/release/ketamin-project.exe"
    if ($Test) {
        & cargo test --workspace @targetArgs --locked
        if ($LASTEXITCODE) { throw 'Testes Rust falharam' }
    }
    & cargo build --release @targetArgs --locked -p ketamin-project
    if ($LASTEXITCODE) { throw 'Compilacao falhou' }
    & $binary --ipc-self-test
    if ($LASTEXITCODE) { throw 'Teste IPC falhou' }
    & $binary --network-self-test
    if ($LASTEXITCODE) { throw 'Teste de notificacoes falhou' }
    Write-Output "Build $Target aprovado. Abra Iniciar.cmd sem privilegios de administrador."
} finally {
    if ($null -ne $previousGnuLinker) { $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = $previousGnuLinker }
    Pop-Location
}
