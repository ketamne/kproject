# Optional checkout-local toolchain. No persistent environment changes.
$project = Split-Path $PSScriptRoot -Parent
if (Test-Path -LiteralPath (Join-Path $project '.dev/cargo/bin/cargo.exe')) {
    $env:CARGO_HOME = Join-Path $project '.dev/cargo'
    $env:RUSTUP_HOME = Join-Path $project '.dev/rustup'
    $env:PATH = (Join-Path $project '.dev/cargo/bin') + ';' + $env:PATH
    $llvm = [IO.Path]::GetFullPath((Join-Path $project '.dev/llvm/llvm-mingw-20261006-msvcrt-x86_64/bin'))
    $runtime = [IO.Path]::GetFullPath((Join-Path $project '.dev/gcc-libs'))
    if ((Test-Path -LiteralPath $llvm) -and (Test-Path -LiteralPath $runtime)) {
        $env:PATH = $llvm + ';' + $env:PATH
        $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = Join-Path $llvm 'x86_64-w64-mingw32-clang.exe'
        $env:CARGO_ENCODED_RUSTFLAGS = '-Lnative=' + $runtime
    }
}
