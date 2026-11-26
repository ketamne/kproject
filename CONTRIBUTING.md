# Contribuir

Use Rust 1.90, `Cargo.lock` e Windows 10/11. Para compilar, prefira o target MSVC com Visual Studio Build Tools (C++ e Windows SDK). O target GNU também pode ser usado com uma instalação MinGW completa.

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
.\target\release\ketamin-project.exe --ipc-self-test
.\target\release\ketamin-project.exe --network-self-test
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\tests\Test-State.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\limparastros\tests\Run-Tests.ps1
```

Novas ações privilegiadas exigem autorização no serviço, validação independente dos dados da interface, plano/diff, estado anterior e teste de recuperação. Não adicione execução de shell ao protocolo.

Use uma VM para testes de SCM, alterações de rede, reinicialização e políticas. Não teste limpezas reais no perfil pessoal. Dados artificiais e interfaces simuladas devem ser claramente identificados.

Inclua o comportamento antes/depois e os resultados de validação no pull request. Não publique capturas com nomes de adaptadores pessoais, SID ou caminhos do computador.
