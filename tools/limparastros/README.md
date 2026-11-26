# LimpaRastros

Utilitário separado do Ketamin Project. Abra **Iniciar.cmd** para o menu de terminal, com setas, Enter e seleção explícita das opções. O novo menu oferece somente simulação nesta entrega M1.

O motor anterior está em `src/Invoke-LimpaRastros.ps1`. Suas exclusões reais não têm rollback, portanto não fazem parte das sessões reversíveis planejadas do Ketamin Project. A interface gráfica anterior e o monitor PowerShell foram preservados como componentes legados; não são iniciados pelo serviço Rust.

O perfil conservador simula `.tmp` com criação, alteração e último acesso anteriores a 30 dias. O clássico simula somente as categorias selecionadas. Datas não provam que um arquivo deixou de ser necessário. Veja [impactos](docs/IMPACTOS.md).

O programa não garante anonimato ou remoção irrecuperável de dados. Não altera logs de segurança, backups, rede ou proteções do Windows.

Testes isolados:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1
```

O comando `/limpar` da TUI Rust abre este utilitário em outro terminal, sem executar limpeza. Os componentes legados mantêm suas próprias limitações descritas em `docs/`.