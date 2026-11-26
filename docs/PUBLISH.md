# Publicar e Empacotar o Projeto (`0.3.0-dev`)

## 1. Verificação antes de empacotar (no host)

Carregue o ambiente local do checkout e execute a suíte completa de testes unitários (sem alterar firewall, WFP, DNS, rotas, serviços ou Registro no host):

```powershell
. .\scripts\Environment.ps1
cargo test --workspace
```

Todos os **141 testes unitários** (`70` em `ketamin_core`, `4` em `ketamin_protocol`, `25` em `ketamin_service`, `9` em `ketamin_tui`, `33` em `ketamin_windows`) devem passar com `0` avisos, incluindo o teste de paridade de 100% das chaves entre `crates/core/locales/pt-BR.json` e `crates/core/locales/en.json`.

## 2. Geração dos pacotes ZIP, SBOM CycloneDX e `SHA256SUMS.txt`

Quando o binário release (`target\release\ketamin-project.exe`) estiver compilado para a versão `0.3.0-dev`, execute:

```powershell
. .\scripts\Environment.ps1
python .\scripts\Package.py
```

O script `scripts/Package.py`:
1. Confere que `ketamin-project.exe --version` imprime exatamente `Ketamin Project 0.3.0-dev`.
2. Exporta o inventário de dependências resolvidas do `Cargo.lock` para `dist\sbom.cdx.json` (CycloneDX 1.5) e `dist\THIRD_PARTY_LICENSES.txt` sem vazar caminhos locais da máquina.
3. Gera `dist\Ketamin-Project-0.3.0-dev-source.zip` e `dist\Ketamin-Project-0.3.0-dev-windows-x64.zip` e valida o CRC de todos os arquivos internos (`archive.testzip()`).
4. Grava os hashes SHA-256 dos pacotes em `dist\SHA256SUMS.txt`.

Para montar o pacote portátil completo com os navegadores embutidos para laboratório/VM, adicione `browsers\firefox\` (`ketamin-firefox-manifest.json`) e `browsers\tor\` (`ketamin-tor-manifest.json`) conforme documentado em [docs/BROWSERS.md](BROWSERS.md).

## 3. Publicação no GitHub

Não envie `.dev`, `target`, `HANDOFF.md` nem snapshots de VM para o repositório Git.

```powershell
git status
git add .
git diff --cached --stat
git commit -m "M2.2 / E9 concluida (0.3.0-dev)"
git push -u origin main
```

Antes de anunciar uma release como barreira de segurança pronta para uso, conclua o roteiro de qualificação empírica na VM descartável descrito em [docs/VALIDATION.md](VALIDATION.md).
