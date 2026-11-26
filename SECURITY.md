# Segurança (pt-BR) / Security (en)

## Português (pt-BR)

Versão `0.3.5-dev` (marco M2.2 + Escudo na bandeja concluídos nos testes unitários do host; validação empírica na VM descartável pendente): não use como barreira de segurança em produção sem validação completa na VM. Leia [LIMITATIONS.md](LIMITATIONS.md) antes de usar.

As fronteiras principais são:
- ACL e autenticação mútua do named pipe (`crates/service/src/ipc.rs`), exigindo o SID autorizado do cliente e caminho verificado do executável;
- Catálogo fechado de comandos (`crates/protocol`), limite rígido de 8 KiB por frame e timeout de leitura/escrita;
- Validação anti-TOCTOU e SHA-256 de executáveis filtrados (`VerifiedApp`, `ketamin-firefox-manifest.json`, `ketamin-tor-manifest.json`), rejeitando symlinks, junctions e `FILE_ATTRIBUTE_REPARSE_POINT` em toda a cadeia de diretórios ancestrais;
- Código `unsafe` restrito às chamadas Win32 em `crates/windows-adapter`, com comentários de propriedade dos buffers/handles e catálogo completo das 14 funções `unsafe` do backend WFP em [docs/WFP.md](docs/WFP.md).

O instalador do serviço (`scripts/Service.ps1`) mostra o diff em dry-run por padrão; `-Apply` é necessário para instalar ou remover. Não há instalação nem elevação automática. A trava `KETAMIN_LAB=1` é exigida no ambiente do serviço para qualquer mutação na BFE (`RealWfpBackend`).

No host de desenvolvimento, nenhuma operação altera firewall, WFP, BFE, DNS, rotas, adaptadores, serviços ou chaves do Registro: as sondas locais (`IpHelperVpnProbe`, `LocalTorProbe`, `LocalFirefoxProbe`, `ReadOnlyTelemetryProbe`, `LocalWipeProbe`) operam em modo somente-leitura (ou restritas a diretórios de sessão temporários marcados com `ketamin-session.marker`), e todas as mutações são auditadas em `%ProgramData%\KetaminProject\logs\firewall.jsonl`.

Após publicação, relate falhas pelo canal privado de vulnerabilidades do repositório. Até existir esse canal, não publique credenciais, relatórios pessoais ou provas contendo dados reais; peça contato privado com reprodução em dados sintéticos.

---

## English (en)

Version `0.3.5-dev` (milestone M2.2 + Tray Shield completed in host unit tests; empirical disposable-VM validation pending): do not use as a production security barrier without full disposable-VM validation. Read [LIMITATIONS.md](LIMITATIONS.md) before use.

The primary security boundaries are:
- Named-pipe ACL and mutual authentication (`crates/service/src/ipc.rs`), enforcing the authorized client SID and verified executable path;
- Closed command catalog (`crates/protocol`), strict 8 KiB frame size limit, and read/write timeouts;
- Anti-TOCTOU and SHA-256 executable verification (`VerifiedApp`, `ketamin-firefox-manifest.json`, `ketamin-tor-manifest.json`), rejecting symlinks, junctions, and `FILE_ATTRIBUTE_REPARSE_POINT` across the entire ancestor directory chain;
- `unsafe` code restricted to Win32 API calls inside `crates/windows-adapter`, with documented buffer/handle ownership and a complete catalog of the 14 WFP `unsafe` functions in [docs/WFP.md](docs/WFP.md).

The service installer (`scripts/Service.ps1`) displays a dry-run diff by default; `-Apply` is required to install or remove the service. There is no automatic installation or privilege elevation. The `KETAMIN_LAB=1` gate is required in the service environment before any BFE mutation can occur (`RealWfpBackend`).

On the development host, no operation modifies firewall, WFP, BFE, DNS, routes, adapters, services, or Registry keys: local probes (`IpHelperVpnProbe`, `LocalTorProbe`, `LocalFirefoxProbe`, `ReadOnlyTelemetryProbe`, `LocalWipeProbe`) operate strictly read-only (or restricted to temporary session directories marked with `ketamin-session.marker`), and all BFE mutations are recorded in `%ProgramData%\KetaminProject\logs\firewall.jsonl`.

After publication, report vulnerabilities through the repository's private vulnerability reporting channel. Until that channel is active, do not post credentials, personal reports, or proofs containing real data; request private contact using synthetic reproduction data.
