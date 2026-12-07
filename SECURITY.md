# SeguranÃ§a (pt-BR) / Security (en)

## PortuguÃªs (pt-BR)

VersÃ£o `0.3.5-dev` (marco M2.2 + Escudo na bandeja concluÃ­dos nos testes unitÃ¡rios do host; validaÃ§Ã£o empÃ­rica na VM descartÃ¡vel pendente): nÃ£o use como barreira de seguranÃ§a em produÃ§Ã£o sem validaÃ§Ã£o completa na VM. Leia known limitations antes de usar.

As fronteiras principais sÃ£o:
- ACL e autenticaÃ§Ã£o mÃºtua do named pipe (`crates/service/src/ipc.rs`), exigindo o SID autorizado do cliente e caminho verificado do executÃ¡vel;
- CatÃ¡logo fechado de comandos (`crates/protocol`), limite rÃ­gido de 8 KiB por frame e timeout de leitura/escrita;
- ValidaÃ§Ã£o anti-TOCTOU e SHA-256 de executÃ¡veis filtrados (`VerifiedApp`, `ketamin-firefox-manifest.json`, `ketamin-tor-manifest.json`), rejeitando symlinks, junctions e `FILE_ATTRIBUTE_REPARSE_POINT` em toda a cadeia de diretÃ³rios ancestrais;
- CÃ³digo `unsafe` restrito Ã s chamadas Win32 em `crates/windows-adapter`, com comentÃ¡rios de propriedade dos buffers/handles e catÃ¡logo completo das 14 funÃ§Ãµes `unsafe` do backend WFP em [docs/WFP.md](docs/WFP.md).

O instalador do serviÃ§o (`scripts/Service.ps1`) mostra o diff em dry-run por padrÃ£o; `-Apply` Ã© necessÃ¡rio para instalar ou remover. NÃ£o hÃ¡ instalaÃ§Ã£o nem elevaÃ§Ã£o automÃ¡tica. A trava `KETAMIN_LAB=1` Ã© exigida no ambiente do serviÃ§o para qualquer mutaÃ§Ã£o na BFE (`RealWfpBackend`).

No host de desenvolvimento, nenhuma operaÃ§Ã£o altera firewall, WFP, BFE, DNS, rotas, adaptadores, serviÃ§os ou chaves do Registro: as sondas locais (`IpHelperVpnProbe`, `LocalTorProbe`, `LocalFirefoxProbe`, `ReadOnlyTelemetryProbe`, `LocalWipeProbe`) operam em modo somente-leitura (ou restritas a diretÃ³rios de sessÃ£o temporÃ¡rios marcados com `ketamin-session.marker`), e todas as mutaÃ§Ãµes sÃ£o auditadas em `%ProgramData%\KetaminProject\logs\firewall.jsonl`.

ApÃ³s publicaÃ§Ã£o, relate falhas pelo canal privado de vulnerabilidades do repositÃ³rio. AtÃ© existir esse canal, nÃ£o publique credenciais, relatÃ³rios pessoais ou provas contendo dados reais; peÃ§a contato privado com reproduÃ§Ã£o em dados sintÃ©ticos.

---

## English (en)

Version `0.3.5-dev` (milestone M2.2 + Tray Shield completed in host unit tests; empirical disposable-VM validation pending): do not use as a production security barrier without full disposable-VM validation. Read known limitations before use.

The primary security boundaries are:
- Named-pipe ACL and mutual authentication (`crates/service/src/ipc.rs`), enforcing the authorized client SID and verified executable path;
- Closed command catalog (`crates/protocol`), strict 8 KiB frame size limit, and read/write timeouts;
- Anti-TOCTOU and SHA-256 executable verification (`VerifiedApp`, `ketamin-firefox-manifest.json`, `ketamin-tor-manifest.json`), rejecting symlinks, junctions, and `FILE_ATTRIBUTE_REPARSE_POINT` across the entire ancestor directory chain;
- `unsafe` code restricted to Win32 API calls inside `crates/windows-adapter`, with documented buffer/handle ownership and a complete catalog of the 14 WFP `unsafe` functions in [docs/WFP.md](docs/WFP.md).

The service installer (`scripts/Service.ps1`) displays a dry-run diff by default; `-Apply` is required to install or remove the service. There is no automatic installation or privilege elevation. The `KETAMIN_LAB=1` gate is required in the service environment before any BFE mutation can occur (`RealWfpBackend`).

On the development host, no operation modifies firewall, WFP, BFE, DNS, routes, adapters, services, or Registry keys: local probes (`IpHelperVpnProbe`, `LocalTorProbe`, `LocalFirefoxProbe`, `ReadOnlyTelemetryProbe`, `LocalWipeProbe`) operate strictly read-only (or restricted to temporary session directories marked with `ketamin-session.marker`), and all BFE mutations are recorded in `%ProgramData%\KetaminProject\logs\firewall.jsonl`.

After publication, report vulnerabilities through the repository's private vulnerability reporting channel. Until that channel is active, do not post credentials, personal reports, or proofs containing real data; request private contact using synthetic reproduction data.

