# Ketamin Project

![Logo oficial do Ketamin Project (terminal >_ K com borda preta, anel branco e mãos azuis) / Official Ketamin Project logo (>_ K terminal with black border, white ring, and blue hands)](assets/branding/ketamin-logo-256.png)

![Prévia do terminal](docs/assets/terminal.svg)

*Prévia do painel; não representa uma sessão protegida.*

Privacidade verificável para Windows 10 Pro 22H2, com interface de terminal (TUI), separação estrita entre interface sem privilégios e serviço local, e suporte completo em português (`pt-BR`) e inglês (`en`).

**Versao 0.3.5-dev (marco M2.2 + Escudo na bandeja concluidos no host — 163 testes unitarios passando; validacao empirica na VM descartavel pendente).** Não use como barreira de segurança em produção até que a qualificação completa na VM descartável esteja concluída.

## Abrir

No pacote Windows completo, extraia a pasta e dê dois cliques em **`Iniciar.cmd`**. A inicialização aparece no terminal, seguida do menu. Não execute a interface como administrador.

No código-fonte, com Rust 1.90 e ferramentas de compilação Windows instaladas:

```powershell
. .\scripts\Environment.ps1
cargo test --workspace
```

Depois, abra `Iniciar.cmd`. O runtime do aplicativo é nativo; Rust é necessário apenas para compilar. O utilitário separado LimpaRastros usa Windows PowerShell 5.1.

## Controles e Comandos (Central TUI)

Setas escolhem a ação, Enter executa, Tab completa o comando, `/idioma` (ou `/lang`) alterna entre português (`pt-BR`) e inglês (`en`), PageUp/PageDown percorrem o histórico e F10 encerra. A interface se adapta ao terminal e informa quando falta espaço. Os comandos são validados contra um catálogo fechado e nunca são enviados a um shell.

| Comando | Comportamento na `0.3.0-dev` |
| --- | --- |
| `ketamin start`, `/iniciar`, `/ativar` | Exibe o catálogo WFP v2 e solicita ao serviço local a ativação transacional do kill switch (`Command::Activate`) |
| `/panico` | Solicita trava imediata de pânico ao serviço (`Command::Panic`): remove a permissão da VPN mantendo os filtros de bloqueio ativos até `/desfazer` |
| `/desfazer` | Solicita remoção transacional (`Command::Undo`) de todos os filtros WFP pertencentes ao provider do Ketamin Project |
| `/idioma`, `/lang` | Alterna em tempo real o idioma da interface entre português (`pt-BR`) e inglês (`en`) |
| `/status`, `/auditar` | Consulta edição/build do Windows, interfaces de rede e o `StatusSnapshot` das 7 camadas |
| `/modo` | Alterna a seleção entre rastreio reduzido (Firefox), Tor Browser e estrito (Firefox + Tor) |
| `/firefox`, `ketamin firefox` | Valida o manifesto SHA-256 (`browsers\firefox\ketamin-firefox-manifest.json`), prepara perfil isolado endurecido (`user.js`) + readback de `prefs.js` e limpeza com sobrescrita verificada; bloqueado se VPN/IP não estiverem verificados |
| `/tor`, `tor start` | Valida o manifesto SHA-256 (`browsers\tor\ketamin-tor-manifest.json`), bootstrap/circuito via ControlPort e IP de saída contra baseline; bloqueado se pré-condições não estiverem verificadas |
| `/limpar-sessao` | Recupera e sobrescreve com zeros (`0x00`) perfis temporários marcados (`firefox-*`) deixados em `%LOCALAPPDATA%\KetaminProject\Sessions\` |
| `/marca` | Mostra a prévia da faixa visual nativa `Ketamin Project` por 15 segundos, sem abrir navegador |
| `/raio-x` | Lista interfaces, rotas locais de amostra IPv4/IPv6 e sessões RAS ativas sem enviar pacotes |
| `/limpar`, `ketamin wipe` | Pede confirmação e abre o utilitário separado LimpaRastros em modo de simulação (dry-run) |
| `/explicar` | Explica o estado das 7 camadas e os limites de cada regra, com texto local |
| `/sair`, `/exit` | Fecha a interface |

O painel consulta o serviço instalado pelo canal autenticado (`Command::Snapshot`). Se ele estiver ausente ou inacessível, apresenta isso explicitamente e usa consultas locais somente-leitura sem privilégios. Não há ativação implícita, números fixos de demonstração nem simulação visual de proteção: cada camada exibe apenas `VERIFICADO`, `NAO VERIFICADO`, `FALHOU` ou `NAO IMPLEMENTADO`.

## As 7 camadas do `StatusSnapshot`

1. **`VPN`**: classificada por `crates/core/src/vpn.rs` e sondada por `IpHelperVpnProbe` (`GetIfTable2`, `GetBestRoute2`, `RasEnumConnectionsW`). Só reporta `CONECTADA (<nome>)` quando as 4 rotas de amostra IPv4/IPv6 convergem para uma única interface virtual/túnel/PPP ativa com LUID != 0.
2. **`Kill switch`**: gerenciado por `crates/core/src/killswitch.rs` e aplicado por `RealWfpBackend` (`wfp_write.rs`) / `FakeWfpBackend` (`wfp_backend.rs`) com verificação SHA-256 dos binários (`VerifiedApp`), trava obrigatória `KETAMIN_LAB=1` e auditoria em `%ProgramData%\KetaminProject\logs\firewall.jsonl`. Exibe banner vermelho `ALERTA DE CONTENCAO` quando em bloqueio (`Blocking`).
3. **`Tor`**: avaliado por `crates/core/src/tor.rs` e sondado por `LocalTorProbe` (`crates/windows-adapter/src/tor.rs`), exigindo manifesto SHA-256 íntegro, circuito ControlPort em 100% e IP de saída diferente do baseline.
4. **`Firefox`**: avaliado por `crates/core/src/firefox.rs` e sondado por `LocalFirefoxProbe` (`crates/windows-adapter/src/browser.rs`), exigindo `firefox.exe` íntegro por SHA-256, `FIREFOX_HARDENING_PREFS` confirmadas em `prefs.js` e vínculo da faixa visual `Ketamin Project`.
5. **`Fingerprint`**: avaliado separadamente por `ANTI_FINGERPRINT_PREFS` (`privacy.resistFingerprinting`, `privacy.resistFingerprinting.letterboxing`, `privacy.trackingprotection.fingerprinting.enabled`, `webgl.disabled`) no readback de `prefs.js`.
6. **`Telemetria`**: avaliada por `crates/core/src/hygiene.rs` e sondada em modo somente-leitura por `ReadOnlyTelemetryProbe` (`AllowTelemetry == 0`, `DiagTrack` e `dmwappushservice` desativados, RDP negado e Assistência Remota desativada).
7. **`Rastros`**: avaliada por `crates/core/src/hygiene.rs` e sondada por `LocalWipeProbe` (`wipe_marked_session_dir`: sobrescrita com zeros `0x00` + `sync_all()` + verificação de zero arquivos residuais e zero perfis órfãos em `Sessions\`).

## Layout portátil de `browsers\`

Para montar o pacote portátil completo para uso em laboratório/VM, posicione os binários oficiais e os manifestos SHA-256 dentro da pasta `browsers\` na raiz do projeto (veja [docs/BROWSERS.md](docs/BROWSERS.md)):

- `browsers\firefox\firefox.exe` + `browsers\firefox\ketamin-firefox-manifest.json`
- `browsers\tor\Browser\firefox.exe` + `browsers\tor\Browser\TorBrowser\Tor\tor.exe` + `browsers\tor\ketamin-tor-manifest.json`

## Limites e segurança

Veja os limites completos (incluindo sessão WFP dinâmica `FWPM_SESSION_FLAG_DYNAMIC`, janela TOCTOU residual de `ALE_APP_ID` e limites físicos de SSD wear-leveling) em [LIMITATIONS.md](LIMITATIONS.md), o modelo de ameaças em [THREAT_MODEL.md](THREAT_MODEL.md), a arquitetura em [ARCHITECTURE.md](ARCHITECTURE.md), o estado detalhado em [docs/STATUS.md](docs/STATUS.md), a publicação em [docs/PUBLISH.md](docs/PUBLISH.md) e a validação em [docs/VALIDATION.md](docs/VALIDATION.md).

---

# Ketamin Project (English)

![Official Ketamin Project logo (>_ K terminal with black border, white ring, and blue hands) / Logo oficial do Ketamin Project (terminal >_ K com borda preta, anel branco e mãos azuis)](assets/branding/ketamin-logo-256.png)

*Verifiable privacy and OPSEC terminal system for Windows 10 Pro 22H2, with strict privilege separation between the unprivileged TUI and the local service, and full bilingual support (`pt-BR` and `en`).*

**Version 0.3.5-dev (Milestone M2.2 + Tray Shield completed on host — 163 unit tests passing; empirical disposable-VM validation pending).** Do not use as a production security barrier until full disposable-VM qualification is completed.

## Quick Start

In the portable Windows package, extract the folder and double-click **`Iniciar.cmd`**. Do not run the terminal interface as Administrator.

From source (with Rust 1.90 and the checkout-local Windows toolchain):

```powershell
. .\scripts\Environment.ps1
cargo test --workspace
```

## Controls & Commands

Use Arrow keys and Enter to select actions from the menu, Tab to autocomplete commands, PageUp/PageDown to scroll the activity log, `/idioma` or `/lang` to switch between Portuguese (`pt-BR`) and English (`en`), and F10 to exit. Commands are parsed against a closed catalog and are never passed to a shell.

| Command | Behavior in `0.3.0-dev` |
| --- | --- |
| `ketamin start`, `/iniciar`, `/ativar` | Displays the deterministic WFP v2 catalog diff and requests transactional kill switch activation from the local service (`Command::Activate`) |
| `/panico` | Requests immediate panic lock (`Command::Panic`): revokes the VPN permit filter while keeping block filters active until `/desfazer` |
| `/desfazer` | Requests complete transactional removal (`Command::Undo`) of all WFP filters owned by the Ketamin Project provider |
| `/idioma`, `/lang` | Toggles the interface language in real time between Portuguese (`pt-BR`) and English (`en`) |
| `/status`, `/auditar` | Queries Windows build, network interfaces, and the 7-layer `StatusSnapshot` |
| `/modo` | Cycles between Reduced Trace (Firefox), Tor Browser, and Strict (Firefox + Tor) modes |
| `/firefox`, `ketamin firefox` | Validates the SHA-256 manifest (`browsers\firefox\ketamin-firefox-manifest.json`), prepares an isolated hardened Firefox profile (`user.js` + post-session `prefs.js` readback) and zero-overwrite cleanup; blocked if VPN/IP preconditions are unverified |
| `/tor`, `tor start` | Validates the Tor Browser SHA-256 manifest (`browsers\tor\ketamin-tor-manifest.json`), ControlPort circuit, and exit IP against baseline; blocked if preconditions are unverified |
| `/limpar-sessao` | Recovers and overwrites with zeros (`0x00`) leftover marked temporary Firefox profiles (`firefox-*`) when no browser is running |
| `/marca` | Opens the native topmost `Ketamin Project` visual banner preview for 15 seconds |
| `/raio-x` | Displays local IPv4/IPv6 sample routes and RAS connection counts without sending network packets |
| `/limpar`, `ketamin wipe` | Asks for confirmation and opens the separate LimpaRastros utility in dry-run simulation mode |
| `/explicar` | Explains the 7-layer `StatusSnapshot` model and technical honesty rules |
| `/sair`, `/exit` | Closes the terminal interface |

## Portable `browsers\` Layout

To assemble the complete portable bundle for disposable-VM validation, place the official browser binaries and their SHA-256 manifests inside `browsers\` at the project root (see [docs/BROWSERS.md](docs/BROWSERS.md)):

- `browsers\firefox\firefox.exe` + `browsers\firefox\ketamin-firefox-manifest.json`
- `browsers\tor\Browser\firefox.exe` + `browsers\tor\Browser\TorBrowser\Tor\tor.exe` + `browsers\tor\ketamin-tor-manifest.json`

See [LIMITATIONS.md](LIMITATIONS.md), [THREAT_MODEL.md](THREAT_MODEL.md), [ARCHITECTURE.md](ARCHITECTURE.md), [docs/STATUS.md](docs/STATUS.md), and [SECURITY.md](SECURITY.md) for full details.
