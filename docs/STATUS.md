# Relatório de Status e Auditoria — Ketamin Project

**Última atualização:** 24/11/2026 — **Escudo na Bandeja (`ketamin-escudo`, `0.3.5-dev`)**: novo crate `crates/escudo` com ícone Win32 na área de notificação (`Shell_NotifyIconW`), semáforo em tempo real conectado ao `StatusSnapshot` (via IPC a cada 5 s) e ao Raio-X, cliques para abrir/focar a Central, menu de contexto de 9 itens 100% bilíngue (`pt-BR` / `en`) e Caixa de avisos nativa (`NIF_INFO`)  
**Versão Atual:** `0.3.5-dev`  
**Marco Vigente:** M2.2 + Portaria IPC + Ajuste Firefox + Identidade Visual (`ketamin_core::branding`) + Escudo na bandeja (`ketamin-escudo`) + `/creator` concluídos no host (163 testes unitários passando e 0 warnings; validação empírica na VM descartável pendente)  
**Ambiente Alvo:** Windows 10 Pro 22H2 x64  

## Escudo na Bandeja (`ketamin-escudo`, `0.3.5-dev`)

**Verificado (`cargo test --workspace` no host, 24/11/2026):** 163 testes passaram, 0 falharam, 0 warnings (78 em `ketamin_core`, 7 em `ketamin_escudo`, 1 em `ketamin-project`, 4 em `ketamin_protocol`, 28 em `ketamin_service`, 12 em `ketamin_tui`, 33 em `ketamin_windows`).

**Implementado:**
- **Painel `/creator` na Central (`crates/tui/src/creator.rs`) e `assets/creator/.gitkeep`**:
  - Comando `/creator` (com autocompletar por `Tab` e listado em `/ajuda`, fora da barra principal de ações), painel modal centralizado com borda rosa `#FF2D78`, fundo escuro, título `"creator"`, leitor PNG puro sem novas dependências (limites de 2 MB, `2000x2000` px e rejeição de symlinks/reparse points), renderização em meio-bloco `"▀"` RGB ou quadro vazio bilíngue quando ausente/inválido, e fechamento por `Esc` ou `Enter`.
- **Sonda do Raio-X (`observe_routes_for_leak`, `HostLeakProbe`, `IpHelperLeakProbe`)** em `crates/core/src/leak.rs` e `crates/windows-adapter/src/vpn.rs`.
- **`crates/escudo/` (`ketamin-escudo`)**:
  - **Semáforo e ícone oficial**: `evaluate_shield_semaphore` combina `StatusSnapshot` (via IPC a cada 5 segundos) com o relatório de vazamento do Raio-X (`LeakReport`), mapeando para `Verde` (VPN conectada, Corta-rede armado e sem vazamento), `Amarelo` (parcialmente ativo ou verificações pendentes), `Vermelho` (VPN caiu, Corta-rede desligado/bloqueando/falhou, pânico ativo ou vazamento DNS/IPv6) ou `Cinza` (serviço local indisponível). Carrega os PNGs oficiais exclusivamente por `ketamin_core::branding::tray_icon_png` e converte para `HICON` nativo via `CreateIconFromResourceEx`.
  - **Cliques na bandeja**: clique simples e duplo clique executam a mesma ação (abrir ou focar a Central se já estiver aberta via `FindWindowW` / `ShowWindow` / `SetForegroundWindow`); clique direito abre o menu de contexto via `TrackPopupMenu`.
  - **Menu de contexto (9 itens, 100% bilíngue `pt-BR` / `en`)**: (1) Status atual não clicável, (2) Separador, (3) Abrir Central / Open Dashboard, (4) Alternar modo / Switch mode (submenu: Casual, Fantasma, Fortaleza, Bunker), (5) Separador, (6) Pânico / Panic, (7) Desfazer pânico / Undo panic, (8) Separador e (9) Fechar Ketamin / Quit Ketamin.
  - **Caixa de avisos (`NIF_INFO` / `Shell_NotifyIconW`)**: dispara notificações nativas sem duplicatas nos eventos de queda de VPN com Corta-rede ativo (aviso vermelho), ativação do Corta-rede (confirmação verde), vazamento DNS ou IPv6 detectado pelo Raio-X (aviso vermelho) e troca de modo (confirmação neutra).
  - **Integração e segurança de processo**: iniciado via `--escudo` ou `--tray` em `ketamin-project.exe` (mantendo o mesmo executável exigido pela autenticação mútua da Portaria IPC), recusa execução elevada e cria janela oculta sem `ShowWindow` para evitar piscar na tela ao iniciar e manter suporte a `TaskbarCreated`.
- **`crates/core/locales/pt-BR.json`, `crates/core/locales/en.json` e `crates/tui/src/lib.rs`**:
  - Adicionadas todas as chaves bilíngues do menu, status e notificações da bandeja (`tray_*`), com paridade de 100% validada.
  - `ketamin_tui::run()` define o título da janela do terminal (`window_title`) para localização e foco pelo Escudo.

**Não verificado / pendente (VM):**
- Interação visual completa do ícone na bandeja do Explorer, menu de contexto ao vivo, cliques e exibição real das notificações `NIF_INFO` no Windows 10 Pro 22H2 (build 19045) dentro da VM descartável.

## Módulo Único de Marca, Ícone Oficial e Variantes do Escudo (`0.3.4-dev`)

**Verificado (`cargo test --workspace` no host, 15/11/2026):** 151 testes passaram, 0 falharam, 0 warnings (77 em `ketamin_core`, 4 em `ketamin_protocol`, 27 em `ketamin_service`, 9 em `ketamin_tui`, 33 em `ketamin_windows`, 1 em `ketamin-project`).

**Implementado:**
- **`scripts/Gerar-Icones.ps1` e `assets/branding/`**:
  - Original movido para `assets/branding/ketamin-logo-original.jfif` (`2048x2048`).
  - Remoção do fundo branco externo via flood-fill a partir dos 4 cantos com descontaminação de cor e suavização de alpha nas bordas, preservando 100% o anel branco interno do quadrado e eliminando qualquer halo branco junto à borda preta e às mãos azuis.
  - Paleta oficial extraída e documentada em `assets/branding/README.md`: Preto `#000000`, Branco `#FFFFFF`, Azul das mãos `#327BDF` (`RGB 50, 123, 223`).
  - PNGs transparentes sem metadados (apenas chunks `IHDR`, `IDAT` e `IEND`): logo completo com mãos em `512`, `256`, `128`, `64` e `48` px; versão "quadrado" (sem mãos) em `128`, `64`, `48` e `32` px (com `>_` e `K`) e em `24`, `20` e `16` px (omitindo `>_` e mantendo `K` centralizado + borda preta e anel branco nítidos).
  - 16 variantes do Escudo (bandeja) em `16`, `20`, `24` e `32` px nos 4 estados do semáforo (`green` `#22C55E`, `yellow` `#EAB308`, `red` `#EF4444`, `gray` `#9CA3AF`), com bolinha de status no canto inferior direito (~35% do tamanho e contorno preto para contraste), sem jamais recolorir o logo.
  - `assets/branding/ketamin.ico` gerado com as 7 entradas `16, 24, 32, 48, 64, 128 e 256` (`256` comprimida em PNG sem metadados; `>= 48 px` com logo completo e `<= 32 px` com quadrado).
- **`crates/core/src/branding.rs` (`ketamin_core::branding`)**:
  - Embute `ketamin.ico` e todos os 28 PNGs oficiais com `include_bytes!`, sem depender de arquivos externos em tempo de execução.
  - Funções puras `semaphore_from_snapshot`, `tray_icon_png(state, size_px)`, `tray_icon_exact_png`, `logo_icon_png(size_px)`, `square_icon_png(size_px)`, `shield_tooltip(lang, state)`, `shield_alt_text(lang, state)` e `logo_alt_text(lang)`.
  - Chaves bilíngues de tooltip e texto alternativo por estado em `crates/core/locales/pt-BR.json` e `crates/core/locales/en.json` com o estado por extenso (`VERDE`/`GREEN`, `AMARELO`/`YELLOW`, `VERMELHO`/`RED`, `CINZA`/`GRAY`).
- **`crates/app/build.rs`, `crates/app/src/main.rs`, `crates/tui/src/lib.rs`, `README.md`, `README.en.md`, `docs/PLANO.md` e `AGENTS.md`**:
  - `crates/app/build.rs` embute `assets/branding/ketamin.ico` diretamente na seção `.rsrc` do `.exe` gerando um objeto COFF `x86_64` em Rust puro, sem adicionar dependências externas ao `Cargo.toml`/`Cargo.lock`.
  - Cabeçalho da Central (TUI) e janela de prévia (`brand.rs`) atualizados para exibir `>_ K  KETAMIN PROJECT`.
  - `README.md` (`pt-BR` e `en`) e `README.en.md` atualizados com o logo oficial no topo e texto alternativo bilíngue.
  - `docs/PLANO.md` e `AGENTS.md` atualizados determinando que todo lugar que exiba ícone (incluindo Escudo, Boletim HTML em base64/favicon e atalho do Botão Navegar) use exclusivamente `ketamin_core::branding`.

## Padrão `Casual` no Firefox e Mapeamento Explícito de Modos (`0.3.3-dev`)

**Verificado (`cargo test --workspace` no host, 15/11/2026):** 145 testes passaram, 0 falharam, 0 warnings (72 em `ketamin_core`, 4 em `ketamin_protocol`, 27 em `ketamin_service`, 9 em `ketamin_tui`, 33 em `ketamin_windows`).

**Implementado:**
- **`crates/core/src/firefox.rs` e `crates/core/src/lib.rs`**:
  - `FirefoxProfileMode` agora define `#[default] Casual` (sem `privacy.resistFingerprinting` e sem `letterboxing`); `Fortaleza` só é selecionado por escolha explícita.
  - Novo enum `KetaminMode` (`#[default] Casual`, `Bunker`, `Fortaleza`, `Fantasma`) e funções puras `firefox_profile_for_ketamin_mode(mode) -> Option<FirefoxProfileMode>`, `firefox_profile_for_mode(mode) -> Option<FirefoxProfileMode>`, `prefs_for_ketamin_mode` e `prefs_for_mode`: `Casual` e `Bunker` devolvem `Some(FirefoxProfileMode::Casual)`, `Fortaleza` devolve `Some(FirefoxProfileMode::Fortaleza)` e `Fantasma` (`Mode::Tor`) devolve `None` (não usa Firefox; usa Tor Browser intocado).
- **`crates/windows-adapter/src/browser.rs`**:
  - `FIREFOX_PREFS`, `firefox_user_js()`, `new_firefox_profile()`, `verify_firefox_preferences()` e `launch(BrowserKind::Firefox)` sem modo explícito usam `FirefoxProfileMode::default()` (`Casual`).
  - Adicionadas `firefox_user_js_for_ketamin_mode`, `new_firefox_profile_for_ketamin_mode`, `verify_firefox_preferences_for`, `launch_with_firefox_mode` e `launch_for_ketamin_mode`.
- **`crates/core/locales/pt-BR.json`, `crates/core/locales/en.json` e `docs/VM-SESSAO-1.md`**:
  - Textos bilíngues (`note_firefox_prompt`, `note_tor_prompt`) e o roteiro `docs/VM-SESSAO-1.md` (Passo 0 e Teste 8) atualizados para registrar `Casual` como padrão e `Fortaleza` apenas por escolha explícita.

## Limpeza de Dados Pessoais e Ajuste do Firefox: Casual vs. Fortaleza (`0.3.2-dev`)

**Verificado (`cargo test --workspace` no host, 15/11/2026):** 144 testes passaram, 0 falharam, 0 warnings (71 em `ketamin_core`, 4 em `ketamin_protocol`, 27 em `ketamin_service`, 9 em `ketamin_tui`, 33 em `ketamin_windows`).

**Implementado:**
- **`crates/core/src/firefox.rs` e `crates/windows-adapter/src/browser.rs`**:
  - Removidas `webgl.disabled`, `privacy.firstparty.isolate`, `geo.enabled` (mantendo `permissions.default.geo = 2`) e as chaves `browser.safebrowsing.*` (mantendo o Safe Browsing no padrão do Firefox).
  - Trocado `media.peerconnection.enabled = false` por `media.peerconnection.ice.default_address_only = true`.
  - Criados os conjuntos `CASUAL_FIREFOX_PREFS` (proteções padrão reforçadas, sem `privacy.resistFingerprinting` e sem `letterboxing`) e `FORTALEZA_FIREFOX_PREFS` (`Casual` + RFP + letterboxing), selecionáveis via `FirefoxProfileMode`, `prefs_for_profile_mode` e `prefs_for_mode`.
- **`crates/core/locales/pt-BR.json` e `crates/core/locales/en.json`**:
  - Textos do Firefox atualizados para explicitar que o Firefox endurecido reduz rastreio e **não** promete anonimato (reservado ao modo Fantasma com Tor Browser intocado).
- **`docs/benchmarks/M0.md`, `.gitignore`, `.claude/settings.local.json` e `HANDOFF.md`**:
  - Substituídos nomes de usuário, caminhos pessoais e UUIDs de VM por marcadores genéricos (`<WINDOWS_USER>`, `<VM_USER>`, `<VM_UUID>`, `%LOCALAPPDATA%`) e adicionada `.claude/` ao `.gitignore`.

## Portaria IPC — Construtor SDDL puro, autorização por comando/identidade e auditoria de recusas (0.3.1-dev)

**Verificado (`cargo test --workspace` no host, 15/11/2026):** 143 testes passaram, 0 falharam, 0 warnings (70 em `ketamin_core`, 4 em `ketamin_protocol`, 27 em `ketamin_service`, 9 em `ketamin_tui`, 33 em `ketamin_windows`).

**Implementado:**
- **`crates/service/src/ipc.rs`**:
  - `valid_sid_syntax` e `build_pipe_sddl(owner, development, lang)`: função pura para construir o descritor de segurança SDDL (`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100103;;;{owner})`), testada no host sem tocar no sistema.
  - `inspect_client_identity` e `token_has_admin_group`: identifica tanto o SID do dono quanto membros habilitados de `BUILTIN\Administrators` (`S-1-5-32-544`) e `SYSTEM` (`S-1-5-18`) além de preservar `FILE_FLAG_FIRST_PIPE_INSTANCE` e `PIPE_REJECT_REMOTE_CLIENTS`.
- **`crates/service/src/service.rs`, `crates/service/src/worker.rs` e `crates/service/src/scm.rs`**:
  - `ClientIdentity`, `CommandClass`, `classify_command`, `authorize_command` e `dispatch_authorized`: autorização por comando (`Snapshot`/`Status`/`Plan` somente-leitura vs. `Activate`/`Panic`/`Undo` mutáveis) liberada ao dono (SID usado pelo Escudo e pela Central) e a Administradores, com auditoria obrigatória em `firewall.jsonl` de todas as mutações, `undo_noop` e recusas (`auth_refused_readonly`, `auth_refused_activate`, `auth_refused_panic`, `auth_refused_undo`, `activate_refused`, `panic_refused`).
- **`crates/core/locales/pt-BR.json` e `crates/core/locales/en.json`**:
  - Mensagens de recusa da Portaria em `pt-BR` e `en` (`auth_refused_unauthenticated`, `auth_refused_unauthorized_sid`, `auth_refused_invalid_owner_sid`).

## Etapa E9 — Pacote final para o GitHub, documentação bilíngue consolidada e fechamento do marco M2.2 (0.3.0-dev)

**Verificado (`cargo test --workspace` no host, 15/11/2026):** 141 testes passaram, 0 falharam, 0 warnings (70 em `ketamin_core`, 4 em `ketamin_protocol`, 25 em `ketamin_service`, 9 em `ketamin_tui`, 33 em `ketamin_windows`).

**Implementado:**
- **`README.md` e `SECURITY.md` (`pt-BR` e `en`)**: sincronizados com a versão `0.3.0-dev`, tabela completa de comandos da Central TUI (`ketamin start`, `/panico`, `/desfazer`, `/idioma` / `/lang`, etc.), descrição das 7 camadas do `StatusSnapshot` e layout portátil de `browsers\`.
- **`LIMITATIONS.md`, `ARCHITECTURE.md`, `ROADMAP.md`, `docs/BROWSERS.md`, `docs/PUBLISH.md` e `docs/VALIDATION.md`**: atualizados com a arquitetura completa das etapas E1–E9, os esquemas JSON exatos de `browsers\firefox\ketamin-firefox-manifest.json` e `browsers\tor\ketamin-tor-manifest.json` (com scripts PowerShell de geração de hash SHA-256) e a separação honesta entre o que foi provado nos 141 testes unitários do host e o roteiro que aguarda execução na VM descartável.
- **`Cargo.toml` e `CHANGELOG.md`**: versão do workspace atualizada de `0.2.9-dev` para `0.3.0-dev`.

## Etapa E8 — Telemetria/Acesso Remoto, Apagamento Forense Verificado e Internacionalização `pt-BR`/`en` (0.2.9-dev)

**Verificado (`cargo test --workspace` no host, 15/11/2026):** 141 testes passaram, 0 falharam (70 em `ketamin_core`, 4 em `ketamin_protocol`, 25 em `ketamin_service`, 9 em `ketamin_tui`, 33 em `ketamin_windows`). Nenhum teste no host toca na BFE, altera rotas/DNS, modifica chaves do Registro ou apaga arquivos fora de diretórios temporários isolados (`std::env::temp_dir()`).

**Implementado:**
- **`crates/core/src/hygiene.rs`**:
  - Avaliador puro de Telemetria e Acesso Remoto (`TelemetryObservation`, `TelemetryReport`, `evaluate_telemetry`, `TelemetryProbe`, `NoTelemetryProbe`, `FakeTelemetryProbe`): exige `AllowTelemetry == 0`, serviços `DiagTrack` e `dmwappushservice` desativados (`Start == 4`), Área de Trabalho Remota negada (`fDenyTSConnections == 1`) e Assistência Remota desativada (`fAllowToGetHelp == 0`) para emitir `Feature::Verified`. Qualquer serviço de telemetria ativo ou acesso remoto aberto emite `Feature::Failed`.
  - Avaliador puro de Rastros e Apagamento Forense de Sessão (`WipeObservation`, `WipeReport`, `evaluate_wipe`, `WipeProbe`, `NoWipeProbe`, `FakeWipeProbe`): verifica que todos os arquivos do perfil temporário foram sobrescritos e removidos (`remaining_session_files == 0`), que não há perfis temporários órfãos (`stale_profiles_found == 0`) nem reparse points em `Sessions\`, e documenta explicitamente os limites físicos (`STORAGE_FORENSIC_LIMITS`: SSD wear-leveling/overprovisioning, `pagefile.sys` e caches do kernel fora de `Sessions\`).
- **`crates/windows-adapter/src/hygiene.rs` e `crates/windows-adapter/src/browser.rs`**:
  - `ReadOnlyTelemetryProbe` e `inspect_local_telemetry`: consultam `HKLM` via `RegGetValueW` em modo estritamente somente-leitura (`RRF_RT_REG_DWORD`).
  - `overwrite_and_remove_file`, `wipe_marked_session_dir` e `LocalWipeProbe`: sobrescrevem cada arquivo do perfil temporário marcado (`ketamin-session.marker`) com zeros (`0x00`) + `sync_all()` antes de remover e conferem `0` resíduos. Integrado a `cleanup_firefox_profile` em `browser.rs`.
- **`crates/core/src/i18n.rs`, `crates/core/locales/pt-BR.json`, `crates/core/locales/en.json`**:
  - Internacionalização completa (`pt-BR` e `en`) de todos os textos visíveis da Central (TUI) e da faixa visual (`brand.rs`), comando `/idioma` (`/lang`) para troca em tempo real, teste de paridade de 100% das chaves e `README.md` / `SECURITY.md` bilíngues.
- **`crates/service/src/service.rs` e `crates/service/src/lib.rs`**:
  - `Service::with_telemetry_probe` e `Service::with_wipe_probe` atualizando `StatusSnapshot.telemetria` e `StatusSnapshot.rastros`, conectados em `runtime_service()`.

**Não verificado / pendente (VM):**
- Aplicar e reverter políticas de Telemetria/RDP na VM descartável (`KETAMIN_LAB=1`) e confirmar a transição de `Telemetria` no painel para `VERIFICADO`.

## Etapa E7 — Firefox embutido: manifesto SHA-256, endurecimento vs. anti-fingerprint e identidade visual (0.2.8-dev)

**Verificado (`cargo test --workspace` no host, 14/11/2026):** 132 testes passaram, 0 falharam (65 em `ketamin_core`, 4 em `ketamin_protocol`, 24 em `ketamin_service`, 8 em `ketamin_tui`, 31 em `ketamin_windows`). Nenhum teste no host toca na BFE, altera rotas/DNS, abre conexões de rede ou inicia `firefox.exe`.

**Implementado:**
- **`crates/core/src/firefox.rs`**:
  - Modelo puro de verificação do Firefox embutido e do Anti-Fingerprint (`FirefoxManifest`, `FirefoxBinaryObservation`, `FirefoxObservation`, `FirefoxReport`, trait `FirefoxProbe`, `NoFirefoxProbe` e `FakeFirefoxProbe`).
  - `evaluate_firefox_integrity`: valida o manifesto SHA-256 de `browsers\firefox\firefox.exe`, rejeita reparse points/symlinks e caminhos fora de `browsers\firefox\`.
  - Separação explícita de preferências entre `FIREFOX_HARDENING_PREFS` (isolamento first-party, bloqueio de cookies de terceiros, HTTPS-Only, WebRTC desativado, telemetria zero, limpeza no encerramento) e `ANTI_FINGERPRINT_PREFS` (`privacy.resistFingerprinting`, `privacy.resistFingerprinting.letterboxing`, `privacy.trackingprotection.fingerprinting.enabled`, `webgl.disabled`).
  - `evaluate_prefs_subset`, `evaluate_brand_identity` e `evaluate_firefox`: avaliam o readback de `prefs.js` e o vínculo da faixa visual "Ketamin Project", produzindo estados independentes e honestos para `firefox: Feature` e `fingerprint: Feature` no `StatusSnapshot`.
- **`crates/windows-adapter/src/browser.rs`**:
  - `firefox_candidate()` prioriza `browsers\firefox\firefox.exe` relativo à raiz do projeto antes do caminho global do sistema.
  - `FIREFOX_PREFS` inclui `webgl.disabled = true` no `user.js` gerado para sessões isoladas.
  - `LocalFirefoxProbe`, `load_firefox_manifest` e `inspect_local_firefox_installation` validam `browsers\firefox\ketamin-firefox-manifest.json` e `browsers\firefox\firefox.exe` em modo somente-leitura sem executar processos.
- **`crates/service/src/service.rs` e `crates/service/src/lib.rs`**:
  - `Service::with_firefox_probe` e `Service::check_firefox` atualizando `StatusSnapshot.firefox` e `StatusSnapshot.fingerprint` a cada `refresh`, com `LocalFirefoxProbe` conectado em `runtime_service()`.

**Não verificado / pendente (VM):**
- Colocar o binário do Firefox ESR em `browsers\firefox\`, gerar `browsers\firefox\ketamin-firefox-manifest.json` na VM e validar a sessão completa com a faixa visual `brand::follow` e readback de `prefs.js` pós-encerramento.

## Etapa E6 — Tor embutido: manifesto SHA-256, avaliador de ControlPort/circuito e saída Tor (0.2.7-dev)

**Verificado (`cargo test --workspace` no host, 14/11/2026):** 126 testes passaram, 0 falharam (61 em `ketamin_core`, 4 em `ketamin_protocol`, 23 em `ketamin_service`, 8 em `ketamin_tui`, 30 em `ketamin_windows`). Nenhum teste no host toca na BFE, altera rotas/DNS, abre conexões de rede ou inicia `tor.exe`.

**Implementado:**
- **`crates/core/src/tor.rs`**:
  - Estrutura pura de verificação do Tor embutido (`TorManifest`, `TorManifestEntry`, `TorBinaryObservation`, `TorControlReading`, `TorObservation`, `TorReport`, trait `TorProbe`, `NoTorProbe` e `FakeTorProbe`).
  - `evaluate_integrity`: valida a presença do manifesto SHA-256 para `browsers\tor\Browser\firefox.exe` e `browsers\tor\Browser\TorBrowser\Tor\tor.exe`, rejeita qualquer `FILE_ATTRIBUTE_REPARSE_POINT`/symlink ou caminho fora de `browsers\tor\` e compara os hashes SHA-256 esperados com os observados.
  - `parse_control_response` e `evaluate_circuit`: faz o parse de respostas do protocolo Tor ControlPort (`GETINFO status/bootstrap-phase`, `status/circuit-established`, `status/enough-dir-info` e códigos `4xx`/`5xx`), marcando `VERIFICADO` apenas quando `PROGRESS=100`, `enough-dir-info=1` e `circuit-established=1`.
  - `evaluate_exit_ip` e `evaluate_tor`: compara o IP público de saída com o IP de referência (baseline), recusando IPs privados/loopback, IP igual ao baseline ou saída não reconhecida como nó Tor, e mapeando o resultado honestamente para `Feature` (`NotVerified`, `Verified` ou `Failed`) no `StatusSnapshot`.
- **`crates/windows-adapter/src/tor.rs` e `crates/windows-adapter/src/browser.rs`**:
  - `LocalTorProbe` e `inspect_local_tor_installation`: inspecionam `browsers\tor\` e `browsers\tor\ketamin-tor-manifest.json` em modo somente-leitura, validando `reject_reparse_in_chain`, caminhos canônicos e SHA-256 dos binários sem executar processos.
  - `tor_candidate()` atualizado para priorizar `browsers\tor\Browser\firefox.exe` dentro da raiz do projeto antes dos caminhos de fallback.
- **`crates/service/src/service.rs` e `crates/service/src/lib.rs`**:
  - `Service::with_tor_probe` e atualização automática do campo `tor: Feature` em `StatusSnapshot` a cada `refresh`, com `LocalTorProbe` conectado em `runtime_service()`.

**Não verificado / pendente (VM):**
- Colocar o pacote oficial do Tor Browser em `browsers\tor\`, gerar `browsers\tor\ketamin-tor-manifest.json` na VM e executar o teste real de bootstrap + consulta ControlPort + checagem de IP de saída via SOCKS5.

## Etapa E5 — painel TUI com `StatusSnapshot` (7 camadas), banner de contenção e comandos IPC (0.2.6-dev)

**Verificado (`cargo test --workspace` no host, 14/11/2026):** 119 testes passaram, 0 falharam (56 em `ketamin_core`, 4 em `ketamin_protocol`, 22 em `ketamin_service`, 8 em `ketamin_tui`, 29 em `ketamin_windows`). Nenhum teste no host toca na BFE, altera rotas/DNS ou envia pacotes de rede.

**Implementado:**
- **`crates/tui/src/lib.rs`**:
  - Painel lateral `Status (7 camadas)` consumindo `StatusSnapshot` (via `Command::Snapshot {}` no IPC quando o serviço responde, ou fallback local honesto derivado de `Status` quando o serviço não está acessível):
    1. `VPN`: `CONECTADA (<nome>)`, `DESCONECTADA (<motivo>)` ou `NAO VERIFICADO (<motivo>)`.
    2. `Kill switch`: `INATIVO`, `ARMADO (<N> filtros WFP)`, `BLOQUEANDO (<N> filtros WFP[, panico ativo])` ou `FALHOU (<erro>, <N> filtros mantidos)`.
    3. `Tor`: `NAO IMPLEMENTADO`.
    4. `Firefox`: `NAO IMPLEMENTADO`.
    5. `Fingerprint`: `NAO IMPLEMENTADO`.
    6. `Telemetria`: `NAO IMPLEMENTADO`.
    7. `Rastros`: `NAO IMPLEMENTADO`.
  - Banner vermelho `ALERTA DE CONTENCAO` renderizado automaticamente no topo da TUI sempre que `snapshot.kill_switch == KillSwitchView::Blocking` (tanto por queda/ausência de VPN quanto por pânico ativo), exibindo apenas fatos reais do modelo e sem números fictícios de demonstração.
  - Comandos `ketamin start` / `/iniciar` / `/ativar`, `/panico` e `/desfazer` conectados via IPC a `Command::Activate { mode }`, `Command::Panic {}` e `Command::Undo {}`, atualizando o `StatusSnapshot` e registrando no log a resposta real do serviço (`Payload::Snapshot`, `Payload::Rejected` ou `Payload::NothingToUndo`). Aliases da demonstração (`ketamin firefox`, `tor start`, `ketamin wipe`) também mapeados para os fluxos honestos com confirmação.
  - Cabeçalho da TUI sincronizado com `env!("CARGO_PKG_VERSION")`.
- **`crates/app/src/main.rs`**:
  - Nova flag `--service-snapshot` para consultar `Command::Snapshot {}` via IPC em JSON estruturado.
  - Texto de `--help` sincronizado com `env!("CARGO_PKG_VERSION")`.

**Não verificado / pendente (VM):**
- Teste interativo na VM com o serviço instalado (`KETAMIN_LAB=1`), executando `ketamin start`, derrubando a VPN para observar o banner vermelho na TUI e revertendo com `/desfazer`.

## Etapa E4 — sonda real de VPN (`IpHelperVpnProbe`), classificação pura e `LeakProbe` (0.2.5-dev)

**Verificado (`cargo test --workspace` no host, 14/11/2026):** 116 testes passaram, 0 falharam (56 em `ketamin_core`, 4 em `ketamin_protocol`, 22 em `ketamin_service`, 5 em `ketamin_tui`, 29 em `ketamin_windows`). Nenhum teste no host toca na BFE, altera rotas/DNS ou envia pacotes de rede.

**Implementado:**
- **`crates/core/src/vpn.rs`**: função pura `classify(adapters, routes) -> (VpnReading, &'static str)` e `HostVpnProbe<H: HostAdapter>`. Só devolve `VpnReading::Connected { luid, name }` quando exatamente uma interface candidata (virtual, túnel ou PPP, ativa e com LUID != 0) concentra as 4 rotas de amostra IPv4/IPv6; qualquer ambiguidade, divergência IPv6, erro de rota ou ausência devolve `Disconnected`. O nome vem do adaptador no Windows (sanitizado por `plain`), sem lista fixa de marcas. Coberto por teste de tabela com 15 cenários.
- **`crates/windows-adapter/src/vpn.rs`**: `IpHelperVpnProbe` implementando `VpnProbe` em modo somente leitura sobre `WindowsAdapter` (`GetIfTable2`, `GetBestRoute2`, `RasEnumConnectionsW`).
- **`crates/service/src/lib.rs` e `crates/service/src/probe.rs`**: `runtime_service()` agora injeta `IpHelperVpnProbe::new()` em vez de `NoRealProbe`, mantendo a reação automática por `on_network_change`. Tipos de sonda unificados em `ketamin_core::vpn`.
- **`crates/core/src/leak.rs`**: trait `LeakProbe`, `VerificationState` (`VERIFICADO`, `NAO VERIFICADO`, `FALHOU`), `LeakObservation`, `LeakReport`, avaliador puro `evaluate_leak`, `NoLeakProbe` (runtime seguro sem envio de pacotes) e `FakeLeakProbe` (testes unitários).

**Não verificado / pendente (VM):**
- Teste real na VM conectando e desconectando uma VPN (ex.: WireGuard / OpenVPN) com `IpHelperVpnProbe` dirigindo o serviço e verificando `netsh wfp show filters`.
- Execução do roteiro de vazamento ativo (DNS/IPv6/IP público contra baseline) dentro da VM descartável.

## Etapa E3 — kill switch integrado ao serviço, `StatusSnapshot` e sonda de VPN (0.2.4-dev)

**Verificado (`cargo test --workspace` no host, 14/11/2026):** 107 testes passaram, 0 falharam (85 anteriores + 22 novos: 3 em `core/snapshot.rs`, 2 em `service/probe.rs`, 17 em `service/service/tests.rs`). Todos usam `FakeWfpBackend` e `FakeVpnProbe`; nenhum chama a BFE. Efeitos no host: só arquivos temporários (executáveis falsos e log JSONL).

**Implementado:**
- `crates/service/src/service.rs`: `Service<B: WfpBackend, P: VpnProbe>` liga `killswitch::Machine`, `apply_plan_transactional` e a sonda. `Activate`, `Panic`, `Undo`, `on_network_change` e `startup` (limpeza de órfãos). Toda recusa e mutação vai para `firewall.jsonl`.
- `crates/service/src/worker.rs`: thread dona do serviço (o `RealWfpBackend` guarda um HANDLE não `Send`); IPC e eventos de rede falam com ela por mensagens. Sem `unsafe` novo.
- `crates/service/src/probe.rs`: trait `VpnProbe`, `VpnReading`, `NoRealProbe` (runtime) e `FakeVpnProbe` (só `cfg(test)`).
- `crates/core/src/snapshot.rs`: `StatusSnapshot` (vpn, kill_switch, tor, firefox, fingerprint, telemetria, rastros), `StateChange` e `Feature`. Tor, Firefox, fingerprint, telemetria e rastros saem sempre `not_implemented`.
- `crates/protocol`: `Command::Snapshot`, `Payload::Snapshot`, protocolo versão 3.
- `crates/windows-adapter/src/wfp_backend.rs`: `remove_all_provider_filters` (a BFE é a fonte da verdade no `Undo`), `canonicalize_checked` público e `seq` do `firewall.jsonl` calculado pelo último valor do arquivo (dois escritores não repetem número).
- `scm.rs`/`ipc.rs`: o serviço instalado sobe o worker, assina eventos de rede (debounce 250 ms) e `ipc::serve` recebe o handler. `--ipc-self-test` agora usa backend falso e trava fechada.

**Decisões registradas:**
- `Panic`: de Armado remove só a permissão da VPN e trava (a VPN voltar não rearma; só `Undo` sai). De Desligado instala bloqueio total (modo Estrito) e exige a trava, como qualquer mutação.
- Sem sonda real (`NoRealProbe`), `Activate` entra em `Blocking` (nunca `Armed`) e o snapshot mostra `no_real_probe`.
- Modo: Reduzido filtra o Firefox, Tor filtra o Tor Browser, Estrito os dois. Só entram executáveis que existem em `browsers\`; nenhum existe → recusa auditada.
- Falha ao aplicar → `Failed`, filtros mantidos; falha ao remover no `Undo` → continua `Failed` e `Undo` pode ser repetido.
- Eventos de mudança são em processo (`Service::subscribe`); streaming por IPC é E5.
- `KETAMIN_LAB` e `KETAMIN_LAB_APPS` são lidos do ambiente do serviço, nunca da TUI.

**Não verificado / pendente (VM):** nenhuma chamada à BFE real; os 4 `TODO-VERIFICAR` de `wfp_write.rs` seguem abertos; o ciclo instalar → ativar → `Undo` do serviço novo; reconexão real de VPN; a raiz do projeto do serviço instalado (`KETAMIN_PROJECT_ROOT` ou pasta do `.exe`) ainda não contém `browsers\`; prazo do modo de teste (`test_timeout_secs`) não está ligado ao serviço; layout do Tor Browser em `TOR_APPS` presumido. Os 29 testes PowerShell não foram executados. A TUI ainda mostra `0.2.0-dev` e não consome o snapshot.

## Mapa das próximas etapas

- **E4:** sonda real de VPN e verificação de vazamento (DNS/IPv6), com testes na VM.
- **E5:** painel de terminal consumindo o `StatusSnapshot`, com banner de alerta e comando `ketamin start`.
- **E6:** Tor embutido com verificação de circuito e IP de saída.
- **E7:** Firefox com perfil endurecido e identidade visível "Ketamin Project".
- **E8:** telemetria, acesso remoto e apagamento forense com verificação.
- **E9:** pacote final para o GitHub.

Regra para a interface: nenhum número de demonstração ("0,2 s", "0 pacotes") pode ser fixo no código; só valores medidos ou verificados.

## Etapa E2b — implementação WFP real (`wfp_write.rs`), SHA-256 e revisão de `unsafe` (0.2.3-dev)

**Verificado (`cargo test --workspace` no host, 18/10/2026):** 85 testes passaram, 0 falharam (os 79 anteriores + 6 novos cobrindo `wfp_backend.rs` e `wfp_write.rs`). O que foi implementado, compilado e comprovado nos testes unitários:
- **Implementação WFP real (`RealWfpBackend`) em `crates/windows-adapter/src/wfp_write.rs`**:
  - Abertura de sessão dinâmica na BFE (`FWPM_SESSION_FLAG_DYNAMIC`), controle explícito de transação (`FwpmTransactionBegin0`, `FwpmTransactionCommit0`, `FwpmTransactionAbort0`) e `Drop` seguro (aborta transação pendente antes de `FwpmEngineClose0`).
  - Criação e remoção idempotente do provider (`policy::PROVIDER_ID`) e da sublayer (`policy::SUBLAYER_ID`) com GUIDs fixos do Ketamin Project, sem flag de persistência.
  - Adição e remoção de filtros (`FwpmFilterAdd0`, `FwpmFilterDeleteByKey0`) nas camadas `FWPM_LAYER_ALE_AUTH_CONNECT_V4` e `FWPM_LAYER_ALE_AUTH_CONNECT_V6`, além de listagem dos filtros do nosso provider/sublayer (`list_provider_filters`).
  - Condições confirmadas na documentação oficial da Microsoft e documentadas em `docs/WFP.md`:
    - `FWPM_CONDITION_ALE_APP_ID` (`FWP_MATCH_EQUAL`, `FWP_BYTE_BLOB_TYPE`) obtido por `FwpmGetAppIdFromFileName0` e liberado via `FwpmFreeMemory0` no `Drop` de `OwnedAppIdBlob`;
    - `FWPM_CONDITION_IP_LOCAL_INTERFACE` (`FWP_MATCH_EQUAL`, `FWP_UINT64`) com ponteiro não-nulo para `u64` (LUID da VPN) mantido vivo na pilha até o retorno de `FwpmFilterAdd0`;
    - `FWPM_CONDITION_FLAGS` (`FWP_MATCH_FLAGS_ALL_SET`, `FWP_UINT32` com `FWP_CONDITION_FLAG_IS_LOOPBACK`).
- **SHA-256 na conferência de executáveis** (`crates/windows-adapter/src/wfp_backend.rs`):
  - O hash de verificação em `VerifiedApp` foi migrado de FNV-1a para **SHA-256** (FIPS 180-4 / RFC 6234, sem dependências externas), validado contra os vetores oficiais do NIST.
- **Trava `KETAMIN_LAB=1` e `AuditLogger` dentro de `wfp_write.rs`**:
  - `RealWfpBackend` exige `KETAMIN_LAB=1` tanto na abertura da sessão quanto dentro de `add_filter` e `ensure_infrastructure`, recusando e gravando `"lab_refused"` no `AuditLogger` antes de tocar na BFE.
  - Toda adição (`bfe_add`), remoção (`bfe_remove`) e reversão (`bfe_abort`) no backend real passa pelo `AuditLogger`.
- **Auditoria de `unsafe` e documentação honesta**:
  - Todas as 14 funções `unsafe` isoladas e comentadas em `wfp_write.rs`, catalogadas uma a uma em `docs/WFP.md` (o que chama, quando falha, como libera memória/handles), com marcadores `// TODO-VERIFICAR:` para os 4 pontos que dependem de validação empírica na VM.
  - `LIMITATIONS.md` atualizado com a janela TOCTOU residual entre `verify_at_install` e `FwpmFilterAdd0` (e o fato de `ALE_APP_ID` casar por caminho NT e não por hash) e com o comportamento fail-open da sessão dinâmica caso o serviço morra.

**Não verificado / não feito ainda:**
- **Nenhuma chamada à BFE real foi executada neste computador**: todos os testes rodam em memória (`FakeWfpBackend` e validadores puros de `wfp_write.rs`). O comportamento real da BFE (precedência de peso `FWP_UINT8`, cópia síncrona do ponteiro `uint64`, código de erro ao remover órfão estático de sessão dinâmica e resolução de `HarddiskVolumeN` por `FwpmGetAppIdFromFileName0`) **não foi verificado na VM ainda**.
- A integração no serviço (`crates/service`), o Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), os comandos `/killswitch` e `/panico` na TUI e o perfil Firefox com DoH ficam para as etapas E3 e E4.
- Os 29 testes PowerShell não foram alterados nem executados nesta sessão.

## Etapa E2a — base do backend WFP, catálogo v2 principal, validação de caminho e auditoria (0.2.2-dev)

**Verificado (`cargo test --workspace` no host, 18/10/2026):** 79 testes passaram, 0 falharam (os 70 anteriores sem precisar quebrar nenhum + 9 novos cobrindo `policy.rs`, `killswitch.rs` e `wfp_backend.rs`). O que foi testado e comprovado em testes unitários:
- **Trait `WfpBackend` e `FakeWfpBackend` em memória** (`crates/windows-adapter/src/wfp_backend.rs`): adição/remoção de filtros, listagem dos filtros do provider, criação/remoção de provider/sublayer e controle explícito de transação (`begin`, `commit`, `abort`).
- **Migração do catálogo v1 para v2** (`crates/core/src/policy.rs`): `CATALOG_VERSION = 2` passa a ser o caminho principal; `is_known_catalog_id` e a sonda `wfp::inspect_owned` reconhecem tanto os objetos estáticos quanto os GUIDs determinísticos por aplicativo do v2. Todos os 70 testes anteriores continuam passando sem alteração.
- **Textos explicativos em cada regra** (`why` e `limits`): todas as regras em `PolicyObject` e `FilterSpec` carregam o motivo ("por que": o que faz e contra qual ameaça) e os limites ("limites": o que não cobre, como tráfego de outros processos do Windows, resolução DNS delegada ao `svchost.exe`/`Dnscache` sem DoH ou janela da sessão dinâmica).
- **Resolução real de caminho e proteção anti-TOCTOU** (`VerifiedApp`): antes de aceitar um executável, resolve o caminho canônico final, percorre toda a cadeia de diretórios ancestrais rejeitando symlinks, junctions e qualquer `FILE_ATTRIBUTE_REPARSE_POINT` (`0x400`), exige escopo dentro de `browsers\firefox\` ou `browsers\tor\` (ou laboratório autorizado) e grava tamanho, timestamp e hash FNV-1a do binário para revalidar no momento exato da instalação (`verify_at_install`), bloqueando troca do arquivo após a checagem inicial.
- **Transações completas, rollback e limpeza de órfãos**: testes com `FakeWfpBackend` comprovam instalação, remoção, troca de interface numa única transação, falha injetada no meio da transação (abortando tudo sem deixar regras pela metade) e remoção de filtros órfãos na inicialização.
- **Log de auditoria JSONL** (`%ProgramData%\KetaminProject\logs\firewall.jsonl`, configurável nos testes): grava GUID, camada, ação, aplicativo e motivo de cada adição, remoção, limpeza de órfão ou rollback.

**Não verificado / não feito ainda:**
- Nenhuma chamada WFP real de escrita (`wfp_write.rs`) foi implementada ou executada neste computador.
- O serviço (`crates/service`), o Job Object e os comandos da TUI (`/killswitch`, `/panico`) ficam para as próximas subetapas (E2b, E3 e E4).
- Os 29 testes PowerShell não foram alterados nem rodados nesta sessão.
- Nada foi testado na VM ainda.

## Etapa E1 — lógica do kill switch (0.2.1-dev)

**Verificado (`cargo test --workspace` no host, 18/10/2026):** 70 testes passaram, 0 falharam (os 47 anteriores + 23 novos em `crates/core/src/killswitch.rs`). Cobrem: VPN ligada, VPN caiu (só a permissão sai, o bloqueio fica), reconexão, troca de interface (nova entra e antiga sai no mesmo plano, bloqueio mantido), prazo do modo de teste, `KETAMIN_LAB` ausente ou com valor errado, programa fora de `browsers\` recusado (inclui `..`, UNC, nome 8.3, `::$DATA`), programas de laboratório, GUIDs únicos, falha mantendo filtros.

Limites do desenho completo (incluindo a falha aberta da sessão dinâmica) estão em [LIMITATIONS.md](../LIMITATIONS.md). Histórico em [CHANGELOG.md](../CHANGELOG.md).

> O restante deste documento é a auditoria da Etapa 0 (0.2.0-dev) e permanece como foto daquele momento.

---

## 1. Onde Paramos (auditoria original, 0.2.0-dev)


O desenvolvimento foi interrompido na transição entre o marco **M2.1** e o marco **M2.2**:
- O núcleo da aplicação (`crates/core`), o protocolo IPC (`crates/protocol`), o adaptador de chamadas Windows (`crates/windows-adapter`), o serviço local com SCM (`crates/service`), a TUI (`crates/tui`) e o executável principal (`crates/app`) estão compilando.
- Todos os **47 testes unitários em Rust** e os **29 testes PowerShell de isolamento e estado** estão passando.
- A política fail-closed atual **bloqueia deliberadamente** o início de navegadores e a ativação de proteções, pois ainda não existem os mecanismos reais de prova de VPN e de contenção WFP.

---

## 2. O que Já Funciona

- **Interface de Terminal (TUI)**:
  - Construída em Rust com `ratatui` e `crossterm`.
  - Baixo consumo de recursos: medição local de ~6,31 MiB de memória residente e 0% CPU em repouso.
  - Painel com cabeçalho de status, cartão de evidências de sessão, menu interativo de ações (navegação com setas/atalhos), histórico de logs com rolagem (PgUp/PgDn) e campo de comandos com autocompletar via `Tab`.
  - Separação de privilégios: a TUI recusa ser executada como Administrador (o serviço cuidará das operações privilegiadas).
- **Assinatura de Eventos de Rede**:
  - `NetworkWatch` utiliza as APIs nativas do Windows IP Helper (`NotifyIpInterfaceChange`, `NotifyRouteChange2`, `NotifyUnicastIpAddressChange`).
  - Atualização por interrupção de eventos de sistema com debounce de 250 ms, sem uso de polling contínuo.
- **Diagnóstico de Rede e Rotas (Somente Leitura)**:
  - `GetBestRoute2` avalia rotas locais de amostra IPv4/IPv6 sem transmissão de pacotes.
  - Classifica a rota em: física, virtual, túnel, PPP, mista ou parcial.
  - `RasEnumConnectionsW` contabiliza conexões RAS ativas no Windows.
- **Comunicação Segura Interface-Serviço (IPC)**:
  - Named Pipe autenticado com ACL restrita ao SID do usuário atual, SYSTEM e Administradores.
  - Cliente valida SID e caminho do executável do servidor antes de confiar nos dados.
  - Limite rígido de frame de 8 KiB e proteção contra injeção de parâmetros.
- **Sonda WFP (Somente Leitura)**:
  - `--wfp-check`: Abre e fecha sessão com a Base Filtering Engine (BFE) para validar disponibilidade da API.
  - `--wfp-enum`: Enumera objetos WFP pertencentes aos GUIDs do Ketamin Project na BFE sem modificar o firewall.
  - `--wfp-plan`: Gera e exibe o catálogo determinístico e o diff dry-run dos filtros planejados.
- **Perfil Endurecido do Firefox (Preparação e Readback)**:
  - Cria perfil isolado em `%LOCALAPPDATA%\KetaminProject\Sessions\` com `user.js` contendo dezenas de travas de privacidade (RFP letterboxing, HTTPS-only, WebRTC desativado, telemetria desativada, limpeza ao fechar).
  - Algoritmo de readback que lê `prefs.js` pós-execução e classifica cada preferência como `VERIFICADO`, `FALHOU` ou `NAO VERIFICADO`.
  - Limpeza de perfis residuais/órfãos via `--browser-cleanup`.
- **Faixa Visual Nativa ("Marca")**:
  - Janela Win32 flutuante exibida no topo do terminal/navegador para identificar que o processo está sob o Ketamin Project (`--brand-preview`).
- **Scripts de Lab e Utilitário Separado**:
  - `tools/limparastros`: Scripts legados em PowerShell com simulação padrão (dry-run) para 12 categorias de limpeza do Windows.
  - `scripts/Service.ps1`: Mecanismo com validação estrita de hashes SHA-256 e rejeição de reparse points.

---

## 3. O que Está Incompleto

Conforme os objetivos e as prioridades do produto:

1. **Prioridade 1 — Kill Switch**:
   - **Inexistente**: O WFP é puramente dry-run. Não há instalação transacional de filtros na BFE, não há bloqueio real de tráfego fora da VPN e o comando `/ativar` apenas imprime planos.
2. **Prioridade 2 — Integração com VPN**:
   - **Apenas heurística genérica de rota**: O sistema detecta se a rota atual aponta para uma interface virtual, mas não detecta o nome específico da VPN conectada (ex: ProtonVPN, Mullvad, WireGuard, OpenVPN, Tailscale, etc.) nem orienta o usuário de forma integrada quando nenhuma está conectada.
3. **Prioridade 3 — Proteção de Tráfego Verificada**:
   - **Inexistente**: O modelo de decisão (`crates/core/src/protection.rs`) é alimentado apenas por fixtures sintéticas nos testes. Não existem testes automatizados de vazamento real (IP público confrontado com baseline, DNS leak, vazamento WebRTC ou vazamento IPv6).
4. **Prioridade 4 — Firefox/Tor com Diferencial e Pacote Completo**:
   - A abertura de navegadores está bloqueada pela barreira `protected_session_admission` (fail-closed porque a VPN/IP não foram provados).
   - O Tor Browser só tem localização estrutural de diretórios; não há checagem de assinatura oficial, integridade de hash, bootstrap do Tor ou verificação de saída da rede Tor.
   - Os navegadores não estão embutidos na pasta do projeto para distribuição portátil no GitHub.
5. **Prioridade 5 — Apagamento Forense**:
   - A exclusão atual de perfis do Firefox é comum (`fs::remove_dir_all`), sem sobrescrita segura ou eliminação de vestígios profundos (caches de DNS, logs, temporários de execução do próprio programa).
6. **Prioridade 6 — Telemetria do Windows**:
   - Não implementada (reservada para o marco M5).
7. **Prioridade 7 — Testes e Validação na VM**:
   - Validação da mídia e do ciclo do serviço na VM descartável ainda pendente de execução pelo operador.

---

## 4. O que Está Quebrado ou Requer Correção Imediata

- **Compilação GNU com flag explícita (`Build.ps1 -Target x86_64-pc-windows-gnu`)**:
  - Ao passar `--target x86_64-pc-windows-gnu` para o Cargo, o linker do llvm-mingw (`x86_64-w64-mingw32-clang.exe`) falha ao compilar build scripts do host (`proc-macro2`, `quote`, `serde_core`) com erros `unable to find library -lgcc` e `-lgcc_eh`, pois o Cargo não propaga `CARGO_ENCODED_RUSTFLAGS` para build scripts do host por padrão.
  - *Status*: `cargo test --workspace` (sem `--target`) funciona perfeitamente com a toolchain local. O script `Build.ps1` precisa de ajuste para compilação consistente.
- **Abertura de Navegadores Inacessível**:
  - Como não há mecanismo de verificação de VPN ou override temporário de teste, `/firefox` e `/tor` sempre encerram com mensagem de bloqueio, impedindo o teste interativo da sessão.
- **Comandos Fictícios ou Desativados**:
  - `/panico`: Exibe que está indisponível e não corta a rede.
  - `/desfazer`: Informa que nada foi alterado.
  - `/ativar`: Permanece como exibição de diff somente leitura.

---

## 5. Próximo Passo Imediato

Aguardar aprovação do usuário sobre esta auditoria para iniciar a **Prioridade 1: KILL SWITCH** (implementação e testes de regras transacionais no Windows Filtering Platform restritas aos processos e perfis do Ketamin Project).
