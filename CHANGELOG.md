# Changelog — Ketamin Project

O utilitário separado LimpaRastros mantém o próprio histórico em `tools/limparastros/CHANGELOG.md`.

## 0.3.5-dev — Escudo na bandeja (`ketamin-escudo`), sonda do Raio-X (`IpHelperLeakProbe`) e comando `/creator`

### Adicionado
- `crates/tui/src/creator.rs` e `assets/creator/.gitkeep`:
  - Comando `/creator` na Central (com `Tab`, `/ajuda`, borda `#FF2D78`, fundo escuro, fechamento por `Esc`/`Enter`, leitor PNG puro sem novas dependências com limites de 2 MB e `2000x2000` px, renderização em meio-bloco `"▀"` RGB e quadro vazio seguro quando ausente/inválido).
  - Chaves `creator_*` e `note_explain_creator` em `pt-BR.json` e `en.json` e 3 novos testes unitários em `ketamin_tui`.
- `crates/core/src/leak.rs` e `crates/windows-adapter/src/vpn.rs`: `observe_routes_for_leak`, `HostLeakProbe` e `IpHelperLeakProbe` somente-leitura para verificação de rotas IPv4/IPv6 e DNS do Raio-X.
- `crates/escudo` (`ketamin-escudo`):
  - Novo crate Win32 para o ícone na bandeja do sistema usando exclusivamente `ketamin_core::branding::tray_icon_png` e `CreateIconFromResourceEx`.
  - Semáforo conectado ao `StatusSnapshot` (polling IPC leve a cada 5 segundos) e ao Raio-X (`LeakReport`): Verde (VPN + Corta-rede ativos sem vazamento), Amarelo (parcialmente ativo ou não verificado), Vermelho (VPN caiu, Corta-rede inativo/bloqueando/falhou, pânico ou vazamento) e Cinza (serviço local indisponível).
  - Cliques: clique simples e duplo clique abrem ou focam a Central; clique direito abre menu de contexto com 9 itens (`pt-BR` e `en`), incluindo cabeçalho de status não clicável, submenu de modos (`Casual`, `Fantasma`, `Fortaleza`, `Bunker`), `Pânico`, `Desfazer pânico` e `Fechar Ketamin`.
  - Caixa de avisos nativa (`Shell_NotifyIconW` / `NIF_INFO`) disparando alertas únicos em queda de VPN com Corta-rede ativo, ativação do Corta-rede, vazamento DNS/IPv6 e troca de modo.
  - 7 novos testes unitários em `ketamin_escudo` cobrindo semáforo, paridade bilíngue do menu, cliques/comandos com fakes em memória, notificações sem duplicação, carga de `HICON` a partir dos PNGs oficiais e construção/limpeza de `HMENU` Win32.
- `crates/core/locales/pt-BR.json` e `crates/core/locales/en.json`: chaves `tray_*` para status, menu de contexto, modos e Caixa de avisos com paridade total.

### Alterado
- `crates/app/Cargo.toml` e `crates/app/src/main.rs`: integração de `ketamin-escudo` sob `--escudo` / `--tray` (sem elevação e mantendo a identidade do executável exigida pela Portaria IPC).
- `crates/tui/src/lib.rs`: definição do título da janela do console (`SetTitle`) para foco pela ação "Abrir Central" do Escudo.
- Workspace `0.3.4-dev` → `0.3.5-dev`.

## 0.3.4-dev — Módulo único de marca (`ketamin_core::branding`), ícone oficial `ketamin.ico` e variantes do Escudo

### Adicionado
- `scripts/Gerar-Icones.ps1` e `assets/branding/`:
  - Movido o arquivo original para `assets/branding/ketamin-logo-original.jfif` e gerado o conjunto completo de ícones oficiais sem metadados (apenas `IHDR`, `IDAT`, `IEND`), com remoção do fundo branco externo + descontaminação de borda sem halo branco:
    - Logo completo com mãos azuis (`#327BDF`, RGB `50, 123, 223`): `ketamin-logo-{512,256,128,64,48}.png`.
    - Versão "quadrado" (sem mãos): `ketamin-square-{128,64,48,32}.png` (com `>_` e `K`) e `ketamin-square-{24,20,16}.png` (omitindo `>_`, mantendo `K` + borda).
    - Variantes do Escudo (bandeja) em `16, 20, 24, 32` px nos 4 estados (`green`, `yellow`, `red`, `gray`): `ketamin-tray-{green,yellow,red,gray}-{16,20,24,32}.png`.
    - Ícone multi-resolução `assets/branding/ketamin.ico` (`16, 24, 32, 48, 64, 128, 256`, sendo `256` comprimida em PNG).
  - Documentação de inventário, paleta e origem em `assets/branding/README.md`.
- `crates/core/src/branding.rs` (`ketamin_core::branding`):
  - Embute `ketamin.ico` e os 28 PNGs com `include_bytes!`.
  - `SemaphoreState` (`Green`, `Yellow`, `Red`, `Gray`), `semaphore_from_snapshot`, `tray_icon_png`, `tray_icon_exact_png`, `logo_icon_png`, `square_icon_png`, `shield_tooltip`, `shield_alt_text`, `logo_alt_text`, `parse_ico_entries` e `inspect_png_chunks`.
  - 5 novos testes unitários validando cabeçalho e 7 entradas do `.ico`, distinção dos 4 estados em cada tamanho, mapeamento honesto do semáforo, paridade bilíngue de tooltips/alt com estados por extenso e ausência total de metadados em todos os PNGs.
- `crates/app/build.rs` e `crates/app/src/main.rs`:
  - Embute `assets/branding/ketamin.ico` na seção `.rsrc` do executável via geração direta de objeto COFF `x86_64` em Rust puro (sem dependências externas no `Cargo.lock`), com teste unitário `executable_links_official_icon_into_pe_rsrc_directory`.
- `README.en.md`: versão em inglês dedicada com o logo oficial no topo e texto alternativo bilíngue.

### Alterado
- `crates/core/locales/pt-BR.json`, `crates/core/locales/en.json`, `crates/tui/src/lib.rs` e `crates/windows-adapter/src/brand.rs`:
  - Marca textual no cabeçalho da Central (TUI) atualizada para `>_ K  KETAMIN PROJECT` e adicionadas as chaves bilíngues de tooltip/alt do Escudo (`shield_tooltip_*`, `shield_alt_*`, `brand_logo_alt`, `brand_terminal_mark`).
- `README.md`, `SECURITY.md`, `docs/PLANO.md` e `AGENTS.md`:
  - Topo do `README.md` (`pt-BR` e `en`) atualizado com o logo oficial `assets/branding/ketamin-logo-256.png`.
  - Registrado em `docs/PLANO.md` e `AGENTS.md` o uso obrigatório do módulo único de marca (`ketamin_core::branding`) em qualquer local que exiba ícone (incluindo Escudo, Boletim HTML e atalho do Botão Navegar).
- Workspace `0.3.3-dev` → `0.3.4-dev`.

## 0.3.3-dev — Padrão `Casual` para o Firefox e mapeamento explícito dos modos (`Casual`, `Bunker`, `Fortaleza`, `Fantasma`)

### Adicionado
- `crates/core/src/firefox.rs` e `crates/core/src/lib.rs`:
  - `KetaminMode` (`#[default] Casual`, `Bunker`, `Fortaleza`, `Fantasma`), `firefox_profile_for_ketamin_mode(mode) -> Option<FirefoxProfileMode>`, `firefox_profile_for_mode(mode) -> Option<FirefoxProfileMode>` e `prefs_for_ketamin_mode(mode)`: mapeia `Casual` e `Bunker` para `Some(FirefoxProfileMode::Casual)`, `Fortaleza` para `Some(FirefoxProfileMode::Fortaleza)` e `Fantasma` (`Mode::Tor`) para `None`.
  - Novo teste `default_firefox_profile_is_casual_and_ketamin_modes_map_explicitly`.
- `crates/windows-adapter/src/browser.rs`:
  - `firefox_user_js_for_ketamin_mode`, `new_firefox_profile_for_ketamin_mode`, `verify_firefox_preferences_for`, `launch_with_firefox_mode` e `launch_for_ketamin_mode`.
- `docs/VM-SESSAO-1.md` e `scripts/Coletar-Evidencias.ps1`: roteiro bilíngue da Sessão 1 na VM (com Passo 0 e Teste 8 validando `Casual` por padrão e `Fortaleza` explícito) e script somente-leitura de coleta de evidências.

### Alterado
- `crates/core/src/firefox.rs` e `crates/windows-adapter/src/browser.rs`:
  - `FirefoxProfileMode` agora tem `#[default] Casual` (sem `privacy.resistFingerprinting` e sem `letterboxing`); `firefox_user_js()` e qualquer abertura do Firefox sem modo explícito usam `Casual`.
- `crates/core/locales/pt-BR.json` e `crates/core/locales/en.json`:
  - Textos de `note_firefox_prompt` e `note_tor_prompt` atualizados para refletir `Casual` como padrão nos modos `Casual` e `Bunker`, `Fortaleza` sob escolha explícita e `Fantasma` exclusivo do Tor Browser intocado.
- Workspace `0.3.2-dev` → `0.3.3-dev`.

## 0.3.2-dev — Limpeza de dados pessoais no repositório e ajuste de preferências do Firefox (modos Casual e Fortaleza)

### Adicionado
- `crates/core/src/firefox.rs`:
  - `FirefoxProfileMode` (`Casual` vs. `Fortaleza`), `CASUAL_FIREFOX_PREFS`, `FORTALEZA_FIREFOX_PREFS`, `CASUAL_ANTI_FINGERPRINT_PREFS`, `FORTALEZA_ANTI_FINGERPRINT_PREFS`, `prefs_for_profile_mode`, `prefs_for_mode`, `anti_fingerprint_prefs_for_mode` e `evaluate_firefox_for_mode`.
  - Novo teste unitário `casual_and_fortaleza_sets_respect_removed_keys_and_rfp_rules` comprovando que o modo `Casual` não contém RFP nem letterboxing, que o modo `Fortaleza` os contém, que nenhum catálogo contém as chaves removidas e que o readback de `prefs.js` funciona para ambos os modos.
- `.gitignore`: adicionadas pastas locais de ferramentas de IA (`.claude/`, `.cursor/`, `.gemini/`, `.antigravity/`).

### Alterado
- `crates/core/src/firefox.rs` e `crates/windows-adapter/src/browser.rs`:
  - Removidas as preferências `webgl.disabled`, `privacy.firstparty.isolate`, `geo.enabled` e a desativação manual do Safe Browsing (`browser.safebrowsing.*` volta ao padrão do Firefox), mantendo `permissions.default.geo = 2`.
  - Substituído `media.peerconnection.enabled = false` por `media.peerconnection.ice.default_address_only = true`.
- `crates/core/locales/pt-BR.json` e `crates/core/locales/en.json`:
  - Textos do Firefox revisados (`session_firefox_desc`, `session_tor_desc`, `note_firefox_prompt`, `note_tor_prompt`) para declarar explicitamente que o Firefox endurecido reduz rastreio e **não** promete anonimato (anonimato é o modo Fantasma com Tor Browser intocado), mantendo paridade de 100% das chaves.
- `docs/benchmarks/M0.md`, `.claude/settings.local.json` e `HANDOFF.md`: substituídos nomes de usuário, caminhos pessoais e UUIDs de VM por marcadores genéricos (`<WINDOWS_USER>`, `<VM_USER>`, `<VM_UUID>`, `<PROJECT_ROOT>`, `%LOCALAPPDATA%`).
- Workspace `0.3.1-dev` → `0.3.2-dev`.

## 0.3.1-dev — Portaria IPC: construtor SDDL puro, autorização por comando e identidade (dono + Administradores) e auditoria de recusas

### Adicionado
- `crates/service/src/ipc.rs`:
  - `valid_sid_syntax` e `build_pipe_sddl(owner, development, lang)`: construtor puro e testável do descritor de segurança SDDL da Portaria (`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100103;;;{owner})`), garantindo acesso apenas a `SYSTEM`, `BUILTIN\Administrators` e ao dono (SID usado pelo Escudo e pela Central sem privilégios).
  - `inspect_client_identity` e `token_has_admin_group`: inspeção do SID do cliente e verificação de participação habilitada (`SE_GROUP_ENABLED`) em `BUILTIN\Administrators` (`S-1-5-32-544`) ou `SYSTEM` (`S-1-5-18`) durante impersonação de identificação.
- `crates/service/src/service.rs` e `crates/service/src/worker.rs`:
  - `ClientIdentity`, `CommandClass`, `classify_command`, `authorize_command` e `Service::dispatch_authorized` (`ServiceHandle::request_authorized`): autorização explícita por comando (`ReadOnly`: `Snapshot`, `Status`, `Plan`; `Mutating`: `Activate`, `Panic`, `Undo`) e por identidade do cliente (dono e Administradores), gravando toda mutação, `undo_noop` e recusa (`auth_refused_*`, `activate_refused`, `panic_refused`) em `firewall.jsonl`.
- `crates/core/locales/pt-BR.json` e `crates/core/locales/en.json`:
  - Novas chaves de recusa da Portaria (`auth_refused_unauthenticated`, `auth_refused_unauthorized_sid`, `auth_refused_invalid_owner_sid`) com paridade validada nos dois idiomas.
- Novos testes unitários em `ipc::tests::pure_security_descriptor_builder_grants_only_system_admins_and_owner` e `service::tests::portaria_authorization_allows_owner_and_admins_and_audits_all_mutations_and_refusals`.

### Alterado
- Workspace `0.3.0-dev` → `0.3.1-dev`.

## 0.3.0-dev — M2.2 / E9: pacote final para o GitHub, documentação bilíngue consolidada e fechamento do marco M2.2

### Adicionado
- Especificação completa e comandos PowerShell para geração e validação dos manifestos portáteis `browsers\firefox\ketamin-firefox-manifest.json` e `browsers\tor\ketamin-tor-manifest.json` em `docs/BROWSERS.md`.
- Roteiro consolidado de empacotamento (`scripts/Package.py`, SBOM CycloneDX, `SHA256SUMS.txt`) e checklist de qualificação empírica na VM descartável em `docs/PUBLISH.md` e `docs/VALIDATION.md`.

### Alterado
- `README.md` (em `pt-BR` e `en`), `SECURITY.md` (em `pt-BR` e `en`), `LIMITATIONS.md`, `ARCHITECTURE.md`, `ROADMAP.md` e `docs/STATUS.md` sincronizados com o estado real da versão `0.3.0-dev` (as 7 camadas do `StatusSnapshot`, backend WFP transacional com SHA-256 e trava `KETAMIN_LAB=1`, sondas somente-leitura, apagamento com sobrescrita verificada e distinção estrita entre os 141 testes unitários no host e a validação empírica pendente na VM descartável).
- Workspace `0.2.9-dev` → `0.3.0-dev`.

## 0.2.9-dev — M2.2 / E8: verificação de Telemetria/Acesso Remoto, apagamento forense de sessão verificado e idiomas `pt-BR`/`en`

### Adicionado
- `crates/core/src/hygiene.rs`:
  - Avaliadores puros `evaluate_telemetry` (`AllowTelemetry`, `DiagTrack`, `dmwappushservice`, `fDenyTSConnections`, `fAllowToGetHelp`) e `evaluate_wipe` (sobrescrita verificada, `remaining_session_files == 0`, `stale_profiles_found == 0` e limites físicos `STORAGE_FORENSIC_LIMITS`), traits `TelemetryProbe` e `WipeProbe`, `FakeTelemetryProbe` e `FakeWipeProbe`.
- `crates/windows-adapter/src/hygiene.rs`:
  - `ReadOnlyTelemetryProbe` e `inspect_local_telemetry` (leitura somente-leitura de `HKLM` via `RegGetValueW`).
  - `overwrite_and_remove_file`, `wipe_marked_session_dir` (sobrescrita com zeros `0x00` + `sync_all()` + verificação pós-remoção restrita a perfis marcados com `ketamin-session.marker`) e `LocalWipeProbe`.
- `crates/core/src/i18n.rs`, `crates/core/locales/pt-BR.json` e `crates/core/locales/en.json`:
  - Catálogos de idioma `pt-BR` e `en` para toda a interface visível (Central TUI e faixa visual), troca ao vivo por `/idioma` ou `/lang`, teste de paridade total de chaves e documentação bilíngue em `README.md` e `SECURITY.md`.
- `crates/service`: `with_telemetry_probe` e `with_wipe_probe` atualizando `StatusSnapshot.telemetria` e `StatusSnapshot.rastros`, conectados em `runtime_service()`.

### Alterado
- `crates/windows-adapter/src/browser.rs`: `cleanup_firefox_profile` passa a usar `wipe_marked_session_dir` (sobrescrita com zeros + flush antes da exclusão e verificação de zero resíduos).
- Workspace `0.2.8-dev` → `0.2.9-dev`.

## 0.2.8-dev — M2.2 / E7: Firefox embutido com perfil endurecido, anti-fingerprint separado, manifesto SHA-256 e identidade visual

### Adicionado
- `crates/core/src/firefox.rs`:
  - Módulo puro de verificação do Firefox embutido e de Anti-Fingerprint (`FirefoxManifest`, `FirefoxBinaryObservation`, `FirefoxObservation`, `FirefoxReport`, `FirefoxProbe`, `NoFirefoxProbe`, `FakeFirefoxProbe`).
  - Catálogos separados `FIREFOX_HARDENING_PREFS` e `ANTI_FINGERPRINT_PREFS` (incluindo RFP, letterboxing, proteção contra fingerprinting e `webgl.disabled`), `evaluate_firefox_integrity`, `evaluate_prefs_subset`, `evaluate_brand_identity` e `evaluate_firefox`, mapeando de forma independente `StatusSnapshot.firefox` e `StatusSnapshot.fingerprint`.
  - 4 novos testes unitários cobrindo binário íntegro sem sessão ativa (`NotVerified`), binário adulterado (`Failed`), todas as preferências e identidade verificadas (`Verified`) e adulteração de preferência anti-fingerprint em `prefs.js` (`fingerprint: Failed`).
- `crates/windows-adapter/src/browser.rs`: `LocalFirefoxProbe`, `load_firefox_manifest` e `inspect_local_firefox_installation` (inspeção somente-leitura de `browsers\firefox\` e `ketamin-firefox-manifest.json` com SHA-256 e anti-reparse), além de `webgl.disabled = true` em `FIREFOX_PREFS`.
- `crates/service`: suporte a `FirefoxProbe` em `Service` (`with_firefox_probe`, `check_firefox`) atualizando `StatusSnapshot.firefox` e `StatusSnapshot.fingerprint`, plugado com `LocalFirefoxProbe` em `runtime_service()`.

### Alterado
- `crates/windows-adapter/src/browser.rs`: `firefox_candidate()` prioriza `browsers\firefox\firefox.exe` relativo à raiz do projeto.
- Workspace `0.2.7-dev` → `0.2.8-dev`.

## 0.2.7-dev — M2.2 / E6: Tor embutido com verificação de integridade SHA-256, avaliador de circuito e saída Tor

### Adicionado
- `crates/core/src/tor.rs`:
  - Módulo puro de verificação do Tor embutido (`TorManifest`, `TorBinaryObservation`, `TorControlReading`, `TorObservation`, `TorReport`, `TorProbe`, `NoTorProbe`, `FakeTorProbe`).
  - `parse_control_response`, `evaluate_integrity`, `evaluate_circuit`, `evaluate_exit_ip` e `evaluate_tor`, mapeando o resultado para `snapshot::Feature` (`NotVerified` / `Verified` / `Failed`).
  - 5 novos testes unitários cobrindo binário ausente, SHA-256 divergente/reparse point, bootstrap incompleto, circuito + saída Tor verificados e falha por IP igual ao baseline ou erro no ControlPort.
- `crates/windows-adapter/src/tor.rs`: `LocalTorProbe`, `load_tor_manifest` e `inspect_local_tor_installation` (inspeção local somente-leitura de `browsers\tor\` e `ketamin-tor-manifest.json` com SHA-256 e anti-reparse).
- `crates/service`: suporte a `TorProbe` em `Service` (`with_tor_probe`, `check_tor`) atualizando `StatusSnapshot.tor`, plugado com `LocalTorProbe` em `runtime_service()`.

### Alterado
- `crates/windows-adapter/src/browser.rs`: `tor_candidate()` passa a priorizar `browsers\tor\Browser\firefox.exe` relativo à raiz do projeto.
- Workspace `0.2.6-dev` → `0.2.7-dev`.

## 0.2.6-dev — M2.2 / E5: painel TUI com `StatusSnapshot` (7 camadas), banner de contenção e comando `ketamin start`

### Adicionado
- `crates/tui/src/lib.rs`:
  - Painel `Status (7 camadas)` exibindo `VPN`, `Kill switch`, `Tor`, `Firefox`, `Fingerprint`, `Telemetria` e `Rastros` a partir de `StatusSnapshot` (via `Command::Snapshot {}` no IPC ou fallback local honesto quando o serviço está indisponível).
  - Banner vermelho `ALERTA DE CONTENCAO` quando `KillSwitchView::Blocking` está ativo (queda/ausência de VPN ou pânico ativo).
  - Despacho assíncrono por IPC para `ketamin start` / `/iniciar` / `/ativar` (`Command::Activate`), `/panico` (`Command::Panic`) e `/desfazer` (`Command::Undo`), além dos aliases `ketamin firefox`, `tor start` e `ketamin wipe`.
  - 3 novos testes unitários em `crates/tui` validando as 7 linhas do snapshot, o banner vermelho de bloqueio/pânico, o enfileiramento/resposta IPC e a ausência de números fictícios.
- `crates/app/src/main.rs`: flag `--service-snapshot` para consulta direta de `Command::Snapshot {}` via IPC.

### Alterado
- `crates/tui/src/lib.rs` e `crates/app/src/main.rs`: versão exibida no cabeçalho e em `--help` sincronizada dinamicamente via `env!("CARGO_PKG_VERSION")`.
- Workspace `0.2.5-dev` → `0.2.6-dev`.

## 0.2.5-dev — M2.2 / E4: sonda real de VPN (`IpHelperVpnProbe`), classificação pura e `LeakProbe`

### Adicionado
- `crates/core/src/vpn.rs`: classificação pura `classify(adapters, routes)` com falha fechada (`Connected` exige convergência das 4 amostras IPv4/IPv6 em uma única interface candidata com LUID != 0), `HostVpnProbe` e tabela de 15 cenários de teste.
- `crates/windows-adapter/src/vpn.rs`: `IpHelperVpnProbe` somente leitura (`GetIfTable2`, `GetBestRoute2`, `RasEnumConnectionsW`).
- `crates/core/src/leak.rs`: trait `LeakProbe`, `VerificationState` (`VERIFICADO` / `NAO VERIFICADO` / `FALHOU`), `LeakObservation`, `LeakReport`, `evaluate_leak`, `NoLeakProbe` e `FakeLeakProbe`.
- `crates/service/src/service/tests.rs`: teste de integração `host_vpn_probe_drives_service_through_route_convergence_and_divergence`.

### Alterado
- `crates/service/src/lib.rs`: `runtime_service()` passa a usar `IpHelperVpnProbe::new()` em vez de `NoRealProbe`.
- `crates/service/src/probe.rs`: reexporta `VpnProbe`, `VpnReading` e `HostVpnProbe` de `ketamin_core::vpn` sem duplicação.
- Workspace `0.2.4-dev` → `0.2.5-dev`.

## 0.2.4-dev — M2.2 / E3: kill switch no serviço, `StatusSnapshot` e `VpnProbe`

### Adicionado
- `crates/service`: `Service` genérico (backend e sonda injetáveis) com `Activate`, `Panic`, `Undo`, reação a eventos de rede e limpeza de órfãos na subida; thread dona do serviço (`worker.rs`); `VpnProbe`, `NoRealProbe` e `FakeVpnProbe` (só testes).
- `crates/core/src/snapshot.rs`: `StatusSnapshot`, `StateChange`, `Feature`. Recursos não implementados saem como `not_implemented`, nunca `ok`.
- Protocolo v3: `Command::Snapshot`, `Payload::Snapshot`.
- `wfp_backend.rs`: `remove_all_provider_filters`; `seq` do `firewall.jsonl` não repete entre escritores.
- 22 testes novos (107 no total), todos com backend e sonda falsos.

### Alterado
- `ipc::serve` recebe o handler; `--ipc-self-test` usa backend falso com a trava `KETAMIN_LAB` fechada.
- O texto `kill_switch` do `Status` vem do serviço.
- Workspace `0.2.3-dev` → `0.2.4-dev`.

### Pendente (validação na VM)
- Nenhuma chamada à BFE real; ciclo do serviço, reconexão real de VPN e `TODO-VERIFICAR #1..#4` seguem sem teste. Sonda real de VPN (E4), painel (E5), Tor (E6), Firefox (E7), telemetria/apagamento (E8) e pacote (E9) não começaram.

## 0.2.3-dev — M2.2 / E2b: implementação WFP real (`wfp_write.rs`), SHA-256 em `VerifiedApp` e auditoria de `unsafe`

### Adicionado
- `crates/windows-adapter/src/wfp_write.rs`:
  - `RealWfpBackend` implementando `WfpBackend` sobre sessão WFP dinâmica (`FWPM_SESSION_FLAG_DYNAMIC`), com transações explícitas (`FwpmTransactionBegin0`, `FwpmTransactionCommit0`, `FwpmTransactionAbort0`), criação/remoção idempotente do provider (`policy::PROVIDER_ID`) e da sublayer (`policy::SUBLAYER_ID`) do Ketamin Project, adição/remoção de filtros (`FwpmFilterAdd0`, `FwpmFilterDeleteByKey0`) nas camadas `FWPM_LAYER_ALE_AUTH_CONNECT_V4` e `FWPM_LAYER_ALE_AUTH_CONNECT_V6` e listagem de filtros do nosso provider/sublayer (`list_provider_filters`).
  - Condições de filtro documentadas e verificadas: `FWPM_CONDITION_ALE_APP_ID` (`FwpmGetAppIdFromFileName0` + RAII `OwnedAppIdBlob` com `FwpmFreeMemory0`), `FWPM_CONDITION_IP_LOCAL_INTERFACE` (`FWP_MATCH_EQUAL`, `FWP_UINT64` com ponteiro de pilha vivo durante `FwpmFilterAdd0`) e `FWPM_CONDITION_FLAGS` (`FWP_MATCH_FLAGS_ALL_SET`, `FWP_CONDITION_FLAG_IS_LOOPBACK`).
  - Trava `KETAMIN_LAB=1` exigida diretamente dentro de `wfp_write.rs` (na abertura da sessão, em `ensure_infrastructure` e em `add_filter`), recusando e registrando `"lab_refused"` no `AuditLogger` antes de tocar na BFE.
  - Todas as adições (`bfe_add`), remoções (`bfe_remove`) e abortos (`bfe_abort`) passam pelo `AuditLogger`.
  - 14 funções `unsafe` isoladas e comentadas, auditadas em `docs/WFP.md` e marcadas com `// TODO-VERIFICAR:` nos pontos que dependem de teste real na VM.
- `crates/windows-adapter/src/wfp_backend.rs`:
  - Substituição do hash FNV-1a por **SHA-256** (FIPS 180-4 / RFC 6234, zero dependências externas) em `VerifiedApp`, com testes de vetores oficiais NIST.
  - `describe_wfp_error` e variantes `LabGateRequired` / `InvalidFilterSpec` em `BackendError`, convertendo códigos Win32/WFP (`0x{:08x}`) em mensagens legíveis.
- `docs/WFP.md` e `LIMITATIONS.md`:
  - Seções em `docs/WFP.md` detalhando o que foi confirmado na documentação oficial da Microsoft, o que ficou sem confirmar (`TODO-VERIFICAR #1..#4`) e a tabela completa das 14 funções `unsafe`.
  - Seções em `LIMITATIONS.md` documentando a janela TOCTOU residual entre `verify_at_install` e `FwpmFilterAdd0` (e correspondência de `ALE_APP_ID` por caminho NT) e a falha aberta da sessão dinâmica se o serviço morrer.

### Não feito ainda (reservado para E3 e E4)
- Integração no serviço (`crates/service`), Job Object, comandos `/killswitch` e `/panico` na TUI e DoH no Firefox. Nenhum teste no host chama a BFE real.

### Versão
- Workspace `0.2.2-dev` → `0.2.3-dev`.

## 0.2.2-dev — M2.2 / E2a: base do backend WFP, catálogo v2 principal, resolução real de caminhos e auditoria JSONL

### Adicionado
- `crates/windows-adapter/src/wfp_backend.rs`:
  - Trait `WfpBackend` com operações de infraestrutura (`ensure_infrastructure`, `remove_infrastructure`), filtros (`add_filter`, `remove_filter_by_key`, `list_provider_filters`) e controle de transação (`begin_transaction`, `commit_transaction`, `abort_transaction`).
  - `FakeWfpBackend`: implementação falsa em memória com snapshot transacional completo e injeção determinística de falhas (`FailInjection`) para validar rollback sem tocar no Windows.
  - `apply_plan_transactional` e `cleanup_orphan_filters`: executor transacional de `FilterPlan` com verificação anti-TOCTOU no instante de instalar e limpeza de filtros órfãos do provider na inicialização.
  - `VerifiedApp`: resolução real de caminho (`canonicalize`), rejeição de symlinks, junctions e qualquer `FILE_ATTRIBUTE_REPARSE_POINT` (`0x400`) em toda a cadeia de diretórios ancestrais, validação de escopo (`browsers\firefox\`, `browsers\tor\` ou laboratório), hash de conteúdo FNV-1a e revalidação (`verify_at_install`) antes de instalar regras.
  - `AuditLogger` e `AuditRecord`: log de auditoria estruturado em JSON Lines (`%ProgramData%\KetaminProject\logs\firewall.jsonl` por padrão, caminho configurável nos testes) registrando GUID, camada, ação, programa e motivo de cada adição, remoção, limpeza de órfão ou aborto de transação.
- `crates/core/src/policy.rs` e `crates/core/src/killswitch.rs`:
  - Campos `why` ("por que": o que a regra faz e contra qual ameaça) e `limits` ("limites": o que ela não cobre) adicionados em todas as regras de `PolicyObject` e `FilterSpec`.
  - `policy.rs` migrado para `CATALOG_VERSION = 2` como caminho principal e `is_known_catalog_id` passa a reconhecer os GUIDs determinísticos por aplicativo do catálogo v2 sem quebrar nenhum dos 70 testes existentes.

### Não feito ainda (reservado para E2b–E4)
- Nenhuma chamada real de escrita na BFE (`wfp_write.rs`), serviço, Job Object ou comandos da TUI.

### Versão
- Workspace `0.2.1-dev` → `0.2.2-dev`.

## 0.2.1-dev — M2.2 / E1: lógica do kill switch (sem instalar nada)

### Adicionado
- `crates/core/src/killswitch.rs`: catálogo v2 e máquina de estados do kill switch, puros (sem API do Windows).
  - Por programa filtrado e por família (IPv4/IPv6): bloqueio em qualquer interface (peso baixo), permissão de loopback e permissão só para a interface da VPN (peso alto).
  - Queda da VPN remove apenas a permissão; o bloqueio nunca sai do plano.
  - Troca de interface: permissão nova (outro GUID) entra e a antiga sai no mesmo plano/transação.
  - Modo de teste com prazo: `tick` remove tudo ao vencer.
  - Trava `KETAMIN_LAB=1`: sem o valor exato `1` a ativação é recusada com motivo.
  - Programas filtrados só aceitos em `browsers\firefox\` e `browsers\tor\` (tor.exe e transportes incluídos); caminhos de laboratório são aceitos só com a trava aberta e nunca em `C:\Windows` nem no Firefox habitual.
  - Falha ao aplicar mantém os filtros (`Failed`); sair exige `disable`.
- 23 testes unitários novos. `serde_json` entrou como dependência de teste do core.
- `LIMITATIONS.md`: seção sobre os limites do kill switch, incluindo a falha aberta da sessão dinâmica.

### Inalterado
- Catálogo v1 (`policy.rs`) e seus testes seguem como estavam; o v2 convive com ele até a E2.
- Nenhum filtro WFP é criado, nenhum comando novo na TUI, `/panico` continua indisponível.

### Versão
- Workspace `0.2.0-dev` → `0.2.1-dev`.
