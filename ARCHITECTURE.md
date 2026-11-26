# Arquitetura (`0.3.0-dev` / M2.2)

```text
TUI (usuário comum, sem elevação — pt-BR / en)
   │ Comando tipado (Command::Snapshot / Activate / Panic / Undo / Inspect)
   │ Uma solicitação por conexão
   ▼
Named pipe local ── DACL explícita (SID autorizado + SYSTEM + Admins), limite 8 KiB, timeout
   │ Autenticação mútua (cliente valida PID, SID e caminho do executável do servidor)
   ▼
Serviço Windows (`crates/service`) ── Worker thread dedicada (`worker.rs`)
   ├── Máquina do Kill Switch (`core::killswitch::Machine`) + Trava `KETAMIN_LAB=1`
   ├── Coordenador Transacional (`wfp_backend::apply_plan_transactional` + `firewall.jsonl`)
   ├── Backend WFP (`RealWfpBackend` em `wfp_write.rs` / `FakeWfpBackend` em testes)
   └── Sondas Somente-Leitura → `StatusSnapshot` (7 camadas):
       ├── 1. VPN: `IpHelperVpnProbe` (`GetIfTable2`, `GetBestRoute2`, `RasEnumConnectionsW`) + `core::vpn::classify`
       ├── 2. Kill switch: `KillSwitchView` (`Inactive`, `Armed`, `Blocking`, `Failed`)
       ├── 3. Tor: `LocalTorProbe` (`ketamin-tor-manifest.json` SHA-256) + `core::tor::evaluate_tor`
       ├── 4. Firefox: `LocalFirefoxProbe` (`ketamin-firefox-manifest.json` SHA-256 + `prefs.js` + marca) + `core::firefox`
       ├── 5. Fingerprint: `ANTI_FINGERPRINT_PREFS` (`core::firefox::evaluate_prefs_subset`)
       ├── 6. Telemetria: `ReadOnlyTelemetryProbe` (`HKLM` via `RegGetValueW`) + `core::hygiene::evaluate_telemetry`
       └── 7. Rastros: `LocalWipeProbe` (`wipe_marked_session_dir` 0x00 + `sync_all`) + `core::hygiene::evaluate_wipe`

LimpaRastros (`tools/limparastros`): processo PowerShell separado, nunca invocado pelo serviço
```

## Separação de responsabilidades por crate

1. **`crates/core`**: núcleo 100% puro, determinístico e livre de I/O ou chamadas Win32:
   - `killswitch.rs` e `policy.rs`: catálogo WFP v2 determinístico (bloqueio IPv4/IPv6 peso baixo, loopback e permissão da interface VPN peso alto, com campos explicativos `why` e `limits`) e máquina de estados (`Off`, `Armed`, `Blocking`, `Failed`).
   - `snapshot.rs`: estrutura `StatusSnapshot` com as 7 camadas (`vpn`, `kill_switch`, `tor`, `firefox`, `fingerprint`, `telemetria`, `rastros`) e estados honestos (`Feature::Verified`, `NotVerified`, `Failed`, `NotImplemented`).
   - `vpn.rs`: classificador puro `classify(adapters, routes)` com falha fechada (só reporta `Connected` quando as 4 rotas de amostra IPv4/IPv6 convergem para uma única interface candidata com LUID != 0).
   - `leak.rs`: `LeakProbe`, `VerificationState` (`VERIFICADO`, `NAO VERIFICADO`, `FALHOU`) e `evaluate_leak`.
   - `tor.rs`: validação pura de manifesto SHA-256 (`evaluate_integrity`), parser do protocolo Tor ControlPort (`parse_control_response`, `evaluate_circuit`) e verificação de IP de saída contra baseline (`evaluate_exit_ip`).
   - `firefox.rs`: validação pura de manifesto SHA-256 (`evaluate_firefox_integrity`), catálogos separados `FIREFOX_HARDENING_PREFS` e `ANTI_FINGERPRINT_PREFS`, avaliador de `prefs.js` (`evaluate_prefs_subset`) e vínculo da marca visual (`evaluate_brand_identity`).
   - `hygiene.rs`: avaliadores puros `evaluate_telemetry` (Telemetria e Acesso Remoto do Windows) e `evaluate_wipe` (Apagamento Forense de Sessão com sobrescrita verificada e declaração explícita de limites físicos `STORAGE_FORENSIC_LIMITS`).
   - `i18n.rs` + `locales/pt-BR.json` + `locales/en.json`: catálogos completos de internacionalização (`pt-BR` e `en`) com teste automatizado de paridade de 100% das chaves.
2. **`crates/protocol`**: protocolo IPC v3 tipado e versionado (`Command::Snapshot`, `Command::Activate`, `Command::Panic`, `Command::Undo`, `Payload::Snapshot`, etc.), limitado a frames de 8 KiB.
3. **`crates/windows-adapter`**: integração isolada com as APIs nativas do Windows:
   - `wfp_backend.rs`: trait `WfpBackend`, `FakeWfpBackend` em memória com rollback transacional, `VerifiedApp` (resolução canônica, rejeição de reparse points/symlinks em toda a cadeia ancestral e verificação SHA-256 FIPS 180-4) e `AuditLogger` (`firewall.jsonl`).
   - `wfp_write.rs`: `RealWfpBackend` com sessão WFP dinâmica (`FWPM_SESSION_FLAG_DYNAMIC`), transações explícitas (`FwpmTransactionBegin0`/`Commit0`/`Abort0`), condições `ALE_APP_ID`, `IP_LOCAL_INTERFACE` e `IS_LOOPBACK`, e trava dupla `KETAMIN_LAB=1`.
   - `vpn.rs`, `tor.rs`, `browser.rs`, `hygiene.rs`: sondas reais somente-leitura (`IpHelperVpnProbe`, `LocalTorProbe`, `LocalFirefoxProbe`, `ReadOnlyTelemetryProbe`, `LocalWipeProbe`) e limpeza com sobrescrita `0x00` + `sync_all()` (`wipe_marked_session_dir`).
   - `brand.rs`: faixa visual nativa Win32 (`Ketamin Project`) vinculada ao PID da sessão.
4. **`crates/service`**: ciclo de vida SCM (`scm.rs`), servidor Named Pipe autenticado (`ipc.rs`), worker thread dona do estado (`worker.rs`) e orquestrador genérico `Service<B: WfpBackend, P: VpnProbe>` (`service.rs`) que reage a comandos da TUI e a notificações de mudança de rede (`NetworkWatch` com debounce de 250 ms).
5. **`crates/tui`**: painel de terminal (`ratatui` + `crossterm`) que recusa execução elevada, renderiza as 7 camadas do `StatusSnapshot`, exibe o banner vermelho `ALERTA DE CONTENCAO` / `CONTAINMENT ALERT` quando `KillSwitchView::Blocking` está ativo, e permite alternar o idioma ao vivo via `/idioma` ou `/lang`.
6. **`crates/app`**: binário unificado (`ketamin-project.exe`) com entradas para a TUI, serviço SCM e flags de diagnóstico/auditoria (`--service-snapshot`, `--wfp-check`, `--wfp-enum`, `--wfp-plan`, `--network-check`, `--vpn-check`, `--ipc-self-test`).
