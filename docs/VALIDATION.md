# Status de Validação (`0.3.0-dev` — Host vs. VM Descartável)

> **Estado atual (15/11/2026 — versão `0.3.0-dev`):** Todas as etapas **E1 a E9** do marco **M2.2** estão implementadas e verificadas por **141 testes unitários** no host (`cargo test --workspace`, `0` falhas, `0` avisos). Em conformidade com as regras de segurança do projeto (`AGENTS.md` / `ketamin-regras`), **nenhuma mutação de WFP/BFE, firewall, DNS, rotas, serviços ou Registro foi executada no host**. A qualificação empírica do ciclo real da BFE e dos navegadores embutidos permanece destinada exclusivamente à **VM descartável Windows 10 Pro 22H2**.

---

## 1. O que está VERIFICADO no host (`cargo test --workspace` — 141 testes)

| Área / Crate | Testes | O que é comprovado no host (sem tocar na BFE ou rede real) |
| --- | --- | --- |
| `ketamin_core` | **70** | Máquina de estados do kill switch (`E1`), catálogo WFP v2 com `why`/`limits` (`E2a`), `StatusSnapshot` de 7 camadas (`E3`), classificação pura de VPN em 15 cenários de rota/adaptador (`E4`), avaliador `evaluate_leak` (`E4`), verificador Tor por manifesto SHA-256 + parser ControlPort + IP de saída (`E6`), verificador Firefox + separação `FIREFOX_HARDENING_PREFS` vs. `ANTI_FINGERPRINT_PREFS` + identidade visual (`E7`), avaliadores de Telemetria/RDP e Apagamento Forense (`E8`), e paridade de 100% das chaves de idioma `pt-BR`/`en` (`i18n`). |
| `ketamin_protocol` | **4** | Serialização/desserialização do protocolo v3 (`Command::Snapshot`, `Activate`, `Panic`, `Undo`, limite de 8 KiB e rejeição de frames inválidos). |
| `ketamin_windows` | **33** | `FakeWfpBackend` com transações e rollback por falha injetada (`E2a`), `VerifiedApp` com resolução canônica, anti-reparse e SHA-256 FIPS 180-4 (`E2b`), descritores e trava `KETAMIN_LAB=1` em `wfp_write.rs` (`E2b`), `AuditLogger` JSONL (`firewall.jsonl`), `LocalTorProbe` (`E6`), `LocalFirefoxProbe` (`E7`), `ReadOnlyTelemetryProbe` e `wipe_marked_session_dir` com sobrescrita `0x00` + `sync_all()` em diretórios temporários isolados (`E8`). |
| `ketamin_service` | **25** | Orquestrador `Service<B, P>` e worker thread (`E3`), reação automática a queda/reconexão/troca de interface da VPN (`E4`), limpeza de órfãos na subida, pânico travado até `Undo`, integração com sondas Tor/Firefox/Telemetria/Wipe (`E6`–`E8`) e canal Named Pipe autenticado real em modo de desenvolvimento (`ipc::tests::real_authenticated_development_channel`). |
| `ketamin_tui` | **9** | Renderização das 7 camadas do `StatusSnapshot` em 100x32 e 68x24 (`E5`), banner vermelho `ALERTA DE CONTENCAO` / `CONTAINMENT ALERT` quando `KillSwitchView::Blocking` está ativo, despacho IPC de `ketamin start`, `/panico` e `/desfazer`, troca de idioma ao vivo (`/idioma`, `/lang`) em `pt-BR` e `en`, e ausência de números fixos de demonstração. |

---

## 2. Roteiro de Validação Empírica Pendente na VM Descartável (Windows 10 Pro 22H2)

Antes de remover o aviso de desenvolvimento, execute a sequência abaixo **exclusivamente dentro da VM descartável com snapshot salvo**:

1. **Preparação do pacote portátil e manifestos SHA-256 (`browsers\`):**
   - Extrair o pacote na VM, posicionar o Firefox ESR em `browsers\firefox\` e o Tor Browser oficial em `browsers\tor\`, e gerar `ketamin-firefox-manifest.json` e `ketamin-tor-manifest.json` conforme [docs/BROWSERS.md](BROWSERS.md).
2. **Instalação do serviço com trava de laboratório (`KETAMIN_LAB=1`):**
   - Configurar `KETAMIN_LAB=1` no ambiente do serviço na VM e instalar com `scripts\Service.ps1 -Apply`.
   - Verificar os 4 pontos `TODO-VERIFICAR` de `crates/windows-adapter/src/wfp_write.rs` documentados em [docs/WFP.md](WFP.md) (precedência de peso `FWP_UINT8`, cópia síncrona do LUID `uint64`, remoção de órfãos e resolução de `HarddiskVolumeN` por `FwpmGetAppIdFromFileName0`).
3. **Teste de ativação, queda de VPN, pânico e reversão (`E3`–`E5`):**
   - Com uma VPN conectada na VM, executar `ketamin start` na TUI e confirmar `Kill switch: ARMADO` e os filtros criados em `netsh wfp show filters` e `%ProgramData%\KetaminProject\logs\firewall.jsonl`.
   - Desconectar a VPN na VM e confirmar a transição imediata para `Kill switch: BLOQUEANDO`, exibição do banner vermelho `ALERTA DE CONTENCAO` na TUI e bloqueio real de pacotes dos navegadores em `browsers\`.
   - Testar `/panico` (confirmando que reconectar a VPN não rearma até `/desfazer`) e `/desfazer` (confirmando `0` filtros restantes na BFE).
4. **Teste de sessão Tor e Firefox + Apagamento Forense (`E6`–`E8`):**
   - Validar o bootstrap do Tor (`PROGRESS=100`), leitura do ControlPort e diferença de IP de saída.
   - Iniciar e fechar uma sessão isolada do Firefox, confirmando a faixa visual `Ketamin Project`, o readback de `prefs.js` (`Firefox: VERIFICADO`, `Fingerprint: VERIFICADO`) e a sobrescrita com zeros do perfil temporário (`Rastros: VERIFICADO`).
