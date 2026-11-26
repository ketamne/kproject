# Roadmap (`0.3.0-dev`)

| Marco | Escopo | Situação em `0.3.0-dev` |
| --- | --- | --- |
| **M1** | Núcleo, protocolo IPC autenticado, serviço SCM, TUI e inspeção básica de rede | Implementado e coberto por testes unitários no host; aguarda qualificação final do ciclo SCM em VM descartável. |
| **M2.1** | Notificações de rede IP Helper (debounce 250 ms) e diagnóstico de rotas IPv4/IPv6 + RAS | Concluído no código e verificado em modo somente-leitura. |
| **M2.2 (E1–E9)** | Kill switch WFP transacional, sonda VPN, painel 7 camadas, Tor/Firefox com manifesto SHA-256, anti-fingerprint, telemetria, apagamento com sobrescrita verificada e internacionalização `pt-BR`/`en` | **Etapas E1 a E9 concluídas no código e verificadas no host (`141` testes unitários passando, 0 warnings).** Validação empírica na VM descartável (`KETAMIN_LAB=1`) pendente de execução pelo operador. |
| **M3 / M4** | Validação empírica em VM descartável das sessões reais de Firefox ESR e Tor Browser embutidos em `browsers\` | Código de verificação (`crates/core/src/firefox.rs`, `crates/core/src/tor.rs`) e sondas locais prontos; execução interativa com binários reais na VM pendente. |
| **M5** | Aplicação/reversão transacional de políticas de Telemetria do Windows e filtros WFP persistentes (boot-time / fail-closed após queda do serviço) | Sonda somente-leitura (`ReadOnlyTelemetryProbe`) e avaliador (`evaluate_telemetry`) prontos na E8; escrita transacional de políticas e filtros WFP persistentes permanecem para ciclo futuro. |
| **M6** | Raio-X de conexões ativas por processo e exportação assinada de evidências | Planejado para versão futura (`NAO IMPLEMENTADO`). |
| **M7** | Assinatura digital de binários (Authenticode) e builds reproduzíveis em CI | Script de empacotamento (`scripts/Package.py`) com SBOM CycloneDX e `SHA256SUMS.txt` pronto; assinatura digital ainda não configurada. |

## Resumo das etapas entregues no marco M2.2 (`0.2.1-dev` → `0.3.0-dev`)

- **E1 (`0.2.1-dev`)**: Máquina de estados pura do kill switch (`crates/core/src/killswitch.rs`) e catálogo WFP v2.
- **E2a (`0.2.2-dev`)**: Trait `WfpBackend`, `FakeWfpBackend` transacional em memória, validação anti-TOCTOU de caminho (`VerifiedApp`) e auditoria JSONL (`firewall.jsonl`).
- **E2b (`0.2.3-dev`)**: `RealWfpBackend` (`crates/windows-adapter/src/wfp_write.rs`), migração para hash SHA-256 (FIPS 180-4), trava dupla `KETAMIN_LAB=1` e auditoria das 14 funções `unsafe` em `docs/WFP.md`.
- **E3 (`0.2.4-dev`)**: Integração do kill switch ao `Service<B, P>` (`crates/service/src/service.rs`), worker thread dedicada (`worker.rs`), protocolo v3 e `StatusSnapshot` (`crates/core/src/snapshot.rs`).
- **E4 (`0.2.5-dev`)**: Classificador puro de VPN (`crates/core/src/vpn.rs`), sonda real somente-leitura `IpHelperVpnProbe` (`crates/windows-adapter/src/vpn.rs`) e `LeakProbe` (`crates/core/src/leak.rs`).
- **E5 (`0.2.6-dev`)**: Painel TUI (`crates/tui/src/lib.rs`) consumindo o `StatusSnapshot` de 7 camadas, banner vermelho `ALERTA DE CONTENCAO`, comandos IPC (`ketamin start`, `/panico`, `/desfazer`) e `--service-snapshot`.
- **E6 (`0.2.7-dev`)**: Verificador puro e sonda local do Tor embutido (`crates/core/src/tor.rs`, `crates/windows-adapter/src/tor.rs`) com manifesto SHA-256, parser ControlPort e avaliação de IP de saída.
- **E7 (`0.2.8-dev`)**: Verificador puro e sonda local do Firefox embutido (`crates/core/src/firefox.rs`, `crates/windows-adapter/src/browser.rs`) separando `FIREFOX_HARDENING_PREFS` e `ANTI_FINGERPRINT_PREFS`, readback de `prefs.js` e vínculo da marca visual `Ketamin Project`.
- **E8 (`0.2.9-dev`)**: Avaliadores puros e sondas locais de Telemetria/Acesso Remoto e de Apagamento Forense com sobrescrita verificada (`crates/core/src/hygiene.rs`, `crates/windows-adapter/src/hygiene.rs`), além de internacionalização completa `pt-BR`/`en` (`crates/core/src/i18n.rs`, `locales/pt-BR.json`, `locales/en.json`).
- **E9 (`0.3.0-dev`)**: Revisão e sincronização integral da documentação bilíngue, especificação dos manifestos portáteis em `browsers\` e fechamento do marco M2.2 com 141 testes unitários passando no host.
