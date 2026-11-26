---
title: Ketamin Project - Diario Tecnico, Arquitetura e Correcoes
date: 2026-11-25
tags: [ketamin-project, rust, windows-internals, wfp, privacidade, devlog]
status: operacional
version: 0.4.0-dev
---

# Ketamin Project (0.4.0-dev)

Aplicacao nativa de baixo nivel para Windows escrita em **Rust** (`ketamin_core`, `ketamin_windows`, `ketamin_protocol`, `ketamin_service`, `ketamin_tui`, `ketamin_gui`, `ketamin_escudo`, `ketamin_project`) com scripts auxiliares em **PowerShell** (`.ps1` / `.psm1`).

## Arquitetura e Camadas Implementadas (100% Operacionais)
1. **Servico Windows (`KetaminProject`):** Opera como `LocalSystem` (`D:\kproject\ketamin-project.exe`) via Named Pipes protegidos por ACL/SID do usuario.
2. **Kill Switch via WFP (Windows Filtering Platform):** Filtros dinamicos na BFE vinculados ao LUID da interface VPN ativa (validado com ProTUN e WindscribeWireguard), restritos exclusivamente aos navegadores gerenciados (`browsers\firefox\` e `browsers\tor\`).
3. **Sessoes Isoladas (`/firefox` e `/tor`):** Firefox Casual/Fortaleza com limpeza automatica de rastros e Tor Browser (Modo Fantasma) validado por manifesto SHA-256.
4. **Contencao de Emergencia (`/panico` e `/desfazer`):** `/panico` aplica filtros `FWPM_ACTION_BLOCK` de peso maximo sem excecao de VPN e encerra processos ativos (`TerminateProcess`) dos navegadores do projeto; `/desfazer` restaura a rede.
5. **Telemetria & Hardening (`--harden-telemetry`):** Bloqueio de coleta diagnostica do Windows.
6. **Integridade de Artefatos (`--provision-browsers`):** Manifestos SHA-256 locais com rejeicao de symlinks e reparse points.
7. **Suite de Testes (`cargo test --workspace`):** 100% aprovados sem warnings.

## Historico de Bugs Resolvidos
* **IPC / Named Pipe (`os error 5` e `os error 2`):** Ajuste de SDDL/SID no servico `SYSTEM` e padronizacao da inicializacao em `D:\kproject\ketamin-project.exe`.
* **Bloqueio do Tor por Manifesto SHA-256:** Integracao da sonda real (`probe_tor` / `evaluate_tor`) em `SessionLaunchEvidence` antes de `launch_browser`.
* **Encerramento Prematuro Falso no `/tor`:** Implementacao de `tor_browser_process_running` para aguardar processos filhos reais dentro de `browsers\tor\` e limpeza de logs contraditorios de bloqueio.
* **Comando `/panico` em Abas Abertas:** Resolucao dinamica de `app_id` canonico (`FwpmGetAppIdFromFileName0`), bloqueio maximo sem excecao de VPN e encerramento imediato de processos ativos.
* **Vazamento de `KETAMIN_SESSIONPREF` e Trava de 3 Arquivos Pos-Panico:** Filtragem das linhas internas na GUI e adicao de retry curto (`5x 150ms`) na limpeza do perfil do Firefox.

## Reformulacao Visual e de Usabilidade
* **Tema Monocromatico:** Remocao dos acentos em rosa/magenta; paleta preto e branco de alto contraste com bordas nitidas de 1px.
* **Paineis Translucidos:** Opacidade reduzida nos paineis internos para destacar a imagem de fundo.
* **Remocao de `/marca` e Grade Enxuta:** Remocao total do `/marca`, mantendo apenas os 8 botoes essenciais e centralizando a documentacao dos comandos `/` no `/help`.

## Comandos Rapidos de Manutencao (PowerShell Admin)
* **Recompilar e Atualizar Servico:** `cd C:\Users\douchbag\Desktop\ketaminproject; $env:PATH = "$PWD\.dev\cargo\bin;$env:PATH"; sc.exe stop KetaminProject; Get-Process ketamin-project -EA SilentlyContinue | Stop-Process -Force; cargo build --release -p ketamin-project; Copy-Item target\release\ketamin-project.exe D:\kproject\ketamin-project.exe -Force; sc.exe start KetaminProject`
* **Sincronizar Navegadores e Manifestos:** `robocopy C:\Users\douchbag\Desktop\ketaminproject\browsers D:\kproject\browsers /E; cd D:\kproject; .\ketamin-project.exe --provision-browsers`

## Proximos Passos
* [ ] Validar conexao IPC (`--service-status`) durante troca de provedores VPN.
* [ ] Implementar icones personalizados (`>_` + `K`) no executavel e na janela.
* [ ] Desenvolver a sequencia de inicializacao (*Startup Sequence*) com selecao de idioma, background customizavel e fade-in.

## Mapa de Documentacao do Projeto

* [[AGENTS|AGENTS]]
* [[ARCHITECTURE|ARCHITECTURE]]
* [[assets/branding/README|assets/branding/README]]
* [[CHANGELOG|CHANGELOG]]
* [[CONTRIBUTING|CONTRIBUTING]]
* [[dist/ROTEIRO-VM|dist/ROTEIRO-VM]]
* [[dist/STATUS|dist/STATUS]]
* [[docs/benchmarks/M0|docs/benchmarks/M0]]
* [[docs/benchmarks/M1|docs/benchmarks/M1]]
* [[docs/benchmarks/M2.1|docs/benchmarks/M2.1]]
* [[docs/BRANDING|docs/BRANDING]]
* [[docs/BROWSERS|docs/BROWSERS]]
* [[docs/NETWORK|docs/NETWORK]]
* [[docs/PLANO|docs/PLANO]]
* [[docs/PUBLISH|docs/PUBLISH]]
* [[docs/SERVICE|docs/SERVICE]]
* [[docs/STATUS|docs/STATUS]]
* [[docs/VALIDATION|docs/VALIDATION]]
* [[docs/VM-SESSAO-1|docs/VM-SESSAO-1]]
* [[docs/WFP|docs/WFP]]
* [[HANDOFF|HANDOFF]]
* [[LIMITATIONS|LIMITATIONS]]
* [[README.en|README.en]]
* [[README|README]]
* [[ROADMAP|ROADMAP]]
* [[SECURITY|SECURITY]]
* [[THREAT_MODEL|THREAT_MODEL]]
* [[tools/limparastros/CHANGELOG|tools/limparastros/CHANGELOG]]
* [[tools/limparastros/CONTRIBUTING|tools/limparastros/CONTRIBUTING]]
* [[tools/limparastros/docs/GITHUB|tools/limparastros/docs/GITHUB]]
* [[tools/limparastros/docs/IMPACTOS|tools/limparastros/docs/IMPACTOS]]
* [[tools/limparastros/docs/MONITOR|tools/limparastros/docs/MONITOR]]
* [[tools/limparastros/docs/OPSEC|tools/limparastros/docs/OPSEC]]
* [[tools/limparastros/README|tools/limparastros/README]]
* [[tools/limparastros/SECURITY|tools/limparastros/SECURITY]]
