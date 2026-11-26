# Roteiro de Validação Empírica na VM — Sessão 1 (`0.4.0-dev`) / VM Empirical Validation Guide — Session 1 (`0.4.0-dev`)

*Idioma / Language:* **[Português (pt-BR)](#portugues-pt-br)** | **[English (en)](#english-en)**

---

<a name="portugues-pt-br"></a>

## Português (pt-BR)

Este roteiro descreve a **Sessão 1 de validação empírica** na VM descartável **`w10` (Windows 10 Pro 22H2, VirtualBox)** com **Proton VPN instalado** para validar em runtime real os pilares já prontos no host:
- **Central Gráfica Nativa (`ketamin-gui`, `eframe`/`egui`) + `/creator`**: abertura da janela GPU sem console preto no fundo, painéis `Status (7 camadas)`, `Sessão`, `Ações (2×8)`, `Atividade local`, background (`/bg`) e modal `/creator`.
- **Escudo na bandeja (`ketamin-escudo`)**: abertura sem erro, semáforo por cor, cliques, menu bilíngue (`pt-BR`/`en`) e Caixa de avisos nativa.
- **Raio-X da rede (`IpHelperVpnProbe` + `IpHelperLeakProbe`)**: detecção real da Proton VPN e conferência de vazamento DNS/IPv6.
- **Corta-rede (WFP real + `firewall.jsonl`)**: bloqueio fora da VPN, liberação pela VPN, reação à queda da VPN e limpeza total ao desfazer.

> **Regra de segurança:** **NUNCA** execute instalação de serviço, ativação do Corta-rede ou `KETAMIN_LAB=1` no computador principal (host). Execute tudo **exclusivamente dentro da VM `w10`**.
>
> **Coleta de evidências:** Ao final de **cada teste que passar**, execute `scripts\Coletar-Evidencias.ps1` salvando em uma pasta numerada (ex.: `C:\KetaminTest\evidencias-t1` ... `evidencias-t8`), e guarde prints/saídas de terminal dos testes críticos (**3, 4, 5 e 6**).

---

### Preparação Antes de Começar

#### 1. Preparar Navegadores, Testar e Compilar no Host
No **host** (PowerShell):
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\Preparar-Navegadores.ps1
. .\scripts\Environment.ps1
cargo test --workspace
cargo build --release -p ketamin-project
```
Exponha a pasta do projeto à VM via pasta compartilhada **somente-leitura** do VirtualBox (ex.: `Z:\ketaminproject`).

Dentro da **VM `w10`** (a partir do snapshot **`proton vpn instalado`**), copie o binário, `scripts\`, `assets\` e `browsers\` para `C:\KetaminTest` e prepare o utilitário de teste de tráfego filtrado (`curl-lab.exe`, já que `C:\Windows\` é protegido contra filtros acidentais no sistema):
```powershell
New-Item -ItemType Directory -Path C:\KetaminTest -Force | Out-Null
Copy-Item -Path Z:\ketaminproject\target\release\ketamin-project.exe -Destination C:\KetaminTest\ -Force
Copy-Item -Path Z:\ketaminproject\scripts -Destination C:\KetaminTest\scripts -Recurse -Force
Copy-Item -Path Z:\ketaminproject\assets -Destination C:\KetaminTest\assets -Recurse -Force
Copy-Item -Path Z:\ketaminproject\browsers -Destination C:\KetaminTest\browsers -Recurse -Force
Copy-Item -Path "$env:SystemRoot\System32\curl.exe" -Destination C:\KetaminTest\curl-lab.exe -Force
```

#### 2. Obter `<OWNER_SID>` e `<VM_UUID>` e Confirmar Snapshot Limpo
Em PowerShell **sem elevação** na VM (`<VM_USER>`):
```powershell
cd C:\KetaminTest
.\ketamin-project.exe --sid
(Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID
(Get-CimInstance -ClassName Win32_ComputerSystem).Model
```
Confirme que o snapshot **`proton vpn instalado`** (ou um novo `pre-sessao-1-limpo`) existe antes de instalar o serviço.

#### 3. Instalar o Serviço e Habilitar Trava de Laboratório na VM
Em PowerShell **Administrador** na VM:
```powershell
cd C:\KetaminTest
.\scripts\Service.ps1 -Action Install -ExpectedVmUuid "<VM_UUID>" -SnapshotConfirmed -OwnerSid "<OWNER_SID>" -Apply
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\KetaminProject" -Name "Environment" -Value @("KETAMIN_LAB=1", "KETAMIN_LAB_APPS=C:\KetaminTest\curl-lab.exe") -Type MultiString
Start-Service -Name KetaminProject
Get-Service -Name KetaminProject
```
> **Importante (Portaria IPC):** Após instalado, o executável do serviço é `"C:\Program Files\Ketamin Project\ketamin-project.exe"`. A Central e o Escudo devem ser abertos a partir desse mesmo caminho (sem elevação) para passar na autenticação mútua da Portaria.

---

### Se a Internet da VM Travar (Recuperação Rápida)
1. **Pelo Escudo ou Central (`<VM_USER>` sem elevação):** clique direito no Escudo → **Desfazer pânico**, ou digite `/desfazer` na Central.
2. **Pelo PowerShell Administrador:** `Stop-Service -Name KetaminProject -Force` (a sessão WFP dinâmica remove todos os filtros imediatamente).
3. **Último recurso:** restaurar o snapshot `proton vpn instalado` no VirtualBox.

---

### Roteiro dos 8 Testes (Ordem Obrigatória)

---

#### Teste 1 — Executável sobe sem erro, janela gráfica nativa da Central abre e `/creator` funciona
1. **O que será testado e resultado esperado:** Confirmar que `ketamin-project.exe` inicia sem elevação, abre a janela gráfica nativa (`eframe`/`egui`, `>_ K  KETAMIN PROJECT 0.4.0-dev`) sem terminal preto atrás, exibe todos os 7 indicadores de `Status`, as 16 `Ações`, o painel `Atividade local`, conecta ao serviço pela Portaria IPC e mantém o modal `/creator` estável ao ser aberto via `Enter` (backdrop escurecido, card `#18181C` com borda `#FF2D78`, fechando no `Esc`/`Enter` subsequente ou clique fora).
2. **Comando exato na VM (PowerShell `<VM_USER>` sem elevação):**
   ```powershell
   & "C:\Program Files\Ketamin Project\ketamin-project.exe" --version
   & "C:\Program Files\Ketamin Project\ketamin-project.exe" --browser-check
   & "C:\Program Files\Ketamin Project\ketamin-project.exe" --service-snapshot
   & "C:\Program Files\Ketamin Project\ketamin-project.exe"
   ```
   Na janela aberta, digite `/creator` e pressione `Enter`; confira que o modal permanece aberto com a imagem nítida e feche com `Esc`.
3. **Critério de aprovação:**
   - `--version` exibe `Ketamin Project 0.4.0-dev`; `--browser-check` localiza `firefox` e `tor` em `browsers\`; `--service-snapshot` devolve JSON válido sem erro de acesso; a janela gráfica nativa abre proporcional à resolução da VM (sem cortar painéis) e o modal `/creator` abre sem piscar.
4. **Coleta:**
   ```powershell
   C:\KetaminTest\scripts\Coletar-Evidencias.ps1 -OutputDir "C:\KetaminTest\evidencias-t1" -ExePath "C:\Program Files\Ketamin Project\ketamin-project.exe"
   ```

---

#### Teste 2 — Escudo aparece na bandeja com cor correta (cinza/amarelo antes da VPN)
1. **O que será testado e resultado esperado:** Confirmar que o processo do Escudo (`--escudo`) inicia sem piscar janela visível na tela, coloca o ícone oficial na bandeja do Windows e exibe **cor amarela** (quando conectado à sonda com VPN desconectada e Corta-rede inativo) ou **cinza** (se o serviço local estiver parado/indisponível).
2. **Comando exato na VM (PowerShell `<VM_USER>` sem elevação, com Proton VPN desconectado):**
   ```powershell
   Start-Process -FilePath "C:\Program Files\Ketamin Project\ketamin-project.exe" -ArgumentList "--escudo"
   ```
   Passe o mouse sobre o ícone na bandeja para ler o tooltip e conferir a cor da bolinha de status.
3. **Critério de aprovação:**
   - Ícone do quadrado `K` aparece na bandeja com bolinha **amarela** (ou **cinza** antes de iniciar o serviço), sem abrir janela extra na barra de tarefas; clique simples no ícone foca/restaura a Central aberta no Teste 1.
4. **Coleta:**
   ```powershell
   C:\KetaminTest\scripts\Coletar-Evidencias.ps1 -OutputDir "C:\KetaminTest\evidencias-t2" -ExePath "C:\Program Files\Ketamin Project\ketamin-project.exe"
   ```

---

#### Teste 3 — Conectar Proton VPN → Escudo fica verde, Raio-X confirma VPN ativa *(Crítico — guardar print e saída)*
1. **O que será testado e resultado esperado:** Conectar o **Proton VPN** na VM e confirmar que dentro de até 5 segundos (polling do Escudo) a sonda detecta o túnel da Proton VPN, o Raio-X valida que as rotas convergem no túnel sem vazamento e o ícone do Escudo muda para **verde**.
2. **Ação / comando exato na VM:**
   - Conecte o **Proton VPN** pela interface do cliente na VM e aguarde 5–6 segundos.
   - No PowerShell (`<VM_USER>` sem elevação), execute:
     ```powershell
     & "C:\Program Files\Ketamin Project\ketamin-project.exe" --vpn-check
     & "C:\Program Files\Ketamin Project\ketamin-project.exe" --service-snapshot
     ```
   - Na Central aberta, execute `/status` e `/raio-x`.
3. **Critério de aprovação:**
   - `--vpn-check` exibe `"vpn_probe"` com `state: "connected"`, nome do adaptador ProtonVPN e `luid != 0`, e `"leak_report"` com `dns: "verified"` e `ipv6: "verified"` (sem falha).
   - O ícone do Escudo na bandeja muda automaticamente para a bolinha **verde** e o tooltip mostra `[VERDE / VERIFICADO]`.
4. **Coleta:**
   ```powershell
   C:\KetaminTest\scripts\Coletar-Evidencias.ps1 -OutputDir "C:\KetaminTest\evidencias-t3" -ExePath "C:\Program Files\Ketamin Project\ketamin-project.exe"
   ```

---

#### Teste 4 — Ativar Corta-rede → tráfego bloqueado sem VPN, liberado com VPN *(Crítico — guardar print e saída)*
1. **O que será testado e resultado esperado:** Armar o Corta-rede via Central (`ketamin start`) e comprovar na BFE real (`netsh wfp show filters` + `--wfp-enum` + `curl-lab.exe`) que:
   - **Com Proton VPN conectado:** o tráfego de `curl-lab.exe` é **liberado** pelo túnel da VPN e a Caixa de avisos dispara a confirmação verde *"Corta-rede ativo"*.
   - **Em Pânico (`/panico` ou menu → Pânico) / sem permissão VPN:** o tráfego de `curl-lab.exe` é **bloqueado** pela BFE (`curl-lab.exe` falha na conexão) e retorna ao normal após `/desfazer`.
2. **Comandos exatos na VM:**
   - Com Proton VPN conectado, na Central digite `ketamin start` (ou execute `--service-activate`).
   - Em PowerShell Administrador, verifique os filtros e teste o tráfego permitido pela VPN:
     ```powershell
     & "C:\Program Files\Ketamin Project\ketamin-project.exe" --wfp-enum
     netsh wfp show filters file=C:\KetaminTest\filters-ativo.xml
     Select-String -Path C:\KetaminTest\filters-ativo.xml -Pattern "Ketamin" -Context 1,4
     C:\KetaminTest\curl-lab.exe -I --max-time 8 https://1.1.1.1
     ```
   - Em seguida, teste o bloqueio forçando Pânico pelo menu do Escudo (ou `/panico` na Central) e conferindo o bloqueio real:
     ```powershell
     & "C:\Program Files\Ketamin Project\ketamin-project.exe" --wfp-enum
     C:\KetaminTest\curl-lab.exe -I --max-time 5 https://1.1.1.1
     ```
   - Clique direito no Escudo → **Desfazer pânico**, depois arme novamente `ketamin start` com a VPN conectada para seguir ao Teste 5.
3. **Critério de aprovação:**
   - `--wfp-enum` e `filters-ativo.xml` mostram os filtros de bloqueio base + loopback + permissão do LUID exato da Proton VPN (`TODO-VERIFICAR #1` e `#2`).
   - `curl-lab.exe` completa a requisição com VPN armada e falha por bloqueio de firewall quando a permissão VPN é removida.
4. **Coleta:**
   ```powershell
   C:\KetaminTest\scripts\Coletar-Evidencias.ps1 -OutputDir "C:\KetaminTest\evidencias-t4" -ExePath "C:\Program Files\Ketamin Project\ketamin-project.exe"
   ```

---

#### Teste 5 — Desconectar VPN com Corta-rede ativo → Escudo fica vermelho, caixa de aviso dispara *(Crítico — guardar print e saída)*
1. **O que será testado e resultado esperado:** Com o Corta-rede armado (`Armed`) e a Proton VPN conectada, desconectar a Proton VPN e confirmar reação automática do serviço, bloqueio fail-closed do `curl-lab.exe`, transição imediata do Escudo para **vermelho** (em até 5 s) e disparo da **Caixa de avisos vermelha** (*"Ketamin Project — Alerta: VPN caiu"*).
2. **Ação / comando exato na VM:**
   - Desconecte a Proton VPN na VM (deixe o Corta-rede armado) e aguarde 5 segundos.
   - Observe a notificação nativa do Windows e a cor do ícone na bandeja.
   - Em PowerShell (`<VM_USER>` ou Admin), verifique o bloqueio e o log:
     ```powershell
     & "C:\Program Files\Ketamin Project\ketamin-project.exe" --service-snapshot
     & "C:\Program Files\Ketamin Project\ketamin-project.exe" --wfp-enum
     C:\KetaminTest\curl-lab.exe -I --max-time 5 https://1.1.1.1
     Get-Content "$env:ProgramData\KetaminProject\logs\firewall.jsonl" -Tail 10
     ```
   - Ao concluir, clique direito no Escudo → **Desfazer pânico** (ou `/desfazer` na Central) para liberar a rede.
3. **Critério de aprovação:**
   - Escudo fica **vermelho** e dispara a notificação de queda uma única vez (sem repetir a cada 5 s).
   - `curl-lab.exe` é bloqueado (não vaza pela interface física).
   - `firewall.jsonl` registra o evento `vpn_event` e o snapshot mostra `kill_switch: "blocking"`.
4. **Coleta:**
   ```powershell
   C:\KetaminTest\scripts\Coletar-Evidencias.ps1 -OutputDir "C:\KetaminTest\evidencias-t5" -ExePath "C:\Program Files\Ketamin Project\ketamin-project.exe"
   ```

---

#### Teste 6 — Raio-X detecta ou descarta vazamento DNS e IPv6 *(Crítico — guardar print e saída)*
1. **O que será testado e resultado esperado:** Confrontar o Raio-X do Ketamin (`--network-check` e `--vpn-check`) com as tabelas nativas do Windows (`Get-DnsClientServerAddress` e `Get-NetRoute`) nos dois cenários (Proton VPN desligada e Proton VPN ligada) para confirmar que não há falso positivo nem omissão de vazamento DNS/IPv6.
2. **Comandos exatos na VM:**
   - **Sem VPN:**
     ```powershell
     & "C:\Program Files\Ketamin Project\ketamin-project.exe" --network-check
     Get-DnsClientServerAddress | Format-Table -AutoSize
     Get-NetRoute -AddressFamily IPv4,IPv6 | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','::/0','::/1') } | Format-Table -AutoSize
     ```
   - **Com Proton VPN conectada:**
     ```powershell
     & "C:\Program Files\Ketamin Project\ketamin-project.exe" --network-check
     Get-DnsClientServerAddress | Format-Table -AutoSize
     Get-NetRoute -AddressFamily IPv4,IPv6 | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','::/0','::/1') } | Format-Table -AutoSize
     ```
3. **Critério de aprovação:**
   - Sem VPN: `leak_report` nunca marca `VERIFICADO` (`status: "not_verified"`).
   - Com Proton VPN conectada: se alguma rota DNS/IPv6 sair por fora do LUID da VPN, `leak_report` acusa `FALHOU` (`status: "failed"`) e o Escudo fica vermelho com aviso de vazamento; se todas convergirem no LUID da VPN (ou IPv6 estiver bloqueado/ausente no túnel), `dns` e `ipv6` marcam `VERIFICADO`.
4. **Coleta:**
   ```powershell
   C:\KetaminTest\scripts\Coletar-Evidencias.ps1 -OutputDir "C:\KetaminTest\evidencias-t6" -ExePath "C:\Program Files\Ketamin Project\ketamin-project.exe"
   ```

---

#### Teste 7 — Menu de contexto do Escudo (clique direito) exibe todos os itens bilíngues
1. **O que será testado e resultado esperado:** Clicar com o botão direito no ícone do Escudo na bandeja e confirmar a exibição exata dos 9 itens no idioma do ambiente (`pt-BR` por padrão e `en` quando `KETAMIN_LANG=en` for definido), além da ação do submenu *Alternar modo*.
2. **Ação / comando exato na VM:**
   - Clique direito no ícone da bandeja e confira os 9 itens:
     1. Status atual (desabilitado/cinza, não clicável)
     2. Separador
     3. `Abrir Central`
     4. `Alternar modo` → submenu com `Casual`, `Fantasma`, `Fortaleza`, `Bunker`
     5. Separador
     6. `Panico`
     7. `Desfazer panico`
     8. Separador
     9. `Fechar Ketamin`
   - Selecione `Fortaleza` no submenu *Alternar modo* e confirme a notificação neutra *"Ketamin Project — Modo alterado"*.
   - Para conferir em inglês (`en`), abra uma nova instância após o Teste 8 com:
     ```powershell
     $env:KETAMIN_LANG = "en"
     Start-Process -FilePath "C:\Program Files\Ketamin Project\ketamin-project.exe" -ArgumentList "--escudo"
     ```
     e valide `Open Dashboard`, `Switch mode` (`Casual`, `Ghost (Fantasma)`, `Fortress (Fortaleza)`, `Bunker`), `Panic`, `Undo panic`, `Quit Ketamin`.
3. **Critério de aprovação:** Todos os 9 itens aparecem sem truncamento nem chaves cruas, o item de status não é clicável e os dois idiomas (`pt-BR` e `en`) funcionam integralmente.
4. **Coleta:**
   ```powershell
   C:\KetaminTest\scripts\Coletar-Evidencias.ps1 -OutputDir "C:\KetaminTest\evidencias-t7" -ExePath "C:\Program Files\Ketamin Project\ketamin-project.exe"
   ```

---

#### Teste 8 — Fechar via "Fechar Ketamin" no menu remove o ícone da bandeja limpo
1. **O que será testado e resultado esperado:** Clicar em **Fechar Ketamin** (`Quit Ketamin`) no menu do Escudo e confirmar que `Shell_NotifyIconW(NIM_DELETE)` remove o ícone imediatamente da área de notificação (sem ícone fantasma ao passar o mouse) e encerra o processo sem erro.
2. **Ação / comando exato na VM:**
   - Clique direito no Escudo → clique em **Fechar Ketamin** (ou **Quit Ketamin**).
   - Verifique na bandeja que o ícone desapareceu imediatamente e confirme no PowerShell que não restou processo `--escudo` preso:
     ```powershell
     Get-Process -Name "ketamin-project" -ErrorAction SilentlyContinue
     & "C:\Program Files\Ketamin Project\ketamin-project.exe" --wfp-enum
     ```
3. **Critério de aprovação:** Ícone removido de forma limpa da bandeja, processo encerrado com código 0 e 0 filtros WFP órfãos no sistema.
4. **Coleta:**
   ```powershell
   C:\KetaminTest\scripts\Coletar-Evidencias.ps1 -OutputDir "C:\KetaminTest\evidencias-t8" -ExePath "C:\Program Files\Ketamin Project\ketamin-project.exe"
   ```

---

### Tabela de Resultados da Sessão 1 (Preencher na VM)

| Teste | Resultado (`VERIFICADO` / `FALHOU` / `NAO TESTADO`) | Pasta de Evidências / Observação |
| :--- | :--- | :--- |
| **1. Executável sobe sem erro, Central abre** | `NAO TESTADO` | |
| **2. Escudo na bandeja (cinza/amarelo antes da VPN)** | `NAO TESTADO` | |
| **3. Proton VPN conectada → Escudo verde + Raio-X** | `NAO TESTADO` | |
| **4. Ativar Corta-rede → bloqueado sem VPN / liberado com VPN** | `NAO TESTADO` | |
| **5. Desconectar VPN com Corta-rede → Escudo vermelho + aviso** | `NAO TESTADO` | |
| **6. Raio-X detecta ou descarta vazamento DNS e IPv6** | `NAO TESTADO` | |
| **7. Menu de contexto bilíngue (`pt-BR` / `en`)** | `NAO TESTADO` | |
| **8. Fechar via "Fechar Ketamin" remove ícone limpo** | `NAO TESTADO` | |

---

<a name="english-en"></a>

## English (en)

This guide describes **Session 1 of empirical validation** inside the disposable VirtualBox VM **`w10` (Windows 10 Pro 22H2)** with **Proton VPN installed**, covering all 8 runtime tests in sequence:

1. **Test 1 — Executable, native GUI & `/creator` launch:** Run `"C:\Program Files\Ketamin Project\ketamin-project.exe"` (non-elevated after `Service.ps1 -Action Install`) and confirm `--version` (`0.4.0-dev`), `--browser-check`, `--service-snapshot`, the native GPU window (`eframe`/`egui`, no black console), and `/creator` modal (stays open after `Enter` and closes cleanly on subsequent `Esc`/`Enter`/outside click).
2. **Test 2 — Tray Shield initial state:** Launch `--escudo` with Proton VPN disconnected and verify no startup window flashes and the tray icon shows **yellow** (or **gray** before the service starts).
3. **Test 3 — Connect Proton VPN → Green Shield + Network X-Ray:** Connect Proton VPN and verify `--vpn-check` reports the active Proton VPN LUID (`leak_report` `dns` and `ipv6` verified) and the tray icon switches to **green** within 5 seconds.
4. **Test 4 — Activate Kill Switch (`Corta-rede`):** With `KETAMIN_LAB=1` and `KETAMIN_LAB_APPS=C:\KetaminTest\curl-lab.exe`, arm via `ketamin start`, verify `--wfp-enum` / `netsh wfp show filters` and `curl-lab.exe` connectivity over VPN, then verify `/panico` blocks `curl-lab.exe` outbound until `/desfazer`.
5. **Test 5 — Disconnect VPN with Kill Switch armed:** Disconnect Proton VPN while armed and verify `curl-lab.exe` is blocked fail-closed, the tray icon switches to **red**, and the red alert notification fires once.
6. **Test 6 — Network X-Ray DNS & IPv6 leak check:** Compare `--network-check` against `Get-DnsClientServerAddress` and `Get-NetRoute` with VPN off and on.
7. **Test 7 — Bilingual right-click context menu:** Verify all 9 items (non-clickable status header, Dashboard, 4-mode submenu, Panic, Undo panic, Quit) in both `pt-BR` and `en` (`KETAMIN_LANG=en`).
8. **Test 8 — Clean quit from tray menu:** Click **Fechar Ketamin** / **Quit Ketamin** and confirm the icon disappears cleanly without leaving ghost icons or orphan processes.

Run `scripts\Coletar-Evidencias.ps1 -OutputDir "C:\KetaminTest\evidencias-t<N>" -ExePath "C:\Program Files\Ketamin Project\ketamin-project.exe"` after each passing test.
