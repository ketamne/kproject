# Plano de contenção de rede (M2)

Este documento especifica o trabalho pendente. A versão 0.2.0-dev só consulta rotas e verifica se consegue abrir uma sessão com a Base Filtering Engine (BFE). **Ela não instala filtros, não bloqueia tráfego e não oferece kill switch.** A existência de um adaptador virtual ou uma sessão BFE aberta não é evidência de VPN funcional.

## Propriedades exigidas

1. A interface apresenta o diff antes da ativação: provedor/subcamada/filtros WFP por família, condições exatas, exceções da VPN, IDs e caminho de recuperação. Sem plano completo, recusa ativar.
2. O serviço guarda os identificadores dos próprios objetos e verifica o estado real na BFE. Nunca remove objetos de terceiros. Transações explícitas devem impedir uma política parcialmente instalada. [Referência: transações WFP](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmtransactionbegin0).
3. O bloqueio padrão precisa cobrir IPv4 e IPv6 e continuar efetivo se a TUI fechar, se a VPN cair ou se o serviço falhar. O estado visual só vira protegido depois de verificar filtros, túnel, DNS, IP externo e tráfego de teste. O modelo em `core/protection.rs` já recusa evidências incompletas, mas ainda recebe dados sintéticos nos testes.
4. A exceção para manter o transporte da VPN deve ser mínima e derivada de endpoint/processo verificados, não apenas do nome do adaptador. Endpoints dinâmicos, UDP/TCP, troca de servidor e clientes VPN distintos exigem validação por caso. Se não for possível expressar a exceção com segurança, a ativação deve ser recusada.
5. O plano de desfazer registra o estado anterior, usa os IDs dos próprios filtros e mostra o que será removido. Uma falha de reversão deve deixar diagnóstico e recuperação manual documentada; não declarar sucesso parcial como sucesso total.

## Inicialização e persistência

Filtros de sessão dinâmica somem quando a sessão termina, portanto não atendem à exigência de contenção após falha do serviço. Objetos persistentes sobrevivem até exclusão e entram quando a BFE inicia. Filtros de tempo de boot atuam antes da BFE e são desativados quando ela assume. As flags `PERSISTENT` e `BOOTTIME` não podem ser usadas juntas no mesmo filtro. A transição e a associação com o serviço exigem um desenho específico antes de prometer proteção pré-login. [Referências: duração de objetos](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management), [flags dos filtros](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0), [operação no boot](https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation).

Permissões para abrir uma sessão BFE não equivalem às permissões para adicionar, ler ou excluir filtros. `--wfp-check` testa apenas a primeira operação. [Referência: controle de acesso WFP](https://learn.microsoft.com/en-us/windows/win32/fwp/access-control).

## Ordem de implementação e validação

1. Concluir a qualificação SCM/IPC na VM. Duas consultas autenticadas passaram; a limpeza do legado foi concluída em 12/10/2026 e o relatório de validação foi preservado. Ainda falta testar instalação limpa, consulta e remoção do serviço atual.
2. Catálogo e diff dry-run: `core/policy.rs`, `/ativar` e `--wfp-plan`. IDs estáveis de provedor/subcamada/filtros IPv4 e IPv6; exceções VPN/Tor reservadas fora do conjunto instalável até prova de transporte. Nenhum objeto é aplicado. Um filtro `permit` não garante passagem diante da arbitragem de outras subcamadas. [Referência: arbitragem WFP](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration).
3. Implementar instalação/remoção transacional apenas na VM descartável, com snapshot offline confirmado, recuperação testada e identificação dos próprios objetos. Testar erros em cada etapa, reinício da BFE/serviço, reboot e encerramento da TUI.
4. Medir tráfego real em IPv4/IPv6, DNS, troca/queda da VPN, split tunneling e falha do serviço, com resultados externos e locais delimitados. Consulta de rota e abertura BFE não são testes de vazamento.
5. Somente então vincular Firefox/Tor a uma sessão e permitir estado `Verified`. Nenhuma faixa visual deve substituir essa comprovação.

Não existe promessa de compatibilidade universal com VPNs: cada cliente pode usar transporte e endpoints diferentes. A interface deve apresentar incompatibilidade explicitamente, sem abrir uma exceção ampla para fazer a conexão funcionar.

---

## Etapa E2b (0.2.3-dev) — Verificação na Documentação Oficial e Auditoria de `unsafe` (`wfp_write.rs`)

### 1. O que foi confirmado na documentação oficial da Microsoft (Microsoft Learn / `fwpmu.h`, `fwpmtypes.h`, `fwptypes.h`, `winerror.h`)

1. **Condição de interface na camada `FWPM_LAYER_ALE_AUTH_CONNECT_V4` e `FWPM_LAYER_ALE_AUTH_CONNECT_V6`:**
   - Segundo [*Filtering conditions available at each filtering layer*](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer) e [*Filtering condition identifiers*](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-condition-identifiers-), a condição documentada para identificar a interface local por LUID de 64 bits nessas duas camadas é **`FWPM_CONDITION_IP_LOCAL_INTERFACE`**:
     - **Descrição oficial:** *"The LUID for the network interface associated with the local IP address."*
     - **Tipo de dado (`FWP_DATA_TYPE`):** `FWP_UINT64`.
     - **Operador (`FWP_MATCH_TYPE`):** `FWP_MATCH_EQUAL`.
     - **Formato em `FWP_CONDITION_VALUE0`:** Conforme [*FWP_CONDITION_VALUE0*](https://learn.microsoft.com/en-us/windows/win32/api/fwptypes/ns-fwptypes-fwp_condition_value0), quando `type == FWP_UINT64`, o campo da união `uint64` **não é um valor imediato**, e sim um **ponteiro não nulo para `UINT64`** (`*mut u64`). O valor apontado deve permanecer vivo na pilha durante toda a chamada a `FwpmFilterAdd0`.
   - A constante `FWPM_CONDITION_LOCAL_INTERFACE_INDEX` **não** consta na lista oficial da camada `ALE_AUTH_CONNECT_V4/V6` (nessa camada existe `FWPM_CONDITION_INTERFACE_INDEX`, que usa `FWP_UINT32` para o índice de 32 bits, e não o LUID de 64 bits).

2. **Condição de loopback na camada `FWPM_LAYER_ALE_AUTH_CONNECT_V4` e `V6`:**
   - Segundo [*Filtering condition flags*](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-condition-flags-) e [*FWP_MATCH_TYPE*](https://learn.microsoft.com/en-us/windows/win32/api/fwptypes/ne-fwptypes-fwp_match_type):
     - **Chave (`fieldKey`):** `FWPM_CONDITION_FLAGS` (tipo `FWP_UINT32`).
     - **Operador (`matchType`):** `FWP_MATCH_FLAGS_ALL_SET` (suportado apenas por inteiros sem sinal).
     - **Valor (`conditionValue`):** `type = FWP_UINT32`, campo imediato `uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK` (`0x00000001`). Disponível em `FWPM_LAYER_ALE_AUTH_CONNECT_V{4|6}` desde o Windows Vista SP1.

3. **Condição de aplicativo (`App ID`) via `FwpmGetAppIdFromFileName0`:**
   - Segundo [*FwpmGetAppIdFromFileName0*](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0) e [*FWPM_FILTER_CONDITION0*](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter_condition0):
     - `FwpmGetAppIdFromFileName0(PCWSTR fileName, FWP_BYTE_BLOB **appId)` converte o caminho em modo usuário para o caminho de dispositivo NT em minúsculas (ex.: `\device\harddiskvolume1\...`) e aloca um `FWP_BYTE_BLOB` gerenciado pela BFE.
     - O chamador **deve** liberar o blob com `FwpmFreeMemory0((void**)&appId)`.
     - Na condição: `fieldKey = FWPM_CONDITION_ALE_APP_ID`, `matchType = FWP_MATCH_EQUAL`, `conditionValue.type = FWP_BYTE_BLOB_TYPE`, `conditionValue.byteBlob = appId`.

4. **Sessão dinâmica (`FWPM_SESSION_FLAG_DYNAMIC`) e transações (`FwpmTransaction*0`):**
   - Segundo [*FWPM_SESSION0*](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0) e [*Object Management*](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management):
     - Quando `session.flags = FWPM_SESSION_FLAG_DYNAMIC`, qualquer objeto (provider, sublayer, filtro) adicionado durante a sessão é automaticamente removido pela BFE quando a sessão fecha (`FwpmEngineClose0`) ou se o processo cliente terminar inesperadamente (via rundown de RPC).
     - Se uma transação explícita (`FwpmTransactionBegin0(handle, 0)`) estiver em andamento e uma chamada falhar, a transação **não** é abortada sozinha pela BFE: o cliente precisa chamar explicitamente `FwpmTransactionAbort0(handle)` (ou fechar a sessão) para reverter as alterações anteriores da mesma transação.
     - Se a sessão receber `FWP_E_SESSION_ABORTED` (`0x80320010`), o handle ainda precisa ser fechado com `FwpmEngineClose0` para não vazar estado no cliente.

5. **Restrição entre sessão dinâmica, objetos de outras sessões e mutex global de transação BFE (`FWP_E_WRONG_SESSION` / `FWP_E_DYNAMIC_SESSION_IN_PROGRESS` / `FWP_E_TIMEOUT`):**
   - Segundo [*FwpmFilterDeleteByKey0*](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilterdeletebykey0), [*FwpmTransactionBegin0*](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmtransactionbegin0) e [*WFP Error Codes*](https://learn.microsoft.com/en-us/windows/win32/fwp/wfp-error-codes):
     - Tentar adicionar um objeto persistente (`FWPM_FILTER_FLAG_PERSISTENT`) dentro de uma sessão dinâmica retorna `FWP_E_DYNAMIC_SESSION_IN_PROGRESS` (`0x8032000B`).
     - Tentar excluir um objeto dinâmico criado por outra sessão dinâmica ainda ativa retorna `FWP_E_WRONG_SESSION` (`0x8032000C`).
     - A BFE possui um **único mutex global de transação de escrita**: abrir uma segunda sessão BFE e chamar `FwpmTransactionBegin0` enquanto a primeira sessão já está com transação aberta (`in_tx == true`) causa **auto-deadlock** na própria aplicação até estourar `FWP_E_TIMEOUT` (`0x80320018`, 15 segundos por padrão). Por isso `RealWfpBackend::remove_filter` executa `filter_delete` sempre na própria sessão transacional ativa, sem abrir transação aninhada em outra sessão.

6. **Peso dos filtros (`FWPM_FILTER0.weight`):**
   - Segundo [*Filter Weight Assignment*](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-weight-assignment) e [*FWP_VALUE0*](https://learn.microsoft.com/en-us/windows/win32/api/fwptypes/ns-fwptypes-fwp_value0):
     - Com `weight.type = FWP_UINT8` (valor imediato `u8` entre `0` e `15`), a BFE usa o valor nos 4 bits mais significativos da faixa de peso e calcula os 60 bits inferiores automaticamente. Nossos pesos (`BLOCK_WEIGHT = 1` e `PERMIT_WEIGHT = 10`) estão dentro de `1..=15`, garantindo que qualquer regra `Permit` (`10`) tenha prioridade estritamente maior na nossa sublayer que `Block` (`1`), sem precisar de ponteiro adicional para `weight`.

---

### 2. O que NÃO pôde ser confirmado apenas pela documentação oficial (marcado com `TODO-VERIFICAR` em `wfp_write.rs` para teste na VM)

1. **Precedência efetiva de `FWP_UINT8` (`1` vs `10`) na sublayer (`TODO-VERIFICAR(#1)`):**
   - A documentação afirma que `FWP_UINT8` (`0..=15`) preenche os 4 bits superiores do `effectiveWeight` de 64 bits. Falta confirmar empiricamente na VM (via `netsh wfp show filters`) que a BFE atribui `effectiveWeight` maior para `PERMIT_WEIGHT = 10` do que para `BLOCK_WEIGHT = 1` em todos os cenários da camada `ALE_AUTH_CONNECT_V4/V6`, ou se é preferível passar `FWP_UINT64`.
2. **Cópia síncrona do ponteiro `FWP_CONDITION_VALUE0.Anonymous.uint64` em `FwpmFilterAdd0` (`TODO-VERIFICAR(#2)`):**
   - Em C/`windows-sys`, `FWP_CONDITION_VALUE0.Anonymous.uint64` é um ponteiro `*mut u64` (`UINT64 *uint64`). A documentação de `FwpmFilterAdd0` indica chamada RPC síncrona para a BFE (portanto um `u64` alocado em `luid_storage` na pilha durante `filter_add` é copiado antes do retorno), além de exigir validar na VM se todos os drivers de VPN (WireGuardNT/Wintun, OpenVPN TAP/DCO, IKEv2) casam com `FWPM_CONDITION_IP_LOCAL_INTERFACE` no `connect()` inicial.
3. **Exclusão de objetos órfãos na inicialização a partir de sessão dinâmica (`TODO-VERIFICAR(#3)`):**
   - Confirmar na VM se `FwpmFilterDeleteByKey0` chamado dentro de uma sessão `FWPM_SESSION_FLAG_DYNAMIC` remove sem erro filtros não-persistentes deixados por uma sessão anterior, ou se ocorre `FWP_E_WRONG_SESSION` (`0x8032000C`) enquanto o rundown RPC de um processo recém-morto ainda não terminou.
4. **Resolução de `\device\harddiskvolumeN\...` por `FwpmGetAppIdFromFileName0` (`TODO-VERIFICAR(#4)`):**
   - Confirmar na VM se o blob retornado por `FwpmGetAppIdFromFileName0` para o caminho canônico Win32 (`C:\...\browsers\firefox\firefox.exe`) coincide bit a bit com o `ALE_APP_ID` avaliado pelo kernel quando o processo é iniciado em diferentes volumes ou com hardlinks NTFS.

---

### 3. Inventário e Revisão das 14 Funções `unsafe` em `crates/windows-adapter/src/wfp_write.rs`

| # | Função isolada em `wfp_write.rs` | API do Windows chamada | Quando falha | Como memória e handles são liberados |
| --- | --- | --- | --- | --- |
| 1 | `open_bfe_engine(dynamic)` | `FwpmEngineOpen0` | Serviço BFE parado, falta de permissão (`ERROR_ACCESS_DENIED`) ou falha de RPC. | Se retornar código `!= 0`, nenhum handle válido foi entregue; retorna `Err(BackendError::Engine)`. Se retornar `0`, o `HANDLE` é guardado em `RealWfpBackend`, cujo `Drop` chama `close_bfe_engine`. |
| 2 | `close_bfe_engine(engine)` | `FwpmEngineClose0` | Handle nulo ou já fechado. | Só chama `FwpmEngineClose0` se `!engine.is_null()`. No `Drop` de `RealWfpBackend`, o campo `self.engine` é substituído por `null_mut()` via `std::mem::replace`, impedindo double-close. |
| 3 | `tx_begin(engine, flags)` | `FwpmTransactionBegin0` | Transação já aberta (`FWP_E_TXN_IN_PROGRESS`), timeout do mutex global (`FWP_E_TIMEOUT`) ou falta de permissão. | Não aloca memória nem cria handle; em caso de erro, `self.in_tx` permanece `false`. |
| 4 | `tx_commit(engine)` | `FwpmTransactionCommit0` | Sem transação aberta (`FWP_E_NO_TXN_IN_PROGRESS`) ou transação abortada pela BFE (`FWP_E_TXN_ABORTED`). | Em caso de falha no commit dentro de `apply_plan_transactional`, o coordenador chama `abort_transaction()` e registra o rollback no `AuditLogger`. |
| 5 | `tx_abort(engine)` | `FwpmTransactionAbort0` | Sem transação aberta (`FWP_E_NO_TXN_IN_PROGRESS`). | Reverte todas as alterações pendentes da transação atual e limpa `self.in_tx = false`. Também é chamado automaticamente no `Drop` de `RealWfpBackend` se `self.in_tx == true` antes de fechar a sessão. |
| 6 | `app_id_from_verified_path(canonical_path)` | `FwpmGetAppIdFromFileName0` | Caminho inválido, volume inexistente, erro de memória ou ponteiro nulo retornado. | Encapsula imediatamente o `*mut FWP_BYTE_BLOB` não-nulo em `OwnedAppIdBlob` (RAII). |
| 7 | `Drop for OwnedAppIdBlob` | `FwpmFreeMemory0` | Nunca falha (API `void`). | Passa o endereço do ponteiro (`(&mut self.ptr as *mut *mut FWP_BYTE_BLOB).cast::<*mut c_void>()`) para `FwpmFreeMemory0` e zera `self.ptr = null_mut()`, liberando o blob em todos os caminhos de sucesso ou erro de `filter_add`. |
| 8 | `provider_add(engine, guid)` | `FwpmProviderGetByKey0`, `FwpmFreeMemory0`, `FwpmProviderAdd0` | Falha de permissão ou transação. (`FWP_E_ALREADY_EXISTS` é tratado como sucesso idempotente). | Se `FwpmProviderGetByKey0` retornar um `FWPM_PROVIDER0` existente, libera-o imediatamente com `FwpmFreeMemory0(&mut existing)` antes de retornar `Ok(())`. Buffers UTF-16 vivem na pilha durante `FwpmProviderAdd0`. |
| 9 | `provider_delete(engine, guid)` | `FwpmProviderDeleteByKey0` | Provider ainda em uso (`FWP_E_IN_USE` -> `FiltersStillPresent`). (`FWP_E_PROVIDER_NOT_FOUND` é tratado como sucesso idempotente). | Passa apenas `&guid` na pilha; nenhuma memória é alocada pela BFE. |
| 10 | `sublayer_add(engine, sublayer_guid, provider_guid)` | `FwpmSubLayerGetByKey0`, `FwpmFreeMemory0`, `FwpmSubLayerAdd0` | Provider ausente ou falta de permissão. (`FWP_E_ALREADY_EXISTS` é tratado como sucesso idempotente). | Se `FwpmSubLayerGetByKey0` retornar uma `FWPM_SUBLAYER0` existente, libera-a imediatamente com `FwpmFreeMemory0(&mut existing)` antes de retornar `Ok(())`. |
| 11 | `sublayer_delete(engine, guid)` | `FwpmSubLayerDeleteByKey0` | Sublayer ainda em uso por filtros (`FWP_E_IN_USE` -> `FiltersStillPresent`). (`FWP_E_SUBLAYER_NOT_FOUND` é tratado como sucesso idempotente). | Passa apenas `&guid` na pilha; nenhuma memória é alocada pela BFE. |
| 12 | `filter_add(engine, spec, descriptors, ...)` | `FwpmFilterAdd0` | Parâmetro inválido, condição incompatível ou GUID duplicado (`FWP_E_ALREADY_EXISTS` -> `DuplicateFilter`). | Mantém `app_id_blob` (`OwnedAppIdBlob`), `luid_storage` (`Vec<u64>` para os ponteiros `FWP_UINT64`), `raw_conditions`, `name_wide`, `desc_wide` e `provider_key_copy` vivos na pilha até `FwpmFilterAdd0` retornar. Ao sair da função (sucesso ou erro), `app_id_blob` libera o blob via `Drop`. |
| 13 | `filter_delete(engine, id_text, guid)` | `FwpmFilterDeleteByKey0` | Filtro inexistente (`FWP_E_FILTER_NOT_FOUND` -> `FilterNotFound`) ou sessão incompatível. | Passa apenas `&guid` na pilha; nenhuma memória é alocada pela BFE. |
| 14 | `enumerate_ketamin_filters(engine, provider_guid, sublayer_guid)` | `FwpmFilterCreateEnumHandle0`, `FwpmFilterEnum0`, `FwpmFreeMemory0`, `FwpmFilterDestroyEnumHandle0` | Falha na BFE durante criação ou paginação do enum handle. | O handle de enumeração fica protegido por `EnumHandleGuard` (RAII), cujo `Drop` chama `FwpmFilterDestroyEnumHandle0`. Cada array `entries` retornado por `FwpmFilterEnum0` é liberado com `FwpmFreeMemory0(&mut entries)` ao fim da iteração do lote. |


