# Modelo de ameaça

## Estado atual

M2.1 adiciona diagnóstico local à infraestrutura de desenvolvimento; M2.2 adiciona somente a lógica interna de pré-condições. Não mitigam vazamentos de tráfego, fingerprinting, telemetria, rastros de navegação ou acesso remoto. Essas categorias são objetivos futuros, condicionados a implementação e testes. Um adaptador “ativo” não significa VPN funcional.

O que a infraestrutura procura limitar: pedidos IPC de outros usuários, acesso remoto ao pipe, mensagens malformadas ou grandes, confusão de versão, execução arbitrária através de perfis e apresentação falsa de uma sessão protegida.

## Fronteiras

- O usuário autoriza um SID local na instalação do serviço.
- O binário privilegiado deve estar num diretório protegido em Program Files.
- O servidor instalado aceita o SID autorizado após autenticação, mesmo que outros principais tenham acesso administrativo ao objeto pipe.
- Nenhum pedido inclui programa, shell ou chave de Registro arbitrária.
- O modo de teste usa outro nome de pipe e nunca é considerado serviço privilegiado pela TUI.

### Remoção do serviço

A remoção normaliza atributos e usa `Remove-Item -Force`. Se a remoção ainda for negada, o script
ajusta o acesso com `takeown`/`icacls` **somente** no arquivo validado pelo hash do manifesto e
**somente** dentro da raiz de instalação, rejeitando reparse point e qualquer caminho fora dessa
raiz. Isso não amplia privilégio: o SDDL aplicado na instalação já concede controle total a
Administradores. Trata-se de recuperação de um estado que o próprio instalador criou, nunca de uma
via genérica para apagar arquivos de terceiros.

### Enumeração WFP somente leitura

`--wfp-enum` abre uma sessão BFE local e apenas lê: `FwpmProviderGetByKey0`,
`FwpmSubLayerGetByKey0`, `FwpmFilterGetByKey0` e as enumerações de subcamada e filtro. O módulo não
contém nenhuma chamada de escrita, transação ou exclusão. Objetos que carreguem a nossa chave e não
estejam no catálogo são **relatados como inesperados, nunca removidos**: um filtro de terceiros ou
resíduo precisa de revisão humana. Existir na BFE não é prova de contenção, e o relatório mantém
`mutations_applied=false` e `protection_verified=false` em qualquer resultado.

Não protege contra administrador malicioso, malware no mesmo usuário capaz de controlar a interface, kernel/firmware comprometidos, adulteração da instalação por um administrador ou negação de serviço pelo usuário autorizado. A verificação do caminho do servidor não é uma verificação Authenticode.

## Objetivos posteriores

Reduzir rastreamento em sessões dedicadas; conter tráfego fora do túnel; limitar alterações de privacidade ao catálogo documentado; produzir evidências delimitadas e permitir restaurar configurações que o programa alterou.

Nenhum teste local demonstrará anonimato global. Contas pessoais, comportamento, dados enviados a sites e cópias externas podem correlacionar sessões. O programa não promete apagar registros forenses de terceiros nem todos os registros internos do Windows.
