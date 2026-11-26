# Diagnóstico de rede — M2.1

O diagnóstico mostra indícios locais sem entrar em contato com servidores. Não conecta, desconecta ou configura sua VPN. Pode coexistir com Proton VPN e outros clientes, mas não foi qualificado com todos eles.

## O que é observado

- Interfaces IP, excluindo loopback e interfaces de filtro. Nomes não determinam confiança.
- Rotas escolhidas pelo Windows para `1.1.1.1`, `208.67.222.222`, `2606:4700:4700::1111` e `2001:4860:4860::8888`. Os endereços são argumentos de uma consulta local; nenhum pacote é enviado a eles.
- Contagem de conexões RAS ativas do Windows e interfaces virtuais/PPP/túnel candidatas. A consulta RAS não vê necessariamente sessões de clientes VPN de terceiros; nesses casos, a interface só é uma candidata e as rotas mostram se foi selecionada para as amostras.
- Eventos de interfaces, endereços unicast e rotas. O painel atualiza depois de agrupar eventos durante 250 ms, sem polling em repouso.

| Resultado | Interpretação |
| --- | --- |
| Rotas físicas | As amostras passam pela mesma interface física; VPN não comprovada |
| Rotas virtuais | As amostras passam pela mesma interface virtual/PPP/túnel; pode ser VPN, VM ou outra interface |
| Saídas diferentes | Amostras usam interfaces diferentes; investigar split tunneling, multihoming e IPv6 |
| Rotas parciais | Pelo menos uma amostra não pôde ser associada a uma interface ativa conhecida |
| Inconclusivo | Nenhuma amostra suficiente; não assumir bloqueio nem proteção |

Quatro destinos não cobrem a Internet. Rotas não demonstram conectividade, criptografia, IP público, DNS ou WebRTC. Filtros WFP e decisões por aplicativo também não aparecem nesse diagnóstico. Ausência de rota IPv6 não comprova proteção contra vazamentos IPv6.

O relatório agora agrega dois tipos independentes de evidência: sessões RAS (VPN discada/built-in do Windows) e interfaces candidatas observadas nas rotas. Isso é uma integração genérica de diagnóstico, sem API proprietária de Proton, WireGuard, OpenVPN ou outros clientes; não conecta/desconecta VPNs e não comprova que o túnel criptografa o tráfego.

## Uso sem alterar a rede

Abra `Iniciar.cmd` e escolha `/raio-x`. Use PageUp/PageDown para ler o histórico. `/status` faz uma nova consulta manual. Para JSON:

```powershell
.\ketamin-project.exe --network-check
.\ketamin-project.exe --vpn-check
.\ketamin-project.exe --network-self-test
```

O segundo comando verifica o registro, a notificação inicial e o cancelamento das assinaturas nativas. Não simula queda da VPN. O primeiro pode revelar nomes locais de adaptadores; revise antes de compartilhar a saída. O programa não grava o relatório automaticamente.

## Qualificação em VM pendente

Com snapshot e console local disponíveis, testar mudanças reais feitas pelos clientes de VPN: conectar, desconectar, reconectar, suspender/retomar, trocar servidor e usar split tunneling. Registrar como o painel acompanha IPv4/IPv6, falha de consulta e alterações rápidas. Não interpretar o teste unitário de notificações como prova dessas transições reais.

O próximo incremento de proteção depende de qualificar o serviço, definir as exceções mínimas para o transporte da VPN, implementar filtros WFP com transações e recuperação e testar tráfego real em VM. A TUI continua recusando `/ativar` e `/panico` nesta versão.

## Referências das APIs

As consultas usam [GetBestRoute2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getbestroute2) e os campos de [MIB_IF_ROW2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_if_row2). O ciclo de notificações segue [NotifyIpInterfaceChange](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-notifyipinterfacechange), [NotifyRouteChange2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-notifyroutechange2) e [CancelMibChangeNotify2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-cancelmibchangenotify2).

A enumeração de sessões RAS usa [RasEnumConnectionsW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasenumconnectionsw), que lista conexões RAS ativas. Isso não inclui necessariamente o estado interno de clientes VPN de terceiros; a consulta é read-only e seu erro é exposto no relatório.
