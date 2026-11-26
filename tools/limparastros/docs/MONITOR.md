# Monitor de privacidade

Abra `Monitor.cmd` ou clique em **MONITOR DE PRIVACIDADE** na interface principal. Conecte sua VPN pelo aplicativo dela. O monitor não precisa que a janela de limpeza permaneça aberta.

## Compatibilidade com VPNs

O modo automático consulta perfis nativos do Windows, nos escopos do usuário e de todos os usuários. Clientes como Proton, Mullvad, OpenVPN e outros podem usar adaptadores próprios e não aparecer nessa consulta: selecione manualmente o adaptador correspondente quando ele estiver disponível. A lista mostra todos os adaptadores; o programa não adivinha qual deles é uma VPN.

Esse acompanhamento é genérico, sem vínculo com fornecedor, mas **não equivale a integração certificada com todas as VPNs**. Não há login, controle de conexão ou leitura das credenciais do cliente. Não foi validado com cada fornecedor. Extensões de navegador e proxies podem não criar adaptadores selecionáveis. Um adaptador pode continuar ativo quando o túnel caiu, ou mudar de identificador após reinstalação; selecione novamente quando necessário.

O estado “ativo” não verifica handshake, rota efetiva, IP público, DNS, IPv6, WebRTC, aplicativos fora do túnel ou bloqueio de vazamentos. Perfis nativos com split tunneling recebem um aviso. Nenhum estado do monitor significa “anônimo” ou “totalmente protegido”.

## Funcionamento e custo

- Consulta local em segundo plano a cada 60 segundos, sem sobreposição de consultas.
- Consulta firewall e Defender; indisponibilidade ou falha não é apresentada como proteção ativa.
- Não faz requisições de teste a sites externos, não inspeciona pacotes e não salva histórico.
- Mostra a memória usada pelo próprio processo. Windows PowerShell e módulos de gerenciamento têm custo de memória: não há promessa de consumo mínimo ou constante.
- Pode ficar na bandeja. Use **Sair** no ícone para encerrar; fechar a janela também encerra.
- Exibe aviso na transição de um sinal observado como ativo para inativo/ausente. No modo automático, a observação considera qualquer VPN nativa conectada; não acompanha uma VPN específica. O Windows pode suprimir notificações.

Para alterar o intervalo (15 a 300 segundos):

```powershell
.\Monitor.cmd -IntervaloSegundos 120
```

O tempo da consulta soma-se ao intervalo. Quedas curtas entre consultas podem passar despercebidas. Se a consulta demorar, a tela informa que o estado é desconhecido. O monitor não é um kill switch e não impede exposição durante uma queda. Configure esse recurso no próprio cliente VPN quando disponível.

Na verificação local de desenvolvimento, a janela, a coleta assíncrona e o modo de bandeja passaram no teste, com aproximadamente 148 MB de memória residente após a primeira consulta. Isso é uma amostra, não um benchmark ou limite máximo. Algumas consultas do Windows estavam indisponíveis no ambiente de teste e foram exibidas como desconhecidas. Não houve validação com um túnel Proton ativo nem com todos os clientes VPN. A lógica de adaptadores ativos/inativos e split tunneling foi testada com dados simulados.

Limpeza contínua durante o uso pode prejudicar sessões e recuperação de trabalho, por isso monitoramento e limpeza permanecem ações separadas. O monitor não muda firewall, DNS, rotas, serviços, proteção do sistema ou arquivos do usuário.

## Referências

- [Microsoft: Get-VpnConnection](https://learn.microsoft.com/en-us/powershell/module/vpnclient/get-vpnconnection) — perfis nativos e escopos da consulta.
- [Microsoft: decisões de roteamento VPN](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/vpn/vpn-routing) — diferenças entre split tunneling e force tunneling.
