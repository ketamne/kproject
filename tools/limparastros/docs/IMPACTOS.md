# Perfis e impactos

CONSERVADOR (padrao)
Limpa apenas .tmp do usuario com criacao, modificacao e ultimo acesso
anteriores a 30 dias. Ignora arquivos abertos, protegidos e caminhos com
links/juncoes. Preserva configuracoes, historicos, lixeira e clipboard.
Mesmo um temporario antigo pode ser importante para algum aplicativo.

CLASSICO PERSONALIZADO
Recupera 12 opcoes de privacidade da versao anterior. Nao e uma restauracao
integral do antigo modo anti-forense. Nenhuma opcao vem marcada.
Executa somente as opcoes selecionadas; nao soma a limpeza conservadora.
Os dois perfis consultam firewall e antivirus sem modificar suas protecoes.
Search Index continua excluido de todos os perfis, conforme solicitado.

OPCOES DISPONIVEIS E SEUS IMPACTOS

1. Recentes e Jump Lists: perde atalhos recentes e pode perder itens fixados
   nessas listas. Nao apaga os documentos originais.
2. Historicos do Explorer e Executar: perde sugestoes de caminhos, buscas e
   comandos Win+R, alem de historicos dos dialogos Abrir/Salvar.
3. ShellBags: perde preferencias de exibicao e ordenacao das pastas.
4. Temporarios amplos: remove todas as extensoes da Temp do usuario, sem
   limite de idade. Pode atrapalhar instalacoes e recuperacao de trabalho
   nao salvo, mesmo ignorando arquivos abertos. Feche os aplicativos.
5. Lixeira: perde a restauracao normal dos itens que estavam na lixeira.
6. Clipboard: perde o conteudo atualmente copiado. O historico Win+V e a
   sincronizacao entre dispositivos nao sao limpos por esta opcao.
7. Miniaturas e icones: pode haver lentidao enquanto o Explorer recria caches.
8. RDP: perde lista de servidores e imagens em cache, sem apagar senhas ou
   desativar o acesso remoto.
9. Historico PowerShell: perde sugestoes de comandos anteriores. Sessoes
   abertas podem gravar novamente o historico. Logs de seguranca permanecem.
10. Relatorios de erros: perde informacoes uteis para suporte e diagnostico.
11. Crash dumps: perde arquivos necessarios para investigar travamentos.
12. Cache web do Windows: pode perder sessoes e conteudo offline de apps que
    usam esses componentes. Nao significa preservar todos os logins.

ACOES ANTIGAS QUE NAO FORAM REATIVADAS

- Logs de eventos, PowerShell/ETW e historico do Defender: remove evidencias
  uteis para identificar ataques e investigar falhas. Nao melhora o antivirus.
- Shadow Copies: remove copias de recuperacao; pode prejudicar restauracao e
  versoes anteriores de arquivos.
- USN Journal: altera o diario de mudancas do volume, com possivel impacto
  em ferramentas de backup, indexacao e sincronizacao.
- Prefetch/SysMain: limpar caches ou desativar o servico pode tornar a abertura
  de programas mais lenta, especialmente em discos mecanicos.
- BAM/DAM, UserAssist, Shimcache e Timeline: mexe em registros e bancos de
  atividade usados pelo Windows; pode alterar sugestoes e historicos.
- SRUM: apagar sua base e parar DPS/DiagTrack pode afetar diagnostico e
  estatisticas do sistema; arquivos em uso nem sempre podem ser removidos.
- Rotas/ARP/NetBIOS/DNS: pode interromper ou atrasar conexoes. A antiga limpeza
  de rotas nao era restrita a rotas temporarias.
- BITS e Windows Update: pode cancelar transferencias ou exigir downloads
  novamente, prejudicando atualizacoes e aplicativos.
- Credenciais: remove senhas salvas e pode interromper acessos automatizados.
- Desativar RDP: impede novas conexoes remotas ao computador.
- Desativar hibernacao: perde a hibernacao e pode afetar a Inicializacao Rapida.
- Limpar pagefile ao desligar: pode aumentar bastante o tempo de desligamento.
- Alterar criptografia do pagefile: e uma mudanca persistente do sistema e
  nao substitui criptografia completa do dispositivo.
- Telemetria e servicos: desativacao persistente pode reduzir diagnostico e
  conflitar com configuracoes administradas pela organizacao.
- Cache de fontes: pode exigir recriacao do cache e afetar desempenho visual.
- Sobrescrita de arquivos/espaco livre: gera I/O, desgaste e demora, sem
  garantia de apagar todas as copias, especialmente em SSDs. A rotina antiga
  limitava a escrita a cerca de 2 GB por volume, nao todo o espaco livre.

Privacidade local nao equivale a anonimato ou a maior seguranca em todos os
casos. Nenhum perfil apaga copias na nuvem, backups externos ou registros de
outros dispositivos. Exclusoes nao contam com desfazer dentro do aplicativo.

Referencias Microsoft:
https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin-delete-shadows
https://learn.microsoft.com/windows-server/administration/windows-commands/route_ws2008
https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil
https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/windows-shuts-down-slowly-when-set-to-clear-virtual-memory-pagefile
