# Identificação de sessão

O aplicativo se chama Ketamin Project. A identificação visual pedida para acompanhar Firefox e Tor é **Ketamin Project**.

`/marca` abre uma prévia nativa no canto superior direito por 15 segundos; use `/modo` para alternar a indicação entre Firefox e Tor. Também é possível executar `ketamin-project.exe --brand-preview firefox` ou `--brand-preview tor`.

A faixa é uma janela independente, com botão de fechar e indicação explícita **PROTEÇÃO INATIVA**. A prévia não abre navegador. A faixa não injeta extensão, altera páginas nem modifica preferências do Tor; também não coleta URLs nem faz chamadas externas.

A faixa acompanha somente um processo iniciado pelo Ketamin Project. Nesta versao, a barreira de VPN/IP impede o inicio; portanto `/firefox` e `/tor` nao criam faixa nem sessao ativa. A previa nao autentica o navegador ou a rede.

Na integração definitiva, a identificação deve acompanhar apenas sessões criadas e verificadas pelo programa. Fechar a faixa não poderá encerrar o bloqueio de tráfego, e o selo visual não poderá substituir evidências da proteção.
