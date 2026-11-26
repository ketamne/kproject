# Plano de Execução — Ketamin Project

1. **Central (parte visual)**: painel principal de status e controle da sessão.
1b. **Idiomas**: mover todos os textos já existentes para arquivos de idioma pt-BR e en, com teste de chaves completas nos dois.
2. **Escudo, menu do clique direito e Caixa de avisos**: elementos visuais de acompanhamento da sessão, atalhos rápidos e alertas de contenção/queda de VPN.
   - **Módulo único de marca (`ketamin_core::branding`)**: o **Escudo** (ícone da bandeja do sistema com semáforo nos estados verde, amarelo, vermelho e cinza em `16`, `20`, `24` e `32` px e tooltips bilíngues por extenso), o **Boletim** (relatório HTML de auditoria/sessão, com o logo oficial embutido em `base64` no cabeçalho e como `favicon`) e o atalho do **Botão Navegar** usarão obrigatoriamente `ketamin_core::branding`, sem criar ou carregar ícones avulsos fora do módulo.
3. **Verificação de Telemetria, Acesso Remoto e Apagamento Forense (E8)**: sondas e limpeza verificada de sessão alimentando o painel.
4. **Pacote final e documentação bilíngue (E9)**: empacotamento portátil com `README` e `SECURITY.md` em `pt-BR` e `en`.
