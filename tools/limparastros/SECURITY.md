# Segurança

## Escopo

O programa é uma ferramenta local de manutenção. Não oferece apagamento irrecuperável, proteção contra malware ou anonimato. Não deve ser executado com privilégios elevados nem em pastas sendo modificadas por processos não confiáveis.

A simulação é padrão. A limpeza real exige `-Executar` no console ou desmarcar Simular na interface. As funções internas são implementação; invoque o motor público para aplicar a validação de parâmetros.

As exclusões de arquivos verificam o limite do diretório autorizado, rejeitam links/junções encontrados nos ancestrais, preservam arquivos de sistema/somente leitura e tentam obter abertura exclusiva. A exclusão usa `DeleteOnClose`, sem sobrescrever conteúdo. Verificações de caminho e abertura não são atômicas: continua existindo uma janela de corrida se outro processo substituir caminhos. Isso não é uma fronteira de segurança contra adversários locais. As datas de arquivos também não asseguram que estejam dispensáveis.

A simulação não garante o mesmo resultado de uma execução posterior. Consultas ao Windows e leitura de diretórios podem gerar registros do próprio sistema; “não altera” refere-se às ações de limpeza do aplicativo, não a ausência absoluta de rastros da execução.

O Registro usa uma lista de chaves específicas permitidas; não aceita uma árvore genérica de configurações. Não há restauração automática das alterações de registro, nem transação ou rollback. Interromper o processo pode deixar uma limpeza parcial. O programa não remove backups, logs de segurança ou configurações de proteção.

## Relatar um problema

O monitor é somente leitura e não constitui um controle de tráfego. Uma indicação de adaptador ativo não comprova que o túnel VPN está funcional. Consultas periódicas e notificações podem falhar ou chegar depois de uma exposição. Veja [limites do monitor](docs/MONITOR.md).

Depois da publicação, use o canal privado de relato de vulnerabilidades do repositório, se habilitado. Se não houver canal privado, abra uma issue sem dados sensíveis pedindo contato. Não publique caminhos pessoais, credenciais ou arquivos reais afetados. Inclua versão do Windows, PowerShell, opção selecionada e reprodução com dados artificiais.
