# Contribuir

Use Windows PowerShell 5.1. Execute `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1` antes de enviar uma alteração.

Para o monitor, execute `powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File .\tests\Test-Monitor.ps1` numa sessão gráfica. Esse teste faz apenas consultas locais e verifica abertura, resultado assíncrono e bandeja; não conecta ou desconecta uma VPN. Testes com clientes reais devem informar fornecedor, versão e limitações observadas.

Os testes devem usar arquivos artificiais dentro de `tests/` e simular acessos ao Registro, Lixeira e clipboard. Nunca rode o perfil clássico real sobre o perfil do desenvolvedor como teste.

Mantenha simulação padrão, seleção explícita, validação antes de mutações e checagem de limites dos caminhos. Toda nova opção precisa de descrição dos benefícios, perdas e limitações, além de cobertura de teste. Não adicione limpeza de logs de segurança, backups ou desativação das proteções como otimização.

Descreva o problema, a alteração e como foi verificada no pull request. Execute também `powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File .\tests\Test-Interface.ps1` em uma sessão gráfica para testar o botão e a demonstração sem limpar dados. A interface deve ser conferida manualmente com `Iniciar.cmd -Demo`, incluindo redimensionamento e avisos. Os testes automatizados não substituem essa inspeção.
