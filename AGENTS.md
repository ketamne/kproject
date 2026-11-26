# Regras de Agentes — Ketamin Project

Diretrizes obrigatórias para agentes de código trabalhando no Ketamin Project:

- **Honestidade técnica**: nunca afirmar que algo está protegido, anônimo ou `OK` sem verificação real. Estados permitidos: `VERIFICADO`, `NAO VERIFICADO`, `FALHOU` ou `NAO IMPLEMENTADO`. Nenhum número fixo de demonstração pode ser escrito no código ou na interface.
- **Segurança do host de desenvolvimento**: nunca executar comandos que alterem firewall, WFP, BFE, DNS, rotas, adaptadores, serviços ou Registro no host. Mutações em testes unitários devem usar backends/sondas falsas em memória.
- **Reversibilidade e auditoria**: toda alteração de sistema deve ser transacional, reversível e auditada em JSONL, exigindo a trava `KETAMIN_LAB=1` no serviço.
- **Idiomas**: toda a interface visível ao usuário (Central, Escudo, menu do clique direito, Caixa de avisos, mensagens de erro) existe em português (pt-BR) e inglês (en). Nenhum texto visível fica escrito direto no código: todos vêm de arquivos de idioma, um por língua. O idioma padrão segue o idioma do Windows, com inglês como reserva, e o usuário pode trocar manualmente. Todo teste de interface deve conferir os dois idiomas, e deve existir um teste que garanta que toda chave de texto existe nos dois arquivos. README e SECURITY.md são publicados nos dois idiomas.
- **Marca e ícones**: O ícone oficial vem apenas do módulo de marca; todo novo lugar que mostre ícone deve usá-lo.
