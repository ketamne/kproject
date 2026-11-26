---
name: ketamin-regras
description: >-
  Regras fundamentais de desenvolvimento, segurança, auditoria e padrões de interface para o Ketamin Project.
---

# Regras do Ketamin Project

Diretrizes obrigatórias para o desenvolvimento do Ketamin Project:

1. **Honestidade técnica sobre privacidade e segurança**:
   - Nunca escrever na interface, documentação ou README que algo é "100% anônimo", "100% seguro" ou "indetectável".
   - Descrever explicitamente o que é protegido, o que não é protegido e o que permanece não verificado.
   - Usar estados objetivos: `VERIFICADO`, `NAO VERIFICADO` ou `FALHOU`.

2. **Verificabilidade e testes obrigatórios**:
   - Toda função de segurança precisa ter teste unitário, de integração ou verificação automatizada.
   - Nenhum recurso de contenção ou diagnóstico deve ser considerado entregue sem teste comprovando seu comportamento (inclusive cenários fail-closed).

3. **Mudanças no sistema devem ser reversíveis e auditáveis**:
   - Qualquer modificação no sistema (regras de firewall WFP, chaves de registro, serviços) deve ser estritamente reversível, transacional e logada.
   - Manter plano de recuperação e diff dry-run explícito antes de aplicar alterações.

4. **Visual e arquitetura de terminal**:
   - Manter a interface visual de terminal: painel de status leve (baixo consumo de CPU/RAM), menu de ações navegável por setas/atalhos e campo de comandos textuais.
   - Preservar separação de privilégios: interface rodando sem privilégios administrativos; operações privilegiadas isoladas e autenticadas.

5. **Segurança do computador host (regra do usuário, prioridade máxima)**:
   - Neste computador (host de desenvolvimento) o agente só executa `cargo test` (com `scripts/Environment.ps1` carregado, sem `--target`).
   - Nunca executar no host comandos que instalem/alterem firewall, filtros WFP, kill switch, DNS, rotas, serviços, registro ou adaptadores — nem `Service.ps1 -Apply`, `Clean-State.ps1 -Apply`, `Build.ps1` (roda self-tests), scripts PowerShell de teste ou o binário com flags de mutação.
   - Testes unitários de código que muta o sistema devem usar backend falso (trait/mock); nenhum teste de `cargo test` pode chamar API real de escrita (ex.: `FwpmFilterAdd0`, `FwpmTransactionBegin0`, `RegSetValueEx`).
   - Testes reais são feitos pelo usuário na VM. O agente entrega roteiro e comandos para a VM, sem executá-los.

6. **Atualização contínua de status e histórico**:
   - Ao fim de cada etapa/marco de desenvolvimento: atualizar obrigatoriamente `docs/STATUS.md` e o `CHANGELOG.md`.
   - Incrementar a versão e fornecer instruções claras ao usuário sobre o que e como testar.
