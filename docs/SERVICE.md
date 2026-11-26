# Serviço em VM

O serviço desta versão se chama `KetaminProject`. Instalações experimentais antigas sob `KetaminProtect` não são migradas nem removidas automaticamente. Os scripts recusam uma nova instalação enquanto encontrarem o serviço ou a pasta antiga; inspecione o estado do laboratório antes de qualquer limpeza.

A TUI funciona sem instalação. Este procedimento serve para qualificar o serviço numa VM Windows descartável; não ativa proteção.

Para automatizar o ciclo básico em uma VM VirtualBox com snapshot, execute `scripts/Validate-VM.ps1` primeiro sem argumentos e revise o diff. Em PowerShell elevado **dentro da VM**, repita com `-ExpectedVmUuid UUID_DA_VM -SnapshotConfirmed -Apply`. O script recusa modelo/UUID divergente, preserva instalações existentes e gera relatório local, tentando remover a própria instalação em `finally`. Isso não substitui os testes com outra conta descritos abaixo. Obtenha o UUID pelo VirtualBox no host; não use o UUID de seu computador principal.

1. Tire um snapshot da VM e extraia/compile o projeto.
2. Na conta comum que usará a TUI, obtenha o SID com `ketamin-project.exe --sid`.
3. Dentro da VM, abra PowerShell como administrador. Execute `scripts/Inspect-State.ps1` e revise. Use `scripts/Clean-State.ps1` primeiro para simular a limpeza. Para aplicar uma limpeza legada, informe `-ExpectedVmUuid UUID_DA_VM -SnapshotConfirmed -Apply`; o script valida manifesto/hash e preserva arquivos não reconhecidos. Em seguida execute `scripts/Service.ps1 -OwnerSid SID_DA_CONTA -ExpectedVmUuid UUID_DA_VM -SnapshotConfirmed` para revisar o diff e acrescente `-Apply` somente na VM após revisão.
4. O executável é copiado para `%ProgramFiles%\Ketamin Project`, com escrita restrita a SYSTEM/administradores. O serviço é registrado com inicialização manual, sem iniciar.
5. Inicie `KetaminProject` pelo gerenciador de serviços da VM.
6. Na conta comum, execute o **binário instalado** com `--service-status`. Deve retornar estado sem proteção. Abra a TUI instalada; ela deve indicar serviço autenticado.
7. Confira com outra conta: o canal não deve fornecer estado. Feche a TUI: o serviço deve permanecer em execução. Pare o serviço: ele deve encerrar sem travar.
8. Para reverter, pare o serviço e execute `Service.ps1 -Action Remove` para revisar o diff; repita com `-Apply`. O script só remove os arquivos exatos registrados e recusa binário/configuração alterados. Restaure o snapshot se houver falha no teste.

A TUI instalada não inclui automaticamente o utilitário legado. O `/limpar` funciona na distribuição completa ou no checkout, onde a pasta `tools/limparastros` acompanha o executável.

Não copie o serviço para um caminho gravável pelo usuário. Não registre o executável diretamente da pasta Downloads/Desktop. Não coloque chaves privadas ou segredos no código-fonte.
