# Publicar no GitHub

A pasta está preparada para um repositório, mas não foi publicada automaticamente. Escolha proprietário, nome, visibilidade e licença antes de publicar.

Para enviar pelo navegador, crie um repositório vazio e use **Add file > Upload files**. Envie o conteúdo extraído da pasta, incluindo `.github`, `.gitignore`, `.gitattributes` e `.editorconfig`. Não envie o ZIP como substituto do código. Se o navegador não incluir as pastas ocultas, use Git.

Com Git instalado, abra o PowerShell nesta pasta e execute:

```powershell
git init -b main
git add .
git diff --cached --stat
git commit -m "Estrutura inicial com simulacao padrao e testes"
```

Crie um repositório vazio no GitHub. Substitua os campos abaixo pela sua conta e repositório:

```powershell
git remote add origin https://github.com/SEU-USUARIO/SEU-REPOSITORIO.git
git push -u origin main
```

Antes do commit, revise os arquivos incluídos. Logs, relatórios e fixtures temporárias estão no `.gitignore`, mas isso não remove dados já versionados. Após o envio, confira a aba Actions. Habilite relato privado de vulnerabilidades quando disponível.

Descrição sugerida: “Limpeza local para Windows com simulação por padrão, seleção explícita e documentação dos impactos.” Não use promessas de anonimato ou apagamento definitivo.
