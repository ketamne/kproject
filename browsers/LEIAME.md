# Navegadores portáteis (`browsers\`)

Os binários do **Firefox ESR** e do **Tor Browser** não são versionados no Git devido ao tamanho (veja `.gitignore`).

Para baixar, validar as somas SHA-256 oficiais e gerar os manifestos exigidos pelo `ketamin-windows`:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\Preparar-Navegadores.ps1
```

Estrutura gerada:

- `browsers\firefox\firefox.exe` + `browsers\firefox\ketamin-firefox-manifest.json`
- `browsers\tor\Browser\firefox.exe` + `browsers\tor\Browser\TorBrowser\Tor\tor.exe` + `browsers\tor\ketamin-tor-manifest.json`
