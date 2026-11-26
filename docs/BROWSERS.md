# Sessoes de navegador e layout portatil (`browsers\`) — `0.3.0-dev`

## 1. Estrutura portátil esperada da pasta `browsers\`

Para montar o pacote portátil completo para validação na VM descartável ou distribuição em laboratório, os binários oficiais do **Firefox ESR** e do **Tor Browser** devem ser extraídos dentro da pasta `browsers\` na raiz do projeto, acompanhados de seus respectivos manifestos SHA-256:

```text
Ketamin-Project\
└── browsers\
    ├── firefox\
    │   ├── firefox.exe
    │   └── ketamin-firefox-manifest.json
    └── tor\
        ├── ketamin-tor-manifest.json
        └── Browser\
            ├── firefox.exe
            └── TorBrowser\
                └── Tor\
                    └── tor.exe
```

As sondas `LocalFirefoxProbe` (`crates/windows-adapter/src/browser.rs`) e `LocalTorProbe` (`crates/windows-adapter/src/tor.rs`), assim como `VerifiedApp` (`crates/windows-adapter/src/wfp_backend.rs`), rejeitam qualquer symlink, junction ou `FILE_ATTRIBUTE_REPARSE_POINT` em toda a cadeia de diretórios e exigem que os caminhos canônicos permaneçam estritamente dentro de `browsers\firefox\` e `browsers\tor\`.

### 1.1 Esquema de `browsers\firefox\ketamin-firefox-manifest.json`

Validado por `ketamin_core::firefox::FirefoxManifest` e `evaluate_firefox_integrity`:

```json
{
  "version": "128.4.0esr",
  "relative_path": "browsers\\firefox\\firefox.exe",
  "expected_sha256": "<64 caracteres hexadecimais minusculos do SHA-256 de firefox.exe>"
}
```

Para calcular e gerar o manifesto em PowerShell na VM:

```powershell
$ffPath = "browsers\firefox\firefox.exe"
$ffHash = (Get-FileHash -Path $ffPath -Algorithm SHA256).Hash.ToLowerInvariant()
@{
    version         = "128.4.0esr"
    relative_path   = "browsers\firefox\firefox.exe"
    expected_sha256 = $ffHash
} | ConvertTo-Json | Set-Content -Path "browsers\firefox\ketamin-firefox-manifest.json" -Encoding UTF8
```

### 1.2 Esquema de `browsers\tor\ketamin-tor-manifest.json`

Validado por `ketamin_core::tor::TorManifest` e `evaluate_integrity` (exige obrigatoriamente as entradas `browsers\tor\Browser\firefox.exe` e `browsers\tor\Browser\TorBrowser\Tor\tor.exe`):

```json
{
  "version": "13.5.7",
  "entries": [
    {
      "relative_path": "browsers\\tor\\Browser\\firefox.exe",
      "expected_sha256": "<64 caracteres hexadecimais minusculos do SHA-256 de Browser\\firefox.exe>"
    },
    {
      "relative_path": "browsers\\tor\\Browser\\TorBrowser\\Tor\\tor.exe",
      "expected_sha256": "<64 caracteres hexadecimais minusculos do SHA-256 de Tor\\tor.exe>"
    }
  ]
}
```

Para calcular e gerar o manifesto em PowerShell na VM:

```powershell
$torFfHash  = (Get-FileHash -Path "browsers\tor\Browser\firefox.exe" -Algorithm SHA256).Hash.ToLowerInvariant()
$torExeHash = (Get-FileHash -Path "browsers\tor\Browser\TorBrowser\Tor\tor.exe" -Algorithm SHA256).Hash.ToLowerInvariant()
@{
    version = "13.5.7"
    entries = @(
        @{
            relative_path   = "browsers\tor\Browser\firefox.exe"
            expected_sha256 = $torFfHash
        },
        @{
            relative_path   = "browsers\tor\Browser\TorBrowser\Tor\tor.exe"
            expected_sha256 = $torExeHash
        }
    )
} | ConvertTo-Json -Depth 4 | Set-Content -Path "browsers\tor\ketamin-tor-manifest.json" -Encoding UTF8
```

---

## 2. Firefox endurecido e Anti-Fingerprint (Etapa E7)

- O adaptador prepara um perfil temporário isolado em `%LOCALAPPDATA%\KetaminProject\Sessions\firefox-<id>`, gravando `ketamin-session.marker` e `user.js` sem tocar no perfil habitual do usuário.
- O módulo `crates/core/src/firefox.rs` separa a avaliação em duas camadas independentes do `StatusSnapshot`:
  1. **`Firefox` (`FIREFOX_HARDENING_PREFS` + integridade SHA-256 + faixa visual `Ketamin Project`)**: isolamento first-party (`privacy.firstparty.isolate`), bloqueio de cookies de terceiros (`network.cookie.cookieBehavior = 5`), HTTPS-Only (`dom.security.https_only_mode = true`), WebRTC desativado (`media.peerconnection.enabled = false`), geolocalização bloqueada, telemetria/relatórios/SafeBrowsing/prefetch/Pocket/Sync desativados e limpeza completa ao fechar (`privacy.sanitize.sanitizeOnShutdown = true`).
  2. **`Fingerprint` (`ANTI_FINGERPRINT_PREFS`)**: `privacy.resistFingerprinting = true`, `privacy.resistFingerprinting.letterboxing = true`, `privacy.trackingprotection.fingerprinting.enabled = true` e `webgl.disabled = true`.
- Ao encerrar a sessão, `cleanup_firefox_profile` faz o readback de `prefs.js` (limitado a 8 MiB) e invoca `wipe_marked_session_dir` (`crates/windows-adapter/src/hygiene.rs`), sobrescrevendo cada arquivo do perfil temporário com zeros (`0x00`) + `sync_all()` antes de removê-lo e verificando que restaram `0` arquivos na sessão (`StatusSnapshot.rastros`).

---

## 3. Tor Browser embutido (Etapa E6)

- O aplicativo não altera preferências internas, extensões nem cria perfis paralelos no Tor Browser para não fragmentar o fingerprint padrão do pacote oficial.
- O avaliador `crates/core/src/tor.rs` verifica três condições independentes antes de permitir `StatusSnapshot.tor = Feature::Verified`:
  1. **Integridade (`evaluate_integrity`)**: manifesto `ketamin-tor-manifest.json` presente, sem reparse points/symlinks e com SHA-256 idêntico para `Browser\firefox.exe` e `Browser\TorBrowser\Tor\tor.exe`.
  2. **Circuito (`evaluate_circuit`)**: resposta do ControlPort com `BOOTSTRAP PROGRESS=100`, `status/enough-dir-info=1` e `status/circuit-established=1`.
  3. **IP de saída (`evaluate_exit_ip`)**: IP público de saída roteável, diferente do IP de referência (`baseline_ip`) e confirmado como nó de saída Tor.
