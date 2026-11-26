# Ketamin Project (English)

![Official Ketamin Project logo (>_ K terminal with black border, white ring, and blue hands) / Logo oficial do Ketamin Project (terminal >_ K com borda preta, anel branco e mãos azuis)](assets/branding/ketamin-logo-256.png)

![Terminal preview](docs/assets/terminal.svg)

*Panel preview; does not represent a protected session.*

Verifiable privacy and OPSEC terminal system for Windows 10 Pro 22H2, with strict privilege separation between the unprivileged TUI (`>_ K  KETAMIN PROJECT`) and the local service, and full bilingual support (`pt-BR` and `en`).

**Version 0.3.5-dev (Milestone M2.2 + Tray Shield completed on host — 163 unit tests passing; empirical disposable-VM validation pending).** Do not use as a production security barrier until full disposable-VM qualification is completed.

## Quick Start

In the portable Windows package, extract the folder and double-click **`Iniciar.cmd`**. Do not run the terminal interface as Administrator.

From source (with Rust 1.90 and the checkout-local Windows toolchain):

```powershell
. .\scripts\Environment.ps1
cargo test --workspace
```

## Controls & Commands (Central TUI)

Use Arrow keys and Enter to select actions from the menu, Tab to autocomplete commands, PageUp/PageDown to scroll the activity log, `/idioma` or `/lang` to switch between Portuguese (`pt-BR`) and English (`en`), and F10 to exit. Commands are parsed against a closed catalog and are never passed to a shell.

| Command | Behavior in `0.3.5-dev` |
| --- | --- |
| `ketamin start`, `/iniciar`, `/ativar` | Displays the deterministic WFP v2 catalog diff and requests transactional kill switch activation from the local service (`Command::Activate`) |
| `/panico` | Requests immediate panic lock (`Command::Panic`): revokes the VPN permit filter while keeping block filters active until `/desfazer` |
| `/desfazer` | Requests complete transactional removal (`Command::Undo`) of all WFP filters owned by the Ketamin Project provider |
| `/idioma`, `/lang` | Toggles the interface language in real time between Portuguese (`pt-BR`) and English (`en`) |
| `/status`, `/auditar` | Queries Windows build, network interfaces, and the 7-layer `StatusSnapshot` |
| `/modo` | Cycles between Reduced Trace (Firefox), Tor Browser, and Strict (Firefox + Tor) modes |
| `/firefox`, `ketamin firefox` | Validates the SHA-256 manifest (`browsers\firefox\ketamin-firefox-manifest.json`), prepares an isolated hardened Firefox profile (`user.js` + post-session `prefs.js` readback) and zero-overwrite cleanup; blocked if VPN/IP preconditions are unverified |
| `/tor`, `tor start` | Validates the Tor Browser SHA-256 manifest (`browsers\tor\ketamin-tor-manifest.json`), ControlPort circuit, and exit IP against baseline; blocked if preconditions are unverified |
| `/limpar-sessao` | Recovers and overwrites with zeros (`0x00`) leftover marked temporary Firefox profiles (`firefox-*`) when no browser is running |
| `/marca` | Opens the native topmost `Ketamin Project` visual banner preview for 15 seconds |
| `/raio-x` | Displays local IPv4/IPv6 sample routes and RAS connection counts without sending network packets |
| `/limpar`, `ketamin wipe` | Asks for confirmation and opens the separate LimpaRastros utility in dry-run simulation mode |
| `/explicar` | Explains the 7-layer `StatusSnapshot` model and technical honesty rules |
| `/sair`, `/exit` | Closes the terminal interface |

## Portable `browsers\` Layout

To assemble the complete portable bundle for disposable-VM validation, place the official browser binaries and their SHA-256 manifests inside `browsers\` at the project root (see [docs/BROWSERS.md](docs/BROWSERS.md)):

- `browsers\firefox\firefox.exe` + `browsers\firefox\ketamin-firefox-manifest.json`
- `browsers\tor\Browser\firefox.exe` + `browsers\tor\Browser\TorBrowser\Tor\tor.exe` + `browsers\tor\ketamin-tor-manifest.json`

See [README.md](README.md), [LIMITATIONS.md](LIMITATIONS.md), [THREAT_MODEL.md](THREAT_MODEL.md), [ARCHITECTURE.md](ARCHITECTURE.md), [docs/STATUS.md](docs/STATUS.md), and [SECURITY.md](SECURITY.md) for full details.
