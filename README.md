# K Project
![Logo oficial do Ketamin Project (terminal >_ K com borda preta, anel branco e mãos azuis) / Official Ketamin Project logo (>_ K terminal with black border, white ring, and blue hands)](assets/branding/ketamin-logo-256.png)
https://github.com/ketamne/kproject/releases/latest 

Per-process Windows network containment in Rust using Windows Filtering Platform (WFP/BFE) bound to your active VPN interface LUID, plus ephemeral Firefox and Tor Browser sessions checked by SHA-256 before launch. It includes `/activate`, `/firefox`, `/tor`, `/panic`, and `/clean` — and it is not a VPN or proxy, does not protect an already compromised host, and killing it mid-session does not replace running the reset/panic flow. No installer: on Windows 10/11 with Rust (`rust-toolchain.toml`), run `git clone https://github.com/ketamne/kproject.git`, `cd kproject`, `cargo build --release --workspace`, then start `.\target\release\ketamin-project.exe` from an Administrator PowerShell. Apache-2.0, no accounts or license keys; interactive terminal preview at https://kproject.site.
Requires Windows 10/11, an active VPN, and Firefox and/or Tor Browser installed separately.
