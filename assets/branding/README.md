# Identidade Visual e Ícones Oficiais — Ketamin Project (`assets/branding/`)

Todos os arquivos desta pasta são gerados de forma determinística pelo script [`scripts/Gerar-Icones.ps1`](../../scripts/Gerar-Icones.ps1) (usando `.NET System.Drawing`, sem dependências de rede) e embutidos em tempo de compilação no módulo único de marca [`ketamin_core::branding`](../../crates/core/src/branding.rs) via `include_bytes!`.

> **Nota sobre origem da imagem:** a imagem original (`ketamin-logo-original.jfif`) foi gerada por ferramenta de inteligência artificial (IA). Este documento descreve apenas a origem técnica do arquivo no repositório e **não** faz afirmações jurídicas sobre titularidade de direitos autorais ou licença da imagem gerada.

## Paleta Oficial Extraída

| Elemento | Hexadecimal | RGB | Uso |
| --- | --- | --- | --- |
| **Preto (fundo do terminal e borda externa)** | `#000000` | `(0, 0, 0)` | Quadrado do terminal e contorno externo |
| **Branco (anel interno, `>_` e `K`)** | `#FFFFFF` | `(255, 255, 255)` | Anel interno do quadrado, prompt `>_` e letra `K` |
| **Azul (mãos laterais)** | `#327BDF` | `(50, 123, 223)` | Mãos azuis segurando o terminal nas versões `>= 48 px` |
| **Semáforo — Verde (`Green`)** | `#22C55E` | `(34, 197, 94)` | Bolinha do Escudo quando todas as camadas estão `VERIFICADO` sem pendências |
| **Semáforo — Amarelo (`Yellow`)** | `#EAB308` | `(234, 179, 8)` | Bolinha do Escudo quando há verificações pendentes ou parciais |
| **Semáforo — Vermelho (`Red`)** | `#EF4444` | `(239, 68, 68)` | Bolinha do Escudo em bloqueio de contenção, pânico ativo ou falha |
| **Semáforo — Cinza (`Gray`)** | `#9CA3AF` | `(156, 163, 175)` | Bolinha do Escudo quando o serviço está indisponível ou sem verificação |

## Regras de Legibilidade por Tamanho

- **`>= 48 px` (`512`, `256`, `128`, `64`, `48` px)**: usa o **logo completo** (quadrado preto com borda, anel branco, `>_`, `K` e mãos azuis).
- **`<= 32 px` (`32`, `24`, `20`, `16` px)**: usa apenas a versão **"quadrado"** (sem as mãos azuis).
- **`<= 24 px` (`24`, `20`, `16` px)**: omite o prompt `>_` e mantém o **`K` centralizado + borda preta e anel branco** de alto contraste.
- **Metadados**: todos os arquivos `.png` têm chunks auxiliares removidos (contêm estritamente `IHDR`, `IDAT` e `IEND`; zero EXIF, XMP, `tEXt`, `iTXt`, `zTXt`, `tIME` ou `pHYs`).

## Inventário de Arquivos e Onde Cada Um é Usado

| Arquivo | Dimensões / Formato | Onde é usado |
| --- | --- | --- |
| `ketamin-logo-original.jfif` | `2048x2048` (JPEG/JFIF) | Arquivo-fonte original preservado para execução reprodutível de `scripts/Gerar-Icones.ps1` |
| `ketamin.ico` | `16, 24, 32, 48, 64, 128, 256` px (`256` em PNG; demais em DIB 32-bpp) | Embutido nos recursos `.rsrc` de `ketamin-project.exe` (`crates/app/build.rs`), em `ketamin_core::branding::KETAMIN_ICO`, no favicon do futuro Boletim e no atalho do futuro Botão Navegar |
| `ketamin-logo-512.png` | `512x512` PNG RGBA | `ketamin_core::branding::LOGO_512_PNG` (`logo_icon_png(512)`), alta resolução e documentação |
| `ketamin-logo-256.png` | `256x256` PNG RGBA | `ketamin_core::branding::LOGO_256_PNG`, topo de `README.md` (`pt-BR` e `en`), `README.en.md`, entrada 256 de `ketamin.ico` e futuro Boletim HTML (base64) |
| `ketamin-logo-128.png` | `128x128` PNG RGBA | `ketamin_core::branding::LOGO_128_PNG` (`logo_icon_png(128)`) e entrada 128 de `ketamin.ico` |
| `ketamin-logo-64.png` | `64x64` PNG RGBA | `ketamin_core::branding::LOGO_64_PNG` (`logo_icon_png(64)`) e entrada 64 de `ketamin.ico` |
| `ketamin-logo-48.png` | `48x48` PNG RGBA | `ketamin_core::branding::LOGO_48_PNG` (`logo_icon_png(48)`) e entrada 48 de `ketamin.ico` |
| `ketamin-square-128.png` | `128x128` PNG RGBA | `ketamin_core::branding::SQUARE_128_PNG` (`square_icon_png(128)`): quadrado sem mãos com `>_` e `K` |
| `ketamin-square-64.png` | `64x64` PNG RGBA | `ketamin_core::branding::SQUARE_64_PNG` (`square_icon_png(64)`): quadrado sem mãos com `>_` e `K` |
| `ketamin-square-48.png` | `48x48` PNG RGBA | `ketamin_core::branding::SQUARE_48_PNG` (`square_icon_png(48)`): quadrado sem mãos com `>_` e `K` |
| `ketamin-square-32.png` | `32x32` PNG RGBA | `ketamin_core::branding::SQUARE_32_PNG` (`logo_icon_png(32)` / `square_icon_png(32)`), entrada 32 de `ketamin.ico` e base do Escudo em 32 px |
| `ketamin-square-24.png` | `24x24` PNG RGBA | `ketamin_core::branding::SQUARE_24_PNG` (`logo_icon_png(24)` / `square_icon_png(24)`), entrada 24 de `ketamin.ico` e base do Escudo em 24 px (sem `>_`) |
| `ketamin-square-20.png` | `20x20` PNG RGBA | `ketamin_core::branding::SQUARE_20_PNG` (`logo_icon_png(20)` / `square_icon_png(20)`) e base do Escudo em 20 px (sem `>_`) |
| `ketamin-square-16.png` | `16x16` PNG RGBA | `ketamin_core::branding::SQUARE_16_PNG` (`logo_icon_png(16)` / `square_icon_png(16)`), entrada 16 de `ketamin.ico` e base do Escudo em 16 px (sem `>_`) |
| `ketamin-tray-green-{16,20,24,32}.png` | `16, 20, 24, 32` px PNG RGBA | `ketamin_core::branding::tray_icon_png(SemaphoreState::Green, px)` para o Escudo (bandeja) quando todas as camadas estão verificadas |
| `ketamin-tray-yellow-{16,20,24,32}.png` | `16, 20, 24, 32` px PNG RGBA | `ketamin_core::branding::tray_icon_png(SemaphoreState::Yellow, px)` para o Escudo (bandeja) quando há verificações pendentes |
| `ketamin-tray-red-{16,20,24,32}.png` | `16, 20, 24, 32` px PNG RGBA | `ketamin_core::branding::tray_icon_png(SemaphoreState::Red, px)` para o Escudo (bandeja) em contenção/pânico/falha |
| `ketamin-tray-gray-{16,20,24,32}.png` | `16, 20, 24, 32` px PNG RGBA | `ketamin_core::branding::tray_icon_png(SemaphoreState::Gray, px)` para o Escudo (bandeja) sem verificação ou serviço indisponível |
