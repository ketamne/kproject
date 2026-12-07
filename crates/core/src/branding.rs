//! Modulo unico de marca e icones oficiais do Ketamin Project.
//!
//! Regras:
//! - O icone oficial vem apenas deste modulo; todo lugar que mostre icone deve usa-lo.
//! - Todos os arquivos de imagem sao embutidos em tempo de compilacao via `include_bytes!`,
//!   sem depender de arquivos externos em tempo de execucao.
//! - Regras de legibilidade por tamanho:
//!   - `>= 48 px`: logo completo com maos azuis (`512`, `256`, `128`, `64`, `48`).
//!   - `<= 32 px`: apenas o quadrado preto com borda e `K`, sem as maos (`32`, `24`, `20`, `16`).
//!   - `<= 24 px`: omite o `>_` e mantem `K` + borda (`24`, `20`, `16`).
//! - Escudo (bandeja do sistema) em `16`, `20`, `24` e `32` px: versao quadrado com bolinha
//!   de status no canto inferior direito (~35% do tamanho, com contorno escuro para contraste)
//!   nos 4 estados do semaforo (`Green`, `Yellow`, `Red`, `Gray`). O logo nunca e recolorido.

use crate::{
    i18n::{self, Lang},
    snapshot::{Feature, KillSwitchView, StatusSnapshot, VpnView},
};
use serde::{Deserialize, Serialize};

/// Cor preta oficial da paleta extraida do logo (`#000000`).
pub const PALETTE_BLACK_HEX: &str = "#000000";
/// Cor branca oficial da paleta extraida do logo (`#FFFFFF`).
pub const PALETTE_WHITE_HEX: &str = "#FFFFFF";
/// Cor azul oficial extraida das maos do logo (`#327BDF`, RGB `50, 123, 223`).
pub const PALETTE_BLUE_HEX: &str = "#327BDF";
/// Tupla RGB da cor azul das maos do logo (`(50, 123, 223)`).
pub const PALETTE_BLUE_RGB: (u8, u8, u8) = (50, 123, 223);

/// Cor verde da bolinha de status do Escudo (`#22C55E`).
pub const STATUS_GREEN_HEX: &str = "#22C55E";
/// Cor amarela da bolinha de status do Escudo (`#EAB308`).
pub const STATUS_YELLOW_HEX: &str = "#EAB308";
/// Cor vermelha da bolinha de status do Escudo (`#EF4444`).
pub const STATUS_RED_HEX: &str = "#EF4444";
/// Cor cinza da bolinha de status do Escudo (`#9CA3AF`, sem verificacao / servico indisponivel).
pub const STATUS_GRAY_HEX: &str = "#9CA3AF";

/// Marca textual curta fiel ao logo para cabecalhos em terminal.
pub const TERMINAL_BRAND_SYMBOL: &str = ">_ K";
/// Marca textual completa fiel ao logo para cabecalhos em terminal.
pub const TERMINAL_BRAND_MARK: &str = ">_ K  Ketamin Project";
/// Titulo em caixa alta fiel ao logo para o cabecalho da Central (TUI).
pub const TERMINAL_HEADER_TITLE: &str = ">_ K  KETAMIN PROJECT";

/// Tamanhos disponiveis para o icone do Escudo (bandeja).
pub const TRAY_SIZES_PX: [u16; 4] = [16, 20, 24, 32];
/// Tamanhos disponiveis na versao "quadrado" (sem maos).
pub const SQUARE_SIZES_PX: [u16; 7] = [16, 20, 24, 32, 48, 64, 128];
/// Entradas presentes em `assets/branding/ketamin.ico`.
pub const ICO_SIZES_PX: [u16; 7] = [16, 24, 32, 48, 64, 128, 256];

/// Icone `.ico` multi-resolucao (`16, 24, 32, 48, 64, 128, 256`, sendo `256` em PNG).
pub const KETAMIN_ICO: &[u8] = include_bytes!("../../../assets/branding/ketamin.ico");

/// Logo completo com maos em `512x512` (PNG transparente sem metadados).
pub const LOGO_512_PNG: &[u8] = include_bytes!("../../../assets/branding/ketamin-logo-512.png");
/// Logo completo com maos em `256x256` (PNG transparente sem metadados).
pub const LOGO_256_PNG: &[u8] = include_bytes!("../../../assets/branding/ketamin-logo-256.png");
/// Logo completo com maos em `128x128` (PNG transparente sem metadados).
pub const LOGO_128_PNG: &[u8] = include_bytes!("../../../assets/branding/ketamin-logo-128.png");
/// Logo completo com maos em `64x64` (PNG transparente sem metadados).
pub const LOGO_64_PNG: &[u8] = include_bytes!("../../../assets/branding/ketamin-logo-64.png");
/// Logo completo com maos em `48x48` (PNG transparente sem metadados).
pub const LOGO_48_PNG: &[u8] = include_bytes!("../../../assets/branding/ketamin-logo-48.png");

/// Versao "quadrado" (sem maos, com `>_` e `K`) em `128x128`.
pub const SQUARE_128_PNG: &[u8] = include_bytes!("../../../assets/branding/ketamin-square-128.png");
/// Versao "quadrado" (sem maos, com `>_` e `K`) em `64x64`.
pub const SQUARE_64_PNG: &[u8] = include_bytes!("../../../assets/branding/ketamin-square-64.png");
/// Versao "quadrado" (sem maos, com `>_` e `K`) em `48x48`.
pub const SQUARE_48_PNG: &[u8] = include_bytes!("../../../assets/branding/ketamin-square-48.png");
/// Versao "quadrado" (sem maos, com `>_` e `K`) em `32x32`.
pub const SQUARE_32_PNG: &[u8] = include_bytes!("../../../assets/branding/ketamin-square-32.png");
/// Versao "quadrado" (sem maos e sem `>_`, apenas `K` + borda) em `24x24`.
pub const SQUARE_24_PNG: &[u8] = include_bytes!("../../../assets/branding/ketamin-square-24.png");
/// Versao "quadrado" (sem maos e sem `>_`, apenas `K` + borda) em `20x20`.
pub const SQUARE_20_PNG: &[u8] = include_bytes!("../../../assets/branding/ketamin-square-20.png");
/// Versao "quadrado" (sem maos e sem `>_`, apenas `K` + borda) em `16x16`.
pub const SQUARE_16_PNG: &[u8] = include_bytes!("../../../assets/branding/ketamin-square-16.png");

/// Escudo (bandeja) estado VERDE em `16x16`.
pub const TRAY_GREEN_16_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-green-16.png");
/// Escudo (bandeja) estado VERDE em `20x20`.
pub const TRAY_GREEN_20_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-green-20.png");
/// Escudo (bandeja) estado VERDE em `24x24`.
pub const TRAY_GREEN_24_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-green-24.png");
/// Escudo (bandeja) estado VERDE em `32x32`.
pub const TRAY_GREEN_32_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-green-32.png");

/// Escudo (bandeja) estado AMARELO em `16x16`.
pub const TRAY_YELLOW_16_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-yellow-16.png");
/// Escudo (bandeja) estado AMARELO em `20x20`.
pub const TRAY_YELLOW_20_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-yellow-20.png");
/// Escudo (bandeja) estado AMARELO em `24x24`.
pub const TRAY_YELLOW_24_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-yellow-24.png");
/// Escudo (bandeja) estado AMARELO em `32x32`.
pub const TRAY_YELLOW_32_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-yellow-32.png");

/// Escudo (bandeja) estado VERMELHO em `16x16`.
pub const TRAY_RED_16_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-red-16.png");
/// Escudo (bandeja) estado VERMELHO em `20x20`.
pub const TRAY_RED_20_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-red-20.png");
/// Escudo (bandeja) estado VERMELHO em `24x24`.
pub const TRAY_RED_24_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-red-24.png");
/// Escudo (bandeja) estado VERMELHO em `32x32`.
pub const TRAY_RED_32_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-red-32.png");

/// Escudo (bandeja) estado CINZA em `16x16`.
pub const TRAY_GRAY_16_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-gray-16.png");
/// Escudo (bandeja) estado CINZA em `20x20`.
pub const TRAY_GRAY_20_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-gray-20.png");
/// Escudo (bandeja) estado CINZA em `24x24`.
pub const TRAY_GRAY_24_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-gray-24.png");
/// Escudo (bandeja) estado CINZA em `32x32`.
pub const TRAY_GRAY_32_PNG: &[u8] =
    include_bytes!("../../../assets/branding/ketamin-tray-gray-32.png");

/// Estado do semaforo do Escudo (bandeja).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SemaphoreState {
    /// Verde: somente quando o `StatusSnapshot` nao tiver nada pendente (VPN conectada,
    /// kill switch armado sem panico e todas as camadas verificadas).
    Green,
    /// Amarelo: sessao ou protecao parcialmente verificada, com itens pendentes ou avisos.
    Yellow,
    /// Vermelho: kill switch em bloqueio, panico ativo ou falha em alguma verificacao.
    Red,
    /// Cinza: servico local indisponivel ou sem verificacao ativa.
    #[default]
    Gray,
}

impl SemaphoreState {
    pub const ALL: [Self; 4] = [Self::Green, Self::Yellow, Self::Red, Self::Gray];
}

/// Alias semantico para uso no Escudo (bandeja).
pub type ShieldState = SemaphoreState;

/// Determina de forma pura e honesta o estado do semaforo a partir de `Option<&StatusSnapshot>`.
///
/// Regras:
/// - `None` (servico indisponivel) -> `SemaphoreState::Gray`.
/// - Falha no kill switch, bloqueio de contencao (`Blocking`), panico ativo (`panic_hold`),
///   qualquer camada em `Feature::Failed` ou VPN desconectada com kill switch ativo -> `SemaphoreState::Red`.
/// - `SemaphoreState::Green` **somente** quando nao houver nada pendente: VPN `Connected`,
///   kill switch `Armed`, `!panic_hold` e todas as 5 camadas (`tor`, `firefox`, `fingerprint`,
///   `telemetria`, `rastros`) em `Feature::Verified`.
/// - Sem sonda real (`NoRealProbe`) com kill switch inativo e nenhuma camada verificada -> `SemaphoreState::Gray`.
/// - Qualquer outro estado intermediario (com itens `NotVerified` / `NotImplemented` pendentes) -> `SemaphoreState::Yellow`.
pub fn semaphore_from_snapshot(snapshot: Option<&StatusSnapshot>) -> SemaphoreState {
    let Some(s) = snapshot else {
        return SemaphoreState::Gray;
    };

    let features = [s.tor, s.firefox, s.fingerprint, s.telemetria, s.rastros];

    if s.panic_hold
        || matches!(
            s.kill_switch,
            KillSwitchView::Blocking | KillSwitchView::Failed
        )
        || features.contains(&Feature::Failed)
        || (s.vpn == VpnView::Disconnected && s.kill_switch != KillSwitchView::Inactive)
    {
        return SemaphoreState::Red;
    }

    if matches!(s.vpn, VpnView::Connected { .. })
        && s.kill_switch == KillSwitchView::Armed
        && !s.panic_hold
        && features.iter().all(|f| *f == Feature::Verified)
    {
        return SemaphoreState::Green;
    }

    if s.vpn == VpnView::NoRealProbe
        && s.kill_switch == KillSwitchView::Inactive
        && features
            .iter()
            .all(|f| matches!(f, Feature::NotImplemented | Feature::NotVerified))
    {
        return SemaphoreState::Gray;
    }

    SemaphoreState::Yellow
}

/// Devolve exatamente a variante PNG do Escudo (bandeja) para `(state, size_px)` quando `size_px`
/// e um dos tamanhos oficiais da bandeja (`16`, `20`, `24` ou `32`).
pub fn tray_icon_exact_png(state: SemaphoreState, size_px: u16) -> Option<&'static [u8]> {
    match (state, size_px) {
        (SemaphoreState::Green, 16) => Some(TRAY_GREEN_16_PNG),
        (SemaphoreState::Green, 20) => Some(TRAY_GREEN_20_PNG),
        (SemaphoreState::Green, 24) => Some(TRAY_GREEN_24_PNG),
        (SemaphoreState::Green, 32) => Some(TRAY_GREEN_32_PNG),
        (SemaphoreState::Yellow, 16) => Some(TRAY_YELLOW_16_PNG),
        (SemaphoreState::Yellow, 20) => Some(TRAY_YELLOW_20_PNG),
        (SemaphoreState::Yellow, 24) => Some(TRAY_YELLOW_24_PNG),
        (SemaphoreState::Yellow, 32) => Some(TRAY_YELLOW_32_PNG),
        (SemaphoreState::Red, 16) => Some(TRAY_RED_16_PNG),
        (SemaphoreState::Red, 20) => Some(TRAY_RED_20_PNG),
        (SemaphoreState::Red, 24) => Some(TRAY_RED_24_PNG),
        (SemaphoreState::Red, 32) => Some(TRAY_RED_32_PNG),
        (SemaphoreState::Gray, 16) => Some(TRAY_GRAY_16_PNG),
        (SemaphoreState::Gray, 20) => Some(TRAY_GRAY_20_PNG),
        (SemaphoreState::Gray, 24) => Some(TRAY_GRAY_24_PNG),
        (SemaphoreState::Gray, 32) => Some(TRAY_GRAY_32_PNG),
        _ => None,
    }
}

/// Funcao pura que recebe o estado do semaforo (`Green`, `Yellow`, `Red`, `Gray`) e o tamanho em px
/// e devolve a variante correta do icone do Escudo (bandeja).
pub fn tray_icon_png(state: SemaphoreState, size_px: u16) -> &'static [u8] {
    let normalized = if size_px <= 16 {
        16
    } else if size_px <= 20 {
        20
    } else if size_px <= 24 {
        24
    } else {
        32
    };
    tray_icon_exact_png(state, normalized).expect("tamanho normalizado de bandeja sempre existe")
}

/// Devolve o icone PNG oficial respeitando as regras de legibilidade por tamanho:
/// - `>= 48 px`: logo completo com maos azuis (`512`, `256`, `128`, `64`, `48`)
/// - `32 px`: versao quadrado com `>_` e `K` (sem maos)
/// - `<= 24 px`: versao quadrado sem `>_`, mantendo `K` + borda (`24`, `20`, `16`)
pub fn logo_icon_png(size_px: u16) -> &'static [u8] {
    if size_px >= 512 {
        LOGO_512_PNG
    } else if size_px >= 256 {
        LOGO_256_PNG
    } else if size_px >= 128 {
        LOGO_128_PNG
    } else if size_px >= 64 {
        LOGO_64_PNG
    } else if size_px >= 48 {
        LOGO_48_PNG
    } else if size_px >= 32 {
        SQUARE_32_PNG
    } else if size_px >= 24 {
        SQUARE_24_PNG
    } else if size_px >= 20 {
        SQUARE_20_PNG
    } else {
        SQUARE_16_PNG
    }
}

/// Devolve a versao "quadrado" (sem maos) em `128`, `64`, `48`, `32`, `24`, `20` ou `16` px.
/// Em `<= 24 px`, omite o `>_` e mantem `K` + borda.
pub fn square_icon_png(size_px: u16) -> &'static [u8] {
    if size_px >= 128 {
        SQUARE_128_PNG
    } else if size_px >= 64 {
        SQUARE_64_PNG
    } else if size_px >= 48 {
        SQUARE_48_PNG
    } else if size_px >= 32 {
        SQUARE_32_PNG
    } else if size_px >= 24 {
        SQUARE_24_PNG
    } else if size_px >= 20 {
        SQUARE_20_PNG
    } else {
        SQUARE_16_PNG
    }
}

/// Chave de arquivo de idioma para o tooltip do Escudo por estado.
pub fn shield_tooltip_key(state: SemaphoreState) -> &'static str {
    match state {
        SemaphoreState::Green => "shield_tooltip_green",
        SemaphoreState::Yellow => "shield_tooltip_yellow",
        SemaphoreState::Red => "shield_tooltip_red",
        SemaphoreState::Gray => "shield_tooltip_gray",
    }
}

/// Chave de arquivo de idioma para o texto alternativo (alt) do Escudo por estado.
pub fn shield_alt_key(state: SemaphoreState) -> &'static str {
    match state {
        SemaphoreState::Green => "shield_alt_green",
        SemaphoreState::Yellow => "shield_alt_yellow",
        SemaphoreState::Red => "shield_alt_red",
        SemaphoreState::Gray => "shield_alt_gray",
    }
}

/// Texto de tooltip do Escudo por estado e idioma (`pt-BR` / `en`), com o estado por extenso.
pub fn shield_tooltip(lang: Lang, state: SemaphoreState) -> &'static str {
    i18n::t(lang, shield_tooltip_key(state))
}

/// Texto alternativo (alt) do Escudo por estado e idioma (`pt-BR` / `en`), com o estado por extenso.
pub fn shield_alt_text(lang: Lang, state: SemaphoreState) -> &'static str {
    i18n::t(lang, shield_alt_key(state))
}

/// Texto alternativo (alt) do logo oficial por idioma (`pt-BR` / `en`).
pub fn logo_alt_text(lang: Lang) -> &'static str {
    i18n::t(lang, "brand_logo_alt")
}

/// Metadados de uma entrada dentro de um arquivo `.ico`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcoEntryInfo {
    pub width: u16,
    pub height: u16,
    pub planes: u16,
    pub bit_count: u16,
    pub bytes_in_res: u32,
    pub image_offset: u32,
    pub is_png: bool,
}

/// Valida o cabecalho de um arquivo `.ico` e devolve a lista de entradas.
pub fn parse_ico_entries(ico_bytes: &[u8]) -> Result<Vec<IcoEntryInfo>, &'static str> {
    if ico_bytes.len() < 6 {
        return Err("arquivo .ico menor que 6 bytes");
    }
    let reserved = u16::from_le_bytes([ico_bytes[0], ico_bytes[1]]);
    let ico_type = u16::from_le_bytes([ico_bytes[2], ico_bytes[3]]);
    let count = u16::from_le_bytes([ico_bytes[4], ico_bytes[5]]) as usize;

    if reserved != 0 || ico_type != 1 || count == 0 {
        return Err("cabecalho ICONDIR invalido");
    }
    let dir_end = 6 + count * 16;
    if ico_bytes.len() < dir_end {
        return Err("tabela ICONDIRENTRY truncada");
    }

    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let base = 6 + i * 16;
        let raw_w = ico_bytes[base];
        let raw_h = ico_bytes[base + 1];
        let width = if raw_w == 0 { 256 } else { u16::from(raw_w) };
        let height = if raw_h == 0 { 256 } else { u16::from(raw_h) };
        let planes = u16::from_le_bytes([ico_bytes[base + 4], ico_bytes[base + 5]]);
        let bit_count = u16::from_le_bytes([ico_bytes[base + 6], ico_bytes[base + 7]]);
        let bytes_in_res = u32::from_le_bytes([
            ico_bytes[base + 8],
            ico_bytes[base + 9],
            ico_bytes[base + 10],
            ico_bytes[base + 11],
        ]);
        let image_offset = u32::from_le_bytes([
            ico_bytes[base + 12],
            ico_bytes[base + 13],
            ico_bytes[base + 14],
            ico_bytes[base + 15],
        ]);

        let start = image_offset as usize;
        let end = start.saturating_add(bytes_in_res as usize);
        if start < dir_end || end > ico_bytes.len() || bytes_in_res < 8 {
            return Err("payload de entrada .ico fora dos limites");
        }
        let payload = &ico_bytes[start..end];
        let is_png = payload.starts_with(b"\x89PNG\r\n\x1a\n");
        if !is_png {
            let header_size = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            if header_size != 40 {
                return Err("entrada .ico nao e PNG nem BITMAPINFOHEADER valido");
            }
        }

        entries.push(IcoEntryInfo {
            width,
            height,
            planes,
            bit_count,
            bytes_in_res,
            image_offset,
            is_png,
        });
    }

    Ok(entries)
}

/// Inspeciona os chunks de um PNG e devolve `(width, height, chunk_types)`.
pub fn inspect_png_chunks(png_bytes: &[u8]) -> Result<(u32, u32, Vec<[u8; 4]>), &'static str> {
    if !png_bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err("assinatura PNG invalida");
    }
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut chunks = Vec::new();

    while pos + 8 <= png_bytes.len() {
        let len = u32::from_be_bytes([
            png_bytes[pos],
            png_bytes[pos + 1],
            png_bytes[pos + 2],
            png_bytes[pos + 3],
        ]) as usize;
        let chunk_type: [u8; 4] = [
            png_bytes[pos + 4],
            png_bytes[pos + 5],
            png_bytes[pos + 6],
            png_bytes[pos + 7],
        ];
        let data_start = pos + 8;
        let data_end = data_start.saturating_add(len);
        let crc_end = data_end.saturating_add(4);
        if crc_end > png_bytes.len() {
            return Err("chunk PNG truncado");
        }
        if &chunk_type == b"IHDR" {
            if len != 13 {
                return Err("IHDR com tamanho invalido");
            }
            width = u32::from_be_bytes([
                png_bytes[data_start],
                png_bytes[data_start + 1],
                png_bytes[data_start + 2],
                png_bytes[data_start + 3],
            ]);
            height = u32::from_be_bytes([
                png_bytes[data_start + 4],
                png_bytes[data_start + 5],
                png_bytes[data_start + 6],
                png_bytes[data_start + 7],
            ]);
            let bit_depth = png_bytes[data_start + 8];
            let color_type = png_bytes[data_start + 9];
            if bit_depth != 8 || color_type != 6 {
                return Err("PNG deve ser RGBA 8-bit transparente (color_type=6)");
            }
        }
        chunks.push(chunk_type);
        pos = crc_end;
        if &chunk_type == b"IEND" {
            break;
        }
    }

    if pos != png_bytes.len() || chunks.last() != Some(b"IEND") {
        return Err("PNG nao termina exatamente em IEND");
    }

    Ok((width, height, chunks))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ico_has_valid_header_and_all_seven_entries_with_256_png_compressed() {
        let entries = parse_ico_entries(KETAMIN_ICO).expect("ketamin.ico deve ser valido");
        assert_eq!(entries.len(), 7);
        let sizes: Vec<u16> = entries.iter().map(|e| e.width).collect();
        assert_eq!(sizes, vec![16, 24, 32, 48, 64, 128, 256]);
        for entry in &entries {
            assert_eq!(entry.width, entry.height);
            assert_eq!(entry.planes, 1);
            assert_eq!(entry.bit_count, 32);
            if entry.width == 256 {
                assert!(
                    entry.is_png,
                    "a entrada 256 do .ico deve ser comprimida em PNG"
                );
                let start = entry.image_offset as usize;
                let end = start + entry.bytes_in_res as usize;
                let (w, h, chunks) = inspect_png_chunks(&KETAMIN_ICO[start..end])
                    .expect("PNG de 256px dentro do .ico deve ser valido");
                assert_eq!((w, h), (256, 256));
                for c in chunks {
                    assert!(
                        &c == b"IHDR" || &c == b"IDAT" || &c == b"IEND",
                        "PNG dentro do .ico nao pode ter chunk de metadados: {:?}",
                        std::str::from_utf8(&c)
                    );
                }
            } else {
                assert!(!entry.is_png, "entradas menores que 256 usam DIB 32bpp");
            }
        }
    }

    #[test]
    fn four_semaphore_states_map_to_four_distinct_variants_at_every_tray_size() {
        for &size in &TRAY_SIZES_PX {
            let green = tray_icon_png(SemaphoreState::Green, size);
            let yellow = tray_icon_png(SemaphoreState::Yellow, size);
            let red = tray_icon_png(SemaphoreState::Red, size);
            let gray = tray_icon_png(SemaphoreState::Gray, size);

            let variants = [green, yellow, red, gray];
            for i in 0..variants.len() {
                let (w, h, _) = inspect_png_chunks(variants[i]).unwrap();
                assert_eq!((w, h), (u32::from(size), u32::from(size)));
                for j in (i + 1)..variants.len() {
                    assert_ne!(
                        variants[i], variants[j],
                        "variantes {i} e {j} no tamanho {size}px devem ser diferentes"
                    );
                }
            }
        }
    }

    #[test]
    fn semaphore_from_snapshot_follows_strict_honesty_rules() {
        // Sem servico -> Cinza
        assert_eq!(semaphore_from_snapshot(None), SemaphoreState::Gray);

        // Snapshot inicial sem verificacao -> Cinza
        let initial = StatusSnapshot::initial();
        assert_eq!(
            semaphore_from_snapshot(Some(&initial)),
            SemaphoreState::Gray
        );

        // Parcialmente verificado / armado com camadas pendentes -> Amarelo
        let mut partial = StatusSnapshot::initial();
        partial.vpn = VpnView::Connected {
            name: "WireGuard".into(),
            luid: 10,
        };
        partial.kill_switch = KillSwitchView::Armed;
        assert_eq!(
            semaphore_from_snapshot(Some(&partial)),
            SemaphoreState::Yellow
        );

        // Verde somente quando nada estiver pendente
        let mut all_verified = partial.clone();
        all_verified.tor = Feature::Verified;
        all_verified.firefox = Feature::Verified;
        all_verified.fingerprint = Feature::Verified;
        all_verified.telemetria = Feature::Verified;
        all_verified.rastros = Feature::Verified;
        assert_eq!(
            semaphore_from_snapshot(Some(&all_verified)),
            SemaphoreState::Green
        );

        // Se uma unica camada estiver NotVerified, nao pode ser Verde -> Amarelo
        let mut one_pending = all_verified.clone();
        one_pending.rastros = Feature::NotVerified;
        assert_eq!(
            semaphore_from_snapshot(Some(&one_pending)),
            SemaphoreState::Yellow
        );

        // Bloqueio, panico ou falha -> Vermelho
        let mut blocking = all_verified.clone();
        blocking.kill_switch = KillSwitchView::Blocking;
        assert_eq!(
            semaphore_from_snapshot(Some(&blocking)),
            SemaphoreState::Red
        );

        let mut feature_failed = all_verified;
        feature_failed.telemetria = Feature::Failed;
        assert_eq!(
            semaphore_from_snapshot(Some(&feature_failed)),
            SemaphoreState::Red
        );
    }

    #[test]
    fn shield_tooltips_and_alt_texts_exist_in_both_languages_with_spelled_out_states() {
        let (pt, en) = i18n::catalog_maps();
        for key in [
            "brand_terminal_mark",
            "brand_logo_alt",
            "shield_tooltip_green",
            "shield_tooltip_yellow",
            "shield_tooltip_red",
            "shield_tooltip_gray",
            "shield_alt_green",
            "shield_alt_yellow",
            "shield_alt_red",
            "shield_alt_gray",
        ] {
            assert!(pt.contains_key(key), "falta chave {key} em pt-BR.json");
            assert!(en.contains_key(key), "falta chave {key} em en.json");
        }

        assert!(shield_tooltip(Lang::PtBr, SemaphoreState::Green).contains("VERDE"));
        assert!(shield_tooltip(Lang::PtBr, SemaphoreState::Yellow).contains("AMARELO"));
        assert!(shield_tooltip(Lang::PtBr, SemaphoreState::Red).contains("VERMELHO"));
        assert!(shield_tooltip(Lang::PtBr, SemaphoreState::Gray).contains("CINZA"));

        assert!(shield_tooltip(Lang::En, SemaphoreState::Green).contains("GREEN"));
        assert!(shield_tooltip(Lang::En, SemaphoreState::Yellow).contains("YELLOW"));
        assert!(shield_tooltip(Lang::En, SemaphoreState::Red).contains("RED"));
        assert!(shield_tooltip(Lang::En, SemaphoreState::Gray).contains("GRAY"));

        assert!(shield_alt_text(Lang::PtBr, SemaphoreState::Green).contains("VERDE"));
        assert!(shield_alt_text(Lang::En, SemaphoreState::Green).contains("GREEN"));
        assert!(!logo_alt_text(Lang::PtBr).is_empty());
        assert!(!logo_alt_text(Lang::En).is_empty());
    }

    #[test]
    fn no_embedded_png_contains_metadata_chunks_and_legibility_rules_hold() {
        let all_pngs: &[(u32, &[u8])] = &[
            (512, LOGO_512_PNG),
            (256, LOGO_256_PNG),
            (128, LOGO_128_PNG),
            (64, LOGO_64_PNG),
            (48, LOGO_48_PNG),
            (128, SQUARE_128_PNG),
            (64, SQUARE_64_PNG),
            (48, SQUARE_48_PNG),
            (32, SQUARE_32_PNG),
            (24, SQUARE_24_PNG),
            (20, SQUARE_20_PNG),
            (16, SQUARE_16_PNG),
            (16, TRAY_GREEN_16_PNG),
            (20, TRAY_GREEN_20_PNG),
            (24, TRAY_GREEN_24_PNG),
            (32, TRAY_GREEN_32_PNG),
            (16, TRAY_YELLOW_16_PNG),
            (20, TRAY_YELLOW_20_PNG),
            (24, TRAY_YELLOW_24_PNG),
            (32, TRAY_YELLOW_32_PNG),
            (16, TRAY_RED_16_PNG),
            (20, TRAY_RED_20_PNG),
            (24, TRAY_RED_24_PNG),
            (32, TRAY_RED_32_PNG),
            (16, TRAY_GRAY_16_PNG),
            (20, TRAY_GRAY_20_PNG),
            (24, TRAY_GRAY_24_PNG),
            (32, TRAY_GRAY_32_PNG),
        ];

        for &(expected_size, bytes) in all_pngs {
            let (w, h, chunks) = inspect_png_chunks(bytes).expect("PNG deve ser valido");
            assert_eq!(w, expected_size);
            assert_eq!(h, expected_size);
            for c in &chunks {
                assert!(
                    c == b"IHDR" || c == b"IDAT" || c == b"IEND",
                    "PNG de {expected_size}px contem chunk de metadados proibido: {:?}",
                    std::str::from_utf8(c)
                );
            }
        }

        // Regras de legibilidade em logo_icon_png:
        // >= 48px usa logo completo com maos; <= 32px usa quadrado
        assert_eq!(logo_icon_png(512), LOGO_512_PNG);
        assert_eq!(logo_icon_png(256), LOGO_256_PNG);
        assert_eq!(logo_icon_png(128), LOGO_128_PNG);
        assert_eq!(logo_icon_png(64), LOGO_64_PNG);
        assert_eq!(logo_icon_png(48), LOGO_48_PNG);
        assert_eq!(logo_icon_png(32), SQUARE_32_PNG);
        assert_eq!(logo_icon_png(24), SQUARE_24_PNG);
        assert_eq!(logo_icon_png(20), SQUARE_20_PNG);
        assert_eq!(logo_icon_png(16), SQUARE_16_PNG);
        assert_ne!(LOGO_48_PNG, SQUARE_48_PNG);
    }
}
