//! Sistema de background personalizavel (`assets\backgrounds\`) e renderizacao
//! estilo marca d'agua monocromatica/escurecida em meio-blocos `"▀"` para a Central (TUI).

use crate::creator::{
    decode_png_with_limits, read_regular_file_bounded, sample_nearest_rgb, CreatorImage,
    CreatorImageError, MAX_CREATOR_IMAGE_BYTES, MAX_CREATOR_IMAGE_DIM,
};
use ketamin_core::branding;
use ratatui::{buffer::Buffer, layout::Rect, style::Color};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

/// Pasta relativa esperada das imagens de fundo na raiz do projeto / ao lado do executavel.
pub const BACKGROUNDS_RELATIVE_DIR: &str = r"assets\backgrounds";
/// Nome do arquivo de preferencia visual local (ignorado pelo Git, sem dados pessoais).
pub const LOCAL_UI_CONFIG_FILE: &str = ".ketamin-ui.json";
/// Brilho padrao da imagem de fundo em porcentagem sobre preto puro `#000000`.
pub const DEFAULT_BG_BRIGHTNESS: u8 = 15;
/// Limite minimo permitido para `/bg brilho <10-40>`.
pub const MIN_BG_BRIGHTNESS: u8 = 10;
/// Limite maximo permitido para `/bg brilho <10-40>`.
pub const MAX_BG_BRIGHTNESS: u8 = 40;
/// Tamanho maximo aceito para arquivo de background (10 MB).
pub const MAX_BG_IMAGE_BYTES: u64 = 10 * 1024 * 1024;
/// Dimensao maxima aceita para largura ou altura do background (4096x4096 px).
pub const MAX_BG_IMAGE_DIM: u32 = 4_096;
/// Extensoes de imagem aceitas na pasta `assets\backgrounds\`.
pub const SUPPORTED_EXTENSIONS: &[&str] = &["png", "jpg", "jpeg", "webp"];
/// Limite de leitura do arquivo JSON de preferencias visuais locais.
const MAX_UI_CONFIG_BYTES: u64 = 16 * 1024;

/// Preferencias visuais locais da Central, armazenadas sem caminhos absolutos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalUiConfig {
    pub bg_enabled: bool,
    pub bg_file: Option<String>,
    pub bg_brightness: u8,
}

impl Default for LocalUiConfig {
    fn default() -> Self {
        Self {
            bg_enabled: true,
            bg_file: None,
            bg_brightness: DEFAULT_BG_BRIGHTNESS,
        }
    }
}

/// Garante que o nome informado seja apenas um nome simples de arquivo (sem barras, drive ou `..`).
pub fn is_safe_filename(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && trimmed != "."
        && trimmed != ".."
        && !trimmed.contains('/')
        && !trimmed.contains('\\')
        && !trimmed.contains(':')
        && !trimmed.chars().any(|c| c.is_control())
}

/// Retorna a raiz do projeto (ou pasta do `.exe`) onde residem `assets\backgrounds` ou `assets\branding`.
pub fn resolve_project_root() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let exe_dir = exe.parent()?;
    for candidate in std::iter::once(exe_dir).chain(exe_dir.ancestors().skip(1).take(3)) {
        if candidate.join("assets").join("backgrounds").is_dir()
            || candidate.join("assets").join("branding").is_dir()
        {
            return Some(candidate.to_path_buf());
        }
    }
    None
}

/// Carrega as preferencias visuais locais de `root_dir\.ketamin-ui.json`, saneando todos os campos.
pub fn load_ui_config(root_dir: &Path) -> LocalUiConfig {
    let path = root_dir.join(LOCAL_UI_CONFIG_FILE);
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return LocalUiConfig::default();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_UI_CONFIG_BYTES {
        return LocalUiConfig::default();
    }
    let Ok(file) = File::open(&path) else {
        return LocalUiConfig::default();
    };
    let mut text = String::new();
    if file
        .take(MAX_UI_CONFIG_BYTES + 1)
        .read_to_string(&mut text)
        .is_err()
    {
        return LocalUiConfig::default();
    }
    let Ok(mut cfg) = serde_json::from_str::<LocalUiConfig>(&text) else {
        return LocalUiConfig::default();
    };
    cfg.bg_brightness = cfg
        .bg_brightness
        .clamp(MIN_BG_BRIGHTNESS, MAX_BG_BRIGHTNESS);
    cfg.bg_file = cfg.bg_file.filter(|name| is_safe_filename(name));
    cfg
}

/// Salva as preferencias visuais locais mantendo apenas nome relativo simples de arquivo.
pub fn save_ui_config(root_dir: &Path, cfg: &LocalUiConfig) -> std::io::Result<()> {
    let safe_cfg = LocalUiConfig {
        bg_enabled: cfg.bg_enabled,
        bg_file: cfg
            .bg_file
            .as_deref()
            .filter(|name| is_safe_filename(name))
            .map(ToString::to_string),
        bg_brightness: cfg
            .bg_brightness
            .clamp(MIN_BG_BRIGHTNESS, MAX_BG_BRIGHTNESS),
    };
    let json = serde_json::to_string_pretty(&safe_cfg)?;
    let path = root_dir.join(LOCAL_UI_CONFIG_FILE);
    std::fs::write(path, json)
}

fn has_supported_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| SUPPORTED_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

/// Lista os nomes de arquivos suportados (`.png`, `.jpg`, `.jpeg`, `.webp`) em `bg_dir`, ordenados.
pub fn list_available_backgrounds(bg_dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(bg_dir) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                continue;
            }
        }
        if !has_supported_extension(&path) {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if is_safe_filename(name) {
                names.push(name.to_string());
            }
        }
    }
    names.sort_by_key(|a| a.to_ascii_lowercase());
    names
}

/// Procura `default.png`, `default.webp`, `default.jpg`, `default.jpeg` ou a primeira imagem disponivel.
pub fn find_default_background_in_dir(bg_dir: &Path) -> Option<String> {
    let available = list_available_backgrounds(bg_dir);
    for preferred in ["default.png", "default.webp", "default.jpg", "default.jpeg"] {
        if let Some(found) = available
            .iter()
            .find(|name| name.eq_ignore_ascii_case(preferred))
        {
            return Some(found.clone());
        }
    }
    available.into_iter().next()
}

/// Resolve um nome de arquivo (com ou sem extensao) para um arquivo regular dentro de `bg_dir`.
pub fn resolve_background_file(bg_dir: &Path, requested: &str) -> Option<(String, PathBuf)> {
    let trimmed = requested.trim();
    if !is_safe_filename(trimmed) {
        return None;
    }
    let available = list_available_backgrounds(bg_dir);
    if let Some(exact) = available
        .iter()
        .find(|name| name.eq_ignore_ascii_case(trimmed))
    {
        return Some((exact.clone(), bg_dir.join(exact)));
    }
    for ext in SUPPORTED_EXTENSIONS {
        let candidate = format!("{trimmed}.{ext}");
        if let Some(found) = available
            .iter()
            .find(|name| name.eq_ignore_ascii_case(&candidate))
        {
            return Some((found.clone(), bg_dir.join(found)));
        }
    }
    None
}

/// Decodifica a imagem embutida padrao (logo oficial) como fallback seguro de runtime.
pub fn embedded_fallback_image() -> Option<CreatorImage> {
    decode_png_with_limits(
        branding::LOGO_256_PNG,
        MAX_CREATOR_IMAGE_BYTES,
        MAX_CREATOR_IMAGE_DIM,
    )
    .ok()
}

/// Le somente-leitura e decodifica um arquivo de background (`.png`, `.jpg`/`.jpeg`, `.webp`).
pub fn load_background_image_from_path(path: &Path) -> Result<CreatorImage, CreatorImageError> {
    if !has_supported_extension(path) {
        return Err(CreatorImageError::Invalid(
            "extensao de imagem nao suportada",
        ));
    }
    let bytes = read_regular_file_bounded(path, MAX_BG_IMAGE_BYTES)?;
    decode_background_image_bytes(&bytes)
}

/// Decodifica bytes de imagem em memoria: PNG via decoder puro e demais formatos (JPG/WebP) via WIC.
pub fn decode_background_image_bytes(bytes: &[u8]) -> Result<CreatorImage, CreatorImageError> {
    if bytes.is_empty() {
        return Err(CreatorImageError::Invalid("arquivo vazio"));
    }
    if bytes.len() as u64 > MAX_BG_IMAGE_BYTES {
        return Err(CreatorImageError::TooLargeBytes(bytes.len() as u64));
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return decode_png_with_limits(bytes, MAX_BG_IMAGE_BYTES, MAX_BG_IMAGE_DIM);
    }

    #[cfg(windows)]
    {
        decode_via_wic(bytes)
    }
    #[cfg(not(windows))]
    {
        Err(CreatorImageError::Invalid(
            "formato JPG/WebP requer Windows WIC",
        ))
    }
}

#[cfg(windows)]
fn decode_via_wic(bytes: &[u8]) -> Result<CreatorImage, CreatorImageError> {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
    const WINCODEC_SDK_VERSION2: u32 = 0x0237;
    const WINCODEC_SDK_VERSION1: u32 = 0x0236;
    const WIC_DECODE_METADATA_CACHE_ON_DEMAND: u32 = 0;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const GUID_WIC_PIXEL_FORMAT_32BPP_RGBA: Guid = Guid {
        data1: 0xf5c7_ad2d,
        data2: 0x6a8d,
        data3: 0x43dd,
        data4: [0xa7, 0xa8, 0xa2, 0x99, 0x35, 0x26, 0x1a, 0xe9],
    };

    #[repr(C)]
    struct IUnknownVtbl {
        _query_interface: usize,
        _add_ref: usize,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    unsafe fn com_release(ptr: *mut c_void) {
        if !ptr.is_null() {
            let vtbl = *(ptr as *const *const IUnknownVtbl);
            ((*vtbl).release)(ptr);
        }
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *const c_void, dw_co_init: u32) -> i32;
        fn CoUninitialize();
    }

    #[link(name = "windowscodecs")]
    extern "system" {
        fn WICCreateImagingFactory_Proxy(sdk_version: u32, pp_factory: *mut *mut c_void) -> i32;
        fn IWICImagingFactory_CreateStream_Proxy(
            this: *mut c_void,
            pp_stream: *mut *mut c_void,
        ) -> i32;
        fn IWICStream_InitializeFromMemory_Proxy(
            this: *mut c_void,
            pb_buffer: *mut u8,
            cb_buffer_size: u32,
        ) -> i32;
        fn IWICImagingFactory_CreateDecoderFromStream_Proxy(
            this: *mut c_void,
            p_stream: *mut c_void,
            p_guid_vendor: *const Guid,
            metadata_options: u32,
            pp_decoder: *mut *mut c_void,
        ) -> i32;
        fn IWICBitmapDecoder_GetFrame_Proxy(
            this: *mut c_void,
            index: u32,
            pp_bitmap_frame: *mut *mut c_void,
        ) -> i32;
        fn IWICBitmapSource_GetSize_Proxy(
            this: *mut c_void,
            pui_width: *mut u32,
            pui_height: *mut u32,
        ) -> i32;
        fn WICConvertBitmapSource(
            dst_format: *const Guid,
            p_src: *mut c_void,
            pp_dst: *mut *mut c_void,
        ) -> i32;
        fn IWICBitmapSource_CopyPixels_Proxy(
            this: *mut c_void,
            prc: *const c_void,
            cb_stride: u32,
            cb_buffer_size: u32,
            pb_buffer: *mut u8,
        ) -> i32;
    }

    let len_u32 = u32::try_from(bytes.len())
        .map_err(|_| CreatorImageError::TooLargeBytes(bytes.len() as u64))?;

    struct ComObjects {
        co_initialized: bool,
        factory: *mut c_void,
        stream: *mut c_void,
        decoder: *mut c_void,
        frame: *mut c_void,
        converted: *mut c_void,
    }

    impl Drop for ComObjects {
        fn drop(&mut self) {
            unsafe {
                com_release(self.converted);
                com_release(self.frame);
                com_release(self.decoder);
                com_release(self.stream);
                com_release(self.factory);
                if self.co_initialized {
                    CoUninitialize();
                }
            }
        }
    }

    unsafe {
        let hr_co = CoInitializeEx(null(), 0);
        if hr_co < 0 && hr_co != RPC_E_CHANGED_MODE {
            return Err(CreatorImageError::Invalid(
                "falha ao inicializar COM para WIC",
            ));
        }

        let mut com = ComObjects {
            co_initialized: hr_co >= 0,
            factory: null_mut(),
            stream: null_mut(),
            decoder: null_mut(),
            frame: null_mut(),
            converted: null_mut(),
        };

        let mut hr = WICCreateImagingFactory_Proxy(WINCODEC_SDK_VERSION2, &mut com.factory);
        if hr < 0 || com.factory.is_null() {
            com.factory = null_mut();
            hr = WICCreateImagingFactory_Proxy(WINCODEC_SDK_VERSION1, &mut com.factory);
        }
        if hr < 0 || com.factory.is_null() {
            return Err(CreatorImageError::Invalid("WIC factory indisponivel"));
        }

        if IWICImagingFactory_CreateStream_Proxy(com.factory, &mut com.stream) < 0
            || com.stream.is_null()
        {
            return Err(CreatorImageError::Invalid("falha ao criar WICStream"));
        }

        // Mantem uma copia mutavel local caso a API WIC acesse o ponteiro sem modificar.
        let mut local_buf = bytes.to_vec();
        if IWICStream_InitializeFromMemory_Proxy(com.stream, local_buf.as_mut_ptr(), len_u32) < 0 {
            return Err(CreatorImageError::Invalid(
                "falha ao carregar bytes no WICStream",
            ));
        }

        if IWICImagingFactory_CreateDecoderFromStream_Proxy(
            com.factory,
            com.stream,
            null(),
            WIC_DECODE_METADATA_CACHE_ON_DEMAND,
            &mut com.decoder,
        ) < 0
            || com.decoder.is_null()
        {
            return Err(CreatorImageError::Invalid(
                "formato de imagem invalido ou codec ausente",
            ));
        }

        if IWICBitmapDecoder_GetFrame_Proxy(com.decoder, 0, &mut com.frame) < 0
            || com.frame.is_null()
        {
            return Err(CreatorImageError::Invalid("quadro da imagem ausente"));
        }

        let mut width = 0u32;
        let mut height = 0u32;
        if IWICBitmapSource_GetSize_Proxy(com.frame, &mut width, &mut height) < 0 {
            return Err(CreatorImageError::Invalid(
                "falha ao consultar dimensoes da imagem",
            ));
        }
        if width == 0 || height == 0 || width > MAX_BG_IMAGE_DIM || height > MAX_BG_IMAGE_DIM {
            return Err(CreatorImageError::TooLargeDimensions(width, height));
        }

        if WICConvertBitmapSource(
            &GUID_WIC_PIXEL_FORMAT_32BPP_RGBA,
            com.frame,
            &mut com.converted,
        ) < 0
            || com.converted.is_null()
        {
            return Err(CreatorImageError::Invalid(
                "falha ao converter imagem para RGBA",
            ));
        }

        let Some(stride) = width.checked_mul(4) else {
            return Err(CreatorImageError::Invalid("overflow de largura"));
        };
        let Some(buf_size) = stride.checked_mul(height) else {
            return Err(CreatorImageError::Invalid("overflow de tamanho de imagem"));
        };
        let mut raw_rgba = vec![0u8; buf_size as usize];
        if IWICBitmapSource_CopyPixels_Proxy(
            com.converted,
            null(),
            stride,
            buf_size,
            raw_rgba.as_mut_ptr(),
        ) < 0
        {
            return Err(CreatorImageError::Invalid(
                "falha ao copiar pixels da imagem",
            ));
        }

        let rgba = raw_rgba
            .chunks_exact(4)
            .map(|px| [px[0], px[1], px[2], px[3]])
            .collect();

        Ok(CreatorImage {
            width,
            height,
            rgba,
        })
    }
}

fn dim_rgb(rgb: (u8, u8, u8), brightness_pct: u8) -> (u8, u8, u8) {
    let scale = u16::from(brightness_pct);
    (
        ((u16::from(rgb.0) * scale) / 100) as u8,
        ((u16::from(rgb.1) * scale) / 100) as u8,
        ((u16::from(rgb.2) * scale) / 100) as u8,
    )
}

fn is_text_glyph(symbol: &str) -> bool {
    symbol != " " && !symbol.chars().all(is_box_drawing_char)
}

fn is_box_drawing_char(ch: char) -> bool {
    matches!(ch, '\u{2500}'..='\u{257F}')
}

/// Aplica o background em marca d'agua escurecida com meio-blocos `"▀"` (ou fundo `#000000` puro)
/// sobre o buffer da Central mantendo os textos e o icone do cabecalho nitidos.
pub fn apply_background_watermark(
    buf: &mut Buffer,
    area: Rect,
    image: Option<&CreatorImage>,
    brightness_pct: u8,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let Some(img) = image.filter(|i| i.width > 0 && i.height > 0 && brightness_pct > 0) else {
        for y in area.y..area.y.saturating_add(area.height) {
            for x in area.x..area.x.saturating_add(area.width) {
                let cell = &mut buf[(x, y)];
                if cell.symbol() != "▀" && matches!(cell.bg, Color::Reset | Color::Rgb(0, 0, 0)) {
                    cell.set_bg(Color::Rgb(0, 0, 0));
                }
            }
        }
        return;
    };

    let brightness = brightness_pct.clamp(MIN_BG_BRIGHTNESS, MAX_BG_BRIGHTNESS);
    let total_w = u64::from(area.width);
    let total_h = u64::from(area.height) * 2;
    let img_w = u64::from(img.width);
    let img_h = u64::from(img.height);

    for row in 0..area.height {
        let y = area.y + row;
        let top_py = u64::from(row) * 2;
        let bot_py = top_py + 1;
        let top_y = (((top_py * 2 + 1) * img_h) / (total_h * 2)) as u32;
        let bot_y = (((bot_py * 2 + 1) * img_h) / (total_h * 2)) as u32;

        // Pre-computa onde ha texto na linha para proteger uma margem de 2 colunas ao redor do texto.
        let mut text_mask = vec![false; area.width as usize];
        for col in 0..area.width {
            let sym = buf[(area.x + col, y)].symbol();
            if is_text_glyph(sym) {
                let start = col.saturating_sub(2) as usize;
                let end = (col + 2).min(area.width - 1) as usize;
                for slot in &mut text_mask[start..=end] {
                    *slot = true;
                }
            }
        }

        for col in 0..area.width {
            let x = area.x + col;
            let src_x = (((u64::from(col) * 2 + 1) * img_w) / (total_w * 2)) as u32;
            let top = dim_rgb(sample_nearest_rgb(img, src_x, top_y), brightness);
            let bot = dim_rgb(sample_nearest_rgb(img, src_x, bot_y), brightness);
            let avg_bg = Color::Rgb(
                ((u16::from(top.0) + u16::from(bot.0)) / 2) as u8,
                ((u16::from(top.1) + u16::from(bot.1)) / 2) as u8,
                ((u16::from(top.2) + u16::from(bot.2)) / 2) as u8,
            );

            let cell = &mut buf[(x, y)];
            let sym = cell.symbol();
            // Preserva graficos em meio-bloco ja renderizados (ex.: icone oficial do cabecalho).
            if sym == "▀" {
                continue;
            }
            if sym != " " || text_mask[col as usize] {
                if matches!(cell.bg, Color::Reset | Color::Rgb(0, 0, 0)) {
                    cell.set_bg(avg_bg);
                }
            } else {
                cell.set_symbol("▀")
                    .set_fg(Color::Rgb(top.0, top.1, top.2))
                    .set_bg(Color::Rgb(bot.0, bot.1, bot.2));
            }
        }
    }
}
