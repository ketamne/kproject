//! Painel discreto `/creator` na Central (TUI): leitor PNG puro, limites de seguranca e
//! renderizacao com meio-bloco `"▀"` em cores RGB sobre o painel escuro com borda rosa `#FF2D78`.

use ketamin_core::i18n::{self, Lang};
use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
    Frame,
};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

/// Caminho relativo esperado da imagem do criador ao lado do executavel (ou na raiz do projeto).
pub const CREATOR_RELATIVE_PATH: &str = r"assets\creator\creator.png";
/// Limite maximo de tamanho do arquivo PNG em bytes (2 MB).
pub const MAX_CREATOR_IMAGE_BYTES: u64 = 2 * 1024 * 1024;
/// Limite maximo de largura ou altura da imagem em pixels (2000x2000).
pub const MAX_CREATOR_IMAGE_DIM: u32 = 2_000;

/// Cor rosa oficial da borda do painel `/creator` (`#FF2D78`).
pub const CREATOR_PINK: Color = Color::Rgb(0xFF, 0x2D, 0x78);
/// Fundo preto puro do painel `/creator` (`#000000`).
pub const CREATOR_BG_RGB: (u8, u8, u8) = (0, 0, 0);
pub const CREATOR_BG: Color = Color::Rgb(0, 0, 0);

/// Imagem RGBA decodificada em memoria (8 bits por canal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatorImage {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<[u8; 4]>,
}

/// Erros tratados de forma silenciosa (exibem apenas o quadro vazio com aviso).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreatorImageError {
    Missing,
    TooLargeBytes(u64),
    TooLargeDimensions(u32, u32),
    Invalid(&'static str),
}

/// Localiza `assets\creator\creator.png` relativo a pasta do `ketamin-project.exe`
/// (com busca nos ancestrais imediatos caso rode direto de `target\debug` ou `target\release`).
pub fn resolve_creator_image_path() -> Option<PathBuf> {
    let mut roots = Vec::new();
    if let Some(root) = std::env::var_os("KETAMIN_PROJECT_ROOT") {
        roots.push(PathBuf::from(root));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            roots.push(exe_dir.to_path_buf());
            for ancestor in exe_dir.ancestors().skip(1).take(4) {
                roots.push(ancestor.to_path_buf());
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd.clone());
        for ancestor in cwd.ancestors().skip(1).take(3) {
            roots.push(ancestor.to_path_buf());
        }
    }
    for root in &roots {
        let candidate = root.join("assets").join("creator").join("creator.png");
        if std::fs::symlink_metadata(&candidate).is_ok() {
            return Some(candidate);
        }
    }
    roots
        .into_iter()
        .next()
        .map(|root| root.join("assets").join("creator").join("creator.png"))
}

/// Valida que o caminho e um arquivo regular (sem symlinks ou reparse points) e le os bytes
/// aplicando o limite maximo em bytes.
pub fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, CreatorImageError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CreatorImageError::Missing);
        }
        Err(_) => return Err(CreatorImageError::Invalid("falha ao consultar metadados")),
    };

    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CreatorImageError::Invalid("arquivo nao regular ou symlink"));
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(CreatorImageError::Invalid("reparse point recusado"));
        }
    }

    let size = meta.len();
    if size == 0 {
        return Err(CreatorImageError::Invalid("arquivo vazio"));
    }
    if size > max_bytes {
        return Err(CreatorImageError::TooLargeBytes(size));
    }

    let file = File::open(path).map_err(|_| CreatorImageError::Invalid("erro ao abrir arquivo"))?;
    let mut bytes = Vec::with_capacity(size as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| CreatorImageError::Invalid("erro ao ler arquivo"))?;

    if bytes.len() as u64 > max_bytes {
        return Err(CreatorImageError::TooLargeBytes(bytes.len() as u64));
    }

    Ok(bytes)
}

/// Le somente-leitura e decodifica `creator.png` aplicando os limites de 2 MB, 2000x2000 px
/// e bloqueando symlinks/reparse points.
pub fn load_creator_image_from_path(path: &Path) -> Result<CreatorImage, CreatorImageError> {
    let bytes = read_regular_file_bounded(path, MAX_CREATOR_IMAGE_BYTES)?;
    decode_creator_png(&bytes)
}

/// Decodifica um PNG puro em memoria respeitando os limites padrao de bytes e dimensoes.
pub fn decode_creator_png(bytes: &[u8]) -> Result<CreatorImage, CreatorImageError> {
    decode_png_with_limits(bytes, MAX_CREATOR_IMAGE_BYTES, MAX_CREATOR_IMAGE_DIM)
}

/// Decodifica um PNG puro em memoria respeitando limites customizados de bytes e dimensoes.
pub fn decode_png_with_limits(
    bytes: &[u8],
    max_bytes: u64,
    max_dim: u32,
) -> Result<CreatorImage, CreatorImageError> {
    if bytes.len() as u64 > max_bytes {
        return Err(CreatorImageError::TooLargeBytes(bytes.len() as u64));
    }
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err(CreatorImageError::Invalid("assinatura PNG invalida"));
    }

    let mut pos = 8usize;
    let mut header: Option<PngHeader> = None;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat: Vec<u8> = Vec::new();
    let mut saw_iend = false;

    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let kind = [
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ];
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(len) else {
            return Err(CreatorImageError::Invalid("tamanho de chunk invalido"));
        };
        let Some(next_pos) = data_end.checked_add(4) else {
            return Err(CreatorImageError::Invalid("crc de chunk truncado"));
        };
        if next_pos > bytes.len() {
            return Err(CreatorImageError::Invalid("chunk PNG truncado"));
        }
        let data = &bytes[data_start..data_end];

        match &kind {
            b"IHDR" => {
                if header.is_some() || data.len() != 13 {
                    return Err(CreatorImageError::Invalid("IHDR invalido"));
                }
                let width = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                let height = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                if width == 0 || height == 0 || width > max_dim || height > max_dim {
                    return Err(CreatorImageError::TooLargeDimensions(width, height));
                }
                let parsed = PngHeader {
                    width,
                    height,
                    bit_depth: data[8],
                    color_type: data[9],
                    compression: data[10],
                    filter: data[11],
                    interlace: data[12],
                };
                validate_header(&parsed)?;
                header = Some(parsed);
            }
            b"PLTE" => {
                if !data.len().is_multiple_of(3) || data.len() > 256 * 3 {
                    return Err(CreatorImageError::Invalid("PLTE invalido"));
                }
                palette = data.chunks_exact(3).map(|c| [c[0], c[1], c[2]]).collect();
            }
            b"tRNS" => {
                if data.len() > 256 {
                    return Err(CreatorImageError::Invalid("tRNS invalido"));
                }
                trns = data.to_vec();
            }
            b"IDAT" => {
                if header.is_none() {
                    return Err(CreatorImageError::Invalid("IDAT antes de IHDR"));
                }
                if idat.len() + data.len() > max_bytes as usize {
                    return Err(CreatorImageError::TooLargeBytes(
                        (idat.len() + data.len()) as u64,
                    ));
                }
                idat.extend_from_slice(data);
            }
            b"IEND" => {
                saw_iend = true;
                break;
            }
            _ => {}
        }

        pos = next_pos;
    }

    let hdr = header.ok_or(CreatorImageError::Invalid("IHDR ausente"))?;
    if !saw_iend || idat.is_empty() {
        return Err(CreatorImageError::Invalid("PNG incompleto"));
    }
    if hdr.color_type == 3 && palette.is_empty() {
        return Err(CreatorImageError::Invalid("PLTE ausente para PNG indexado"));
    }

    let max_raw = expected_raw_len(&hdr)?;
    let raw = decompress_zlib(&idat, max_raw)?;
    let rgba = decode_pixels(&hdr, &raw, &palette, &trns)?;

    Ok(CreatorImage {
        width: hdr.width,
        height: hdr.height,
        rgba,
    })
}

#[derive(Debug, Clone, Copy)]
struct PngHeader {
    width: u32,
    height: u32,
    bit_depth: u8,
    color_type: u8,
    compression: u8,
    filter: u8,
    interlace: u8,
}

fn validate_header(hdr: &PngHeader) -> Result<(), CreatorImageError> {
    if hdr.compression != 0 || hdr.filter != 0 || hdr.interlace > 1 {
        return Err(CreatorImageError::Invalid("cabecalho PNG nao suportado"));
    }
    let valid = matches!(
        (hdr.color_type, hdr.bit_depth),
        (0, 1 | 2 | 4 | 8 | 16) | (2, 8 | 16) | (3, 1 | 2 | 4 | 8) | (4, 8 | 16) | (6, 8 | 16)
    );
    if !valid {
        return Err(CreatorImageError::Invalid(
            "formato de cor PNG nao suportado",
        ));
    }
    Ok(())
}

fn channels_for_color(color_type: u8) -> usize {
    match color_type {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => 1,
    }
}

fn scanline_bytes(width: u32, bits_per_pixel: usize) -> usize {
    (width as usize * bits_per_pixel).div_ceil(8)
}

fn expected_raw_len(hdr: &PngHeader) -> Result<usize, CreatorImageError> {
    let bpp_bits = channels_for_color(hdr.color_type) * usize::from(hdr.bit_depth);
    if hdr.interlace == 0 {
        let row = 1 + scanline_bytes(hdr.width, bpp_bits);
        row.checked_mul(hdr.height as usize)
            .ok_or(CreatorImageError::Invalid("overflow de tamanho"))
    } else {
        let mut total = 0usize;
        for pass in ADAM7_PASSES {
            let pw = pass_dim(hdr.width, pass.x0, pass.dx);
            let ph = pass_dim(hdr.height, pass.y0, pass.dy);
            if pw > 0 && ph > 0 {
                let row = 1 + scanline_bytes(pw, bpp_bits);
                total = total
                    .checked_add(row * ph as usize)
                    .ok_or(CreatorImageError::Invalid("overflow de tamanho"))?;
            }
        }
        Ok(total)
    }
}

#[derive(Clone, Copy)]
struct Adam7Pass {
    x0: u32,
    y0: u32,
    dx: u32,
    dy: u32,
}

const ADAM7_PASSES: [Adam7Pass; 7] = [
    Adam7Pass {
        x0: 0,
        y0: 0,
        dx: 8,
        dy: 8,
    },
    Adam7Pass {
        x0: 4,
        y0: 0,
        dx: 8,
        dy: 8,
    },
    Adam7Pass {
        x0: 0,
        y0: 4,
        dx: 4,
        dy: 8,
    },
    Adam7Pass {
        x0: 2,
        y0: 0,
        dx: 4,
        dy: 4,
    },
    Adam7Pass {
        x0: 0,
        y0: 2,
        dx: 2,
        dy: 4,
    },
    Adam7Pass {
        x0: 1,
        y0: 0,
        dx: 2,
        dy: 2,
    },
    Adam7Pass {
        x0: 0,
        y0: 1,
        dx: 1,
        dy: 2,
    },
];

fn pass_dim(total: u32, start: u32, step: u32) -> u32 {
    if total <= start {
        0
    } else {
        (total - start).div_ceil(step)
    }
}

fn decode_pixels(
    hdr: &PngHeader,
    raw: &[u8],
    palette: &[[u8; 3]],
    trns: &[u8],
) -> Result<Vec<[u8; 4]>, CreatorImageError> {
    let total_pixels = (hdr.width as usize)
        .checked_mul(hdr.height as usize)
        .ok_or(CreatorImageError::Invalid("dimensoes invalidas"))?;
    let mut out = vec![[0u8; 4]; total_pixels];

    if hdr.interlace == 0 {
        let unfiltered = unfilter_pass(raw, hdr.width, hdr.height, hdr.color_type, hdr.bit_depth)?;
        for y in 0..hdr.height {
            let row_len = scanline_bytes(
                hdr.width,
                channels_for_color(hdr.color_type) * usize::from(hdr.bit_depth),
            );
            let row_slice = &unfiltered[(y as usize) * row_len..(y as usize + 1) * row_len];
            for x in 0..hdr.width {
                let pixel =
                    sample_rgba(hdr.color_type, hdr.bit_depth, row_slice, x, palette, trns)?;
                out[(y as usize) * (hdr.width as usize) + (x as usize)] = pixel;
            }
        }
        return Ok(out);
    }

    let mut offset = 0usize;
    let bpp_bits = channels_for_color(hdr.color_type) * usize::from(hdr.bit_depth);
    for pass in ADAM7_PASSES {
        let pw = pass_dim(hdr.width, pass.x0, pass.dx);
        let ph = pass_dim(hdr.height, pass.y0, pass.dy);
        if pw == 0 || ph == 0 {
            continue;
        }
        let pass_raw_len = (1 + scanline_bytes(pw, bpp_bits)) * (ph as usize);
        if offset + pass_raw_len > raw.len() {
            return Err(CreatorImageError::Invalid("dados IDAT truncados"));
        }
        let unfiltered = unfilter_pass(
            &raw[offset..offset + pass_raw_len],
            pw,
            ph,
            hdr.color_type,
            hdr.bit_depth,
        )?;
        offset += pass_raw_len;
        let row_len = scanline_bytes(pw, bpp_bits);
        for py in 0..ph {
            let row_slice = &unfiltered[(py as usize) * row_len..(py as usize + 1) * row_len];
            let dest_y = (pass.y0 + py * pass.dy) as usize;
            for px in 0..pw {
                let dest_x = (pass.x0 + px * pass.dx) as usize;
                let pixel =
                    sample_rgba(hdr.color_type, hdr.bit_depth, row_slice, px, palette, trns)?;
                out[dest_y * (hdr.width as usize) + dest_x] = pixel;
            }
        }
    }

    Ok(out)
}

fn unfilter_pass(
    raw: &[u8],
    width: u32,
    height: u32,
    color_type: u8,
    bit_depth: u8,
) -> Result<Vec<u8>, CreatorImageError> {
    let bpp_bits = channels_for_color(color_type) * usize::from(bit_depth);
    let stride = scanline_bytes(width, bpp_bits);
    let bpp = bpp_bits.div_ceil(8).max(1);
    let expected = (1 + stride) * (height as usize);
    if raw.len() < expected {
        return Err(CreatorImageError::Invalid("scanlines PNG incompletas"));
    }

    let mut out = vec![0u8; stride * (height as usize)];
    for y in 0..height as usize {
        let src_start = y * (1 + stride);
        let filter_type = raw[src_start];
        let src = &raw[src_start + 1..src_start + 1 + stride];
        let dst_start = y * stride;
        let (prev_rows, cur_tail) = out.split_at_mut(dst_start);
        let cur = &mut cur_tail[..stride];
        let prev = if y > 0 {
            Some(&prev_rows[dst_start - stride..dst_start])
        } else {
            None
        };

        for x in 0..stride {
            let a = if x >= bpp { cur[x - bpp] } else { 0 };
            let b = prev.map_or(0, |p| p[x]);
            let c = if x >= bpp {
                prev.map_or(0, |p| p[x - bpp])
            } else {
                0
            };
            let recon = match filter_type {
                0 => src[x],
                1 => src[x].wrapping_add(a),
                2 => src[x].wrapping_add(b),
                3 => src[x].wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => src[x].wrapping_add(paeth_predictor(a, b, c)),
                _ => return Err(CreatorImageError::Invalid("filtro PNG desconhecido")),
            };
            cur[x] = recon;
        }
    }
    Ok(out)
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a = i32::from(a);
    let b = i32::from(b);
    let c = i32::from(c);
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

fn sub_byte_sample(row: &[u8], x: u32, bit_depth: u8) -> u8 {
    let idx = x as usize;
    match bit_depth {
        1 => {
            let byte = row[idx / 8];
            let shift = 7 - (idx % 8);
            (byte >> shift) & 1
        }
        2 => {
            let byte = row[idx / 4];
            let shift = 6 - 2 * (idx % 4);
            (byte >> shift) & 0x3
        }
        4 => {
            let byte = row[idx / 2];
            let shift = 4 - 4 * (idx % 2);
            (byte >> shift) & 0xF
        }
        8 => row[idx],
        _ => 0,
    }
}

fn scale_gray_to_u8(val: u8, bit_depth: u8) -> u8 {
    match bit_depth {
        1 => val * 255,
        2 => val * 85,
        4 => val * 17,
        _ => val,
    }
}

fn sample_rgba(
    color_type: u8,
    bit_depth: u8,
    row: &[u8],
    x: u32,
    palette: &[[u8; 3]],
    trns: &[u8],
) -> Result<[u8; 4], CreatorImageError> {
    let idx = x as usize;
    match (color_type, bit_depth) {
        (0, 1 | 2 | 4 | 8) => {
            let raw = sub_byte_sample(row, x, bit_depth);
            let g = scale_gray_to_u8(raw, bit_depth);
            let alpha =
                if trns.len() >= 2 && u16::from_be_bytes([trns[0], trns[1]]) == u16::from(raw) {
                    0
                } else {
                    255
                };
            Ok([g, g, g, alpha])
        }
        (0, 16) => {
            let off = idx * 2;
            let raw16 = u16::from_be_bytes([row[off], row[off + 1]]);
            let g = row[off];
            let alpha = if trns.len() >= 2 && u16::from_be_bytes([trns[0], trns[1]]) == raw16 {
                0
            } else {
                255
            };
            Ok([g, g, g, alpha])
        }
        (2, 8) => {
            let off = idx * 3;
            let (r, g, b) = (row[off], row[off + 1], row[off + 2]);
            let alpha = if trns.len() >= 6
                && u16::from_be_bytes([trns[0], trns[1]]) == u16::from(r)
                && u16::from_be_bytes([trns[2], trns[3]]) == u16::from(g)
                && u16::from_be_bytes([trns[4], trns[5]]) == u16::from(b)
            {
                0
            } else {
                255
            };
            Ok([r, g, b, alpha])
        }
        (2, 16) => {
            let off = idx * 6;
            let r16 = u16::from_be_bytes([row[off], row[off + 1]]);
            let g16 = u16::from_be_bytes([row[off + 2], row[off + 3]]);
            let b16 = u16::from_be_bytes([row[off + 4], row[off + 5]]);
            let alpha = if trns.len() >= 6
                && u16::from_be_bytes([trns[0], trns[1]]) == r16
                && u16::from_be_bytes([trns[2], trns[3]]) == g16
                && u16::from_be_bytes([trns[4], trns[5]]) == b16
            {
                0
            } else {
                255
            };
            Ok([row[off], row[off + 2], row[off + 4], alpha])
        }
        (3, 1 | 2 | 4 | 8) => {
            let pal_idx = usize::from(sub_byte_sample(row, x, bit_depth));
            let rgb = palette.get(pal_idx).ok_or(CreatorImageError::Invalid(
                "indice de paleta fora do limite",
            ))?;
            let alpha = trns.get(pal_idx).copied().unwrap_or(255);
            Ok([rgb[0], rgb[1], rgb[2], alpha])
        }
        (4, 8) => {
            let off = idx * 2;
            let g = row[off];
            Ok([g, g, g, row[off + 1]])
        }
        (4, 16) => {
            let off = idx * 4;
            let g = row[off];
            Ok([g, g, g, row[off + 2]])
        }
        (6, 8) => {
            let off = idx * 4;
            Ok([row[off], row[off + 1], row[off + 2], row[off + 3]])
        }
        (6, 16) => {
            let off = idx * 8;
            Ok([row[off], row[off + 2], row[off + 4], row[off + 6]])
        }
        _ => Err(CreatorImageError::Invalid(
            "combinacao de cor/profundidade invalida",
        )),
    }
}

// ---------------------------------------------------------------------------
// Zlib (RFC 1950) + DEFLATE (RFC 1951) em Rust puro com limite de saida
// ---------------------------------------------------------------------------

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn read_bit(&mut self) -> Result<u32, CreatorImageError> {
        if self.bit_count == 0 {
            if self.byte_pos >= self.data.len() {
                return Err(CreatorImageError::Invalid(
                    "fim inesperado do fluxo DEFLATE",
                ));
            }
            self.bit_buf = u32::from(self.data[self.byte_pos]);
            self.byte_pos += 1;
            self.bit_count = 8;
        }
        let bit = self.bit_buf & 1;
        self.bit_buf >>= 1;
        self.bit_count -= 1;
        Ok(bit)
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, CreatorImageError> {
        while self.bit_count < n {
            if self.byte_pos >= self.data.len() {
                return Err(CreatorImageError::Invalid(
                    "fim inesperado do fluxo DEFLATE",
                ));
            }
            self.bit_buf |= u32::from(self.data[self.byte_pos]) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
        let mask = (1u32 << n) - 1;
        let val = self.bit_buf & mask;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        self.bit_buf = 0;
        self.bit_count = 0;
    }

    fn read_u16_aligned(&mut self) -> Result<u16, CreatorImageError> {
        if self.byte_pos + 2 > self.data.len() {
            return Err(CreatorImageError::Invalid(
                "bloco DEFLATE nao comprimido truncado",
            ));
        }
        let v = u16::from_le_bytes([self.data[self.byte_pos], self.data[self.byte_pos + 1]]);
        self.byte_pos += 2;
        Ok(v)
    }

    fn read_exact_aligned(&mut self, len: usize) -> Result<&'a [u8], CreatorImageError> {
        if self.byte_pos + len > self.data.len() {
            return Err(CreatorImageError::Invalid("bloco DEFLATE truncado"));
        }
        let slice = &self.data[self.byte_pos..self.byte_pos + len];
        self.byte_pos += len;
        Ok(slice)
    }
}

const MAX_HUFFMAN_BITS: usize = 15;

struct HuffmanTable {
    count: [u16; MAX_HUFFMAN_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, CreatorImageError> {
        let mut count = [0u16; MAX_HUFFMAN_BITS + 1];
        for &len in lengths {
            let l = usize::from(len);
            if l > MAX_HUFFMAN_BITS {
                return Err(CreatorImageError::Invalid("codigo Huffman excede 15 bits"));
            }
            count[l] += 1;
        }

        let mut offsets = [0u16; MAX_HUFFMAN_BITS + 1];
        for len in 1..MAX_HUFFMAN_BITS {
            offsets[len + 1] = offsets[len] + count[len];
        }

        let total: usize = count[1..].iter().map(|&c| usize::from(c)).sum();
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = usize::from(len);
            if l != 0 {
                let pos = usize::from(offsets[l]);
                offsets[l] += 1;
                symbols[pos] = sym as u16;
            }
        }

        Ok(Self { count, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, CreatorImageError> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for len in 1..=MAX_HUFFMAN_BITS {
            code |= reader.read_bit()? as i32;
            let count = i32::from(self.count[len]);
            if code - count < first {
                return Ok(self.symbols[index + (code - first) as usize]);
            }
            index += count as usize;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(CreatorImageError::Invalid("codigo Huffman invalido"))
    }
}

fn fixed_tables() -> Result<(HuffmanTable, HuffmanTable), CreatorImageError> {
    let mut lit_lens = [0u8; 288];
    lit_lens[..=143].fill(8);
    lit_lens[144..=255].fill(9);
    lit_lens[256..=279].fill(7);
    lit_lens[280..=287].fill(8);
    let dist_lens = [5u8; 32];
    Ok((
        HuffmanTable::from_lengths(&lit_lens)?,
        HuffmanTable::from_lengths(&dist_lens)?,
    ))
}

fn dynamic_tables(
    reader: &mut BitReader<'_>,
) -> Result<(HuffmanTable, HuffmanTable), CreatorImageError> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(CreatorImageError::Invalid(
            "cabecalho Huffman dinamico invalido",
        ));
    }

    let mut cl_lens = [0u8; 19];
    for i in 0..hclen {
        cl_lens[ORDER[i]] = reader.read_bits(3)? as u8;
    }
    let cl_table = HuffmanTable::from_lengths(&cl_lens)?;

    let total_codes = hlit + hdist;
    let mut lengths = Vec::with_capacity(total_codes);
    while lengths.len() < total_codes {
        let sym = cl_table.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths.last().ok_or(CreatorImageError::Invalid(
                    "repeticao Huffman sem valor anterior",
                ))?;
                let repeat = reader.read_bits(2)? as usize + 3;
                for _ in 0..repeat {
                    lengths.push(prev);
                }
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => {
                return Err(CreatorImageError::Invalid(
                    "simbolo de comprimento invalido",
                ))
            }
        }
    }
    if lengths.len() != total_codes {
        return Err(CreatorImageError::Invalid(
            "tabela Huffman dinamica excede o limite",
        ));
    }

    Ok((
        HuffmanTable::from_lengths(&lengths[..hlit])?,
        HuffmanTable::from_lengths(&lengths[hlit..])?,
    ))
}

fn decompress_zlib(data: &[u8], max_output: usize) -> Result<Vec<u8>, CreatorImageError> {
    if data.len() < 6 {
        return Err(CreatorImageError::Invalid("fluxo zlib curto demais"));
    }
    let cmf = data[0];
    let flg = data[1];
    if (cmf & 0x0F) != 8 || (cmf >> 4) > 7 {
        return Err(CreatorImageError::Invalid("metodo zlib nao suportado"));
    }
    if (u16::from(cmf) * 256 + u16::from(flg)) % 31 != 0 {
        return Err(CreatorImageError::Invalid(
            "checksum cabecalho zlib invalido",
        ));
    }
    if (flg & 0x20) != 0 {
        return Err(CreatorImageError::Invalid("dicionario zlib nao suportado"));
    }

    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    let mut reader = BitReader::new(&data[2..data.len() - 4]);
    let mut out = Vec::with_capacity(max_output.min(65536));

    loop {
        let bfinal = reader.read_bit()?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_to_byte();
                let len = reader.read_u16_aligned()?;
                let nlen = reader.read_u16_aligned()?;
                if len != !nlen {
                    return Err(CreatorImageError::Invalid(
                        "comprimento de bloco nao comprimido invalido",
                    ));
                }
                let len_usize = usize::from(len);
                if out.len() + len_usize > max_output {
                    return Err(CreatorImageError::Invalid(
                        "dados IDAT excedem tamanho esperado",
                    ));
                }
                out.extend_from_slice(reader.read_exact_aligned(len_usize)?);
            }
            1 | 2 => {
                let (lit_table, dist_table) = if btype == 1 {
                    fixed_tables()?
                } else {
                    dynamic_tables(&mut reader)?
                };
                loop {
                    let sym = lit_table.decode(&mut reader)?;
                    if sym < 256 {
                        if out.len() >= max_output {
                            return Err(CreatorImageError::Invalid(
                                "dados IDAT excedem tamanho esperado",
                            ));
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let len_idx = usize::from(sym) - 257;
                        if len_idx >= LEN_BASE.len() {
                            return Err(CreatorImageError::Invalid(
                                "codigo de comprimento DEFLATE invalido",
                            ));
                        }
                        let length = usize::from(LEN_BASE[len_idx])
                            + reader.read_bits(LEN_EXTRA[len_idx])? as usize;
                        let dist_sym = usize::from(dist_table.decode(&mut reader)?);
                        if dist_sym >= DIST_BASE.len() {
                            return Err(CreatorImageError::Invalid(
                                "codigo de distancia DEFLATE invalido",
                            ));
                        }
                        let distance = usize::from(DIST_BASE[dist_sym])
                            + reader.read_bits(DIST_EXTRA[dist_sym])? as usize;
                        if distance == 0 || distance > out.len() {
                            return Err(CreatorImageError::Invalid(
                                "distancia DEFLATE fora da janela",
                            ));
                        }
                        if out.len() + length > max_output {
                            return Err(CreatorImageError::Invalid(
                                "dados IDAT excedem tamanho esperado",
                            ));
                        }
                        for _ in 0..length {
                            let b = out[out.len() - distance];
                            out.push(b);
                        }
                    }
                }
            }
            _ => {
                return Err(CreatorImageError::Invalid(
                    "tipo de bloco DEFLATE reservado",
                ))
            }
        }

        if bfinal == 1 {
            break;
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// Renderizacao em meio-bloco "▀" e overlay ratatui
// ---------------------------------------------------------------------------

/// Amostra a cor RGB usando vizinho mais proximo (nearest-neighbor)
/// mesclando eventual canal alfa diretamente sobre o fundo preto puro (`CREATOR_BG_RGB`).
pub(crate) fn sample_nearest_rgb(image: &CreatorImage, x: u32, y: u32) -> (u8, u8, u8) {
    if image.width == 0 || image.height == 0 {
        return CREATOR_BG_RGB;
    }
    let cx = x.min(image.width.saturating_sub(1));
    let cy = y.min(image.height.saturating_sub(1));
    let row_offset = (cy as usize) * (image.width as usize);
    let [r, g, b, a] = image.rgba[row_offset + (cx as usize)];
    let alpha = u64::from(a);
    let inv = 255 - alpha;
    let br = (u64::from(r) * alpha + u64::from(CREATOR_BG_RGB.0) * inv) / 255;
    let bg = (u64::from(g) * alpha + u64::from(CREATOR_BG_RGB.1) * inv) / 255;
    let bb = (u64::from(b) * alpha + u64::from(CREATOR_BG_RGB.2) * inv) / 255;
    (br as u8, bg as u8, bb as u8)
}

/// Converte a imagem decodificada em linhas de caracteres meio-bloco `"▀"` com cores RGB
/// de frente (pixel superior) e de fundo (pixel inferior), mantendo a proporcao.
pub fn render_half_block_lines(
    image: &CreatorImage,
    max_cols: u16,
    max_rows: u16,
) -> Vec<Line<'static>> {
    if image.width == 0 || image.height == 0 || max_cols == 0 || max_rows == 0 {
        return Vec::new();
    }

    let box_w = u64::from(max_cols);
    let box_h = u64::from(max_rows) * 2;
    let img_w = u64::from(image.width);
    let img_h = u64::from(image.height);

    let (target_w, target_h) = if img_w * box_h >= box_w * img_h {
        let h = ((box_w * img_h) / img_w).max(1).min(box_h);
        (box_w as u32, h as u32)
    } else {
        let w = ((box_h * img_w) / img_h).max(1).min(box_w);
        (w as u32, box_h as u32)
    };

    let rows_out = target_h.div_ceil(2);
    let mut lines = Vec::with_capacity(rows_out as usize);

    for row in 0..rows_out {
        let top_py = row * 2;
        let bot_py = top_py + 1;
        let top_y = (((u64::from(top_py) * 2 + 1) * img_h) / (u64::from(target_h) * 2)) as u32;
        let bot_y = (((u64::from(bot_py) * 2 + 1) * img_h) / (u64::from(target_h) * 2)) as u32;

        let mut spans = Vec::with_capacity(target_w as usize);
        for col in 0..target_w {
            let src_x = (((u64::from(col) * 2 + 1) * img_w) / (u64::from(target_w) * 2)) as u32;
            let (rt, gt, bt) = sample_nearest_rgb(image, src_x, top_y);
            let (rb, gb, bb) = if bot_py < target_h {
                sample_nearest_rgb(image, src_x, bot_y)
            } else {
                CREATOR_BG_RGB
            };
            spans.push(Span::styled(
                "▀",
                Style::default()
                    .fg(Color::Rgb(rt, gt, bt))
                    .bg(Color::Rgb(rb, gb, bb)),
            ));
        }
        lines.push(Line::from(spans));
    }

    lines
}

fn centered_rect(area: Rect, percent_x: u16, percent_y: u16) -> Rect {
    let width = ((u32::from(area.width) * u32::from(percent_x)) / 100)
        .max(24)
        .min(u32::from(area.width)) as u16;
    let height = ((u32::from(area.height) * u32::from(percent_y)) / 100)
        .max(10)
        .min(u32::from(area.height)) as u16;
    let x = area.x + area.width.saturating_sub(width) / 2;
    let y = area.y + area.height.saturating_sub(height) / 2;
    Rect {
        x,
        y,
        width,
        height,
    }
}

/// Renderiza o painel modal `/creator` sobre o centro da Central sem alterar o restante da tela.
pub fn render_creator_overlay(frame: &mut Frame, lang: Lang, image: Option<&CreatorImage>) {
    let area = frame.area();
    let popup = centered_rect(area, 64, 68);
    frame.render_widget(Clear, popup);

    let outer = Block::default()
        .title(format!(" {} ", i18n::t(lang, "creator_title")))
        .title_alignment(Alignment::Left)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(CREATOR_PINK))
        .style(Style::default().bg(CREATOR_BG));

    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    if inner.width < 6 || inner.height < 4 {
        return;
    }

    let zones = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(3),
            Constraint::Length(2),
            Constraint::Length(1),
        ])
        .split(inner);

    let img_zone = zones[0];
    if let Some(img) = image {
        let lines = render_half_block_lines(img, img_zone.width.saturating_sub(2), img_zone.height);
        let pad_top = img_zone.height.saturating_sub(lines.len() as u16) / 2;
        let mut padded = Vec::with_capacity(pad_top as usize + lines.len());
        for _ in 0..pad_top {
            padded.push(Line::raw(""));
        }
        padded.extend(lines);
        frame.render_widget(
            Paragraph::new(padded)
                .alignment(Alignment::Center)
                .style(Style::default().bg(CREATOR_BG)),
            img_zone,
        );
    } else {
        let frame_box = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .style(Style::default().bg(CREATOR_BG));
        let box_inner = frame_box.inner(img_zone);
        frame.render_widget(frame_box, img_zone);
        if box_inner.height > 0 {
            let vpad = box_inner.height.saturating_sub(1) / 2;
            let text_area = Rect {
                x: box_inner.x,
                y: box_inner.y + vpad,
                width: box_inner.width,
                height: box_inner.height.saturating_sub(vpad),
            };
            frame.render_widget(
                Paragraph::new(i18n::t(lang, "creator_missing_image"))
                    .alignment(Alignment::Center)
                    .wrap(Wrap { trim: true })
                    .style(Style::default().fg(Color::DarkGray).bg(CREATOR_BG)),
                text_area,
            );
        }
    }

    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            i18n::t(lang, "creator_message"),
            Style::default()
                .fg(Color::White)
                .bg(CREATOR_BG)
                .add_modifier(Modifier::BOLD),
        )))
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true })
        .style(Style::default().bg(CREATOR_BG)),
        zones[1],
    );

    frame.render_widget(
        Paragraph::new(i18n::t(lang, "creator_hint_close"))
            .alignment(Alignment::Center)
            .style(Style::default().fg(Color::DarkGray).bg(CREATOR_BG)),
        zones[2],
    );
}
