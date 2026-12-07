//! Script de build de `ketamin-project` (`crates/app/build.rs`).
//!
//! Embute `assets/branding/ketamin.ico` diretamente nos recursos Win32 (`.rsrc`) do executavel
//! gerando um objeto COFF `x86_64` valido em Rust puro, sem depender de crates externos nem
//! exigir ferramentas adicionais no sistema (`rc.exe` ou `windres.exe`).

use std::{env, fs, path::PathBuf};

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_resource_dir(buf: &mut Vec<u8>, id_entries: u16) {
    push_u32(buf, 0); // Characteristics
    push_u32(buf, 0); // TimeDateStamp
    push_u16(buf, 0); // MajorVersion
    push_u16(buf, 0); // MinorVersion
    push_u16(buf, 0); // NumberOfNamedEntries
    push_u16(buf, id_entries); // NumberOfIdEntries
}

fn push_dir_entry(buf: &mut Vec<u8>, id: u32, offset: u32, is_subdir: bool) {
    push_u32(buf, id);
    if is_subdir {
        push_u32(buf, 0x8000_0000 | offset);
    } else {
        push_u32(buf, offset);
    }
}

fn build_coff_rsrc_object(ico_bytes: &[u8]) -> Vec<u8> {
    assert!(ico_bytes.len() >= 6, "ketamin.ico truncado");
    let reserved = u16::from_le_bytes([ico_bytes[0], ico_bytes[1]]);
    let ico_type = u16::from_le_bytes([ico_bytes[2], ico_bytes[3]]);
    let count = u16::from_le_bytes([ico_bytes[4], ico_bytes[5]]) as usize;
    assert_eq!(reserved, 0);
    assert_eq!(ico_type, 1);
    assert_eq!(count, 7, "ketamin.ico deve conter exatamente 7 entradas");

    let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(count + 1);
    let mut grp_icon_dir = Vec::with_capacity(6 + count * 14);
    push_u16(&mut grp_icon_dir, 0);
    push_u16(&mut grp_icon_dir, 1);
    push_u16(&mut grp_icon_dir, count as u16);

    for i in 0..count {
        let base = 6 + i * 16;
        let bytes_in_res = u32::from_le_bytes([
            ico_bytes[base + 8],
            ico_bytes[base + 9],
            ico_bytes[base + 10],
            ico_bytes[base + 11],
        ]) as usize;
        let image_offset = u32::from_le_bytes([
            ico_bytes[base + 12],
            ico_bytes[base + 13],
            ico_bytes[base + 14],
            ico_bytes[base + 15],
        ]) as usize;

        payloads.push(ico_bytes[image_offset..image_offset + bytes_in_res].to_vec());

        // GRPICONDIRENTRY (14 bytes): primeiros 12 bytes de ICONDIRENTRY + nID (u16)
        grp_icon_dir.extend_from_slice(&ico_bytes[base..base + 12]);
        push_u16(&mut grp_icon_dir, (i + 1) as u16);
    }
    payloads.push(grp_icon_dir);

    let total_resources = count + 1; // 7 RT_ICON + 1 RT_GROUP_ICON = 8
    let level1_offset = 0u32;
    let level1_size = 16 + 2 * 8; // 32
    let icon_dir_offset = level1_offset + level1_size; // 32
    let icon_dir_size = 16 + (count as u32) * 8; // 72
    let group_dir_offset = icon_dir_offset + icon_dir_size; // 104
    let group_dir_size = 16 + 8; // 24
    let level3_base = group_dir_offset + group_dir_size; // 128
    let level3_total_size = (total_resources as u32) * 24; // 192
    let data_entries_base = level3_base + level3_total_size; // 320
    let data_entries_total_size = (total_resources as u32) * 16; // 128
    let payloads_base = data_entries_base + data_entries_total_size; // 448

    let mut rsrc = Vec::new();

    // Nivel 1: Root Directory (RT_ICON = 3, RT_GROUP_ICON = 14)
    push_resource_dir(&mut rsrc, 2);
    push_dir_entry(&mut rsrc, 3, icon_dir_offset, true);
    push_dir_entry(&mut rsrc, 14, group_dir_offset, true);

    // Nivel 2: RT_ICON Directory (IDs 1..=7)
    push_resource_dir(&mut rsrc, count as u16);
    for i in 0..count {
        let lang_dir_offset = level3_base + (i as u32) * 24;
        push_dir_entry(&mut rsrc, (i + 1) as u32, lang_dir_offset, true);
    }

    // Nivel 2: RT_GROUP_ICON Directory (ID 1)
    push_resource_dir(&mut rsrc, 1);
    let group_lang_dir_offset = level3_base + (count as u32) * 24;
    push_dir_entry(&mut rsrc, 1, group_lang_dir_offset, true);

    // Nivel 3: Language Directories (0x0409)
    for k in 0..total_resources {
        push_resource_dir(&mut rsrc, 1);
        let data_entry_offset = data_entries_base + (k as u32) * 16;
        push_dir_entry(&mut rsrc, 0x0409, data_entry_offset, false);
    }

    assert_eq!(rsrc.len() as u32, data_entries_base);

    // Calcular offsets alinhados em 8 bytes para cada payload
    let mut payload_offsets = Vec::with_capacity(total_resources);
    let mut cur_payload_offset = payloads_base;
    for p in &payloads {
        payload_offsets.push(cur_payload_offset);
        let len = p.len() as u32;
        cur_payload_offset = (cur_payload_offset + len + 7) & !7;
    }

    // IMAGE_RESOURCE_DATA_ENTRY (16 bytes cada)
    for k in 0..total_resources {
        push_u32(&mut rsrc, payload_offsets[k]); // OffsetToData (relocado por ADDR32NB)
        push_u32(&mut rsrc, payloads[k].len() as u32); // Size
        push_u32(&mut rsrc, 0); // CodePage
        push_u32(&mut rsrc, 0); // Reserved
    }

    assert_eq!(rsrc.len() as u32, payloads_base);

    // Escrever payloads com padding de 8 bytes
    for p in &payloads {
        rsrc.extend_from_slice(p);
        while (rsrc.len() % 8) != 0 {
            rsrc.push(0);
        }
    }

    // Construir objeto COFF (IMAGE_FILE_MACHINE_AMD64 = 0x8664)
    let raw_data_ptr = 20u32 + 40u32; // 60
    let raw_data_size = rsrc.len() as u32;
    let reloc_ptr = raw_data_ptr + raw_data_size;
    let reloc_count = total_resources as u16;
    let symtab_ptr = reloc_ptr + u32::from(reloc_count) * 10;

    let mut coff = Vec::with_capacity((symtab_ptr + 22) as usize);

    // COFF File Header (20 bytes)
    push_u16(&mut coff, 0x8664); // Machine = AMD64
    push_u16(&mut coff, 1); // NumberOfSections = 1
    push_u32(&mut coff, 0); // TimeDateStamp
    push_u32(&mut coff, symtab_ptr); // PointerToSymbolTable
    push_u32(&mut coff, 1); // NumberOfSymbols = 1 (.rsrc)
    push_u16(&mut coff, 0); // SizeOfOptionalHeader = 0
    push_u16(&mut coff, 0); // Characteristics = 0

    // Section Header (.rsrc, 40 bytes)
    coff.extend_from_slice(b".rsrc\0\0\0"); // Name
    push_u32(&mut coff, 0); // VirtualSize
    push_u32(&mut coff, 0); // VirtualAddress
    push_u32(&mut coff, raw_data_size); // SizeOfRawData
    push_u32(&mut coff, raw_data_ptr); // PointerToRawData
    push_u32(&mut coff, reloc_ptr); // PointerToRelocations
    push_u32(&mut coff, 0); // PointerToLinenumbers
    push_u16(&mut coff, reloc_count); // NumberOfRelocations
    push_u16(&mut coff, 0); // NumberOfLinenumbers
                            // IMAGE_SCN_CNT_INITIALIZED_DATA (0x40) | IMAGE_SCN_ALIGN_8BYTES (0x00400000) | IMAGE_SCN_MEM_READ (0x40000000)
    push_u32(&mut coff, 0x4040_0040);

    // Raw section data
    coff.extend_from_slice(&rsrc);

    // Relocations (10 bytes cada: VirtualAddress u32, SymbolTableIndex u32, Type u16 = IMAGE_REL_AMD64_ADDR32NB = 3)
    for k in 0..total_resources {
        let field_offset = data_entries_base + (k as u32) * 16;
        push_u32(&mut coff, field_offset);
        push_u32(&mut coff, 0); // Symbol 0 (.rsrc)
        push_u16(&mut coff, 3); // IMAGE_REL_AMD64_ADDR32NB
    }

    // Symbol Table (1 simbolo de 18 bytes)
    coff.extend_from_slice(b".rsrc\0\0\0"); // Name
    push_u32(&mut coff, 0); // Value = 0
    push_u16(&mut coff, 1); // SectionNumber = 1
    push_u16(&mut coff, 0); // Type = 0
    coff.push(3); // StorageClass = IMAGE_SYM_CLASS_STATIC
    coff.push(0); // NumberOfAuxSymbols = 0

    // String Table (4 bytes)
    push_u32(&mut coff, 4);

    coff
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let ico_path = manifest_dir.join("../../assets/branding/ketamin.ico");
    println!("cargo:rerun-if-changed={}", ico_path.display());

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let ico_bytes = fs::read(&ico_path).expect("falha ao ler assets/branding/ketamin.ico");
    let coff_bytes = build_coff_rsrc_object(&ico_bytes);

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let obj_path = out_dir.join("ketamin-icon.obj");
    fs::write(&obj_path, coff_bytes).expect("falha ao gravar ketamin-icon.obj");

    println!("cargo:rustc-link-arg={}", obj_path.display());
}
