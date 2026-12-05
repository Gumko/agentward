use std::env;
use std::fs;
use std::path::PathBuf;

/// Pure-Rust Windows COFF `.rsrc` builder that embeds `assets/agentward.ico`
/// directly into `agentward.exe` (Explorer & Taskbar icon) with zero external
/// `windres.exe` / `rc.exe` dependencies.
fn main() {
    println!("cargo:rerun-if-changed=assets/agentward.ico");
    println!("cargo:rerun-if-changed=build.rs");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if target_os != "windows" || target_arch != "x86_64" {
        return;
    }

    let ico_bytes = match fs::read("assets/agentward.ico") {
        Ok(b) => b,
        Err(_) => return,
    };

    if let Some(coff) = build_icon_coff_x64(&ico_bytes) {
        let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
        let obj_path = out_dir.join("agentward_icon.o");
        if fs::write(&obj_path, coff).is_ok() {
            println!("cargo:rustc-link-arg-bin=agentward={}", obj_path.display());
        }
    }
}

struct IcoFrame<'a> {
    width: u8,
    height: u8,
    color_count: u8,
    reserved: u8,
    planes: u16,
    bit_count: u16,
    data: &'a [u8],
}

fn parse_ico(bytes: &[u8]) -> Option<Vec<IcoFrame<'_>>> {
    if bytes.len() < 6 {
        return None;
    }
    let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    if count == 0 || bytes.len() < 6 + count * 16 {
        return None;
    }
    let mut frames = Vec::with_capacity(count);
    for i in 0..count {
        let off = 6 + i * 16;
        let size = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().ok()?) as usize;
        let data_off = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().ok()?) as usize;
        if data_off + size > bytes.len() {
            return None;
        }
        frames.push(IcoFrame {
            width: bytes[off],
            height: bytes[off + 1],
            color_count: bytes[off + 2],
            reserved: bytes[off + 3],
            planes: u16::from_le_bytes([bytes[off + 4], bytes[off + 5]]),
            bit_count: u16::from_le_bytes([bytes[off + 6], bytes[off + 7]]),
            data: &bytes[data_off..data_off + size],
        });
    }
    Some(frames)
}

fn push_dir(buf: &mut Vec<u8>, id_entries: &[(u32, u32)]) {
    // IMAGE_RESOURCE_DIRECTORY (16 bytes)
    buf.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    buf.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    buf.extend_from_slice(&0u16.to_le_bytes()); // MajorVersion
    buf.extend_from_slice(&0u16.to_le_bytes()); // MinorVersion
    buf.extend_from_slice(&0u16.to_le_bytes()); // NumberOfNamedEntries
    buf.extend_from_slice(&(id_entries.len() as u16).to_le_bytes()); // NumberOfIdEntries
    for &(id, target) in id_entries {
        buf.extend_from_slice(&id.to_le_bytes());
        buf.extend_from_slice(&target.to_le_bytes());
    }
}

fn build_icon_coff_x64(ico_bytes: &[u8]) -> Option<Vec<u8>> {
    let frames = parse_ico(ico_bytes)?;
    let n = frames.len();

    // Build RT_GROUP_ICON payload (GRPICONDIR + N * GRPICONDIRENTRY)
    let mut group_data = Vec::with_capacity(6 + n * 14);
    group_data.extend_from_slice(&0u16.to_le_bytes());
    group_data.extend_from_slice(&1u16.to_le_bytes());
    group_data.extend_from_slice(&(n as u16).to_le_bytes());
    for (i, f) in frames.iter().enumerate() {
        group_data.push(f.width);
        group_data.push(f.height);
        group_data.push(f.color_count);
        group_data.push(f.reserved);
        group_data.extend_from_slice(&f.planes.to_le_bytes());
        group_data.extend_from_slice(&f.bit_count.to_le_bytes());
        group_data.extend_from_slice(&(f.data.len() as u32).to_le_bytes());
        group_data.extend_from_slice(&((i + 1) as u16).to_le_bytes()); // nID
    }

    // Calculate exact offsets inside `.rsrc`:
    // 1. Root dir (2 entries: RT_ICON=3, RT_GROUP_ICON=14): 16 + 2*8 = 32 bytes
    let off_root = 0u32;
    let off_rt_icon = off_root + 32;
    // 2. RT_ICON name/id dir (N entries): 16 + N*8
    let off_rt_group = off_rt_icon + (16 + n * 8) as u32;
    // 3. RT_GROUP_ICON name/id dir (1 entry): 16 + 8 = 24
    let off_lang_dirs = off_rt_group + 24;
    // 4. (N + 1) language dirs, each 1 entry = 24 bytes
    let off_data_entries = off_lang_dirs + ((n + 1) * 24) as u32;
    // 5. (N + 1) IMAGE_RESOURCE_DATA_ENTRY structs, each 16 bytes
    let off_raw_data_start = off_data_entries + ((n + 1) * 16) as u32;

    let mut rsrc = Vec::new();
    const SUBDIR: u32 = 0x8000_0000;

    // Root directory
    push_dir(&mut rsrc, &[(3, SUBDIR | off_rt_icon), (14, SUBDIR | off_rt_group)]);

    // RT_ICON directory (IDs 1..=N)
    let icon_entries: Vec<(u32, u32)> = (0..n)
        .map(|i| ((i + 1) as u32, SUBDIR | (off_lang_dirs + (i * 24) as u32)))
        .collect();
    push_dir(&mut rsrc, &icon_entries);

    // RT_GROUP_ICON directory (ID 1)
    push_dir(
        &mut rsrc,
        &[(1, SUBDIR | (off_lang_dirs + (n * 24) as u32))],
    );

    // Language directories (0x0409 = en-US) pointing to DATA_ENTRY structs
    for i in 0..=n {
        let data_entry_off = off_data_entries + (i * 16) as u32;
        push_dir(&mut rsrc, &[(0x0409, data_entry_off)]);
    }

    // Reserve space for DATA_ENTRY structs and track their offsets for relocations
    let mut relocs: Vec<u32> = Vec::with_capacity(n + 1);
    let mut cur_data_off = off_raw_data_start;

    for f in &frames {
        let entry_pos = rsrc.len() as u32;
        relocs.push(entry_pos); // RVA field is at offset +0 of IMAGE_RESOURCE_DATA_ENTRY
        rsrc.extend_from_slice(&cur_data_off.to_le_bytes()); // OffsetToData (relocated via ADDR32NB)
        rsrc.extend_from_slice(&(f.data.len() as u32).to_le_bytes()); // Size
        rsrc.extend_from_slice(&0u32.to_le_bytes()); // CodePage
        rsrc.extend_from_slice(&0u32.to_le_bytes()); // Reserved
        cur_data_off += ((f.data.len() + 3) & !3) as u32;
    }

    // Group icon DATA_ENTRY
    {
        let entry_pos = rsrc.len() as u32;
        relocs.push(entry_pos);
        rsrc.extend_from_slice(&cur_data_off.to_le_bytes());
        rsrc.extend_from_slice(&(group_data.len() as u32).to_le_bytes());
        rsrc.extend_from_slice(&0u32.to_le_bytes());
        rsrc.extend_from_slice(&0u32.to_le_bytes());
    }

    // Append raw icon frame data (4-byte aligned) + group icon payload
    for f in &frames {
        rsrc.extend_from_slice(f.data);
        while rsrc.len() % 4 != 0 {
            rsrc.push(0);
        }
    }
    rsrc.extend_from_slice(&group_data);
    while rsrc.len() % 4 != 0 {
        rsrc.push(0);
    }

    // Assemble x86_64 COFF object file
    let ptr_raw_data = 20u32 + 40u32; // COFF header + 1 section header
    let ptr_relocs = ptr_raw_data + rsrc.len() as u32;
    let ptr_symtab = ptr_relocs + (relocs.len() * 10) as u32;

    let mut coff = Vec::with_capacity(ptr_symtab as usize + 22);

    // COFF File Header (20 bytes)
    coff.extend_from_slice(&0x8664u16.to_le_bytes()); // Machine: AMD64
    coff.extend_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    coff.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    coff.extend_from_slice(&ptr_symtab.to_le_bytes()); // PointerToSymbolTable
    coff.extend_from_slice(&1u32.to_le_bytes()); // NumberOfSymbols
    coff.extend_from_slice(&0u16.to_le_bytes()); // SizeOfOptionalHeader
    coff.extend_from_slice(&0u16.to_le_bytes()); // Characteristics

    // Section Header: .rsrc (40 bytes)
    coff.extend_from_slice(b".rsrc\0\0\0");
    coff.extend_from_slice(&0u32.to_le_bytes()); // VirtualSize
    coff.extend_from_slice(&0u32.to_le_bytes()); // VirtualAddress
    coff.extend_from_slice(&(rsrc.len() as u32).to_le_bytes()); // SizeOfRawData
    coff.extend_from_slice(&ptr_raw_data.to_le_bytes()); // PointerToRawData
    coff.extend_from_slice(&ptr_relocs.to_le_bytes()); // PointerToRelocations
    coff.extend_from_slice(&0u32.to_le_bytes()); // PointerToLinenumbers
    coff.extend_from_slice(&(relocs.len() as u16).to_le_bytes()); // NumberOfRelocations
    coff.extend_from_slice(&0u16.to_le_bytes()); // NumberOfLinenumbers
    coff.extend_from_slice(&0x4000_0040u32.to_le_bytes()); // CNT_INITIALIZED_DATA | MEM_READ

    // Section raw data
    coff.extend_from_slice(&rsrc);

    // Relocations (IMAGE_REL_AMD64_ADDR32NB = 3, SymbolTableIndex = 0)
    for r_off in relocs {
        coff.extend_from_slice(&r_off.to_le_bytes());
        coff.extend_from_slice(&0u32.to_le_bytes()); // SymbolTableIndex = 0 (.rsrc)
        coff.extend_from_slice(&0x0003u16.to_le_bytes()); // IMAGE_REL_AMD64_ADDR32NB
    }

    // Symbol Table (1 symbol: `.rsrc`, 18 bytes)
    coff.extend_from_slice(b".rsrc\0\0\0");
    coff.extend_from_slice(&0u32.to_le_bytes()); // Value
    coff.extend_from_slice(&1i16.to_le_bytes()); // SectionNumber (1-based)
    coff.extend_from_slice(&0u16.to_le_bytes()); // Type
    coff.push(3); // StorageClass: IMAGE_SYM_CLASS_STATIC
    coff.push(0); // NumberOfAuxSymbols

    // Empty String Table (4 bytes)
    coff.extend_from_slice(&4u32.to_le_bytes());

    Some(coff)
}
