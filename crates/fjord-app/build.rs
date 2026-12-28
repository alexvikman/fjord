use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../assets/icon.ico");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "macos" {
        println!("cargo:rustc-link-lib=framework=QuickLookUI");
        return;
    }
    if target_os != "windows" || target_env != "msvc" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let ico_path = manifest_dir.join("..").join("..").join("assets").join("icon.ico");
    let ico_bytes = fs::read(&ico_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", ico_path.display()));
    let res_bytes = build_win32_icon_res(&ico_bytes)
        .unwrap_or_else(|e| panic!("failed to encode Win32 icon resource: {e}"));

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let res_path = out_dir.join("fjord-icon.res");
    fs::write(&res_path, res_bytes)
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", res_path.display()));

    println!("cargo:rustc-link-arg-bin=fjord-app={}", res_path.display());
}

/// Encode a standard multi-resolution `.ico` file into a 32-bit Win32 binary `.res` file
/// containing `RT_ICON` entries (IDs 1..=N) and a primary `RT_GROUP_ICON` entry (ID 1).
fn build_win32_icon_res(ico: &[u8]) -> Result<Vec<u8>, String> {
    if ico.len() < 6 {
        return Err("ICO file is shorter than 6-byte header".to_string());
    }
    let reserved = u16::from_le_bytes([ico[0], ico[1]]);
    let ico_type = u16::from_le_bytes([ico[2], ico[3]]);
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    if reserved != 0 || ico_type != 1 || count == 0 {
        return Err(format!(
            "invalid ICO header (reserved={reserved}, type={ico_type}, count={count})"
        ));
    }
    let dir_end = 6 + count * 16;
    if ico.len() < dir_end {
        return Err("ICO file truncated inside directory table".to_string());
    }

    let mut res = Vec::with_capacity(ico.len() + 256);
    // Mandatory 32-byte empty resource header identifying a 32-bit .res file.
    push_res_entry(&mut res, 0, 0, 0, 0, &[]);

    let mut group_icon = Vec::with_capacity(6 + count * 14);
    group_icon.extend_from_slice(&0u16.to_le_bytes());
    group_icon.extend_from_slice(&1u16.to_le_bytes());
    group_icon.extend_from_slice(&(count as u16).to_le_bytes());

    for i in 0..count {
        let entry = &ico[6 + i * 16..6 + (i + 1) * 16];
        let bytes_in_res = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]) as usize;
        let image_offset =
            u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]) as usize;
        let image_end = image_offset
            .checked_add(bytes_in_res)
            .ok_or_else(|| "ICO frame offset overflow".to_string())?;
        if image_end > ico.len() {
            return Err(format!("ICO frame {i} extends past EOF"));
        }

        let icon_id = u16::try_from(i + 1).map_err(|_| "too many ICO frames".to_string())?;
        // RT_ICON = 3
        push_res_entry(&mut res, 3, icon_id, 0x1010, 0x0409, &ico[image_offset..image_end]);

        // GRPICONDIRENTRY: first 12 bytes match ICONDIRENTRY, followed by u16 resource ID.
        group_icon.extend_from_slice(&entry[0..12]);
        group_icon.extend_from_slice(&icon_id.to_le_bytes());
    }

    // RT_GROUP_ICON = 14, ID = 1 (primary executable icon at index 0)
    push_res_entry(&mut res, 14, 1, 0x1030, 0x0409, &group_icon);

    Ok(res)
}

fn push_res_entry(
    out: &mut Vec<u8>,
    res_type: u16,
    res_id: u16,
    memory_flags: u16,
    language_id: u16,
    data: &[u8],
) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // DataSize
    out.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize
    out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // TYPE ordinal marker
    out.extend_from_slice(&res_type.to_le_bytes()); // TYPE id
    out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // NAME ordinal marker
    out.extend_from_slice(&res_id.to_le_bytes()); // NAME id
    out.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    out.extend_from_slice(&memory_flags.to_le_bytes()); // MemoryFlags
    out.extend_from_slice(&language_id.to_le_bytes()); // LanguageId
    out.extend_from_slice(&0u32.to_le_bytes()); // Version
    out.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    out.extend_from_slice(data);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}
