//! Windows File Explorer context menu ("Open in Fjord") integration.
//!
//! Combines cleanly with Fjord's per-machine MSI installer (`HKLM\Software\Classes\...`):
//! - When installed via MSI (`HKLM`), toggling Off writes a per-user `LegacyDisable` override
//!   under `HKCU\Software\Classes\...` (suppressing the entry without requiring UAC elevation),
//!   and toggling On removes that `HKCU` override so the MSI registration takes effect with zero
//!   duplicate entries.
//! - When running as a portable `.zip` build (or an MSI installed with `INSTALLCONTEXTMENU=0`),
//!   toggling On writes the exact same 3 shell verbs under `HKCU\Software\Classes\...` and
//!   toggling Off removes them cleanly.

#[cfg(any(target_os = "windows", test))]
const CONTEXT_MENU_LABEL: &str = "Open in Fjord";

#[cfg(any(target_os = "windows", test))]
const CONTEXT_MENU_SUBKEYS: [&str; 3] = [
    r"Software\Classes\Directory\Background\shell\Fjord",
    r"Software\Classes\Directory\shell\Fjord",
    r"Software\Classes\Drive\shell\Fjord",
];

/// Format the Explorer shell command string (`"<exe>" tab --cwd "%V\."`).
///
/// Appending `\.` prevents Windows' `CommandLineToArgvW` from treating the trailing backslash of
/// a drive root (`C:\`) as an escape for the closing double quote (`"C:\"` -> `C:"`).
#[cfg(any(target_os = "windows", test))]
pub fn format_context_menu_command(exe_path: &str) -> String {
    format!("\"{exe_path}\" tab --cwd \"%V\\.\"")
}

/// Format the Explorer shell `Icon` registry value (`"<exe>",0`).
#[cfg(any(target_os = "windows", test))]
pub fn format_context_menu_icon(exe_path: &str) -> String {
    format!("\"{exe_path}\",0")
}

/// Returns `true` if the "Open in Fjord" Explorer context menu entry is currently active for this user.
#[cfg(target_os = "windows")]
pub fn explorer_context_menu_enabled() -> bool {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey(CONTEXT_MENU_SUBKEYS[0]) {
        // Explicit per-user suppression of an HKLM MSI registration.
        if key.get_raw_value("LegacyDisable").is_ok() {
            return false;
        }
        if key.open_subkey("command").is_ok() {
            return true;
        }
    }

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    hklm.open_subkey(format!("{}\\command", CONTEXT_MENU_SUBKEYS[0]))
        .is_ok()
}

/// Enable or disable the "Open in Fjord" Explorer context menu entry for the current user
/// without requiring UAC / administrator elevation.
#[cfg(target_os = "windows")]
pub fn set_explorer_context_menu_enabled(enabled: bool) -> Result<(), String> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hklm_installed = hklm
        .open_subkey(format!("{}\\command", CONTEXT_MENU_SUBKEYS[0]))
        .is_ok();

    if enabled {
        if hklm_installed {
            // Remove any per-user LegacyDisable override so the clean MSI HKLM entry shows once.
            for subkey in CONTEXT_MENU_SUBKEYS {
                let _ = hkcu.delete_subkey_all(subkey);
            }
            return Ok(());
        }
        let exe = std::env::current_exe()
            .map_err(|e| format!("Could not resolve Fjord executable path: {e}"))?;
        let exe_str = exe.to_string_lossy();
        let cmd_str = format_context_menu_command(&exe_str);
        let icon_str = format_context_menu_icon(&exe_str);
        for subkey in CONTEXT_MENU_SUBKEYS {
            let (key, _) = hkcu
                .create_subkey(subkey)
                .map_err(|e| format!("Failed to create registry key `{subkey}`: {e}"))?;
            let _ = key.delete_value("LegacyDisable");
            key.set_value("", &CONTEXT_MENU_LABEL)
                .map_err(|e| format!("Failed to set menu label: {e}"))?;
            key.set_value("Icon", &icon_str)
                .map_err(|e| format!("Failed to set menu icon: {e}"))?;
            let (cmd_key, _) = key
                .create_subkey("command")
                .map_err(|e| format!("Failed to create command subkey: {e}"))?;
            cmd_key
                .set_value("", &cmd_str)
                .map_err(|e| format!("Failed to set menu command: {e}"))?;
        }
        Ok(())
    } else if hklm_installed {
        // Suppress the HKLM MSI entry per-user via Windows Shell's standard `LegacyDisable` value.
        for subkey in CONTEXT_MENU_SUBKEYS {
            let _ = hkcu.delete_subkey_all(subkey);
            let (key, _) = hkcu
                .create_subkey(subkey)
                .map_err(|e| format!("Failed to write per-user override `{subkey}`: {e}"))?;
            key.set_value("LegacyDisable", &"")
                .map_err(|e| format!("Failed to set LegacyDisable: {e}"))?;
        }
        Ok(())
    } else {
        for subkey in CONTEXT_MENU_SUBKEYS {
            let _ = hkcu.delete_subkey_all(subkey);
        }
        Ok(())
    }
}

#[cfg(not(target_os = "windows"))]
pub fn explorer_context_menu_enabled() -> bool {
    false
}

#[cfg(not(target_os = "windows"))]
pub fn set_explorer_context_menu_enabled(_enabled: bool) -> Result<(), String> {
    Err("File Explorer context menu integration is only available on Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_explorer_context_menu_command_and_icon_safely() {
        let exe = r"C:\Program Files\Fjord\fjord.exe";
        assert_eq!(
            format_context_menu_command(exe),
            r#""C:\Program Files\Fjord\fjord.exe" tab --cwd "%V\.""#
        );
        assert_eq!(
            format_context_menu_icon(exe),
            r#""C:\Program Files\Fjord\fjord.exe",0"#
        );
        assert_eq!(CONTEXT_MENU_LABEL, "Open in Fjord");
        assert_eq!(CONTEXT_MENU_SUBKEYS.len(), 3);
    }
}
