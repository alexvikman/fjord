//! Keyboard input encoding into ANSI/VT escape sequences.

use alacritty_terminal::term::TermMode;

/// Normalized modifier flags for terminal keyboard encoding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyModifiers {
    pub shift: bool,
    pub control: bool,
    pub alt: bool,
    pub platform: bool,
}

impl KeyModifiers {
    fn xterm_param(self) -> u8 {
        let mut param = 1u8;
        if self.shift {
            param += 1;
        }
        if self.alt {
            param += 2;
        }
        if self.control {
            param += 4;
        }
        param
    }

    fn has_term_modifier(self) -> bool {
        self.shift || self.alt || self.control
    }
}

/// Encode a key press into bytes suitable for writing to a PTY.
///
/// `key` is the logical GPUI key name (e.g. `"enter"`, `"up"`, `"a"`, `"f5"`).
/// `key_char` is the OS-produced text for the key event, if any (e.g. `"A"`, `"@"`, `"ö"`).
pub fn encode_key(
    key: &str,
    key_char: Option<&str>,
    modifiers: KeyModifiers,
    mode: TermMode,
) -> Option<Vec<u8>> {
    // Platform (Cmd on macOS, Win on Windows) shortcuts belong to the app, not the PTY.
    if modifiers.platform {
        return None;
    }

    let app_cursor = mode.contains(TermMode::APP_CURSOR);
    let mod_param = modifiers.xterm_param();

    match key {
        "enter" => {
            if modifiers.alt {
                return Some(b"\x1b\r".to_vec());
            }
            return Some(b"\r".to_vec());
        }
        "tab" => {
            if modifiers.shift {
                return Some(b"\x1b[Z".to_vec());
            }
            return Some(b"\t".to_vec());
        }
        "backspace" => {
            if modifiers.control {
                return Some(vec![0x08]);
            }
            if modifiers.alt {
                return Some(vec![0x1b, 0x7f]);
            }
            return Some(vec![0x7f]);
        }
        "escape" => {
            return Some(vec![0x1b]);
        }
        "space" => {
            if modifiers.control {
                return Some(vec![0x00]);
            }
            if modifiers.alt {
                return Some(b"\x1b ".to_vec());
            }
            return Some(b" ".to_vec());
        }
        "up" => return Some(encode_cursor_key(b'A', app_cursor, mod_param)),
        "down" => return Some(encode_cursor_key(b'B', app_cursor, mod_param)),
        "right" => return Some(encode_cursor_key(b'C', app_cursor, mod_param)),
        "left" => return Some(encode_cursor_key(b'D', app_cursor, mod_param)),
        "home" => return Some(encode_cursor_key(b'H', app_cursor, mod_param)),
        "end" => return Some(encode_cursor_key(b'F', app_cursor, mod_param)),
        "insert" => return Some(encode_tilde_key(2, mod_param)),
        "delete" => return Some(encode_tilde_key(3, mod_param)),
        "pageup" => return Some(encode_tilde_key(5, mod_param)),
        "pagedown" => return Some(encode_tilde_key(6, mod_param)),
        "f1" => return Some(encode_ss3_or_csi_f_key(b'P', mod_param)),
        "f2" => return Some(encode_ss3_or_csi_f_key(b'Q', mod_param)),
        "f3" => return Some(encode_ss3_or_csi_f_key(b'R', mod_param)),
        "f4" => return Some(encode_ss3_or_csi_f_key(b'S', mod_param)),
        "f5" => return Some(encode_tilde_key(15, mod_param)),
        "f6" => return Some(encode_tilde_key(17, mod_param)),
        "f7" => return Some(encode_tilde_key(18, mod_param)),
        "f8" => return Some(encode_tilde_key(19, mod_param)),
        "f9" => return Some(encode_tilde_key(20, mod_param)),
        "f10" => return Some(encode_tilde_key(21, mod_param)),
        "f11" => return Some(encode_tilde_key(23, mod_param)),
        "f12" => return Some(encode_tilde_key(24, mod_param)),
        _ => {}
    }

    // Handle Control + single ASCII character.
    if modifiers.control {
        if let Some(ctrl_byte) = encode_control_char(key, modifiers.shift) {
            if modifiers.alt {
                return Some(vec![0x1b, ctrl_byte]);
            }
            return Some(vec![ctrl_byte]);
        }
    }

    // Handle Alt/Option + key when OS didn't synthesize a composed character (e.g. Option as Meta).
    if modifiers.alt {
        if let Some(text) = key_char {
            // If the OS produced a non-ASCII composed character (common on macOS international layouts
            // like Option+2 -> @ or Option+7 -> | on Swedish keyboards), forward it directly!
            if !text.is_empty() && !text.is_ascii() {
                return Some(text.as_bytes().to_vec());
            }
            if text.len() == 1 {
                let ch = text.as_bytes()[0];
                // On macOS, layouts like Swedish/German produce ASCII symbols via Option (e.g. |, @, [, ], {, }, ~, \).
                if matches!(
                    ch,
                    b'@' | b'|' | b'[' | b']' | b'{' | b'}' | b'~' | b'\\' | b'$' | b'#'
                ) {
                    return Some(vec![ch]);
                }
            }
        }
        if key.len() == 1 {
            let b = key.as_bytes()[0];
            let effective = if modifiers.shift {
                b.to_ascii_uppercase()
            } else {
                b
            };
            return Some(vec![0x1b, effective]);
        }
    }

    // Normal text input.
    if let Some(text) = key_char {
        if !text.is_empty() {
            return Some(text.as_bytes().to_vec());
        }
    }

    if !modifiers.has_term_modifier() && key.len() == 1 {
        return Some(key.as_bytes().to_vec());
    }

    None
}

fn encode_cursor_key(code: u8, app_cursor: bool, mod_param: u8) -> Vec<u8> {
    if mod_param > 1 {
        format!("\x1b[1;{mod_param}{}", code as char).into_bytes()
    } else if app_cursor {
        vec![0x1b, b'O', code]
    } else {
        vec![0x1b, b'[', code]
    }
}

fn encode_ss3_or_csi_f_key(code: u8, mod_param: u8) -> Vec<u8> {
    if mod_param > 1 {
        format!("\x1b[1;{mod_param}{}", code as char).into_bytes()
    } else {
        vec![0x1b, b'O', code]
    }
}

fn encode_tilde_key(num: u8, mod_param: u8) -> Vec<u8> {
    if mod_param > 1 {
        format!("\x1b[{num};{mod_param}~").into_bytes()
    } else {
        format!("\x1b[{num}~").into_bytes()
    }
}

fn encode_control_char(key: &str, shift: bool) -> Option<u8> {
    if key.len() != 1 {
        return None;
    }
    let ch = key.as_bytes()[0];
    match ch {
        b'a'..=b'z' => Some(ch - b'a' + 1),
        b'A'..=b'Z' => Some(ch - b'A' + 1),
        b'@' | b'2' if shift || ch == b'@' => Some(0x00),
        b'[' => Some(0x1b),
        b'\\' => Some(0x1c),
        b']' => Some(0x1d),
        b'^' | b'6' => Some(0x1e),
        b'_' | b'-' | b'/' => Some(0x1f),
        b'?' => Some(0x7f),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_control_c_and_d() {
        let ctrl = KeyModifiers {
            control: true,
            ..Default::default()
        };
        assert_eq!(encode_key("c", None, ctrl, TermMode::default()), Some(vec![0x03]));
        assert_eq!(encode_key("d", None, ctrl, TermMode::default()), Some(vec![0x04]));
    }

    #[test]
    fn encodes_arrows_in_normal_and_app_mode() {
        let none = KeyModifiers::default();
        assert_eq!(
            encode_key("up", None, none, TermMode::default()),
            Some(b"\x1b[A".to_vec())
        );
        assert_eq!(
            encode_key("up", None, none, TermMode::APP_CURSOR),
            Some(b"\x1bOA".to_vec())
        );
        let ctrl = KeyModifiers {
            control: true,
            ..Default::default()
        };
        assert_eq!(
            encode_key("right", None, ctrl, TermMode::default()),
            Some(b"\x1b[1;5C".to_vec())
        );
    }

    #[test]
    fn encodes_shift_tab_and_enter() {
        let shift = KeyModifiers {
            shift: true,
            ..Default::default()
        };
        assert_eq!(
            encode_key("tab", None, shift, TermMode::default()),
            Some(b"\x1b[Z".to_vec())
        );
        assert_eq!(
            encode_key("enter", None, KeyModifiers::default(), TermMode::default()),
            Some(b"\r".to_vec())
        );
    }

    #[test]
    fn ignores_platform_shortcuts() {
        let cmd = KeyModifiers {
            platform: true,
            ..Default::default()
        };
        assert_eq!(encode_key("c", Some("c"), cmd, TermMode::default()), None);
    }
}
