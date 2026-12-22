//! Keyboard and mouse input encoding into ANSI/VT, extended `CSI u`, and SGR/X10 mouse sequences.

use alacritty_terminal::term::TermMode;

/// Mouse button for terminal mouse reporting (`DEC 1000/1002/1003/1006`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
    WheelUp,
    WheelDown,
    WheelLeft,
    WheelRight,
    None,
}

/// Controls how the Option / Alt key behaves for printable keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OptionAsAlt {
    /// Forward OS-composed international symbols (`@`, `|`, `[`, `]`, `{`, `}`, `~`, `\`, non-ASCII)
    /// while treating remaining Option+key combinations as Meta (`ESC` / `CSI u`).
    #[default]
    Smart,
    /// Always treat Option / Alt as Meta (`ESC` / `CSI u`), ignoring OS-composed characters.
    Always,
    /// Always let the OS compose Option characters and dead keys (never synthesize `ESC`).
    Never,
}

impl OptionAsAlt {
    pub fn from_config(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "always" | "true" => Self::Always,
            "never" | "false" => Self::Never,
            _ => Self::Smart,
        }
    }
}

/// Kind of terminal mouse event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseEventKind {
    Press,
    Release,
    Drag,
    Move,
}

/// Returns `true` when the active terminal application has enabled mouse tracking.
pub fn is_mouse_reporting_mode(mode: TermMode) -> bool {
    mode.intersects(TermMode::MOUSE_MODE)
}

/// Encode a mouse event into SGR (`DEC 1006`) or legacy X10/normal terminal escape bytes.
///
/// `col` and `row` are 0-based viewport coordinates. Returns `None` if the current `mode`
/// does not request this kind of mouse event.
pub fn encode_mouse_event(
    mode: TermMode,
    button: MouseButton,
    kind: MouseEventKind,
    col: usize,
    row: usize,
    modifiers: KeyModifiers,
) -> Option<Vec<u8>> {
    if !mode.intersects(TermMode::MOUSE_MODE) {
        return None;
    }

    match kind {
        MouseEventKind::Press => {}
        MouseEventKind::Release => {
            if matches!(
                button,
                MouseButton::WheelUp
                    | MouseButton::WheelDown
                    | MouseButton::WheelLeft
                    | MouseButton::WheelRight
                    | MouseButton::None
            ) {
                return None;
            }
        }
        MouseEventKind::Drag => {
            if !mode.intersects(TermMode::MOUSE_DRAG | TermMode::MOUSE_MOTION) {
                return None;
            }
        }
        MouseEventKind::Move => {
            if !mode.contains(TermMode::MOUSE_MOTION) {
                return None;
            }
        }
    }

    let mut cb: u8 = match button {
        MouseButton::Left => 0,
        MouseButton::Middle => 1,
        MouseButton::Right => 2,
        MouseButton::None => 3,
        MouseButton::WheelUp => 64,
        MouseButton::WheelDown => 65,
        MouseButton::WheelLeft => 66,
        MouseButton::WheelRight => 67,
    };

    if matches!(kind, MouseEventKind::Drag | MouseEventKind::Move) {
        cb |= 32;
    }
    if modifiers.shift {
        cb |= 4;
    }
    if modifiers.alt {
        cb |= 8;
    }
    if modifiers.control {
        cb |= 16;
    }

    if mode.contains(TermMode::SGR_MOUSE) {
        let suffix = if kind == MouseEventKind::Release {
            'm'
        } else {
            'M'
        };
        Some(
            format!(
                "\x1b[<{cb};{};{}{suffix}",
                col.saturating_add(1),
                row.saturating_add(1)
            )
            .into_bytes(),
        )
    } else {
        // Legacy X10 / normal reporting only encodes 1-based coordinates up to 223 (223 + 32 = 255).
        if col >= 223 || row >= 223 {
            return None;
        }
        if kind == MouseEventKind::Release {
            // Release in legacy mode uses button code 3 while preserving modifier bits.
            cb = (cb & !0b11) | 3;
        }
        Some(vec![
            0x1b,
            b'[',
            b'M',
            cb.saturating_add(32),
            (col + 1) as u8 + 32,
            (row + 1) as u8 + 32,
        ])
    }
}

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

/// Encode a key press into bytes suitable for writing to a PTY using default `OptionAsAlt::Smart`.
pub fn encode_key(
    key: &str,
    key_char: Option<&str>,
    modifiers: KeyModifiers,
    mode: TermMode,
) -> Option<Vec<u8>> {
    encode_key_with_options(key, key_char, modifiers, mode, OptionAsAlt::Smart)
}

/// Returns `true` when `key_down` should leave the keystroke unhandled so the OS text input
/// system (`NSTextInputContext` on macOS, `TranslateMessage` / IME on Windows) can compose dead
/// keys (`~`, `´`, `` ` ``, `¨`, `^`), international characters, and IME preedit natively and
/// deliver the resulting UTF-8 via `InputHandler::replace_text_in_range`.
pub fn should_defer_to_os_text_input(
    key: &str,
    key_char: Option<&str>,
    modifiers: KeyModifiers,
    mode: TermMode,
    option_as_alt: OptionAsAlt,
) -> bool {
    if modifiers.platform || mode.contains(TermMode::REPORT_ALL_KEYS_AS_ESC) {
        return false;
    }

    if matches!(
        key,
        "enter"
            | "tab"
            | "backspace"
            | "escape"
            | "up"
            | "down"
            | "left"
            | "right"
            | "home"
            | "end"
            | "insert"
            | "delete"
            | "pageup"
            | "pagedown"
            | "f1"
            | "f2"
            | "f3"
            | "f4"
            | "f5"
            | "f6"
            | "f7"
            | "f8"
            | "f9"
            | "f10"
            | "f11"
            | "f12"
    ) {
        return false;
    }

    // Plain / shifted Space must flow through OS text input so pending dead keys (e.g. `~` +
    // Space -> `~` on Nordic/European macOS and Windows layouts) commit cleanly.
    if key == "space" {
        return !modifiers.control && !modifiers.alt;
    }

    // AltGr (`Ctrl+Alt` producing a printable or dead-key character on European Windows layouts).
    if modifiers.control && modifiers.alt {
        return key_char.is_some_and(|text| !text.is_empty() && !text.chars().any(|c| c.is_control()))
            && (cfg!(target_os = "windows") || option_as_alt != OptionAsAlt::Always);
    }

    if modifiers.control {
        return false;
    }

    if modifiers.alt {
        return match option_as_alt {
            OptionAsAlt::Always => false,
            OptionAsAlt::Never => true,
            OptionAsAlt::Smart => match key_char {
                Some(text) if !text.is_empty() && !text.is_ascii() => true,
                Some(text) if text.len() == 1 => matches!(
                    text.as_bytes()[0],
                    b'@' | b'|'
                        | b'['
                        | b']'
                        | b'{'
                        | b'}'
                        | b'~'
                        | b'\\'
                        | b'$'
                        | b'#'
                        | b'^'
                        | b'`'
                ),
                None => matches!(key, "¨" | "´" | "`" | "^" | "~" | "dead"),
                _ => false,
            },
        };
    }

    true
}

/// Encode a key press into bytes suitable for writing to a PTY.
///
/// `key` is the logical GPUI key name (e.g. `"enter"`, `"up"`, `"a"`, `"f5"`).
/// `key_char` is the OS-produced text for the key event, if any (e.g. `"A"`, `"@"`, `"ö"`).
pub fn encode_key_with_options(
    key: &str,
    key_char: Option<&str>,
    modifiers: KeyModifiers,
    mode: TermMode,
    option_as_alt: OptionAsAlt,
) -> Option<Vec<u8>> {
    // Platform (Cmd on macOS, Win on Windows) shortcuts belong to the app, not the PTY.
    if modifiers.platform {
        return None;
    }
    // Alt+F4 closes the active window on Windows; never swallow it in the PTY.
    if cfg!(target_os = "windows")
        && modifiers.alt
        && !modifiers.control
        && !modifiers.shift
        && key.eq_ignore_ascii_case("f4")
    {
        return None;
    }

    let app_cursor = mode.contains(TermMode::APP_CURSOR);
    let mod_param = modifiers.xterm_param();
    let disambiguate = mode.contains(TermMode::DISAMBIGUATE_ESC_CODES);
    let report_all = mode.contains(TermMode::REPORT_ALL_KEYS_AS_ESC);
    let csi_u_active = disambiguate || report_all;

    match key {
        "enter" => {
            if csi_u_active && (report_all || modifiers.has_term_modifier()) {
                return Some(encode_csi_u(13, mod_param));
            }
            if modifiers.alt {
                return Some(b"\x1b\r".to_vec());
            }
            return Some(b"\r".to_vec());
        }
        "tab" => {
            if csi_u_active && (report_all || modifiers.has_term_modifier()) {
                return Some(encode_csi_u(9, mod_param));
            }
            if modifiers.shift {
                return Some(b"\x1b[Z".to_vec());
            }
            return Some(b"\t".to_vec());
        }
        "backspace" => {
            if csi_u_active && (report_all || modifiers.has_term_modifier()) {
                return Some(encode_csi_u(127, mod_param));
            }
            if modifiers.control && modifiers.alt {
                return Some(vec![0x1b, 0x08]);
            }
            if modifiers.control {
                return Some(vec![0x08]);
            }
            if modifiers.alt {
                return Some(vec![0x1b, 0x7f]);
            }
            return Some(vec![0x7f]);
        }
        "escape" => {
            if csi_u_active {
                return Some(encode_csi_u(27, mod_param));
            }
            return Some(vec![0x1b]);
        }
        "space" => {
            if csi_u_active && (report_all || modifiers.control || modifiers.alt) {
                return Some(encode_csi_u(32, mod_param));
            }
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

    // Handle AltGr (`Ctrl+Alt` producing a printable composed character such as `@`, `{`, `[`,
    // `]`, `}`, `\`, `|`, `~`, `$`, `€` on Nordic/European Windows keyboards) BEFORE the generic
    // Control/CSI-u branches intercept it.
    if modifiers.control
        && modifiers.alt
        && let Some(text) = key_char
        && !text.is_empty()
        && !text.chars().any(|c| c.is_control())
        && (cfg!(target_os = "windows") || option_as_alt != OptionAsAlt::Always)
    {
        return Some(text.as_bytes().to_vec());
    }

    // Handle Control + single ASCII character (CSI u when extended keyboard protocol is active).
    if modifiers.control {
        if csi_u_active
            && let Some(cp) = base_key_codepoint(key)
        {
            return Some(encode_csi_u(cp, mod_param));
        }
        if let Some(ctrl_byte) = encode_control_char(key, modifiers.shift) {
            if modifiers.alt {
                return Some(vec![0x1b, ctrl_byte]);
            }
            return Some(vec![ctrl_byte]);
        }
    }

    // Handle Alt/Option + key according to `option_as_alt`.
    if modifiers.alt {
        match option_as_alt {
            OptionAsAlt::Never => {
                if let Some(text) = key_char
                    && !text.is_empty()
                {
                    return Some(text.as_bytes().to_vec());
                }
                // Let the OS handle dead keys / IME composition when Option is not Meta.
                return None;
            }
            OptionAsAlt::Smart => {
                if let Some(text) = key_char {
                    // Forward non-ASCII composed characters (e.g. macOS international layouts).
                    if !text.is_empty() && !text.is_ascii() {
                        return Some(text.as_bytes().to_vec());
                    }
                    if text.len() == 1 {
                        let ch = text.as_bytes()[0];
                        // On macOS, layouts like Swedish/German produce ASCII symbols via Option
                        // (e.g. |, @, [, ], {, }, ~, \, ^, `).
                        if matches!(
                            ch,
                            b'@' | b'|'
                                | b'['
                                | b']'
                                | b'{'
                                | b'}'
                                | b'~'
                                | b'\\'
                                | b'$'
                                | b'#'
                                | b'^'
                                | b'`'
                        ) {
                            return Some(vec![ch]);
                        }
                    }
                } else if matches!(key, "¨" | "´" | "`" | "^" | "~" | "dead") {
                    // Dead key starting a composition (e.g. Option+¨ -> ~ on Swedish macOS);
                    // let the OS input handler complete it.
                    return None;
                }
            }
            OptionAsAlt::Always => {}
        }
        if csi_u_active
            && let Some(cp) = base_key_codepoint(key)
        {
            return Some(encode_csi_u(cp, mod_param));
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

    // In REPORT_ALL_KEYS_AS_ESCAPE_CODES mode, encode plain printable keys as CSI u too.
    if report_all
        && let Some(cp) = key_char
            .and_then(|s| {
                let mut chars = s.chars();
                match (chars.next(), chars.next()) {
                    (Some(c), None) if !c.is_control() => Some(c as u32),
                    _ => None,
                }
            })
            .or_else(|| base_key_codepoint(key))
    {
        return Some(encode_csi_u(cp, mod_param));
    }

    // Normal text input (defer dead keys with `key_char == None` to OS IME input handler).
    if let Some(text) = key_char
        && !text.is_empty()
    {
        return Some(text.as_bytes().to_vec());
    }

    if !modifiers.has_term_modifier()
        && key.len() == 1
        && !matches!(key, "`" | "^" | "~")
    {
        return Some(key.as_bytes().to_vec());
    }

    None
}

fn encode_csi_u(codepoint: u32, mod_param: u8) -> Vec<u8> {
    if mod_param > 1 {
        format!("\x1b[{codepoint};{mod_param}u").into_bytes()
    } else {
        format!("\x1b[{codepoint}u").into_bytes()
    }
}

fn base_key_codepoint(key: &str) -> Option<u32> {
    let mut chars = key.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if !c.is_control() => Some(c.to_ascii_lowercase() as u32),
        _ => None,
    }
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

fn encode_control_char(key: &str, _shift: bool) -> Option<u8> {
    if key.len() != 1 {
        return None;
    }
    let ch = key.as_bytes()[0];
    match ch {
        b'a'..=b'z' => Some(ch - b'a' + 1),
        b'A'..=b'Z' => Some(ch - b'A' + 1),
        b'@' | b'2' => Some(0x00),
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

    #[test]
    fn encodes_extended_csi_u_keys_when_disambiguate_enabled() {
        let mode = TermMode::DISAMBIGUATE_ESC_CODES;
        let shift = KeyModifiers {
            shift: true,
            ..Default::default()
        };
        let ctrl = KeyModifiers {
            control: true,
            ..Default::default()
        };
        let ctrl_shift = KeyModifiers {
            control: true,
            shift: true,
            ..Default::default()
        };

        assert_eq!(encode_key("enter", None, shift, mode), Some(b"\x1b[13;2u".to_vec()));
        assert_eq!(encode_key("enter", None, KeyModifiers::default(), mode), Some(b"\r".to_vec()));
        assert_eq!(encode_key("escape", None, KeyModifiers::default(), mode), Some(b"\x1b[27u".to_vec()));
        assert_eq!(encode_key("i", None, ctrl, mode), Some(b"\x1b[105;5u".to_vec()));
        assert_eq!(encode_key("m", None, ctrl, mode), Some(b"\x1b[109;5u".to_vec()));
        assert_eq!(encode_key("[", None, ctrl, mode), Some(b"\x1b[91;5u".to_vec()));
        assert_eq!(encode_key("c", None, ctrl_shift, mode), Some(b"\x1b[99;6u".to_vec()));
    }

    #[test]
    fn encodes_sgr_and_legacy_mouse_events() {
        let sgr_mode = TermMode::MOUSE_REPORT_CLICK | TermMode::MOUSE_DRAG | TermMode::SGR_MOUSE;
        let none = KeyModifiers::default();

        assert_eq!(
            encode_mouse_event(sgr_mode, MouseButton::Left, MouseEventKind::Press, 9, 4, none),
            Some(b"\x1b[<0;10;5M".to_vec())
        );
        assert_eq!(
            encode_mouse_event(sgr_mode, MouseButton::Left, MouseEventKind::Release, 9, 4, none),
            Some(b"\x1b[<0;10;5m".to_vec())
        );
        assert_eq!(
            encode_mouse_event(sgr_mode, MouseButton::Left, MouseEventKind::Drag, 10, 4, none),
            Some(b"\x1b[<32;11;5M".to_vec())
        );
        assert_eq!(
            encode_mouse_event(sgr_mode, MouseButton::WheelUp, MouseEventKind::Press, 9, 4, none),
            Some(b"\x1b[<64;10;5M".to_vec())
        );
        // Move without MOUSE_MOTION should be ignored.
        assert_eq!(
            encode_mouse_event(sgr_mode, MouseButton::None, MouseEventKind::Move, 9, 4, none),
            None
        );

        // Legacy X10 encoding.
        let x10_mode = TermMode::MOUSE_REPORT_CLICK;
        assert_eq!(
            encode_mouse_event(x10_mode, MouseButton::Left, MouseEventKind::Press, 0, 0, none),
            Some(vec![0x1b, b'[', b'M', 32, 33, 33])
        );
        // Horizontal SGR wheel scroll (66 = left, 67 = right).
        assert_eq!(
            encode_mouse_event(sgr_mode, MouseButton::WheelLeft, MouseEventKind::Press, 9, 4, none),
            Some(b"\x1b[<66;10;5M".to_vec())
        );
        assert_eq!(
            encode_mouse_event(sgr_mode, MouseButton::WheelRight, MouseEventKind::Press, 9, 4, none),
            Some(b"\x1b[<67;10;5M".to_vec())
        );
    }

    #[test]
    fn respects_option_as_alt_modes() {
        let alt = KeyModifiers {
            alt: true,
            ..Default::default()
        };
        // Smart mode keeps Swedish Option+2 -> `@`, while Always sends ESC+2.
        assert_eq!(
            encode_key_with_options("2", Some("@"), alt, TermMode::default(), OptionAsAlt::Smart),
            Some(b"@".to_vec())
        );
        assert_eq!(
            encode_key_with_options("2", Some("@"), alt, TermMode::default(), OptionAsAlt::Always),
            Some(b"\x1b2".to_vec())
        );
        // Never mode defers dead keys (`key_char: None`) to OS IME.
        assert_eq!(
            encode_key_with_options("b", None, alt, TermMode::default(), OptionAsAlt::Never),
            None
        );
        // Smart mode sends ESC+b for Option+b when OS composed a non-symbol or ASCII letter.
        assert_eq!(
            encode_key_with_options("b", None, alt, TermMode::default(), OptionAsAlt::Smart),
            Some(b"\x1bb".to_vec())
        );
    }

    #[test]
    fn preserves_altgr_composed_symbols_even_in_csi_u_mode() {
        let altgr = KeyModifiers {
            control: true,
            alt: true,
            ..Default::default()
        };
        // Nordic/European AltGr combinations (e.g. AltGr+e -> €, AltGr+7 -> {, AltGr+2 -> @)
        // must produce the composed character rather than ESC+Ctrl or CSI u.
        assert_eq!(
            encode_key_with_options(
                "e",
                Some("€"),
                altgr,
                TermMode::DISAMBIGUATE_ESC_CODES,
                OptionAsAlt::Smart,
            ),
            Some("€".as_bytes().to_vec())
        );
        assert_eq!(
            encode_key_with_options(
                "7",
                Some("{"),
                altgr,
                TermMode::DISAMBIGUATE_ESC_CODES,
                OptionAsAlt::Smart,
            ),
            Some(b"{".to_vec())
        );
        // Ctrl+Alt+Backspace preserves Meta prefix.
        assert_eq!(
            encode_key("backspace", None, altgr, TermMode::default()),
            Some(vec![0x1b, 0x08])
        );
        // Plain Ctrl+2 sends NUL (0x00).
        let ctrl = KeyModifiers {
            control: true,
            ..Default::default()
        };
        assert_eq!(
            encode_key("2", None, ctrl, TermMode::default()),
            Some(vec![0x00])
        );
    }

    #[test]
    fn defers_dead_keys_and_printable_text_to_os_input_handler() {
        let none = KeyModifiers::default();
        let alt = KeyModifiers {
            alt: true,
            ..Default::default()
        };
        let ctrl = KeyModifiers {
            control: true,
            ..Default::default()
        };

        // Swedish macOS Option+¨ (`~` dead key) and plain dead keys (`´`, `¨`, `^`, `` ` ``)
        // plus Space must defer so macOS/Windows compose `~ + space -> ~` and `~ + a -> ã`.
        assert!(should_defer_to_os_text_input(
            "¨",
            Some("~"),
            alt,
            TermMode::default(),
            OptionAsAlt::Smart
        ));
        assert!(should_defer_to_os_text_input(
            "¨",
            Some("~"),
            alt,
            TermMode::default(),
            OptionAsAlt::Never
        ));
        assert!(!should_defer_to_os_text_input(
            "¨",
            Some("~"),
            alt,
            TermMode::default(),
            OptionAsAlt::Always
        ));
        assert!(should_defer_to_os_text_input(
            "´",
            Some("´"),
            none,
            TermMode::default(),
            OptionAsAlt::Smart
        ));
        assert!(should_defer_to_os_text_input(
            "space",
            Some(" "),
            none,
            TermMode::default(),
            OptionAsAlt::Smart
        ));

        // Control keys, Meta shortcuts, special keys, and Kitty REPORT_ALL must NOT defer.
        assert!(!should_defer_to_os_text_input(
            "c",
            None,
            ctrl,
            TermMode::default(),
            OptionAsAlt::Smart
        ));
        assert!(!should_defer_to_os_text_input(
            "space",
            Some(" "),
            ctrl,
            TermMode::default(),
            OptionAsAlt::Smart
        ));
        assert!(!should_defer_to_os_text_input(
            "space",
            Some(" "),
            alt,
            TermMode::default(),
            OptionAsAlt::Smart
        ));
        assert!(!should_defer_to_os_text_input(
            "b",
            Some("b"),
            alt,
            TermMode::default(),
            OptionAsAlt::Smart
        ));
        assert!(!should_defer_to_os_text_input(
            "enter",
            Some("\n"),
            none,
            TermMode::default(),
            OptionAsAlt::Smart
        ));
        assert!(!should_defer_to_os_text_input(
            "a",
            Some("a"),
            none,
            TermMode::REPORT_ALL_KEYS_AS_ESC,
            OptionAsAlt::Smart
        ));
    }
}
