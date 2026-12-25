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
    } else if mode.contains(TermMode::UTF8_MOUSE) {
        // DEC 1005 UTF-8 mouse encoding encodes button + 32 and 1-based coordinates + 32 as
        // UTF-8 codepoints (supporting coordinates up to 2015, i.e., 2015 + 32 = 2047).
        if col >= 2015 || row >= 2015 {
            return None;
        }
        if kind == MouseEventKind::Release {
            cb = (cb & !0b11) | 3;
        }
        let mut out = Vec::with_capacity(9);
        out.extend_from_slice(b"\x1b[M");
        let mut encode_cp = |val: u32| {
            if let Some(ch) = char::from_u32(val) {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        };
        encode_cp(u32::from(cb) + 32);
        encode_cp((col as u32) + 1 + 32);
        encode_cp((row as u32) + 1 + 32);
        Some(out)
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

/// Key event phase for extended keyboard protocol (`REPORT_EVENT_TYPES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyEventKind {
    #[default]
    Press,
    Repeat,
    Release,
}

impl KeyEventKind {
    fn csi_code(self) -> u8 {
        match self {
            Self::Press => 1,
            Self::Repeat => 2,
            Self::Release => 3,
        }
    }
}

/// Options controlling keyboard encoding (`OptionAsAlt`, press/repeat/release phase, and `modifyOtherKeys`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyEncodeOptions {
    pub option_as_alt: OptionAsAlt,
    pub event_kind: KeyEventKind,
    /// Active xterm `modifyOtherKeys` level (`0` = off, `1` = mode 1, `2` = mode 2).
    pub modify_other_keys: u8,
}

/// Encode a key press into bytes suitable for writing to a PTY using default `OptionAsAlt::Smart`.
pub fn encode_key(
    key: &str,
    key_char: Option<&str>,
    modifiers: KeyModifiers,
    mode: TermMode,
) -> Option<Vec<u8>> {
    encode_key_event(key, key_char, modifiers, mode, KeyEncodeOptions::default())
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
    if modifiers.platform
        || mode.contains(TermMode::REPORT_ALL_KEYS_AS_ESC)
        || (mode.contains(TermMode::REPORT_EVENT_TYPES)
            && mode.contains(TermMode::DISAMBIGUATE_ESC_CODES)
            && (modifiers.control || modifiers.alt))
    {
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
            | "f13"
            | "f14"
            | "f15"
            | "f16"
            | "f17"
            | "f18"
            | "f19"
            | "f20"
            | "numpad0"
            | "numpad1"
            | "numpad2"
            | "numpad3"
            | "numpad4"
            | "numpad5"
            | "numpad6"
            | "numpad7"
            | "numpad8"
            | "numpad9"
            | "numpadenter"
            | "numpadadd"
            | "numpadsubtract"
            | "numpadmultiply"
            | "numpaddivide"
            | "numpaddecimal"
            | "numpadequal"
            | "numpadcomma"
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
    encode_key_event(
        key,
        key_char,
        modifiers,
        mode,
        KeyEncodeOptions {
            option_as_alt,
            event_kind: KeyEventKind::Press,
            modify_other_keys: 0,
        },
    )
}

/// Encode a key press, repeat, or release event into bytes suitable for writing to a PTY.
///
/// Supports legacy VT/xterm sequences, `modifyOtherKeys` (`CSI > 4 ; 1/2 m` -> `CSI 27 ; mod ; cp ~`),
/// and full extended `CSI u` keyboard protocol flags (`DISAMBIGUATE_ESC_CODES`,
/// `REPORT_EVENT_TYPES`, `REPORT_ALTERNATE_KEYS`, `REPORT_ALL_KEYS_AS_ESC`, `REPORT_ASSOCIATED_TEXT`).
pub fn encode_key_event(
    key: &str,
    key_char: Option<&str>,
    modifiers: KeyModifiers,
    mode: TermMode,
    opts: KeyEncodeOptions,
) -> Option<Vec<u8>> {
    let option_as_alt = opts.option_as_alt;
    let event_kind = opts.event_kind;
    let mok_level = opts.modify_other_keys;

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
    let report_events = mode.contains(TermMode::REPORT_EVENT_TYPES);
    let csi_u_active = disambiguate || report_all;

    // Key-release events are only emitted when `REPORT_EVENT_TYPES` is active alongside CSI u.
    if event_kind == KeyEventKind::Release && !(report_events && csi_u_active) {
        return None;
    }

    let ev_suffix = if report_events && csi_u_active {
        event_kind
    } else {
        KeyEventKind::Press
    };
    let shifted_cp = if modifiers.shift {
        single_printable_codepoint(key_char)
    } else {
        None
    };

    match key {
        "enter" => {
            if csi_u_active && (report_all || modifiers.has_term_modifier() || ev_suffix != KeyEventKind::Press) {
                return Some(encode_csi_u_ext(13, None, mod_param, ev_suffix, None, mode));
            }
            if !csi_u_active && mok_level >= 1 && modifiers.has_term_modifier() {
                return Some(encode_modify_other_keys(13, mod_param));
            }
            if modifiers.alt {
                return Some(b"\x1b\r".to_vec());
            }
            return Some(b"\r".to_vec());
        }
        "tab" => {
            if csi_u_active && (report_all || modifiers.has_term_modifier() || ev_suffix != KeyEventKind::Press) {
                return Some(encode_csi_u_ext(9, None, mod_param, ev_suffix, None, mode));
            }
            if !csi_u_active
                && ((mok_level >= 1 && (modifiers.control || modifiers.alt))
                    || (mok_level >= 2 && modifiers.shift))
            {
                return Some(encode_modify_other_keys(9, mod_param));
            }
            if modifiers.shift {
                return Some(b"\x1b[Z".to_vec());
            }
            if modifiers.alt {
                return Some(b"\x1b\t".to_vec());
            }
            return Some(b"\t".to_vec());
        }
        "backspace" => {
            if csi_u_active && (report_all || modifiers.has_term_modifier() || ev_suffix != KeyEventKind::Press) {
                return Some(encode_csi_u_ext(127, None, mod_param, ev_suffix, None, mode));
            }
            if !csi_u_active && mok_level >= 2 && modifiers.has_term_modifier() {
                return Some(encode_modify_other_keys(127, mod_param));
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
                return Some(encode_csi_u_ext(27, None, mod_param, ev_suffix, None, mode));
            }
            if mok_level >= 1 && modifiers.has_term_modifier() {
                return Some(encode_modify_other_keys(27, mod_param));
            }
            return Some(vec![0x1b]);
        }
        "space" => {
            let assoc = if !modifiers.control && !modifiers.alt {
                Some(" ")
            } else {
                None
            };
            if csi_u_active
                && (report_all
                    || modifiers.control
                    || modifiers.alt
                    || (report_events && ev_suffix != KeyEventKind::Press))
            {
                return Some(encode_csi_u_ext(32, None, mod_param, ev_suffix, assoc, mode));
            }
            if !csi_u_active
                && ((mok_level >= 2 && modifiers.has_term_modifier())
                    || (mok_level == 1 && modifiers.shift && (modifiers.control || modifiers.alt)))
            {
                return Some(encode_modify_other_keys(32, mod_param));
            }
            if modifiers.control {
                return Some(vec![0x00]);
            }
            if modifiers.alt {
                return Some(b"\x1b ".to_vec());
            }
            return Some(b" ".to_vec());
        }
        "up" => return Some(encode_cursor_key(b'A', app_cursor, mod_param, ev_suffix)),
        "down" => return Some(encode_cursor_key(b'B', app_cursor, mod_param, ev_suffix)),
        "right" => return Some(encode_cursor_key(b'C', app_cursor, mod_param, ev_suffix)),
        "left" => return Some(encode_cursor_key(b'D', app_cursor, mod_param, ev_suffix)),
        "home" => return Some(encode_cursor_key(b'H', app_cursor, mod_param, ev_suffix)),
        "end" => return Some(encode_cursor_key(b'F', app_cursor, mod_param, ev_suffix)),
        "insert" => return Some(encode_tilde_key(2, mod_param, ev_suffix)),
        "delete" => return Some(encode_tilde_key(3, mod_param, ev_suffix)),
        "pageup" => return Some(encode_tilde_key(5, mod_param, ev_suffix)),
        "pagedown" => return Some(encode_tilde_key(6, mod_param, ev_suffix)),
        "f1" => return Some(encode_ss3_or_csi_f_key(b'P', mod_param, ev_suffix)),
        "f2" => return Some(encode_ss3_or_csi_f_key(b'Q', mod_param, ev_suffix)),
        "f3" => return Some(encode_ss3_or_csi_f_key(b'R', mod_param, ev_suffix)),
        "f4" => return Some(encode_ss3_or_csi_f_key(b'S', mod_param, ev_suffix)),
        "f5" => return Some(encode_tilde_key(15, mod_param, ev_suffix)),
        "f6" => return Some(encode_tilde_key(17, mod_param, ev_suffix)),
        "f7" => return Some(encode_tilde_key(18, mod_param, ev_suffix)),
        "f8" => return Some(encode_tilde_key(19, mod_param, ev_suffix)),
        "f9" => return Some(encode_tilde_key(20, mod_param, ev_suffix)),
        "f10" => return Some(encode_tilde_key(21, mod_param, ev_suffix)),
        "f11" => return Some(encode_tilde_key(23, mod_param, ev_suffix)),
        "f12" => return Some(encode_tilde_key(24, mod_param, ev_suffix)),
        "f13" => return Some(encode_tilde_key(25, mod_param, ev_suffix)),
        "f14" => return Some(encode_tilde_key(26, mod_param, ev_suffix)),
        "f15" => return Some(encode_tilde_key(28, mod_param, ev_suffix)),
        "f16" => return Some(encode_tilde_key(29, mod_param, ev_suffix)),
        "f17" => return Some(encode_tilde_key(31, mod_param, ev_suffix)),
        "f18" => return Some(encode_tilde_key(32, mod_param, ev_suffix)),
        "f19" => return Some(encode_tilde_key(33, mod_param, ev_suffix)),
        "f20" => return Some(encode_tilde_key(34, mod_param, ev_suffix)),
        numpad_key if numpad_key.starts_with("numpad") => {
            if let Some(bytes) = encode_numpad_key(
                numpad_key,
                mode,
                modifiers,
                mod_param,
                ev_suffix,
                csi_u_active,
                report_all,
            ) {
                return Some(bytes);
            }
        }
        _ => {}
    }

    // Handle AltGr (`Ctrl+Alt` producing a printable composed character such as `@`, `{`, `[`,
    // `]`, `}`, `\`, `|`, `~`, `$`, `€` on Nordic/European Windows keyboards) BEFORE the generic
    // Control/CSI-u branches intercept it.
    if modifiers.control
        && modifiers.alt
        && event_kind != KeyEventKind::Release
        && let Some(text) = key_char
        && !text.is_empty()
        && !text.chars().any(|c| c.is_control())
        && (cfg!(target_os = "windows") || option_as_alt != OptionAsAlt::Always)
    {
        return Some(text.as_bytes().to_vec());
    }

    // Handle Control + single ASCII character (CSI u or modifyOtherKeys when active).
    if modifiers.control {
        if csi_u_active
            && let Some(cp) = base_key_codepoint(key)
        {
            return Some(encode_csi_u_ext(cp, shifted_cp, mod_param, ev_suffix, None, mode));
        }
        if mok_level >= 1
            && let Some(cp) = base_key_codepoint(key)
        {
            let use_mok = if mok_level >= 2 {
                true
            } else {
                // Mode 1: encode keys without a classic unambiguous C0 control mapping (digits,
                // punctuation, Ctrl+Shift+letter, and Ctrl+I/M/[ when shifted).
                modifiers.shift
                    || modifiers.alt
                    || encode_control_char(key, modifiers.shift).is_none()
            };
            if use_mok {
                let effective_cp = if modifiers.shift {
                    shifted_cp.unwrap_or_else(|| {
                        char::from_u32(cp)
                            .map(|c| c.to_ascii_uppercase() as u32)
                            .unwrap_or(cp)
                    })
                } else {
                    cp
                };
                return Some(encode_modify_other_keys(effective_cp, mod_param));
            }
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
                if event_kind != KeyEventKind::Release
                    && let Some(text) = key_char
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
                        return (event_kind != KeyEventKind::Release)
                            .then(|| text.as_bytes().to_vec());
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
                            return (event_kind != KeyEventKind::Release).then(|| vec![ch]);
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
            return Some(encode_csi_u_ext(cp, shifted_cp, mod_param, ev_suffix, None, mode));
        }
        if mok_level >= 2
            && let Some(cp) = base_key_codepoint(key)
        {
            let effective_cp = if modifiers.shift {
                shifted_cp.unwrap_or_else(|| {
                    char::from_u32(cp)
                        .map(|c| c.to_ascii_uppercase() as u32)
                        .unwrap_or(cp)
                })
            } else {
                cp
            };
            return Some(encode_modify_other_keys(effective_cp, mod_param));
        }
        if key.len() == 1 {
            let b = key.as_bytes()[0];
            let effective = if modifiers.shift {
                if let Some(text) = key_char
                    && text.len() == 1
                    && text.as_bytes()[0].is_ascii_graphic()
                {
                    text.as_bytes()[0]
                } else {
                    b.to_ascii_uppercase()
                }
            } else {
                b
            };
            return Some(vec![0x1b, effective]);
        }
    }

    // In REPORT_ALL_KEYS_AS_ESCAPE_CODES mode (or key-release under REPORT_EVENT_TYPES), encode
    // printable keys as CSI u with optional alternate-key and associated-text fields.
    if (report_all || event_kind == KeyEventKind::Release)
        && csi_u_active
        && let Some(cp) = base_key_codepoint(key).or_else(|| single_printable_codepoint(key_char))
    {
        return Some(encode_csi_u_ext(
            cp,
            shifted_cp,
            mod_param,
            ev_suffix,
            key_char,
            mode,
        ));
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

fn single_printable_codepoint(s: Option<&str>) -> Option<u32> {
    let text = s?;
    let mut chars = text.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if !c.is_control() => Some(c as u32),
        _ => None,
    }
}

fn encode_modify_other_keys(codepoint: u32, mod_param: u8) -> Vec<u8> {
    format!("\x1b[27;{mod_param};{codepoint}~").into_bytes()
}

/// Encode numpad keys in VT100 Application Keypad mode (`DECKPAM`, `ESC =`), numeric mode
/// (`DECKPNM`, `ESC >`), or extended `CSI u` functional keypad codepoints (`57399..=57414`).
fn encode_numpad_key(
    key: &str,
    mode: TermMode,
    modifiers: KeyModifiers,
    mod_param: u8,
    ev_suffix: KeyEventKind,
    csi_u_active: bool,
    report_all: bool,
) -> Option<Vec<u8>> {
    let (normal_byte, ss3_final, csi_u_cp): (u8, u8, u32) = match key {
        "numpad0" => (b'0', b'p', 57399),
        "numpad1" => (b'1', b'q', 57400),
        "numpad2" => (b'2', b'r', 57401),
        "numpad3" => (b'3', b's', 57402),
        "numpad4" => (b'4', b't', 57403),
        "numpad5" => (b'5', b'u', 57404),
        "numpad6" => (b'6', b'v', 57405),
        "numpad7" => (b'7', b'w', 57406),
        "numpad8" => (b'8', b'x', 57407),
        "numpad9" => (b'9', b'y', 57408),
        "numpaddecimal" => (b'.', b'n', 57409),
        "numpaddivide" => (b'/', b'o', 57410),
        "numpadmultiply" => (b'*', b'j', 57411),
        "numpadsubtract" => (b'-', b'm', 57412),
        "numpadadd" => (b'+', b'k', 57413),
        "numpadenter" => (b'\r', b'M', 57414),
        "numpadequal" => (b'=', b'X', 57415),
        "numpadcomma" => (b',', b'l', 57416),
        _ => return None,
    };

    if csi_u_active && (report_all || modifiers.has_term_modifier() || ev_suffix != KeyEventKind::Press)
    {
        let assoc_buf = [normal_byte];
        let assoc = if normal_byte != b'\r' && !modifiers.control && !modifiers.alt {
            std::str::from_utf8(&assoc_buf).ok()
        } else {
            None
        };
        return Some(encode_csi_u_ext(
            csi_u_cp, None, mod_param, ev_suffix, assoc, mode,
        ));
    }

    if mode.contains(TermMode::APP_KEYPAD) && !modifiers.has_term_modifier() {
        return Some(vec![0x1b, b'O', ss3_final]);
    }

    if modifiers.alt {
        return Some(vec![0x1b, normal_byte]);
    }
    Some(vec![normal_byte])
}

fn encode_csi_u_ext(
    codepoint: u32,
    shifted_cp: Option<u32>,
    mod_param: u8,
    event_kind: KeyEventKind,
    assoc_text: Option<&str>,
    mode: TermMode,
) -> Vec<u8> {
    let mut out = String::with_capacity(24);
    out.push_str("\x1b[");
    out.push_str(&codepoint.to_string());

    // Flag 4 (`REPORT_ALTERNATE_KEYS`): include `:shifted_key` when distinct from base key.
    if mode.contains(TermMode::REPORT_ALTERNATE_KEYS)
        && let Some(sc) = shifted_cp
        && sc != codepoint
    {
        out.push(':');
        out.push_str(&sc.to_string());
    }

    let ev_code = event_kind.csi_code();
    let emit_event = mode.contains(TermMode::REPORT_EVENT_TYPES) && ev_code != 1;
    let assoc_cps: Vec<u32> = if mode.contains(TermMode::REPORT_ASSOCIATED_TEXT)
        && event_kind != KeyEventKind::Release
        && let Some(text) = assoc_text
    {
        text.chars()
            .filter(|c| !c.is_control())
            .map(|c| c as u32)
            .collect()
    } else {
        Vec::new()
    };

    if mod_param > 1 || emit_event || !assoc_cps.is_empty() {
        out.push(';');
        out.push_str(&mod_param.to_string());
        if emit_event {
            out.push(':');
            out.push_str(&ev_code.to_string());
        }
    }

    if !assoc_cps.is_empty() {
        out.push(';');
        for (idx, cp) in assoc_cps.iter().enumerate() {
            if idx > 0 {
                out.push(':');
            }
            out.push_str(&cp.to_string());
        }
    }

    out.push('u');
    out.into_bytes()
}

fn base_key_codepoint(key: &str) -> Option<u32> {
    let mut chars = key.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if !c.is_control() => Some(c.to_ascii_lowercase() as u32),
        _ => None,
    }
}

fn encode_cursor_key(
    code: u8,
    app_cursor: bool,
    mod_param: u8,
    event_kind: KeyEventKind,
) -> Vec<u8> {
    let ev = event_kind.csi_code();
    if ev != 1 {
        format!("\x1b[1;{mod_param}:{ev}{}", code as char).into_bytes()
    } else if mod_param > 1 {
        format!("\x1b[1;{mod_param}{}", code as char).into_bytes()
    } else if app_cursor {
        vec![0x1b, b'O', code]
    } else {
        vec![0x1b, b'[', code]
    }
}

fn encode_ss3_or_csi_f_key(code: u8, mod_param: u8, event_kind: KeyEventKind) -> Vec<u8> {
    let ev = event_kind.csi_code();
    if ev != 1 {
        format!("\x1b[1;{mod_param}:{ev}{}", code as char).into_bytes()
    } else if mod_param > 1 {
        format!("\x1b[1;{mod_param}{}", code as char).into_bytes()
    } else {
        vec![0x1b, b'O', code]
    }
}

fn encode_tilde_key(num: u8, mod_param: u8, event_kind: KeyEventKind) -> Vec<u8> {
    let ev = event_kind.csi_code();
    if ev != 1 {
        format!("\x1b[{num};{mod_param}:{ev}~").into_bytes()
    } else if mod_param > 1 {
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
        // UTF-8 (DEC 1005) mouse encoding encodes both button and coordinates >= 96 as UTF-8.
        let utf8_mode = TermMode::MOUSE_REPORT_CLICK | TermMode::UTF8_MOUSE;
        assert_eq!(
            encode_mouse_event(utf8_mode, MouseButton::Left, MouseEventKind::Press, 120, 40, none),
            Some("\x1b[M \u{99}I".as_bytes().to_vec())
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
        // Alt+Tab sends ESC+Tab, and Alt+Shift+. with shifted `>` sends ESC+>.
        assert_eq!(
            encode_key_with_options("tab", None, alt, TermMode::default(), OptionAsAlt::Always),
            Some(b"\x1b\t".to_vec())
        );
        let alt_shift = KeyModifiers {
            alt: true,
            shift: true,
            ..Default::default()
        };
        assert_eq!(
            encode_key_with_options(".", Some(">"), alt_shift, TermMode::default(), OptionAsAlt::Always),
            Some(b"\x1b>".to_vec())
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

    #[test]
    fn encodes_modify_other_keys_levels_1_and_2() {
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
        let mok1 = KeyEncodeOptions {
            modify_other_keys: 1,
            ..Default::default()
        };
        let mok2 = KeyEncodeOptions {
            modify_other_keys: 2,
            ..Default::default()
        };

        // Level 1: encodes modified Enter/Space/Ctrl+Shift letters, leaves Ctrl+I legacy (`\t`).
        assert_eq!(
            encode_key_event("enter", None, shift, TermMode::default(), mok1),
            Some(b"\x1b[27;2;13~".to_vec())
        );
        assert_eq!(
            encode_key_event("enter", None, ctrl, TermMode::default(), mok1),
            Some(b"\x1b[27;5;13~".to_vec())
        );
        assert_eq!(
            encode_key_event("a", Some("A"), ctrl_shift, TermMode::default(), mok1),
            Some(b"\x1b[27;6;65~".to_vec())
        );
        assert_eq!(
            encode_key_event("i", None, ctrl, TermMode::default(), mok1),
            Some(vec![0x09])
        );

        // Level 2: also disambiguates Ctrl+I and Shift+Space.
        assert_eq!(
            encode_key_event("i", None, ctrl, TermMode::default(), mok2),
            Some(b"\x1b[27;5;105~".to_vec())
        );
        assert_eq!(
            encode_key_event("space", Some(" "), shift, TermMode::default(), mok2),
            Some(b"\x1b[27;2;32~".to_vec())
        );
    }

    #[test]
    fn encodes_full_csi_u_event_types_alternate_keys_and_associated_text() {
        let none = KeyModifiers::default();
        let shift = KeyModifiers {
            shift: true,
            ..Default::default()
        };
        let repeat_opts = KeyEncodeOptions {
            event_kind: KeyEventKind::Repeat,
            ..Default::default()
        };
        let release_opts = KeyEncodeOptions {
            event_kind: KeyEventKind::Release,
            ..Default::default()
        };

        // Release events are dropped unless REPORT_EVENT_TYPES is active.
        assert_eq!(
            encode_key_event(
                "a",
                Some("a"),
                none,
                TermMode::DISAMBIGUATE_ESC_CODES,
                release_opts
            ),
            None
        );

        let full_mode = TermMode::DISAMBIGUATE_ESC_CODES
            | TermMode::REPORT_EVENT_TYPES
            | TermMode::REPORT_ALTERNATE_KEYS
            | TermMode::REPORT_ALL_KEYS_AS_ESC
            | TermMode::REPORT_ASSOCIATED_TEXT;

        // Press with associated text (`a` -> `97;1;97u`), repeat (`97;1:2;97u`), release (`97;1:3u`).
        assert_eq!(
            encode_key_event("a", Some("a"), none, full_mode, KeyEncodeOptions::default()),
            Some(b"\x1b[97;1;97u".to_vec())
        );
        assert_eq!(
            encode_key_event("a", Some("a"), none, full_mode, repeat_opts),
            Some(b"\x1b[97;1:2;97u".to_vec())
        );
        assert_eq!(
            encode_key_event("a", Some("a"), none, full_mode, release_opts),
            Some(b"\x1b[97;1:3u".to_vec())
        );

        // Shift+A with REPORT_ALTERNATE_KEYS reports shifted codepoint (`97:65;2;65u`).
        assert_eq!(
            encode_key_event("a", Some("A"), shift, full_mode, KeyEncodeOptions::default()),
            Some(b"\x1b[97:65;2;65u".to_vec())
        );

        // Arrow, F1, and Delete repeat/release suffixes.
        assert_eq!(
            encode_key_event("up", None, none, full_mode, release_opts),
            Some(b"\x1b[1;1:3A".to_vec())
        );
        assert_eq!(
            encode_key_event("f1", None, none, full_mode, repeat_opts),
            Some(b"\x1b[1;1:2P".to_vec())
        );
        assert_eq!(
            encode_key_event("delete", None, none, full_mode, release_opts),
            Some(b"\x1b[3;1:3~".to_vec())
        );
    }

    #[test]
    fn encodes_vt220_f13_through_f20_and_vt100_application_keypad() {
        let none = KeyModifiers::default();
        let shift = KeyModifiers {
            shift: true,
            ..Default::default()
        };

        // VT220 F13-F20 standard tilde codes + modifier encoding.
        assert_eq!(encode_key("f13", None, none, TermMode::NONE), Some(b"\x1b[25~".to_vec()));
        assert_eq!(encode_key("f14", None, none, TermMode::NONE), Some(b"\x1b[26~".to_vec()));
        assert_eq!(encode_key("f15", None, none, TermMode::NONE), Some(b"\x1b[28~".to_vec()));
        assert_eq!(encode_key("f16", None, none, TermMode::NONE), Some(b"\x1b[29~".to_vec()));
        assert_eq!(encode_key("f17", None, none, TermMode::NONE), Some(b"\x1b[31~".to_vec()));
        assert_eq!(encode_key("f18", None, none, TermMode::NONE), Some(b"\x1b[32~".to_vec()));
        assert_eq!(encode_key("f19", None, none, TermMode::NONE), Some(b"\x1b[33~".to_vec()));
        assert_eq!(encode_key("f20", None, none, TermMode::NONE), Some(b"\x1b[34~".to_vec()));
        assert_eq!(
            encode_key("f13", None, shift, TermMode::NONE),
            Some(b"\x1b[25;2~".to_vec())
        );
        assert!(!should_defer_to_os_text_input(
            "f15",
            None,
            none,
            TermMode::NONE,
            OptionAsAlt::Smart
        ));

        // VT100 Application Keypad (DECKPAM) vs numeric mode (DECKPNM).
        assert_eq!(
            encode_key("numpad0", Some("0"), none, TermMode::APP_KEYPAD),
            Some(b"\x1bOp".to_vec())
        );
        assert_eq!(
            encode_key("numpad9", Some("9"), none, TermMode::APP_KEYPAD),
            Some(b"\x1bOy".to_vec())
        );
        assert_eq!(
            encode_key("numpadenter", None, none, TermMode::APP_KEYPAD),
            Some(b"\x1bOM".to_vec())
        );
        assert_eq!(
            encode_key("numpadadd", Some("+"), none, TermMode::APP_KEYPAD),
            Some(b"\x1bOk".to_vec())
        );
        assert_eq!(
            encode_key("numpad0", Some("0"), none, TermMode::NONE),
            Some(b"0".to_vec())
        );
        assert_eq!(
            encode_key("numpadenter", None, none, TermMode::NONE),
            Some(b"\r".to_vec())
        );
        assert!(!should_defer_to_os_text_input(
            "numpad5",
            Some("5"),
            none,
            TermMode::APP_KEYPAD,
            OptionAsAlt::Smart
        ));
    }
}
