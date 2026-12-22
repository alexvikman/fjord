//! Terminal color palette and ANSI/256/truecolor resolution.

use alacritty_terminal::term::color::Colors;
use alacritty_terminal::vte::ansi::{Color, NamedColor, Rgb};

/// 8-bit sRGB color.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RgbColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl RgbColor {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    pub const fn from_hex(hex: u32) -> Self {
        Self {
            r: ((hex >> 16) & 0xff) as u8,
            g: ((hex >> 8) & 0xff) as u8,
            b: (hex & 0xff) as u8,
        }
    }

    pub const fn to_hex(self) -> u32 {
        ((self.r as u32) << 16) | ((self.g as u32) << 8) | (self.b as u32)
    }

    pub const fn to_vte_rgb(self) -> Rgb {
        Rgb {
            r: self.r,
            g: self.g,
            b: self.b,
        }
    }

    pub fn dim(self) -> Self {
        Self {
            r: ((self.r as u16 * 2) / 3) as u8,
            g: ((self.g as u16 * 2) / 3) as u8,
            b: ((self.b as u16 * 2) / 3) as u8,
        }
    }
}

/// Complete terminal color scheme.
#[derive(Debug, Clone)]
pub struct TerminalPalette {
    pub background: RgbColor,
    pub foreground: RgbColor,
    pub cursor: RgbColor,
    pub cursor_text: RgbColor,
    pub selection_bg: RgbColor,
    pub ansi: [RgbColor; 16],
}

impl Default for TerminalPalette {
    fn default() -> Self {
        Self::slate_dark()
    }
}

impl TerminalPalette {
    /// Razor-sharp deep slate palette (`#0a0b0f` surface) with crisp emerald, cyan, and amber accents.
    pub fn slate_dark() -> Self {
        Self {
            background: RgbColor::from_hex(0x0a0b0f),
            foreground: RgbColor::from_hex(0xd4d8e1),
            cursor: RgbColor::from_hex(0xe4e8f0),
            cursor_text: RgbColor::from_hex(0x0a0b0f),
            selection_bg: RgbColor::from_hex(0x263147),
            ansi: [
                // Normal 0..7
                RgbColor::from_hex(0x1c202b), // Black
                RgbColor::from_hex(0xf87171), // Red
                RgbColor::from_hex(0x4ade80), // Green
                RgbColor::from_hex(0xfbbf24), // Yellow
                RgbColor::from_hex(0x60a5fa), // Blue
                RgbColor::from_hex(0xc084fc), // Magenta
                RgbColor::from_hex(0x67e8f9), // Cyan
                RgbColor::from_hex(0xd4d8e1), // White
                // Bright 8..15
                RgbColor::from_hex(0x697082), // Bright Black
                RgbColor::from_hex(0xfca5a5), // Bright Red
                RgbColor::from_hex(0x6ee7b7), // Bright Green
                RgbColor::from_hex(0xfde68a), // Bright Yellow
                RgbColor::from_hex(0x93c5fd), // Bright Blue
                RgbColor::from_hex(0xd8b4fe), // Bright Magenta
                RgbColor::from_hex(0xa5f3fc), // Bright Cyan
                RgbColor::from_hex(0xffffff), // Bright White
            ],
        }
    }

    /// Matte deep-slate background paired with vibrant, high-contrast ANSI accents.
    pub fn slate_vivid() -> Self {
        let mut p = Self::pitch_black();
        p.background = RgbColor::from_hex(0x0a0b0f);
        p.cursor = RgbColor::from_hex(0xe4e8f0);
        p.cursor_text = RgbColor::from_hex(0x0a0b0f);
        p.selection_bg = RgbColor::from_hex(0x263147);
        p.ansi[0] = RgbColor::from_hex(0x1c202b);
        p
    }

    /// Pitch-black high-contrast palette: pure `#000000` canvas with crisp vibrant sRGB ANSI accents.
    pub fn pitch_black() -> Self {
        Self {
            background: RgbColor::from_hex(0x000000),
            foreground: RgbColor::from_hex(0xe0e0e0),
            cursor: RgbColor::from_hex(0xe5e7eb),
            cursor_text: RgbColor::from_hex(0x000000),
            selection_bg: RgbColor::from_hex(0x444444),
            ansi: [
                // Normal 0..7
                RgbColor::from_hex(0x222222),
                RgbColor::from_hex(0xf92a72),
                RgbColor::from_hex(0xa6e22e),
                RgbColor::from_hex(0xffa827),
                RgbColor::from_hex(0xae81ff),
                RgbColor::from_hex(0xf92a72),
                RgbColor::from_hex(0x66d9ef),
                RgbColor::from_hex(0xcfcfc2),
                // Bright 8..15
                RgbColor::from_hex(0x75715e),
                RgbColor::from_hex(0xf92a72),
                RgbColor::from_hex(0xa6e22e),
                RgbColor::from_hex(0xe6db74),
                RgbColor::from_hex(0xae81ff),
                RgbColor::from_hex(0xf92a72),
                RgbColor::from_hex(0x66d9ef),
                RgbColor::from_hex(0xf8f8f2),
            ],
        }
    }

    /// Deep slate dark palette with balanced Nordic accents.
    pub fn fjord_dark() -> Self {
        Self {
            background: RgbColor::from_hex(0x161922),
            foreground: RgbColor::from_hex(0xdce3ef),
            cursor: RgbColor::from_hex(0x61afef),
            cursor_text: RgbColor::from_hex(0x161922),
            selection_bg: RgbColor::from_hex(0x2e3b52),
            ansi: [
                // Normal 0..7
                RgbColor::from_hex(0x232836), // Black
                RgbColor::from_hex(0xe06c75), // Red
                RgbColor::from_hex(0x7ec699), // Green
                RgbColor::from_hex(0xe5c07b), // Yellow
                RgbColor::from_hex(0x61afef), // Blue
                RgbColor::from_hex(0xc678dd), // Magenta
                RgbColor::from_hex(0x56b6c2), // Cyan
                RgbColor::from_hex(0xc8d0e0), // White
                // Bright 8..15
                RgbColor::from_hex(0x5c677d), // Bright Black
                RgbColor::from_hex(0xf07178), // Bright Red
                RgbColor::from_hex(0x98e0b0), // Bright Green
                RgbColor::from_hex(0xffcb6b), // Bright Yellow
                RgbColor::from_hex(0x82bfff), // Bright Blue
                RgbColor::from_hex(0xdba0f0), // Bright Magenta
                RgbColor::from_hex(0x73d8e6), // Bright Cyan
                RgbColor::from_hex(0xf3f6fc), // Bright White
            ],
        }
    }

    /// Resolve a `vte::ansi::Color` against dynamic terminal overrides and this palette.
    #[inline]
    pub fn resolve(&self, color: Color, overrides: &Colors, bold_bright: bool) -> RgbColor {
        match color {
            Color::Spec(rgb) => RgbColor::new(rgb.r, rgb.g, rgb.b),
            Color::Indexed(idx) => {
                if let Some(rgb) = overrides[idx as usize] {
                    return RgbColor::new(rgb.r, rgb.g, rgb.b);
                }
                self.indexed(idx)
            }
            Color::Named(named) => {
                let effective = if bold_bright {
                    match named {
                        NamedColor::Black => NamedColor::BrightBlack,
                        NamedColor::Red => NamedColor::BrightRed,
                        NamedColor::Green => NamedColor::BrightGreen,
                        NamedColor::Yellow => NamedColor::BrightYellow,
                        NamedColor::Blue => NamedColor::BrightBlue,
                        NamedColor::Magenta => NamedColor::BrightMagenta,
                        NamedColor::Cyan => NamedColor::BrightCyan,
                        NamedColor::White => NamedColor::BrightWhite,
                        other => other,
                    }
                } else {
                    named
                };

                if let Some(rgb) = overrides[effective] {
                    return RgbColor::new(rgb.r, rgb.g, rgb.b);
                }

                self.named(effective)
            }
        }
    }

    /// Resolve a color index for OSC color query responses (`Event::ColorRequest`).
    pub fn color_for_index(&self, index: usize) -> RgbColor {
        match index {
            0..=15 => self.ansi[index],
            16..=255 => self.indexed(index as u8),
            idx if idx == NamedColor::Foreground as usize => self.foreground,
            idx if idx == NamedColor::Background as usize => self.background,
            idx if idx == NamedColor::Cursor as usize => self.cursor,
            _ => self.foreground,
        }
    }

    fn named(&self, color: NamedColor) -> RgbColor {
        match color {
            NamedColor::Black => self.ansi[0],
            NamedColor::Red => self.ansi[1],
            NamedColor::Green => self.ansi[2],
            NamedColor::Yellow => self.ansi[3],
            NamedColor::Blue => self.ansi[4],
            NamedColor::Magenta => self.ansi[5],
            NamedColor::Cyan => self.ansi[6],
            NamedColor::White => self.ansi[7],
            NamedColor::BrightBlack => self.ansi[8],
            NamedColor::BrightRed => self.ansi[9],
            NamedColor::BrightGreen => self.ansi[10],
            NamedColor::BrightYellow => self.ansi[11],
            NamedColor::BrightBlue => self.ansi[12],
            NamedColor::BrightMagenta => self.ansi[13],
            NamedColor::BrightCyan => self.ansi[14],
            NamedColor::BrightWhite => self.ansi[15],
            NamedColor::Foreground | NamedColor::BrightForeground => self.foreground,
            NamedColor::Background => self.background,
            NamedColor::Cursor => self.cursor,
            NamedColor::DimBlack => self.ansi[0].dim(),
            NamedColor::DimRed => self.ansi[1].dim(),
            NamedColor::DimGreen => self.ansi[2].dim(),
            NamedColor::DimYellow => self.ansi[3].dim(),
            NamedColor::DimBlue => self.ansi[4].dim(),
            NamedColor::DimMagenta => self.ansi[5].dim(),
            NamedColor::DimCyan => self.ansi[6].dim(),
            NamedColor::DimWhite => self.ansi[7].dim(),
            NamedColor::DimForeground => self.foreground.dim(),
        }
    }

    #[inline]
    fn indexed(&self, idx: u8) -> RgbColor {
        if idx < 16 {
            self.ansi[idx as usize]
        } else {
            XTERM_256_TAIL[(idx - 16) as usize]
        }
    }
}

const fn cube_channel(v: u8) -> u8 {
    if v == 0 { 0 } else { 55 + v * 40 }
}

/// Compile-time lookup table for xterm-256 color indices `16..=255` (zero runtime division/modulo).
const XTERM_256_TAIL: [RgbColor; 240] = {
    let mut table = [RgbColor::new(0, 0, 0); 240];
    let mut i = 0usize;
    while i < 216 {
        let r = (i / 36) as u8;
        let g = ((i % 36) / 6) as u8;
        let b = (i % 6) as u8;
        table[i] = RgbColor::new(cube_channel(r), cube_channel(g), cube_channel(b));
        i += 1;
    }
    while i < 240 {
        let v = (8 + (i - 216) * 10) as u8;
        table[i] = RgbColor::new(v, v, v);
        i += 1;
    }
    table
};
