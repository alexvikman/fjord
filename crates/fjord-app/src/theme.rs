//! Fjord dark color theme and typography defaults.

use fjord_term::{RgbColor, TerminalPalette};
use gpui::{Hsla, Window, rgb, rgba};

/// UI chrome and terminal palette tokens.
#[derive(Debug, Clone)]
pub struct Theme {
    pub chrome_bg: Hsla,
    pub tab_hover_bg: Hsla,
    pub tab_active_bg: Hsla,
    pub tab_border: Hsla,
    pub chrome_border: Hsla,
    pub accent: Hsla,
    pub text_primary: Hsla,
    pub text_secondary: Hsla,
    pub text_muted: Hsla,
    pub button_hover_bg: Hsla,
    pub status_active: Hsla,
    pub status_exited: Hsla,
    pub badge_bg: Hsla,
    pub terminal_bg: Hsla,
    pub terminal_palette: TerminalPalette,
}

impl Default for Theme {
    fn default() -> Self {
        let terminal_palette = TerminalPalette::fjord_dark();
        Self {
            chrome_bg: rgb(0x101219).into(),
            tab_hover_bg: rgb(0x191d28).into(),
            tab_active_bg: rgb(terminal_palette.background.to_hex()).into(),
            tab_border: rgb(0x252b3b).into(),
            chrome_border: rgb(0x1f2433).into(),
            accent: rgb(0x5ea7f5).into(),
            text_primary: rgb(0xe6ebf5).into(),
            text_secondary: rgb(0x9ca6ba).into(),
            text_muted: rgb(0x636d83).into(),
            button_hover_bg: rgb(0x232838).into(),
            status_active: rgb(0x57c785).into(),
            status_exited: rgb(0x636d83).into(),
            badge_bg: rgba(0x1f2536e6).into(),
            terminal_bg: rgb(terminal_palette.background.to_hex()).into(),
            terminal_palette,
        }
    }
}

/// Convert a terminal `RgbColor` into a GPUI `Hsla`.
#[inline]
pub fn rgb_to_hsla(color: RgbColor) -> Hsla {
    rgb(color.to_hex()).into()
}

/// Select the best available monospace font family installed on this machine.
pub fn resolve_mono_font_family(window: &Window) -> String {
    let available = window.text_system().all_font_names();
    let preferred = [
        "JetBrains Mono",
        "JetBrainsMono Nerd Font",
        "Fira Code",
        "Cascadia Mono",
        "Cascadia Code",
        "SF Mono",
        "Menlo",
        "Consolas",
        "DejaVu Sans Mono",
    ];

    for candidate in preferred {
        if available.iter().any(|name| name == candidate) {
            return candidate.to_string();
        }
    }

    #[cfg(target_os = "macos")]
    {
        "Menlo".to_string()
    }
    #[cfg(target_os = "windows")]
    {
        "Consolas".to_string()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "monospace".to_string()
    }
}

/// Select a crisp UI font family for tabs and window chrome.
pub fn resolve_ui_font_family() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        ".SystemUIFont"
    }
    #[cfg(target_os = "windows")]
    {
        "Segoe UI"
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "sans-serif"
    }
}
