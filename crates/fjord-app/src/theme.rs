//! Fjord theme engine: application chrome/layout themes, built-in terminal color schemes,
//! and custom JSON color scheme loading from `<config_dir>/Fjord/themes/*.json`.

use std::fs;
use std::path::Path;

use fjord_term::{RgbColor, TerminalPalette};
use fjord_vault::{custom_themes_dir_for, read_bounded_regular_file};
use gpui::{Hsla, Window, rgb, rgba};
use serde::Deserialize;
use tracing::warn;

/// Metadata describing an application chrome/layout theme.
#[derive(Debug, Clone)]
pub struct UiThemeInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub is_light: bool,
    pub preview_chrome: u32,
    pub preview_surface: u32,
    pub preview_accent: u32,
}

/// Built-in application layout & chrome themes.
pub const UI_THEMES: &[UiThemeInfo] = &[
    UiThemeInfo {
        id: "slate",
        name: "Slate",
        description: "Razor-sharp deep slate chrome with luminous borders and breathable spacing",
        is_light: false,
        preview_chrome: 0x0c0d10,
        preview_surface: 0x101218,
        preview_accent: 0x5b6c8c,
    },
    UiThemeInfo {
        id: "minimal",
        name: "Minimal",
        description: "Borderless monochrome dark chrome with crisp hairline underline",
        is_light: false,
        preview_chrome: 0x0a0a0d,
        preview_surface: 0x111216,
        preview_accent: 0xe5e7eb,
    },
    UiThemeInfo {
        id: "obsidian",
        name: "Obsidian",
        description: "Pure pitch-black chrome with ultra-crisp minimal borders",
        is_light: false,
        preview_chrome: 0x000000,
        preview_surface: 0x0a0a0a,
        preview_accent: 0xfacc15,
    },
    UiThemeInfo {
        id: "standard",
        name: "Standard",
        description: "Balanced dark chrome with rounded top tabs and accent indicator",
        is_light: false,
        preview_chrome: 0x101219,
        preview_surface: 0x161922,
        preview_accent: 0x5ea7f5,
    },
    UiThemeInfo {
        id: "compact",
        name: "Compact",
        description: "Space-saving dense tab bar and tighter terminal padding",
        is_light: false,
        preview_chrome: 0x101219,
        preview_surface: 0x161922,
        preview_accent: 0x5ea7f5,
    },
    UiThemeInfo {
        id: "daylight",
        name: "Daylight",
        description: "Crisp pure-white light interface ideal for file lists and Settings",
        is_light: true,
        preview_chrome: 0xf4f4f5,
        preview_surface: 0xffffff,
        preview_accent: 0x0066cc,
    },
    UiThemeInfo {
        id: "paper",
        name: "Paper",
        description: "Cool slate-tinted light interface suited for bright workspaces",
        is_light: true,
        preview_chrome: 0xe9ecf2,
        preview_surface: 0xfafbfc,
        preview_accent: 0x2563eb,
    },
    UiThemeInfo {
        id: "relaxed",
        name: "Relaxed",
        description: "Soft charcoal slate chrome with gentle contrast",
        is_light: false,
        preview_chrome: 0x1c1f26,
        preview_surface: 0x262b34,
        preview_accent: 0x7aa2f7,
    },
    UiThemeInfo {
        id: "noctis",
        name: "Noctis",
        description: "Deep midnight-teal chrome with luminous emerald accents",
        is_light: false,
        preview_chrome: 0x05181d,
        preview_surface: 0x08232b,
        preview_accent: 0x49e9a6,
    },
];

/// A named terminal color scheme (built-in or loaded from a custom JSON file).
#[derive(Debug, Clone)]
pub struct ColorScheme {
    pub id: String,
    pub name: String,
    pub is_custom: bool,
    pub palette: TerminalPalette,
}

/// Complete resolved theme passed to all UI views and terminal renderers.
#[derive(Debug, Clone)]
pub struct Theme {
    #[allow(dead_code)]
    pub ui_theme_id: String,
    #[allow(dead_code)]
    pub color_scheme_id: String,
    pub titlebar_height: f32,
    pub tab_height: f32,
    pub terminal_pad_x: f32,
    pub terminal_pad_y: f32,
    pub chrome_bg: Hsla,
    pub tab_hover_bg: Hsla,
    pub tab_active_bg: Hsla,
    pub tab_border: Hsla,
    pub chrome_border: Hsla,
    pub accent: Hsla,
    pub accent_fg: Hsla,
    pub text_primary: Hsla,
    pub text_secondary: Hsla,
    pub text_muted: Hsla,
    pub button_hover_bg: Hsla,
    pub status_active: Hsla,
    pub status_exited: Hsla,
    pub badge_bg: Hsla,
    pub overlay_backdrop: Hsla,
    pub terminal_bg: Hsla,
    pub terminal_palette: TerminalPalette,
}

impl Default for Theme {
    fn default() -> Self {
        Self::compose("slate", "slate-dark", &builtin_color_schemes())
    }
}

impl Theme {
    /// Returns `true` when the active terminal color scheme is dark (relative luminance < 0.5).
    pub fn is_dark(&self) -> bool {
        let bg = self.terminal_palette.background;
        let luma = 0.2126 * bg.r as f32 + 0.7152 * bg.g as f32 + 0.0722 * bg.b as f32;
        luma < 128.0
    }

    /// Returns `true` when the UI chrome / surface theme itself is dark (independent of the
    /// terminal color scheme, e.g. for Light SFTP/Settings paired with a Dark terminal).
    pub fn is_ui_dark(&self) -> bool {
        !matches!(self.ui_theme_id.as_str(), "paper" | "daylight")
    }

    /// Subtle 1px outer window hairline border for non-macOS platforms (macOS draws its native
    /// continuous-corner bezel automatically via `sync_native_window_appearance`).
    pub fn window_border(&self) -> Hsla {
        if self.is_dark() {
            rgba(0xffffff28).into()
        } else {
            rgba(0x0000001f).into()
        }
    }

    /// Elevated surface color for modal dialogs so they stand out clearly against dark terminals.
    pub fn modal_bg(&self) -> Hsla {
        match self.ui_theme_id.as_str() {
            "slate" => rgb(0x111319).into(),
            "obsidian" | "minimal" => rgb(0x161820).into(),
            "paper" | "daylight" => rgb(0xffffff).into(),
            _ => self.tab_active_bg,
        }
    }

    /// Secondary recessed rail / header background inside modal dialogs.
    pub fn modal_sidebar_bg(&self) -> Hsla {
        match self.ui_theme_id.as_str() {
            "slate" => rgb(0x0c0d11).into(),
            "obsidian" | "minimal" => rgb(0x11131a).into(),
            "paper" => rgb(0xf2f5f9).into(),
            "daylight" => rgb(0xf6f6f7).into(),
            _ => self.chrome_bg,
        }
    }

    /// Card / row background inside modal dialogs.
    pub fn modal_card_bg(&self) -> Hsla {
        match self.ui_theme_id.as_str() {
            "slate" => rgb(0x151821).into(),
            "obsidian" | "minimal" => rgb(0x1e212c).into(),
            "paper" => rgb(0xf7f9fc).into(),
            "daylight" => rgb(0xf9fafb).into(),
            _ => self.tab_hover_bg,
        }
    }

    /// Input field background inside modal dialogs.
    pub fn modal_input_bg(&self) -> Hsla {
        match self.ui_theme_id.as_str() {
            "slate" | "obsidian" | "minimal" => rgb(0x0b0d11).into(),
            "paper" | "daylight" => rgb(0xffffff).into(),
            _ => self.chrome_bg,
        }
    }

    /// Crisp border color separating modal dialogs and controls from dark backgrounds.
    pub fn modal_border(&self) -> Hsla {
        match self.ui_theme_id.as_str() {
            "slate" => rgb(0x2d3342).into(),
            "obsidian" | "minimal" => rgb(0x343a49).into(),
            "paper" => rgb(0xcbd5e1).into(),
            "daylight" => rgb(0xd4d4d8).into(),
            _ => self.tab_border,
        }
    }

    /// Outer matte canvas behind rounded terminal pane cards.
    pub fn pane_canvas_bg(&self) -> Hsla {
        match self.ui_theme_id.as_str() {
            "slate" | "minimal" => rgb(0x08090c).into(),
            "obsidian" => rgb(0x000000).into(),
            "paper" => rgb(0xe1e6ef).into(),
            "daylight" => rgb(0xeaeaec).into(),
            "relaxed" => rgb(0x161920).into(),
            "noctis" => rgb(0x031217).into(),
            _ => rgb(0x0b0d12).into(),
        }
    }

    /// Header strip background inside each rounded terminal pane card.
    pub fn pane_header_bg(&self, active: bool) -> Hsla {
        match (self.ui_theme_id.as_str(), active) {
            ("slate", true) => rgb(0x101218).into(),
            ("slate", false) => rgb(0x0d0e13).into(),
            ("minimal", true) => rgb(0x101218).into(),
            ("minimal", false) => rgb(0x0c0d12).into(),
            ("obsidian", true) => rgb(0x0b0c10).into(),
            ("obsidian", false) => rgb(0x060709).into(),
            ("paper", true) => rgb(0xf3f6fa).into(),
            ("paper", false) => rgb(0xe9eef5).into(),
            ("daylight", true) => rgb(0xf7f7f8).into(),
            ("daylight", false) => rgb(0xefefef).into(),
            ("relaxed", true) => rgb(0x21252f).into(),
            ("relaxed", false) => rgb(0x1a1e26).into(),
            ("noctis", true) => rgb(0x061f27).into(),
            ("noctis", false) => rgb(0x04171d).into(),
            (_, true) => rgb(0x141721).into(),
            (_, false) => rgb(0x0f1219).into(),
        }
    }

    /// Bottom hairline separating a pane card's header from its terminal grid.
    pub fn pane_header_border(&self, active: bool) -> Hsla {
        match (self.ui_theme_id.as_str(), active) {
            ("slate", true) => rgb(0x1b1f29).into(),
            ("slate", false) => rgb(0x161922).into(),
            ("minimal", true) => rgb(0x1b1f29).into(),
            ("minimal", false) => rgb(0x151820).into(),
            ("obsidian", true) => rgb(0x1c1e26).into(),
            ("obsidian", false) => rgb(0x14161c).into(),
            ("paper", true) => rgb(0xd4dce7).into(),
            ("paper", false) => rgb(0xdde3ec).into(),
            ("daylight", true) => rgb(0xdcdce0).into(),
            ("daylight", false) => rgb(0xe4e4e7).into(),
            ("noctis", true) => rgb(0x0e3440).into(),
            ("noctis", false) => rgb(0x09242d).into(),
            (_, true) => rgb(0x212636).into(),
            (_, false) => rgb(0x191d29).into(),
        }
    }

    /// Rounded pane card border: high-contrast on the focused split pane, quiet on inactive
    /// split panes, and balanced when a tab contains a single pane.
    pub fn pane_border(&self, multi_pane: bool, active: bool) -> Hsla {
        if !multi_pane {
            return match self.ui_theme_id.as_str() {
                "slate" | "minimal" => rgb(0x262b38).into(),
                "obsidian" => rgb(0x22252e).into(),
                "paper" => rgb(0xc4cddb).into(),
                "daylight" => rgb(0xd4d4d8).into(),
                "relaxed" => rgb(0x323948).into(),
                "noctis" => rgb(0x123e4b).into(),
                _ => rgb(0x283042).into(),
            };
        }
        if active {
            match self.ui_theme_id.as_str() {
                "slate" | "minimal" => rgb(0x5b6c8c).into(),
                "obsidian" => rgb(0x6d7891).into(),
                "paper" => rgb(0x3b82f6).into(),
                "daylight" => rgb(0x0066cc).into(),
                "relaxed" => rgb(0x6d84b0).into(),
                "noctis" => rgb(0x38b29b).into(),
                _ => rgb(0x5e78a8).into(),
            }
        } else {
            match self.ui_theme_id.as_str() {
                "slate" | "minimal" => rgb(0x1a1d26).into(),
                "obsidian" => rgb(0x171920).into(),
                "paper" => rgb(0xd2d9e4).into(),
                "daylight" => rgb(0xdcdce0).into(),
                "relaxed" => rgb(0x242934).into(),
                "noctis" => rgb(0x0b2a34).into(),
                _ => rgb(0x1b202c).into(),
            }
        }
    }

    /// Compact app icon badge background inside pane headers.
    pub fn pane_icon_bg(&self) -> Hsla {
        match self.ui_theme_id.as_str() {
            "paper" => rgb(0xe3e8f0).into(),
            "daylight" => rgb(0xebebef).into(),
            "noctis" => rgb(0x0b2c36).into(),
            "relaxed" => rgb(0x2a303d).into(),
            _ => rgb(0x1a1e28).into(),
        }
    }

    /// Compact app icon badge border inside pane headers.
    pub fn pane_icon_border(&self) -> Hsla {
        match self.ui_theme_id.as_str() {
            "paper" => rgb(0xcbd5e1).into(),
            "daylight" => rgb(0xd4d4d8).into(),
            "noctis" => rgb(0x164a59).into(),
            "relaxed" => rgb(0x3c4456).into(),
            _ => rgb(0x2b3142).into(),
        }
    }

    /// Sleek rounded pill background for the active tab in the titlebar.
    pub fn pill_tab_active_bg(&self) -> Hsla {
        match self.ui_theme_id.as_str() {
            "slate" | "minimal" => rgb(0x171a22).into(),
            "obsidian" => rgb(0x14161c).into(),
            "paper" | "daylight" => rgb(0xffffff).into(),
            "relaxed" => rgb(0x272c37).into(),
            "noctis" => rgb(0x092933).into(),
            _ => rgb(0x1a1e2a).into(),
        }
    }

    /// Sleek rounded pill border for the active tab in the titlebar.
    pub fn pill_tab_active_border(&self) -> Hsla {
        match self.ui_theme_id.as_str() {
            "slate" | "minimal" => rgb(0x2a303f).into(),
            "obsidian" => rgb(0x292d38).into(),
            "paper" => rgb(0xc8d1df).into(),
            "daylight" => rgb(0xd4d4d8).into(),
            "relaxed" => rgb(0x3b4354).into(),
            "noctis" => rgb(0x164a59).into(),
            _ => rgb(0x2f374b).into(),
        }
    }

    /// Resolve a surface-specific UI theme override (`SFTP`, `Settings`), falling back to the
    /// Main Window UI theme when `override_id` is `None`.
    pub fn resolve_surface(
        override_id: Option<&str>,
        fallback_ui_theme_id: &str,
        color_scheme_id: &str,
        schemes: &[ColorScheme],
    ) -> Self {
        let effective_ui = override_id
            .map(str::trim)
            .filter(|id| !id.is_empty() && UI_THEMES.iter().any(|t| t.id == *id))
            .unwrap_or(fallback_ui_theme_id);
        Self::compose(effective_ui, color_scheme_id, schemes)
    }

    /// Combine an application chrome theme with a terminal color scheme.
    pub fn compose(ui_theme_id: &str, color_scheme_id: &str, schemes: &[ColorScheme]) -> Self {
        let scheme = schemes
            .iter()
            .find(|s| s.id == color_scheme_id)
            .or_else(|| schemes.first());

        let terminal_palette = scheme
            .map(|s| s.palette.clone())
            .unwrap_or_else(TerminalPalette::slate_dark);
        let resolved_scheme_id = scheme
            .map(|s| s.id.clone())
            .unwrap_or_else(|| "slate-dark".to_string());
        let terminal_bg: Hsla = rgb(terminal_palette.background.to_hex()).into();

        match ui_theme_id {
            "slate" => Self {
                ui_theme_id: "slate".to_string(),
                color_scheme_id: resolved_scheme_id,
                titlebar_height: 38.0,
                tab_height: 28.0,
                terminal_pad_x: 14.0,
                terminal_pad_y: 12.0,
                chrome_bg: rgb(0x0c0d10).into(),
                tab_hover_bg: rgb(0x141720).into(),
                tab_active_bg: rgb(0x171a22).into(),
                tab_border: rgb(0x262b36).into(),
                chrome_border: rgb(0x1d2028).into(),
                accent: rgb(0xe4e6eb).into(),
                accent_fg: rgb(0x0a0b0f).into(),
                text_primary: rgb(0xf3f5f9).into(),
                text_secondary: rgb(0x8b92a2).into(),
                text_muted: rgb(0x6b7285).into(),
                button_hover_bg: rgb(0x1c202b).into(),
                status_active: rgb(0x34d399).into(),
                status_exited: rgb(0x6b7280).into(),
                badge_bg: rgba(0x141720eb).into(),
                overlay_backdrop: rgba(0x040508c8).into(),
                terminal_bg,
                terminal_palette,
            },
            "obsidian" => Self {
                ui_theme_id: "obsidian".to_string(),
                color_scheme_id: resolved_scheme_id,
                titlebar_height: 34.0,
                tab_height: 28.0,
                terminal_pad_x: 8.0,
                terminal_pad_y: 6.0,
                chrome_bg: rgb(0x000000).into(),
                tab_hover_bg: rgb(0x121212).into(),
                tab_active_bg: rgb(0x0b0b0b).into(),
                tab_border: rgb(0x242424).into(),
                chrome_border: rgb(0x181818).into(),
                accent: rgb(0xfacc15).into(),
                accent_fg: rgb(0x000000).into(),
                text_primary: rgb(0xe6e6e6).into(),
                text_secondary: rgb(0xa3a3a3).into(),
                text_muted: rgb(0x666666).into(),
                button_hover_bg: rgb(0x1e1e1e).into(),
                status_active: rgb(0xa6e22e).into(),
                status_exited: rgb(0x625e4c).into(),
                badge_bg: rgba(0x121212eb).into(),
                overlay_backdrop: rgba(0x000000c8).into(),
                terminal_bg,
                terminal_palette,
            },
            "compact" => Self {
                ui_theme_id: "compact".to_string(),
                color_scheme_id: resolved_scheme_id,
                titlebar_height: 30.0,
                tab_height: 24.0,
                terminal_pad_x: 8.0,
                terminal_pad_y: 6.0,
                chrome_bg: rgb(0x101219).into(),
                tab_hover_bg: rgb(0x191d28).into(),
                tab_active_bg: terminal_bg,
                tab_border: rgb(0x252b3b).into(),
                chrome_border: rgb(0x1f2433).into(),
                accent: rgb(0x5ea7f5).into(),
                accent_fg: rgb(0x0f1218).into(),
                text_primary: rgb(0xe6ebf5).into(),
                text_secondary: rgb(0x9ca6ba).into(),
                text_muted: rgb(0x636d83).into(),
                button_hover_bg: rgb(0x232838).into(),
                status_active: rgb(0x57c785).into(),
                status_exited: rgb(0x636d83).into(),
                badge_bg: rgba(0x1f2536e6).into(),
                overlay_backdrop: rgba(0x090b10b8).into(),
                terminal_bg,
                terminal_palette,
            },
            "daylight" => Self {
                ui_theme_id: "daylight".to_string(),
                color_scheme_id: resolved_scheme_id,
                titlebar_height: 38.0,
                tab_height: 30.0,
                terminal_pad_x: 12.0,
                terminal_pad_y: 10.0,
                chrome_bg: rgb(0xf4f4f5).into(),
                tab_hover_bg: rgb(0xe8e8ec).into(),
                tab_active_bg: rgb(0xffffff).into(),
                tab_border: rgb(0xd4d4d8).into(),
                chrome_border: rgb(0xdcdce0).into(),
                accent: rgb(0x0066cc).into(),
                accent_fg: rgb(0xffffff).into(),
                text_primary: rgb(0x18181b).into(),
                text_secondary: rgb(0x52525b).into(),
                text_muted: rgb(0x71717a).into(),
                button_hover_bg: rgb(0xe4e4e7).into(),
                status_active: rgb(0x16a34a).into(),
                status_exited: rgb(0xa1a1aa).into(),
                badge_bg: rgba(0xfffffff0).into(),
                overlay_backdrop: rgba(0x18181b55).into(),
                terminal_bg,
                terminal_palette,
            },
            "paper" => Self {
                ui_theme_id: "paper".to_string(),
                color_scheme_id: resolved_scheme_id,
                titlebar_height: 38.0,
                tab_height: 30.0,
                terminal_pad_x: 12.0,
                terminal_pad_y: 10.0,
                chrome_bg: rgb(0xeaeef4).into(),
                tab_hover_bg: rgb(0xdfe5ee).into(),
                tab_active_bg: rgb(0xffffff).into(),
                tab_border: rgb(0xcfd6e2).into(),
                chrome_border: rgb(0xd5dce6).into(),
                accent: rgb(0x2563eb).into(),
                accent_fg: rgb(0xffffff).into(),
                text_primary: rgb(0x182030).into(),
                text_secondary: rgb(0x4b5568).into(),
                text_muted: rgb(0x7c879b).into(),
                button_hover_bg: rgb(0xd4dce8).into(),
                status_active: rgb(0x16a34a).into(),
                status_exited: rgb(0x94a3b8).into(),
                badge_bg: rgba(0xffffffeb).into(),
                overlay_backdrop: rgba(0x11182766).into(),
                terminal_bg,
                terminal_palette,
            },
            "relaxed" => Self {
                ui_theme_id: "relaxed".to_string(),
                color_scheme_id: resolved_scheme_id,
                titlebar_height: 40.0,
                tab_height: 31.0,
                terminal_pad_x: 14.0,
                terminal_pad_y: 12.0,
                chrome_bg: rgb(0x1c1f26).into(),
                tab_hover_bg: rgb(0x252a34).into(),
                tab_active_bg: rgb(0x262b34).into(),
                tab_border: rgb(0x363d4b).into(),
                chrome_border: rgb(0x2d3340).into(),
                accent: rgb(0x7aa2f7).into(),
                accent_fg: rgb(0x11141a).into(),
                text_primary: rgb(0xebeff6).into(),
                text_secondary: rgb(0xa6b0c3).into(),
                text_muted: rgb(0x6f7a8f).into(),
                button_hover_bg: rgb(0x313846).into(),
                status_active: rgb(0x73daca).into(),
                status_exited: rgb(0x6f7a8f).into(),
                badge_bg: rgba(0x262b34eb).into(),
                overlay_backdrop: rgba(0x0c0e13b8).into(),
                terminal_bg,
                terminal_palette,
            },
            "minimal" => Self {
                ui_theme_id: "minimal".to_string(),
                color_scheme_id: resolved_scheme_id,
                titlebar_height: 36.0,
                tab_height: 30.0,
                terminal_pad_x: 12.0,
                terminal_pad_y: 10.0,
                chrome_bg: rgb(0x0a0a0d).into(),
                tab_hover_bg: rgb(0x14151a).into(),
                tab_active_bg: rgb(0x121318).into(),
                tab_border: rgb(0x23252e).into(),
                chrome_border: rgb(0x1c1d24).into(),
                accent: rgb(0xe5e7eb).into(),
                accent_fg: rgb(0x0a0a0d).into(),
                text_primary: rgb(0xf3f4f6).into(),
                text_secondary: rgb(0x9ca3af).into(),
                text_muted: rgb(0x6b7280).into(),
                button_hover_bg: rgb(0x1f2128).into(),
                status_active: rgb(0x34d399).into(),
                status_exited: rgb(0x6b7280).into(),
                badge_bg: rgba(0x14151aeb).into(),
                overlay_backdrop: rgba(0x050507c4).into(),
                terminal_bg,
                terminal_palette,
            },
            "noctis" => Self {
                ui_theme_id: "noctis".to_string(),
                color_scheme_id: resolved_scheme_id,
                titlebar_height: 38.0,
                tab_height: 30.0,
                terminal_pad_x: 12.0,
                terminal_pad_y: 10.0,
                chrome_bg: rgb(0x04181e).into(),
                tab_hover_bg: rgb(0x08262f).into(),
                tab_active_bg: rgb(0x07232b).into(),
                tab_border: rgb(0x123e4b).into(),
                chrome_border: rgb(0x0d323d).into(),
                accent: rgb(0x49e9a6).into(),
                accent_fg: rgb(0x04181e).into(),
                text_primary: rgb(0xd4f1f4).into(),
                text_secondary: rgb(0x87b8c4).into(),
                text_muted: rgb(0x52828f).into(),
                button_hover_bg: rgb(0x0e3642).into(),
                status_active: rgb(0x49e9a6).into(),
                status_exited: rgb(0x52828f).into(),
                badge_bg: rgba(0x07232beb).into(),
                overlay_backdrop: rgba(0x020d11c0).into(),
                terminal_bg,
                terminal_palette,
            },
            _ => Self {
                ui_theme_id: "standard".to_string(),
                color_scheme_id: resolved_scheme_id,
                titlebar_height: 38.0,
                tab_height: 30.0,
                terminal_pad_x: 12.0,
                terminal_pad_y: 10.0,
                chrome_bg: rgb(0x101219).into(),
                tab_hover_bg: rgb(0x191d28).into(),
                tab_active_bg: rgb(0x161922).into(),
                tab_border: rgb(0x252b3b).into(),
                chrome_border: rgb(0x1f2433).into(),
                accent: rgb(0x5ea7f5).into(),
                accent_fg: rgb(0x0f1218).into(),
                text_primary: rgb(0xe6ebf5).into(),
                text_secondary: rgb(0x9ca6ba).into(),
                text_muted: rgb(0x636d83).into(),
                button_hover_bg: rgb(0x232838).into(),
                status_active: rgb(0x57c785).into(),
                status_exited: rgb(0x636d83).into(),
                badge_bg: rgba(0x1f2536e6).into(),
                overlay_backdrop: rgba(0x090b10b8).into(),
                terminal_bg,
                terminal_palette,
            },
        }
    }
}

/// Load built-in terminal color schemes plus any custom `*.json` schemes in `<vault_dir>/themes/`.
pub fn load_all_color_schemes_for(vault_dir: &Path) -> Vec<ColorScheme> {
    let mut schemes = builtin_color_schemes();
    let dir = custom_themes_dir_for(vault_dir);
    if let Ok(custom) = load_custom_schemes_from_dir(&dir) {
        schemes.extend(custom);
    }
    schemes
}

/// Curated built-in terminal color schemes.
pub fn builtin_color_schemes() -> Vec<ColorScheme> {
    vec![
        ColorScheme {
            id: "slate-dark".to_string(),
            name: "Slate Dark".to_string(),
            is_custom: false,
            palette: TerminalPalette::slate_dark(),
        },
        ColorScheme {
            id: "slate-vivid".to_string(),
            name: "Slate Vivid".to_string(),
            is_custom: false,
            palette: TerminalPalette::slate_vivid(),
        },
        ColorScheme {
            id: "pitch-black".to_string(),
            name: "Pitch Black".to_string(),
            is_custom: false,
            palette: TerminalPalette::pitch_black(),
        },
        ColorScheme {
            id: "fjord-dark".to_string(),
            name: "Fjord Dark".to_string(),
            is_custom: false,
            palette: TerminalPalette::fjord_dark(),
        },
        make_scheme(
            "catppuccin-mocha",
            "Catppuccin Mocha",
            0x1e1e2e,
            0xcdd6f4,
            0xf5e0dc,
            0x1e1e2e,
            0x45475a,
            [
                0x45475a, 0xf38ba8, 0xa6e3a1, 0xf9e2af, 0x89b4fa, 0xf5c2e7, 0x94e2d5, 0xbac2de,
                0x585b70, 0xf38ba8, 0xa6e3a1, 0xf9e2af, 0x89b4fa, 0xf5c2e7, 0x94e2d5, 0xa6adc8,
            ],
        ),
        make_scheme(
            "gruvbox-dark",
            "Gruvbox Dark",
            0x282828,
            0xebdbb2,
            0xfabd2f,
            0x282828,
            0x504945,
            [
                0x282828, 0xcc241d, 0x98971a, 0xd79921, 0x458588, 0xb16286, 0x689d6a, 0xa89984,
                0x928374, 0xfb4934, 0xb8bb26, 0xfabd2f, 0x83a598, 0xd3869b, 0x8ec07c, 0xebdbb2,
            ],
        ),
        make_scheme(
            "nord",
            "Nord",
            0x2e3440,
            0xd8dee9,
            0x88c0d0,
            0x2e3440,
            0x434c5e,
            [
                0x3b4252, 0xbf616a, 0xa3be8c, 0xebcb8b, 0x81a1c1, 0xb48ead, 0x88c0d0, 0xe5e9f0,
                0x4c566a, 0xbf616a, 0xa3be8c, 0xebcb8b, 0x81a1c1, 0xb48ead, 0x8fbcbb, 0xeceff4,
            ],
        ),
        make_scheme(
            "tokyo-night",
            "Tokyo Night",
            0x1a1b26,
            0xc0caf5,
            0x7aa2f7,
            0x1a1b26,
            0x33467c,
            [
                0x15161e, 0xf7768e, 0x9ece6a, 0xe0af68, 0x7aa2f7, 0xbb9af7, 0x7dcfff, 0xa9b1d6,
                0x414868, 0xf7768e, 0x9ece6a, 0xe0af68, 0x7aa2f7, 0xbb9af7, 0x7dcfff, 0xc0caf5,
            ],
        ),
        make_scheme(
            "dracula",
            "Dracula",
            0x282a36,
            0xf8f8f2,
            0xbd93f9,
            0x282a36,
            0x44475a,
            [
                0x21222c, 0xff5555, 0x50fa7b, 0xf1fa8c, 0xbd93f9, 0xff79c6, 0x8be9fd, 0xf8f8f2,
                0x6272a4, 0xff6e6e, 0x69ff94, 0xffffa5, 0xd6acff, 0xff92df, 0xa4ffff, 0xffffff,
            ],
        ),
        make_scheme(
            "one-dark",
            "One Dark",
            0x1e2127,
            0xabb2bf,
            0x528bff,
            0x1e2127,
            0x3e4451,
            [
                0x1e2127, 0xe06c75, 0x98c379, 0xd19a66, 0x61afef, 0xc678dd, 0x56b6c2, 0xabb2bf,
                0x5c6370, 0xe06c75, 0x98c379, 0xd19a66, 0x61afef, 0xc678dd, 0x56b6c2, 0xffffff,
            ],
        ),
        make_scheme(
            "solarized-dark",
            "Solarized Dark",
            0x002b36,
            0x93a1a1,
            0x268bd2,
            0x002b36,
            0x073642,
            [
                0x073642, 0xdc322f, 0x859900, 0xb58900, 0x268bd2, 0xd33682, 0x2aa198, 0xeee8d5,
                0x586e75, 0xcb4b16, 0x586e75, 0x657b83, 0x839496, 0x6c71c4, 0x93a1a1, 0xfdf6e3,
            ],
        ),
        make_scheme(
            "noctis",
            "Noctis",
            0x052529,
            0xb2cacd,
            0x49e9a6,
            0x052529,
            0x11444c,
            [
                0x08353b, 0xe66533, 0x49e9a6, 0xe4b781, 0x49ace9, 0xdf769b, 0x49d6e9, 0xb2cacd,
                0x3f6b72, 0xff7b4d, 0x6ff5bc, 0xf4ce9c, 0x70c2f5, 0xf093b4, 0x76e3f2, 0xe6f6f8,
            ],
        ),
        make_scheme(
            "paper-light",
            "Paper Light",
            0xfafbfc,
            0x1f2430,
            0x2563eb,
            0xffffff,
            0xdbeafe,
            [
                0x1f2430, 0xdc2626, 0x16a34a, 0xca8a04, 0x2563eb, 0x9333ea, 0x0891b2, 0x64748b,
                0x475569, 0xef4444, 0x22c55e, 0xeab308, 0x3b82f6, 0xa855f7, 0x06b6d4, 0x0f172a,
            ],
        ),
        make_scheme(
            "catppuccin-latte",
            "Catppuccin Latte",
            0xeff1f5,
            0x4c4f69,
            0xdc8a78,
            0xeff1f5,
            0xccd0da,
            [
                0x5c5f77, 0xd20f39, 0x40a02b, 0xdf8e1d, 0x1e66f5, 0xea76cb, 0x179299, 0xacb0be,
                0x6c6f85, 0xd20f39, 0x40a02b, 0xdf8e1d, 0x1e66f5, 0xea76cb, 0x179299, 0xbcc0cc,
            ],
        ),
    ]
}

#[allow(clippy::too_many_arguments)]
fn make_scheme(
    id: &str,
    name: &str,
    bg: u32,
    fg: u32,
    cursor: u32,
    cursor_text: u32,
    selection_bg: u32,
    ansi: [u32; 16],
) -> ColorScheme {
    ColorScheme {
        id: id.to_string(),
        name: name.to_string(),
        is_custom: false,
        palette: TerminalPalette {
            background: RgbColor::from_hex(bg),
            foreground: RgbColor::from_hex(fg),
            cursor: RgbColor::from_hex(cursor),
            cursor_text: RgbColor::from_hex(cursor_text),
            selection_bg: RgbColor::from_hex(selection_bg),
            ansi: ansi.map(RgbColor::from_hex),
        },
    }
}

#[derive(Debug, Deserialize)]
struct CustomSchemeFile {
    name: String,
    background: String,
    foreground: String,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    selection: Option<String>,
    colors: Vec<String>,
}

const MAX_CUSTOM_THEME_BYTES: u64 = 256 * 1024;
const MAX_CUSTOM_THEMES: usize = 128;

fn load_custom_schemes_from_dir(dir: &Path) -> Result<Vec<ColorScheme>, std::io::Error> {
    let mut loaded = Vec::new();
    if !dir.is_dir() {
        return Ok(loaded);
    }
    for entry in fs::read_dir(dir)? {
        if loaded.len() >= MAX_CUSTOM_THEMES {
            warn!(?dir, "reached custom theme limit ({MAX_CUSTOM_THEMES})");
            break;
        }
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let bytes = match read_bounded_regular_file(&path, MAX_CUSTOM_THEME_BYTES) {
            Ok(b) => b,
            Err(err) => {
                warn!(?path, "skipping unreadable or unsafe custom theme file: {err}");
                continue;
            }
        };
        let Ok(raw) = String::from_utf8(bytes) else {
            warn!(?path, "skipping non-UTF-8 custom theme JSON");
            continue;
        };
        match parse_custom_scheme_json(&raw, &path) {
            Ok(scheme) => loaded.push(scheme),
            Err(err) => warn!(?path, "skipping invalid custom theme JSON: {err}"),
        }
    }
    loaded.sort_by_key(|a| a.name.to_lowercase());
    Ok(loaded)
}

fn sanitize_theme_label(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{200E}'
                        | '\u{200F}'
                        | '\u{061C}'
                )
        })
        .take(64)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn parse_custom_scheme_json(raw: &str, path: &Path) -> Result<ColorScheme, String> {
    let file: CustomSchemeFile =
        serde_json::from_str(raw).map_err(|e| format!("JSON parse error: {e}"))?;
    if file.colors.len() < 16 {
        return Err("custom theme must define 16 ANSI colors".to_string());
    }
    let background = parse_hex_color(&file.background)?;
    let foreground = parse_hex_color(&file.foreground)?;
    let cursor = file
        .cursor
        .as_deref()
        .map(parse_hex_color)
        .transpose()?
        .unwrap_or(foreground);
    let selection_bg = file
        .selection
        .as_deref()
        .map(parse_hex_color)
        .transpose()?
        .unwrap_or(RgbColor::from_hex(0x2e3b52));

    let mut ansi = [RgbColor::new(0, 0, 0); 16];
    for (i, hex) in file.colors.iter().take(16).enumerate() {
        ansi[i] = parse_hex_color(hex)?;
    }

    let raw_stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("custom");
    let stem = sanitize_theme_label(raw_stem, "custom");
    let name = sanitize_theme_label(&file.name, &stem);
    Ok(ColorScheme {
        id: format!("custom:{stem}"),
        name,
        is_custom: true,
        palette: TerminalPalette {
            background,
            foreground,
            cursor,
            cursor_text: background,
            selection_bg,
            ansi,
        },
    })
}

fn parse_hex_color(raw: &str) -> Result<RgbColor, String> {
    let clean = raw.trim().trim_start_matches('#');
    if clean.len() != 6 {
        return Err(format!("invalid hex color `{raw}`"));
    }
    let hex = u32::from_str_radix(clean, 16).map_err(|_| format!("invalid hex color `{raw}`"))?;
    Ok(RgbColor::from_hex(hex))
}

/// Convert a terminal `RgbColor` into a GPUI `Hsla`.
#[inline]
pub fn rgb_to_hsla(color: RgbColor) -> Hsla {
    rgb(color.to_hex()).into()
}

/// Curated candidate monospace font families ordered by crispness and popularity.
const PREFERRED_MONO_FONTS: &[&str] = &[
    "SF Mono",
    "Cascadia Mono",
    "Cascadia Code",
    "Menlo",
    "JetBrains Mono",
    "JetBrainsMono Nerd Font",
    "Geist Mono",
    "Fira Code",
    "IBM Plex Mono",
    "CommitMono",
    "MesloLGS NF",
    "Meslo LG M",
    "Hack",
    "Source Code Pro",
    "Iosevka",
    "Monaco",
    "Ubuntu Mono",
    "Inconsolata",
    "Roboto Mono",
    "DejaVu Sans Mono",
    "Consolas",
    "Courier New",
    "Andale Mono",
];

/// Return all installed preferred monospace font families on this system.
pub fn available_mono_fonts(window: &Window) -> Vec<String> {
    let installed = window.text_system().all_font_names();
    let mut found: Vec<String> = PREFERRED_MONO_FONTS
        .iter()
        .filter(|&&cand| installed.iter().any(|name| name == cand))
        .map(|s| (*s).to_string())
        .collect();
    if found.is_empty() {
        found.push(default_fallback_mono().to_string());
    }
    found
}

/// Return all installed font names reported by the OS text system.
pub fn all_installed_fonts(window: &Window) -> Vec<String> {
    window.text_system().all_font_names()
}

/// Fast startup font selection that avoids enumerating all ~500 OS fonts via CoreText/DirectWrite.
///
/// Uses the user's configured font family directly if non-empty, otherwise falls back to the
/// platform's crisp built-in monospace font (`Menlo` on macOS, `Cascadia Mono` / `Consolas` on Windows).
pub fn resolve_startup_mono_font_family(preferred: Option<&str>) -> String {
    if let Some(pref) = preferred {
        let trimmed = pref.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    default_fallback_mono().to_string()
}

/// Select the best available monospace font family installed on this machine,
/// respecting an optional user-configured preference.
pub fn resolve_mono_font_family(window: &Window, preferred: Option<&str>) -> String {
    let installed = window.text_system().all_font_names();
    if let Some(pref) = preferred
        && !pref.trim().is_empty()
        && installed.iter().any(|name| name == pref)
    {
        return pref.to_string();
    }

    for candidate in PREFERRED_MONO_FONTS {
        if installed.iter().any(|name| name == candidate) {
            return (*candidate).to_string();
        }
    }

    default_fallback_mono().to_string()
}

fn default_fallback_mono() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "Menlo"
    }
    #[cfg(target_os = "windows")]
    {
        if Path::new(r"C:\Windows\Fonts\CascadiaMono.ttf").exists() {
            "Cascadia Mono"
        } else {
            "Consolas"
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "monospace"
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

/// Named host/tab environment color presets (`(id, label, hex)`).
pub const HOST_COLOR_PRESETS: &[(&str, &str, u32)] = &[
    ("red", "Prod", 0xe06c75),
    ("amber", "Staging", 0xf0a040),
    ("green", "Dev", 0x4cc38a),
    ("blue", "Blue", 0x61afef),
    ("purple", "Purple", 0xc678dd),
    ("cyan", "Cyan", 0x56b6c2),
];

/// Map a stored host/tab color preset name to its RGB hex value.
pub fn host_color_hex(name: Option<&str>) -> Option<u32> {
    let key = name?;
    HOST_COLOR_PRESETS
        .iter()
        .find(|(id, _, _)| id.eq_ignore_ascii_case(key))
        .map(|(_, _, hex)| *hex)
}

/// Sync the native macOS `NSWindow` appearance (`DarkAqua` / `Aqua`) with Fjord's active theme.
///
/// On macOS, matching the native window appearance instructs WindowServer/AppKit to render the
/// system's crisp 1px outer hairline bezel along the exact continuous window corner curve — even
/// when macOS itself is in Light Mode — and keeps native alerts/shadows aligned with the theme.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn sync_native_window_appearance(window: &Window, is_dark: bool) {
    use objc2_app_kit::{
        NSAppearance, NSAppearanceCustomization, NSAppearanceNameAqua, NSAppearanceNameDarkAqua,
        NSView,
    };
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    let Ok(handle) = HasWindowHandle::window_handle(window) else {
        return;
    };
    let RawWindowHandle::AppKit(appkit) = handle.as_raw() else {
        return;
    };
    // SAFETY: `gpui_platform_macos` returns a live `NSView` pointer valid for the duration of
    // the borrowed `WindowHandle` on the main AppKit thread.
    let ns_view: &NSView = unsafe { appkit.ns_view.cast::<NSView>().as_ref() };
    let Some(ns_window) = ns_view.window() else {
        return;
    };
    let name = unsafe {
        if is_dark {
            NSAppearanceNameDarkAqua
        } else {
            NSAppearanceNameAqua
        }
    };
    if let Some(appearance) = NSAppearance::appearanceNamed(name) {
        ns_window.setAppearance(Some(&appearance));
    }
}

/// No-op on non-macOS platforms (Windows/Linux render a 1px hairline border in `Workspace::render`).
#[cfg(not(target_os = "macos"))]
pub fn sync_native_window_appearance(_window: &Window, _is_dark: bool) {}

#[cfg(target_os = "macos")]
static BOOT_MACOS_THIN_STROKES: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Configure Fjord's macOS `AppleFontSmoothing` user default at process startup before GPUI
/// caches the preference in its text rasterizer.
///
/// When `thin_strokes` is `false` (default), any app-level override is removed so macOS uses its
/// native font smoothing across both standard (1x) and Retina displays. When `true`, setting
/// `AppleFontSmoothing = 0` disables CoreGraphics glyph-dilation thickening for thinner strokes on
/// Retina displays (affects the entire window).
pub fn init_macos_thin_strokes(thin_strokes: bool) {
    #[cfg(target_os = "macos")]
    {
        let _ = BOOT_MACOS_THIN_STROKES.set(thin_strokes);
        sync_macos_thin_strokes(thin_strokes);
    }
    #[cfg(not(target_os = "macos"))]
    let _ = thin_strokes;
}

/// Update Fjord's per-app `AppleFontSmoothing` default so the next launch uses the new preference.
pub fn sync_macos_thin_strokes(thin_strokes: bool) {
    #[cfg(target_os = "macos")]
    {
        use objc2_foundation::{NSString, NSUserDefaults};

        let defaults = NSUserDefaults::standardUserDefaults();
        let key = NSString::from_str("AppleFontSmoothing");
        if thin_strokes {
            defaults.setInteger_forKey(0, &key);
        } else {
            defaults.removeObjectForKey(&key);
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = thin_strokes;
}

/// Return the macOS thin-strokes state that was active when this process booted.
#[cfg(target_os = "macos")]
pub fn boot_macos_thin_strokes() -> bool {
    *BOOT_MACOS_THIN_STROKES.get().unwrap_or(&false)
}

/// Query the native CoreText/AppKit line-gap (`leading`) for a font family at `font_size` on macOS.
///
/// Fonts like `Monaco` specify a positive typographic leading (~1.1 px at 13 pt) that GPUI's
/// `ShapedLine` ascent/descent excludes; including it matches native macOS terminal row spacing
/// without altering zero-leading fonts such as `Menlo`.
pub fn macos_font_leading(family: &str, font_size: f32) -> f32 {
    #[cfg(target_os = "macos")]
    {
        use objc2_app_kit::NSFont;
        use objc2_foundation::NSString;

        let name = NSString::from_str(family);
        NSFont::fontWithName_size(&name, f64::from(font_size))
            .map(|font| (font.leading() as f32).max(0.0))
            .unwrap_or(0.0)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (family, font_size);
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_custom_json_theme() {
        let json = r##"{
            "name": "Nordic Dusk",
            "background": "#12151e",
            "foreground": "#e0e6f0",
            "cursor": "#61afef",
            "selection": "#2a3548",
            "colors": [
                "#111111","#222222","#333333","#444444",
                "#555555","#666666","#777777","#888888",
                "#999999","#aaaaaa","#bbbbbb","#cccccc",
                "#dddddd","#eeeeee","#f0f0f0","#ffffff"
            ]
        }"##;
        let scheme = parse_custom_scheme_json(json, Path::new("nordic_dusk.json")).unwrap();
        assert_eq!(scheme.id, "custom:nordic_dusk");
        assert_eq!(scheme.name, "Nordic Dusk");
        assert_eq!(scheme.palette.background, RgbColor::from_hex(0x12151e));
        assert_eq!(scheme.palette.ansi[15], RgbColor::from_hex(0xffffff));
    }

    #[test]
    fn composes_all_builtin_ui_themes_and_schemes() {
        let schemes = builtin_color_schemes();
        assert!(schemes.len() >= 10);
        for ui in UI_THEMES {
            let t = Theme::compose(ui.id, "tokyo-night", &schemes);
            assert_eq!(t.ui_theme_id, ui.id);
            assert_eq!(t.color_scheme_id, "tokyo-night");
        }

        let default_theme = Theme::default();
        assert_eq!(default_theme.ui_theme_id, "slate");
        assert_eq!(default_theme.color_scheme_id, "slate-dark");
        assert_eq!(
            default_theme.terminal_palette.background,
            RgbColor::from_hex(0x0a0b0f)
        );
        assert_eq!(
            default_theme.terminal_palette.ansi[2],
            RgbColor::from_hex(0x4ade80)
        );

        let pitch = Theme::compose("minimal", "pitch-black", &schemes);
        assert_eq!(pitch.terminal_palette.background, RgbColor::from_hex(0x000000));
        assert_eq!(pitch.terminal_palette.cursor, RgbColor::from_hex(0xe5e7eb));
        assert_eq!(pitch.terminal_palette.ansi[2], RgbColor::from_hex(0xa6e22e));
    }

    #[test]
    fn resolves_per_surface_theme_override_and_light_mode() {
        let schemes = builtin_color_schemes();
        // Override with Daylight while keeping a dark terminal color scheme
        let light_sftp = Theme::resolve_surface(Some("daylight"), "slate", "slate-dark", &schemes);
        assert_eq!(light_sftp.ui_theme_id, "daylight");
        assert!(!light_sftp.is_ui_dark());
        // Terminal palette remains dark for DEC 2031 / terminal preview
        assert!(light_sftp.is_dark());

        // None or unknown override falls back to main window UI theme
        let inherited = Theme::resolve_surface(None, "slate", "slate-dark", &schemes);
        assert_eq!(inherited.ui_theme_id, "slate");
        assert!(inherited.is_ui_dark());

        let unknown = Theme::resolve_surface(Some("nonexistent"), "paper", "slate-dark", &schemes);
        assert_eq!(unknown.ui_theme_id, "paper");
        assert!(!unknown.is_ui_dark());
    }

    #[test]
    fn sanitizes_bidi_and_control_chars_in_custom_theme_name() {
        let json = r##"{
            "name": "Evil\u001b[31m\u202eTheme\nName",
            "background": "#12151e",
            "foreground": "#e0e6f0",
            "colors": [
                "#111111","#222222","#333333","#444444",
                "#555555","#666666","#777777","#888888",
                "#999999","#aaaaaa","#bbbbbb","#cccccc",
                "#dddddd","#eeeeee","#f0f0f0","#ffffff"
            ]
        }"##;
        let scheme = parse_custom_scheme_json(json, Path::new("test.json")).unwrap();
        assert_eq!(scheme.name, "Evil[31mThemeName");
        assert!(!scheme.name.contains('\u{202e}'));
        assert!(!scheme.name.contains('\x1b'));
    }

    #[test]
    fn macos_font_leading_reports_positive_leading_for_monaco() {
        #[cfg(target_os = "macos")]
        {
            assert!(macos_font_leading("Monaco", 13.0) > 0.5);
            assert_eq!(macos_font_leading("Menlo", 13.0), 0.0);
            assert_eq!(macos_font_leading("NonExistentFjordFontXYZ", 13.0), 0.0);
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert_eq!(macos_font_leading("Monaco", 13.0), 0.0);
        }
    }
}
