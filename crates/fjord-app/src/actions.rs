//! Application-wide GPUI actions, default keybindings, and user-editable shortcut registry.

use std::collections::BTreeMap;
use std::rc::Rc;

use gpui::{
    Action, App, KeyBinding, KeyBindingContextPredicate, KeyDownEvent, actions,
};

actions!(
    fjord,
    [
        NewTab,
        NewWindow,
        OpenConnectionManager,
        QuickConnect,
        OpenCommandPalette,
        OpenSettings,
        CheckForUpdates,
        OpenSftp,
        OpenTools,
        ImportSshConfig,
        ToggleSidebar,
        SplitRight,
        SplitDown,
        SplitRightSsh,
        EqualizeSplits,
        TogglePaneZoom,
        ToggleBroadcastInput,
        FocusNextPane,
        FocusPrevPane,
        ClosePane,
        CloseTab,
        ReopenClosedTab,
        CloseWindow,
        RenameTab,
        MoveTabLeft,
        MoveTabRight,
        NextTab,
        PrevTab,
        SelectTab1,
        SelectTab2,
        SelectTab3,
        SelectTab4,
        SelectTab5,
        SelectTab6,
        SelectTab7,
        SelectTab8,
        SelectTab9,
        Copy,
        CopyLastCommandOutput,
        Paste,
        SelectAll,
        Find,
        ClearTerminal,
        ResetTerminal,
        RestartSession,
        ShowSshEventLog,
        TriggerSshRekey,
        ExportScrollback,
        ToggleSessionLogging,
        ScrollPageUp,
        ScrollPageDown,
        ScrollToTop,
        ScrollToBottom,
        PrevPrompt,
        NextPrompt,
        ZoomIn,
        ZoomOut,
        ZoomReset,
        ToggleFullScreen,
        Quit,
    ]
);

/// Metadata for a single user-editable keyboard shortcut.
#[derive(Debug, Clone, Copy)]
pub struct KeybindingSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub category: &'static str,
    pub default_macos: &'static str,
    pub default_other: &'static str,
    pub context: Option<&'static str>,
}

impl KeybindingSpec {
    /// Platform default GPUI keystroke string.
    pub fn default_key(&self) -> &'static str {
        if cfg!(target_os = "macos") {
            self.default_macos
        } else {
            self.default_other
        }
    }

    /// Resolve effective keystroke using user overrides if present.
    pub fn effective_key<'a>(&self, overrides: &'a BTreeMap<String, String>) -> &'a str {
        overrides
            .get(self.id)
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.default_key())
    }
}

/// Ordered list of all user-editable shortcuts exposed in Settings -> Keybindings.
pub const KEYBINDING_SPECS: &[KeybindingSpec] = &[
    KeybindingSpec {
        id: "new_tab",
        label: "New Local Tab",
        category: "Window & Tabs",
        default_macos: "cmd-t",
        default_other: "ctrl-shift-t",
        context: None,
    },
    KeybindingSpec {
        id: "new_window",
        label: "New Window",
        category: "Window & Tabs",
        default_macos: "cmd-n",
        default_other: "ctrl-shift-n",
        context: None,
    },
    KeybindingSpec {
        id: "toggle_fullscreen",
        label: "Toggle Full Screen",
        category: "Window & Tabs",
        default_macos: "cmd-enter",
        default_other: "alt-enter",
        context: None,
    },
    KeybindingSpec {
        id: "close_tab",
        label: "Close Active Pane / Tab",
        category: "Window & Tabs",
        default_macos: "cmd-w",
        default_other: "ctrl-shift-w",
        context: None,
    },
    KeybindingSpec {
        id: "reopen_closed_tab",
        label: "Reopen Closed Tab",
        category: "Window & Tabs",
        default_macos: "cmd-shift-t",
        default_other: "ctrl-alt-t",
        context: None,
    },
    KeybindingSpec {
        id: "next_tab",
        label: "Next Tab",
        category: "Window & Tabs",
        default_macos: "cmd-shift-]",
        default_other: "ctrl-tab",
        context: None,
    },
    KeybindingSpec {
        id: "prev_tab",
        label: "Previous Tab",
        category: "Window & Tabs",
        default_macos: "cmd-shift-[",
        default_other: "ctrl-shift-tab",
        context: None,
    },
    KeybindingSpec {
        id: "rename_tab",
        label: "Rename Active Tab",
        category: "Window & Tabs",
        default_macos: "cmd-shift-r",
        default_other: "ctrl-alt-r",
        context: None,
    },
    KeybindingSpec {
        id: "move_tab_left",
        label: "Move Tab Left",
        category: "Window & Tabs",
        default_macos: "ctrl-shift-pageup",
        default_other: "ctrl-shift-pageup",
        context: None,
    },
    KeybindingSpec {
        id: "move_tab_right",
        label: "Move Tab Right",
        category: "Window & Tabs",
        default_macos: "ctrl-shift-pagedown",
        default_other: "ctrl-shift-pagedown",
        context: None,
    },
    KeybindingSpec {
        id: "split_right",
        label: "Split Vertically (Right)",
        category: "Panes",
        default_macos: "cmd-d",
        default_other: "ctrl-shift-d",
        context: None,
    },
    KeybindingSpec {
        id: "split_down",
        label: "Split Horizontally (Down)",
        category: "Panes",
        default_macos: "cmd-shift-d",
        default_other: "ctrl-shift-e",
        context: None,
    },
    KeybindingSpec {
        id: "split_right_ssh",
        label: "Split Right with SSH",
        category: "Panes",
        default_macos: "cmd-alt-d",
        default_other: "ctrl-alt-d",
        context: None,
    },
    KeybindingSpec {
        id: "equalize_splits",
        label: "Equalize Split Panes",
        category: "Panes",
        default_macos: "cmd-alt-=",
        default_other: "ctrl-alt-=",
        context: None,
    },
    KeybindingSpec {
        id: "toggle_pane_zoom",
        label: "Zoom / Unzoom Active Pane",
        category: "Panes",
        default_macos: "cmd-shift-enter",
        default_other: "ctrl-shift-enter",
        context: None,
    },
    KeybindingSpec {
        id: "toggle_broadcast_input",
        label: "Toggle Broadcast Input (All Panes)",
        category: "Panes",
        default_macos: "cmd-shift-i",
        default_other: "ctrl-shift-i",
        context: None,
    },
    KeybindingSpec {
        id: "focus_next_pane",
        label: "Focus Next Pane",
        category: "Panes",
        default_macos: "cmd-]",
        default_other: "alt-]",
        context: None,
    },
    KeybindingSpec {
        id: "focus_prev_pane",
        label: "Focus Previous Pane",
        category: "Panes",
        default_macos: "cmd-[",
        default_other: "alt-[",
        context: None,
    },
    KeybindingSpec {
        id: "connection_manager",
        label: "Connection Manager",
        category: "SSH & Tools",
        default_macos: "cmd-o",
        default_other: "ctrl-shift-o",
        context: None,
    },
    KeybindingSpec {
        id: "quick_connect",
        label: "Quick Connect SSH",
        category: "SSH & Tools",
        default_macos: "cmd-shift-s",
        default_other: "ctrl-shift-s",
        context: None,
    },
    KeybindingSpec {
        id: "command_palette",
        label: "Command Palette",
        category: "SSH & Tools",
        default_macos: "cmd-k",
        default_other: "ctrl-shift-k",
        context: None,
    },
    KeybindingSpec {
        id: "sftp",
        label: "SFTP File Browser",
        category: "SSH & Tools",
        default_macos: "cmd-shift-f",
        default_other: "ctrl-alt-f",
        context: None,
    },
    KeybindingSpec {
        id: "tools",
        label: "Snippets & Port Forwards",
        category: "SSH & Tools",
        default_macos: "cmd-shift-p",
        default_other: "ctrl-shift-p",
        context: None,
    },
    KeybindingSpec {
        id: "toggle_sidebar",
        label: "Toggle Hosts Sidebar",
        category: "SSH & Tools",
        default_macos: "cmd-b",
        default_other: "ctrl-shift-b",
        context: None,
    },
    KeybindingSpec {
        id: "settings",
        label: "Open Settings",
        category: "SSH & Tools",
        default_macos: "cmd-,",
        default_other: "ctrl-,",
        context: None,
    },
    KeybindingSpec {
        id: "find",
        label: "Find in Terminal",
        category: "Terminal",
        default_macos: "cmd-f",
        default_other: "ctrl-shift-f",
        context: None,
    },
    KeybindingSpec {
        id: "export_scrollback",
        label: "Export Scrollback Log",
        category: "Terminal",
        default_macos: "cmd-shift-e",
        default_other: "ctrl-alt-e",
        context: None,
    },
    KeybindingSpec {
        id: "toggle_session_logging",
        label: "Start / Stop Session Logging",
        category: "Terminal",
        default_macos: "cmd-shift-l",
        default_other: "ctrl-alt-l",
        context: None,
    },
    KeybindingSpec {
        id: "clear_terminal",
        label: "Clear Terminal & Scrollback",
        category: "Terminal",
        default_macos: "cmd-shift-k",
        default_other: "ctrl-alt-k",
        context: Some("Terminal"),
    },
    KeybindingSpec {
        id: "reset_terminal",
        label: "Reset Terminal State (RIS)",
        category: "Terminal",
        default_macos: "cmd-alt-r",
        default_other: "ctrl-shift-r",
        context: Some("Terminal"),
    },
    KeybindingSpec {
        id: "copy",
        label: "Copy Selection",
        category: "Terminal",
        default_macos: "cmd-c",
        default_other: if cfg!(target_os = "windows") {
            "ctrl-c"
        } else {
            "ctrl-shift-c"
        },
        context: Some("Terminal"),
    },
    KeybindingSpec {
        id: "copy_last_command_output",
        label: "Copy Last Command Output",
        category: "Terminal",
        default_macos: "cmd-shift-c",
        default_other: "ctrl-alt-c",
        context: Some("Terminal"),
    },
    KeybindingSpec {
        id: "paste",
        label: "Paste Clipboard",
        category: "Terminal",
        default_macos: "cmd-v",
        default_other: if cfg!(target_os = "windows") {
            "ctrl-v"
        } else {
            "ctrl-shift-v"
        },
        context: Some("Terminal"),
    },
    KeybindingSpec {
        id: "select_all",
        label: "Select All",
        category: "Terminal",
        default_macos: "cmd-a",
        default_other: "ctrl-shift-a",
        context: Some("Terminal"),
    },
    KeybindingSpec {
        id: "prev_prompt",
        label: "Jump to Previous Prompt",
        category: "Terminal",
        default_macos: "cmd-shift-up",
        default_other: "ctrl-shift-up",
        context: Some("Terminal"),
    },
    KeybindingSpec {
        id: "next_prompt",
        label: "Jump to Next Prompt",
        category: "Terminal",
        default_macos: "cmd-shift-down",
        default_other: "ctrl-shift-down",
        context: Some("Terminal"),
    },
    KeybindingSpec {
        id: "zoom_in",
        label: "Increase Font Size",
        category: "Terminal",
        default_macos: "cmd-=",
        default_other: "ctrl-=",
        context: None,
    },
    KeybindingSpec {
        id: "zoom_out",
        label: "Decrease Font Size",
        category: "Terminal",
        default_macos: "cmd--",
        default_other: "ctrl--",
        context: None,
    },
    KeybindingSpec {
        id: "zoom_reset",
        label: "Reset Font Size",
        category: "Terminal",
        default_macos: "cmd-0",
        default_other: "ctrl-0",
        context: None,
    },
];

fn boxed_action_for_id(id: &str) -> Option<Box<dyn Action>> {
    Some(match id {
        "new_tab" => Box::new(NewTab),
        "new_window" => Box::new(NewWindow),
        "toggle_fullscreen" => Box::new(ToggleFullScreen),
        "close_tab" => Box::new(CloseTab),
        "reopen_closed_tab" => Box::new(ReopenClosedTab),
        "next_tab" => Box::new(NextTab),
        "prev_tab" => Box::new(PrevTab),
        "rename_tab" => Box::new(RenameTab),
        "move_tab_left" => Box::new(MoveTabLeft),
        "move_tab_right" => Box::new(MoveTabRight),
        "split_right" => Box::new(SplitRight),
        "split_down" => Box::new(SplitDown),
        "split_right_ssh" => Box::new(SplitRightSsh),
        "equalize_splits" => Box::new(EqualizeSplits),
        "toggle_pane_zoom" => Box::new(TogglePaneZoom),
        "toggle_broadcast_input" => Box::new(ToggleBroadcastInput),
        "focus_next_pane" => Box::new(FocusNextPane),
        "focus_prev_pane" => Box::new(FocusPrevPane),
        "connection_manager" => Box::new(OpenConnectionManager),
        "quick_connect" => Box::new(QuickConnect),
        "command_palette" => Box::new(OpenCommandPalette),
        "sftp" => Box::new(OpenSftp),
        "tools" => Box::new(OpenTools),
        "toggle_sidebar" => Box::new(ToggleSidebar),
        "settings" => Box::new(OpenSettings),
        "find" => Box::new(Find),
        "export_scrollback" => Box::new(ExportScrollback),
        "toggle_session_logging" => Box::new(ToggleSessionLogging),
        "clear_terminal" => Box::new(ClearTerminal),
        "reset_terminal" => Box::new(ResetTerminal),
        "restart_session" => Box::new(RestartSession),
        "show_ssh_event_log" => Box::new(ShowSshEventLog),
        "trigger_ssh_rekey" => Box::new(TriggerSshRekey),
        "copy" => Box::new(Copy),
        "copy_last_command_output" => Box::new(CopyLastCommandOutput),
        "paste" => Box::new(Paste),
        "select_all" => Box::new(SelectAll),
        "prev_prompt" => Box::new(PrevPrompt),
        "next_prompt" => Box::new(NextPrompt),
        "zoom_in" => Box::new(ZoomIn),
        "zoom_out" => Box::new(ZoomOut),
        "zoom_reset" => Box::new(ZoomReset),
        _ => return None,
    })
}

/// Register platform-appropriate keybindings plus any user overrides from `LocalAppConfig`.
pub fn bind_keys_with_overrides(cx: &mut App, overrides: &BTreeMap<String, String>) {
    cx.clear_key_bindings();

    let mut bindings: Vec<KeyBinding> = Vec::with_capacity(KEYBINDING_SPECS.len() + 28);

    // 1. Secondary clipboard aliases added before primary specs so primary/user-overridden
    // bindings retain highest display precedence.
    #[cfg(target_os = "windows")]
    bindings.extend([
        KeyBinding::new("ctrl-shift-c", Copy, Some("Terminal")),
        KeyBinding::new("ctrl-shift-v", Paste, Some("Terminal")),
    ]);
    #[cfg(not(target_os = "macos"))]
    bindings.extend([
        KeyBinding::new("ctrl-insert", Copy, Some("Terminal")),
        KeyBinding::new("shift-insert", Paste, Some("Terminal")),
    ]);

    // 2. Primary & customizable shortcuts.
    for spec in KEYBINDING_SPECS {
        let Some(action) = boxed_action_for_id(spec.id) else {
            continue;
        };
        let predicate = spec
            .context
            .and_then(|ctx| KeyBindingContextPredicate::parse(ctx).ok())
            .map(Rc::new);

        let key_str = spec.effective_key(overrides);
        match KeyBinding::load(key_str, action, predicate.clone(), false, None, cx) {
            Ok(binding) => bindings.push(binding),
            Err(_) => {
                // Fall back to safe platform default if a user-edited config contains an invalid key.
                if let Some(fallback_action) = boxed_action_for_id(spec.id)
                    && let Ok(binding) =
                        KeyBinding::load(spec.default_key(), fallback_action, predicate, false, None, cx)
                {
                    bindings.push(binding);
                }
            }
        }
    }

    // 2. Built-in secondary / ergonomic aliases (tab numbers, arrow pane nav, scrollback, Quit).
    #[cfg(target_os = "macos")]
    bindings.extend([
        KeyBinding::new("cmd-alt-right", FocusNextPane, None),
        KeyBinding::new("cmd-alt-down", FocusNextPane, None),
        KeyBinding::new("cmd-alt-left", FocusPrevPane, None),
        KeyBinding::new("cmd-alt-up", FocusPrevPane, None),
        KeyBinding::new("ctrl-tab", NextTab, None),
        KeyBinding::new("ctrl-shift-tab", PrevTab, None),
        KeyBinding::new("cmd-1", SelectTab1, None),
        KeyBinding::new("cmd-2", SelectTab2, None),
        KeyBinding::new("cmd-3", SelectTab3, None),
        KeyBinding::new("cmd-4", SelectTab4, None),
        KeyBinding::new("cmd-5", SelectTab5, None),
        KeyBinding::new("cmd-6", SelectTab6, None),
        KeyBinding::new("cmd-7", SelectTab7, None),
        KeyBinding::new("cmd-8", SelectTab8, None),
        KeyBinding::new("cmd-9", SelectTab9, None),
        KeyBinding::new("shift-pageup", ScrollPageUp, Some("Terminal")),
        KeyBinding::new("shift-pagedown", ScrollPageDown, Some("Terminal")),
        KeyBinding::new("shift-home", ScrollToTop, Some("Terminal")),
        KeyBinding::new("shift-end", ScrollToBottom, Some("Terminal")),
        KeyBinding::new("cmd-+", ZoomIn, None),
        KeyBinding::new("cmd-numpadadd", ZoomIn, None),
        KeyBinding::new("cmd-numpadsubtract", ZoomOut, None),
        KeyBinding::new("cmd-numpad0", ZoomReset, None),
        KeyBinding::new("ctrl-cmd-f", ToggleFullScreen, None),
        KeyBinding::new("cmd-q", Quit, None),
    ]);

    #[cfg(not(target_os = "macos"))]
    bindings.extend([
        KeyBinding::new("ctrl-alt-right", FocusNextPane, None),
        KeyBinding::new("ctrl-alt-down", FocusNextPane, None),
        KeyBinding::new("ctrl-alt-left", FocusPrevPane, None),
        KeyBinding::new("ctrl-alt-up", FocusPrevPane, None),
        KeyBinding::new("alt-1", SelectTab1, None),
        KeyBinding::new("alt-2", SelectTab2, None),
        KeyBinding::new("alt-3", SelectTab3, None),
        KeyBinding::new("alt-4", SelectTab4, None),
        KeyBinding::new("alt-5", SelectTab5, None),
        KeyBinding::new("alt-6", SelectTab6, None),
        KeyBinding::new("alt-7", SelectTab7, None),
        KeyBinding::new("alt-8", SelectTab8, None),
        KeyBinding::new("alt-9", SelectTab9, None),
        KeyBinding::new("shift-pageup", ScrollPageUp, Some("Terminal")),
        KeyBinding::new("shift-pagedown", ScrollPageDown, Some("Terminal")),
        KeyBinding::new("shift-home", ScrollToTop, Some("Terminal")),
        KeyBinding::new("shift-end", ScrollToBottom, Some("Terminal")),
        KeyBinding::new("ctrl-shift-pageup", ScrollPageUp, Some("Terminal")),
        KeyBinding::new("ctrl-shift-pagedown", ScrollPageDown, Some("Terminal")),
        KeyBinding::new("ctrl-shift-home", ScrollToTop, Some("Terminal")),
        KeyBinding::new("ctrl-shift-end", ScrollToBottom, Some("Terminal")),
        KeyBinding::new("ctrl-+", ZoomIn, None),
        KeyBinding::new("ctrl-numpadadd", ZoomIn, None),
        KeyBinding::new("ctrl-numpadsubtract", ZoomOut, None),
        KeyBinding::new("ctrl-numpad0", ZoomReset, None),
        KeyBinding::new("f11", ToggleFullScreen, None),
        KeyBinding::new("alt-f4", CloseWindow, None),
    ]);

    cx.bind_keys(bindings);
}

/// Convert a recorded `KeyDownEvent` from Settings into a canonical GPUI keystroke string.
///
/// Returns `None` for bare modifier presses or unmodified typing keys that would hijack text input.
pub fn format_recorded_keystroke(event: &KeyDownEvent) -> Option<String> {
    let key = event.keystroke.key.as_str();
    if key.is_empty()
        || matches!(
            key,
            "shift" | "control" | "alt" | "platform" | "cmd" | "super" | "meta" | "capslock" | "fn"
        )
    {
        return None;
    }

    let m = event.keystroke.modifiers;
    let has_primary_mod = m.platform || m.control || m.alt;
    let is_function_key = key.starts_with('f') && key[1..].parse::<u8>().is_ok();
    if !has_primary_mod && !is_function_key {
        return None;
    }

    let mut parts: Vec<&str> = Vec::with_capacity(5);
    if m.control {
        parts.push("ctrl");
    }
    if m.alt {
        parts.push("alt");
    }
    if m.shift {
        parts.push("shift");
    }
    if m.platform {
        parts.push("cmd");
    }
    parts.push(key);
    Some(parts.join("-"))
}

/// Pretty-format a GPUI keystroke string (e.g. `cmd-shift-enter` -> `Cmd+Shift+Enter`).
pub fn display_keystroke(raw: &str) -> String {
    raw.split('-')
        .filter(|p| !p.is_empty())
        .map(|part| match part {
            "cmd" => "Cmd".to_string(),
            "ctrl" => "Ctrl".to_string(),
            "alt" => if cfg!(target_os = "macos") { "Option" } else { "Alt" }.to_string(),
            "shift" => "Shift".to_string(),
            "enter" => "Enter".to_string(),
            "tab" => "Tab".to_string(),
            "up" => "Up".to_string(),
            "down" => "Down".to_string(),
            "left" => "Left".to_string(),
            "right" => "Right".to_string(),
            "home" => "Home".to_string(),
            "end" => "End".to_string(),
            "pageup" => "PageUp".to_string(),
            "pagedown" => "PageDown".to_string(),
            "insert" => "Insert".to_string(),
            "backspace" => "Backspace".to_string(),
            "space" => "Space".to_string(),
            other if other.len() == 1 => other.to_ascii_uppercase(),
            other => other.to_string(),
        })
        .collect::<Vec<_>>()
        .join("+")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_keystroke_labels_cleanly() {
        assert_eq!(display_keystroke("cmd-shift-enter"), "Cmd+Shift+Enter");
        assert_eq!(display_keystroke("ctrl-shift-i"), "Ctrl+Shift+I");
        assert_eq!(display_keystroke("cmd-,"), "Cmd+,");
    }

    #[test]
    fn every_spec_has_valid_action_factory() {
        for spec in KEYBINDING_SPECS {
            assert!(
                boxed_action_for_id(spec.id).is_some(),
                "missing boxed_action_for_id entry for {}",
                spec.id
            );
        }
    }

    #[test]
    fn windows_linux_defaults_never_hijack_bare_ctrl_letters_needed_by_tmux_and_shells() {
        for spec in KEYBINDING_SPECS {
            if matches!(spec.id, "copy" | "paste") {
                continue;
            }
            let key = spec.default_other;
            let is_bare_ctrl_letter = key
                .strip_prefix("ctrl-")
                .is_some_and(|rest| rest.len() == 1 && rest.as_bytes()[0].is_ascii_alphabetic());
            assert!(
                !is_bare_ctrl_letter,
                "action `{}` default_other `{key}` would hijack a bare Ctrl+<letter> control code (e.g. tmux Ctrl+B)",
                spec.id
            );
        }
    }
}
