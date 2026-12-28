//! Native GPUI modals for Fjord's MCP server:
//! - `McpApprovalModal`: Human-in-the-loop pairing, command approval, sensitive file read approval,
//!   and full scrollable unified file-diff approval (never stealing focus, never approving on bare
//!   Enter, with a 1-second anti-misclick grace period on `Cmd/Ctrl+Enter`).
//! - `McpActivityModal`: Live audit log, active shared sessions list, and emergency Kill/Revoke All.

use std::time::{Duration, Instant};

use gpui::{
    AnyElement, App, Context, EventEmitter, FocusHandle, Focusable, FontWeight, KeyDownEvent,
    MouseButton, ScrollHandle, SharedString, Window, div, prelude::*, px, rgb, rgba,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::text_input::{TextFieldState, TextFieldStyle, render_text_field};
use crate::theme::Theme;

use super::broker::global_broker;
use super::policy::DiffLine;
use super::{
    ApprovalDecision, ApprovalKind, AuditOutcome, FileEditExistingState, SessionTargetKind,
};

const APPROVE_GRACE: Duration = Duration::from_secs(1);

/// Emitted when `McpApprovalModal` finishes resolving (or dismissing) an approval request.
#[derive(Debug, Clone, Copy)]
pub enum McpApprovalModalEvent {
    Closed,
}

/// Interactive GPUI modal displaying an incoming MCP pairing, command, read, or file-diff approval.
pub struct McpApprovalModal {
    approval_id: Uuid,
    client_label: String,
    kind: ApprovalKind,
    theme: Theme,
    ui_font_family: SharedString,
    mono_font_family: SharedString,
    focus_handle: FocusHandle,
    cmd_scroll_handle: ScrollHandle,
    diff_scroll_handle: ScrollHandle,
    needs_initial_focus: bool,
    opened_at: Instant,
    _grace_timer_task: gpui::Task<()>,
    sudo_password: TextFieldState,
    sudo_field_focused: bool,
    resolved: bool,
}

impl EventEmitter<McpApprovalModalEvent> for McpApprovalModal {}

impl Focusable for McpApprovalModal {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Drop for McpApprovalModal {
    fn drop(&mut self) {
        self.sudo_password.zeroize();
        if !self.resolved {
            global_broker().resolve_approval(
                self.approval_id,
                ApprovalDecision::Denied {
                    reason: "Approval dialog was closed".to_string(),
                },
            );
        }
    }
}

impl McpApprovalModal {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        approval_id: Uuid,
        client_label: String,
        kind: ApprovalKind,
        theme: Theme,
        ui_font_family: SharedString,
        mono_font_family: SharedString,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);
        let sudo_field_focused = matches!(
            &kind,
            ApprovalKind::RunCommand {
                allows_sudo_password_input: true,
                ..
            } | ApprovalKind::FileEdit { use_sudo: true, .. }
        );
        let grace_timer_task = cx.spawn(async move |this, cx| {
            smol_sleep_grace().await;
            let _ = this.update(cx, |_, cx| cx.notify());
        });
        Self {
            approval_id,
            client_label,
            kind,
            theme,
            ui_font_family,
            mono_font_family,
            focus_handle,
            cmd_scroll_handle: ScrollHandle::new(),
            diff_scroll_handle: ScrollHandle::new(),
            needs_initial_focus: true,
            opened_at: Instant::now(),
            _grace_timer_task: grace_timer_task,
            sudo_password: TextFieldState::new(),
            sudo_field_focused,
            resolved: false,
        }
    }

    pub fn approval_id(&self) -> Uuid {
        self.approval_id
    }

    pub fn accepts_sudo_password(&self) -> bool {
        matches!(
            &self.kind,
            ApprovalKind::RunCommand {
                allows_sudo_password_input: true,
                ..
            } | ApprovalKind::FileEdit { use_sudo: true, .. }
        )
    }

    fn grace_elapsed(&self) -> bool {
        self.opened_at.elapsed() >= APPROVE_GRACE
    }

    fn approve(&mut self, enable_readonly_auto: bool, cx: &mut Context<Self>) {
        if self.resolved || !self.grace_elapsed() {
            return;
        }
        self.resolved = true;
        let pwd = if self.accepts_sudo_password() {
            let raw = self.sudo_password.take_text();
            self.sudo_password.zeroize();
            if raw.is_empty() {
                None
            } else {
                Some(Zeroizing::new(raw))
            }
        } else {
            self.sudo_password.zeroize();
            None
        };
        global_broker().resolve_approval(
            self.approval_id,
            ApprovalDecision::Approved {
                sudo_password: pwd,
                enable_readonly_auto_approve: enable_readonly_auto,
            },
        );
        cx.emit(McpApprovalModalEvent::Closed);
    }

    fn deny(&mut self, cx: &mut Context<Self>) {
        if self.resolved {
            return;
        }
        self.resolved = true;
        self.sudo_password.zeroize();
        global_broker().resolve_approval(
            self.approval_id,
            ApprovalDecision::Denied {
                reason: "Denied by user in Fjord".to_string(),
            },
        );
        cx.emit(McpApprovalModalEvent::Closed);
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = &event.keystroke.modifiers;
        match key {
            "escape" => {
                self.deny(cx);
                cx.stop_propagation();
                return;
            }
            // Bare Enter NEVER approves (prevents accidental approval when typing or when queued
            // modals open). Require explicit Cmd+Enter (macOS) / Ctrl+Enter after a 1s grace period.
            "enter" => {
                let explicit_shortcut = mods.platform || mods.control;
                if explicit_shortcut && self.grace_elapsed() {
                    self.approve(false, cx);
                }
                cx.stop_propagation();
                return;
            }
            _ => {}
        }

        if self.accepts_sudo_password() && self.sudo_field_focused {
            let outcome = self.sudo_password.handle_key_down(event, true, cx);
            if outcome.handled {
                if outcome.text_changed {
                    self.sudo_password.truncate_chars(256);
                }
                cx.notify();
                cx.stop_propagation();
            }
        }
    }

    fn render_target_badge(&self, kind: SessionTargetKind, label: &str) -> AnyElement {
        let (bg, fg, tag) = match kind {
            SessionTargetKind::Local => (rgb(0xd97706), rgb(0xffffff), "LOCAL"),
            SessionTargetKind::Ssh => (rgb(0x2563eb), rgb(0xffffff), "SSH"),
        };
        div()
            .flex()
            .items_center()
            .gap(px(8.0))
            .px(px(10.0))
            .py(px(6.0))
            .rounded(px(6.0))
            .bg(if kind == SessionTargetKind::Local {
                rgba(0xd9770624)
            } else {
                rgba(0x2563eb22)
            })
            .border_1()
            .border_color(if kind == SessionTargetKind::Local {
                rgb(0xd97706)
            } else {
                rgb(0x3b82f6)
            })
            .child(
                div()
                    .px(px(6.0))
                    .py(px(1.5))
                    .rounded(px(4.0))
                    .bg(bg)
                    .text_size(px(10.5))
                    .font_weight(FontWeight::BOLD)
                    .text_color(fg)
                    .child(tag),
            )
            .child(
                div()
                    .text_size(px(12.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(self.theme.text_primary)
                    .child(label.to_string()),
            )
            .when(kind == SessionTargetKind::Local, |el| {
                el.child(
                    div()
                        .ml_auto()
                        .text_size(px(10.5))
                        .text_color(rgb(0xf59e0b))
                        .child("Runs on THIS computer"),
                )
            })
            .into_any_element()
    }

    fn render_sudo_section(&self, allows_password_input: bool, cx: &mut Context<Self>) -> AnyElement {
        let theme = &self.theme;
        let weak = cx.entity().downgrade();
        div()
            .flex()
            .flex_col()
            .gap(px(6.0))
            .p(px(10.0))
            .rounded(px(6.0))
            .bg(rgba(0xef444418))
            .border_1()
            .border_color(rgb(0xef4444))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(0xf87171))
                            .child("Privileged (sudo) action"),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(theme.text_muted)
                            .child(if allows_password_input {
                                "Uses `sudo -k -S -v` + `sudo -n </dev/null`; password scrubbed"
                            } else {
                                "Password input disabled for compound/interpreter commands"
                            }),
                    ),
            )
            .when(allows_password_input, |el| {
                el.child(render_text_field(
                    "mcp-sudo-pwd-field",
                    &self.sudo_password,
                    "Optional sudo password (leave blank for NOPASSWD / cached sudo)",
                    self.sudo_field_focused,
                    TextFieldStyle {
                        font_family: self.ui_font_family.clone(),
                        font_size: px(12.5),
                        height: px(32.0),
                        padding_x: px(10.0),
                        radius: px(6.0),
                        bg: theme.chrome_bg,
                        border: theme.chrome_border,
                        focused_border: theme.accent,
                        text_color: theme.text_primary,
                        placeholder_color: theme.text_muted,
                        caret_color: theme.accent,
                        selection_bg: theme.accent.opacity(0.28),
                        masked: true,
                    },
                    move |window, cx| {
                        if let Some(entity) = weak.upgrade() {
                            entity.update(cx, |this, cx| {
                                this.sudo_field_focused = true;
                                this.focus_handle.focus(window, cx);
                                cx.notify();
                            });
                        }
                    },
                ))
            })
            .when(!allows_password_input, |el| {
                el.child(
                    div()
                        .text_size(px(11.0))
                        .text_color(theme.text_secondary)
                        .child("Fjord only accepts a sudo password for a single standalone `sudo …` command to prevent earlier commands from reading stdin."),
                )
            })
            .into_any_element()
    }
}

impl Render for McpApprovalModal {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.needs_initial_focus {
            self.needs_initial_focus = false;
            self.focus_handle.focus(window, cx);
        }

        let theme = self.theme.clone();
        let shortcut_hint = if cfg!(target_os = "macos") {
            "⌘⏎"
        } else {
            "Ctrl+⏎"
        };

        let (title, subtitle, body, primary_label, can_enable_ro): (
            &'static str,
            String,
            AnyElement,
            String,
            bool,
        ) = match &self.kind {
            ApprovalKind::ClientPairing {
                client_name,
                peer_pid,
                peer_exe,
                parent_pid,
                parent_exe,
            } => {
                let peer_line = match (peer_exe.as_deref(), peer_pid) {
                    (Some(exe), Some(pid)) => format!("{exe} (PID {pid})"),
                    (None, Some(pid)) => format!("PID {pid}"),
                    _ => "Unknown local peer".to_string(),
                };
                let parent_line = match (parent_exe.as_deref(), parent_pid) {
                    (Some(exe), Some(pid)) => Some(format!("{exe} (PID {pid})")),
                    (None, Some(pid)) => Some(format!("PID {pid}")),
                    _ => None,
                };
                let body = div()
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        div()
                            .p(px(12.0))
                            .rounded(px(6.0))
                            .bg(theme.modal_card_bg())
                            .border_1()
                            .border_color(theme.modal_border())
                            .flex()
                            .flex_col()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme.text_primary)
                                    .child(format!("{client_name} (self-reported, unverified)")),
                            )
                            .child(
                                div()
                                    .font_family(self.mono_font_family.clone())
                                    .text_size(px(11.0))
                                    .text_color(theme.accent)
                                    .child(format!("OS-verified peer: {peer_line}")),
                            )
                            .when_some(parent_line, |el, pl| {
                                el.child(
                                    div()
                                        .font_family(self.mono_font_family.clone())
                                        .text_size(px(11.0))
                                        .text_color(theme.text_secondary)
                                        .child(format!("OS-verified parent: {pl}")),
                                )
                            })
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child("This local MCP client will only see terminal panes you explicitly share with MCP. All mutating commands and file edits still require your approval."),
                            ),
                    )
                    .into_any_element();
                (
                    "Allow MCP Client Connection?",
                    "First-time pairing for this Fjord session".to_string(),
                    body,
                    format!("Allow Client ({shortcut_hint})"),
                    false,
                )
            }
            ApprovalKind::RunCommand {
                target_kind,
                target_label,
                resolved_cwd,
                command_display,
                had_hidden_chars,
                reason,
                uses_sudo,
                allows_sudo_password_input,
                policy_note,
                can_enable_readonly_auto,
                ..
            } => {
                let target_badge = self.render_target_badge(*target_kind, target_label);
                let sudo_el =
                    uses_sudo.then(|| self.render_sudo_section(*allows_sudo_password_input, cx));
                let cmd_lines: Vec<String> = command_display
                    .split('\n')
                    .map(ToString::to_string)
                    .collect();
                let line_count = cmd_lines.len();
                let body = div()
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(target_badge)
                    .when_some(resolved_cwd.clone(), |el, cwd_str| {
                        el.child(
                            div()
                                .font_family(self.mono_font_family.clone())
                                .text_size(px(11.0))
                                .text_color(theme.text_muted)
                                .child(format!("Working directory: {cwd_str}")),
                        )
                    })
                    .when(*had_hidden_chars, |el| {
                        el.child(
                            div()
                                .p(px(8.0))
                                .rounded(px(6.0))
                                .bg(rgba(0xef444424))
                                .border_1()
                                .border_color(rgb(0xef4444))
                                .text_size(px(11.0))
                                .text_color(rgb(0xf87171))
                                .child("Warning: Command contains non-printable or hidden Unicode characters (shown escaped below)."),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.text_muted)
                                            .child("EXACT COMMAND TO RUN"),
                                    )
                                    .when(line_count > 1, |el| {
                                        el.child(
                                            div()
                                                .text_size(px(10.5))
                                                .text_color(rgb(0xf59e0b))
                                                .child(format!("{line_count} lines (scrollable)")),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .id("mcp-cmd-scroll")
                                    .max_h(px(220.0))
                                    .overflow_y_scroll()
                                    .track_scroll(&self.cmd_scroll_handle)
                                    .p(px(10.0))
                                    .rounded(px(6.0))
                                    .bg(theme.terminal_bg)
                                    .border_1()
                                    .border_color(theme.modal_border())
                                    .font_family(self.mono_font_family.clone())
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .children(cmd_lines.into_iter().map(|line| {
                                        div().child(if line.is_empty() {
                                            " ".to_string()
                                        } else {
                                            line
                                        })
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme.text_muted)
                                    .child("AGENT REASON"),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_secondary)
                                    .child(reason.clone()),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child(policy_note.clone()),
                    )
                    .when_some(sudo_el, |el, s| el.child(s))
                    .into_any_element();
                (
                    "Approve MCP Command",
                    format!("Requested by {}", self.client_label),
                    body,
                    format!("Approve Once ({shortcut_hint})"),
                    *can_enable_readonly_auto,
                )
            }
            ApprovalKind::ReadFile {
                target_kind,
                target_label,
                path,
                policy_note,
                ..
            } => {
                let target_badge = self.render_target_badge(*target_kind, target_label);
                let body = div()
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(target_badge)
                    .child(
                        div()
                            .p(px(10.0))
                            .rounded(px(6.0))
                            .bg(theme.terminal_bg)
                            .border_1()
                            .border_color(theme.modal_border())
                            .font_family(self.mono_font_family.clone())
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child(path.clone()),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(rgb(0xf59e0b))
                            .child(policy_note.clone()),
                    )
                    .into_any_element();
                (
                    "Approve MCP File Read",
                    format!("Requested by {}", self.client_label),
                    body,
                    format!("Allow Read ({shortcut_hint})"),
                    false,
                )
            }
            ApprovalKind::FileEdit {
                target_kind,
                target_label,
                path,
                reason,
                use_sudo,
                existing_state,
                had_hidden_chars,
                line_ending_note,
                diff_lines,
                added_lines,
                removed_lines,
                ..
            } => {
                let target_badge = self.render_target_badge(*target_kind, target_label);
                let sudo_el = use_sudo.then(|| self.render_sudo_section(true, cx));
                let path_heading = match existing_state {
                    FileEditExistingState::NewFile => format!("{path} (new file)"),
                    FileEditExistingState::Existing => path.clone(),
                    FileEditExistingState::Unreadable(_) => {
                        format!("{path} (existing file unreadable — FULL OVERWRITE)")
                    }
                };
                let unreadable_warning = match existing_state {
                    FileEditExistingState::Unreadable(err) => Some(err.clone()),
                    _ => None,
                };

                // Render ALL diff lines (no silent `.take(250)` cap).
                let diff_view = div()
                    .id("mcp-diff-scroll")
                    .max_h(px(280.0))
                    .overflow_y_scroll()
                    .track_scroll(&self.diff_scroll_handle)
                    .p(px(8.0))
                    .rounded(px(6.0))
                    .bg(theme.terminal_bg)
                    .border_1()
                    .border_color(theme.modal_border())
                    .font_family(self.mono_font_family.clone())
                    .text_size(px(11.5))
                    .flex()
                    .flex_col()
                    .gap(px(1.0))
                    .children(diff_lines.iter().map(|entry| match entry {
                        None => div()
                            .py(px(2.0))
                            .text_color(theme.text_muted)
                            .child("···")
                            .into_any_element(),
                        Some(DiffLine::Context(line)) => div()
                            .px(px(4.0))
                            .text_color(theme.text_secondary)
                            .child(format!("  {line}"))
                            .into_any_element(),
                        Some(DiffLine::Removed(line)) => div()
                            .px(px(4.0))
                            .rounded(px(3.0))
                            .bg(rgba(0xef444424))
                            .text_color(rgb(0xf87171))
                            .child(format!("- {line}"))
                            .into_any_element(),
                        Some(DiffLine::Added(line)) => div()
                            .px(px(4.0))
                            .rounded(px(3.0))
                            .bg(rgba(0x22c55e24))
                            .text_color(rgb(0x4ade80))
                            .child(format!("+ {line}"))
                            .into_any_element(),
                    }));

                let body = div()
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(target_badge)
                    .when(*had_hidden_chars, |el| {
                        el.child(
                            div()
                                .p(px(8.0))
                                .rounded(px(6.0))
                                .bg(rgba(0xef444424))
                                .border_1()
                                .border_color(rgb(0xef4444))
                                .text_size(px(11.0))
                                .text_color(rgb(0xf87171))
                                .child("Warning: Diff contains non-printable or hidden/bidi Unicode characters (shown escaped below)."),
                        )
                    })
                    .when_some(unreadable_warning, |el, err| {
                        el.child(
                            div()
                                .p(px(8.0))
                                .rounded(px(6.0))
                                .bg(rgba(0xef444424))
                                .border_1()
                                .border_color(rgb(0xef4444))
                                .text_size(px(11.0))
                                .text_color(rgb(0xf87171))
                                .child(format!(
                                    "Warning: Could not read existing file ({err}). Approving will OVERWRITE the entire file with the content shown below."
                                )),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .font_family(self.mono_font_family.clone())
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme.text_primary)
                                    .child(path_heading),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .text_size(px(11.5))
                                    .child(
                                        div()
                                            .text_color(rgb(0x4ade80))
                                            .child(format!("+{added_lines}")),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(0xf87171))
                                            .child(format!("-{removed_lines}")),
                                    ),
                            ),
                    )
                    .when_some(line_ending_note.clone(), |el, note| {
                        el.child(
                            div()
                                .text_size(px(11.0))
                                .text_color(rgb(0xf59e0b))
                                .child(note),
                        )
                    })
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_secondary)
                            .child(reason.clone()),
                    )
                    .child(diff_view)
                    .when_some(sudo_el, |el, s| el.child(s))
                    .into_any_element();
                (
                    "Approve MCP File Edit",
                    format!("Requested by {}", self.client_label),
                    body,
                    format!("Apply Edit ({shortcut_hint})"),
                    false,
                )
            }
        };

        div()
            .id("mcp-approval-backdrop")
            .occlude()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key_down))
            .absolute()
            .inset_0()
            .bg(rgba(0x00000099))
            .flex()
            .items_center()
            .justify_center()
            .p(px(24.0))
            .font_family(self.ui_font_family.clone())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|_, _, _, cx| {
                    cx.stop_propagation();
                }),
            )
            .child(
                div()
                    .w(px(640.0))
                    .max_w(px(780.0))
                    .rounded(px(12.0))
                    .bg(theme.modal_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .shadow_lg()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(
                        div()
                            .px(px(18.0))
                            .py(px(14.0))
                            .bg(theme.modal_sidebar_bg())
                            .border_b_1()
                            .border_color(theme.modal_border())
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(14.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme.text_primary)
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child(subtitle),
                            ),
                    )
                    .child(div().p(px(18.0)).child(body))
                    .child(
                        div()
                            .px(px(18.0))
                            .py(px(12.0))
                            .bg(theme.modal_sidebar_bg())
                            .border_t_1()
                            .border_color(theme.modal_border())
                            .flex()
                            .items_center()
                            .justify_end()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("mcp-approval-deny")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(theme.chrome_bg)
                                    .border_1()
                                    .border_color(theme.modal_border())
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .hover(|h| h.bg(theme.button_hover_bg))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.deny(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Deny (Esc)"),
                            )
                            .when(can_enable_ro, |row| {
                                let ready = self.grace_elapsed();
                                row.child(
                                    div()
                                        .id("mcp-approval-allow-ro")
                                        .px(px(12.0))
                                        .py(px(6.0))
                                        .rounded(px(6.0))
                                        .bg(theme.tab_active_bg)
                                        .border_1()
                                        .border_color(theme.accent)
                                        .text_size(px(12.0))
                                        .text_color(theme.accent)
                                        .when(!ready, |d| d.opacity(0.45))
                                        .when(ready, |d| d.cursor_pointer().hover(|h| h.opacity(0.9)))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.approve(true, cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Approve & Auto-Approve Safe Read-Only"),
                                )
                            })
                            .child({
                                let ready = self.grace_elapsed();
                                div()
                                    .id("mcp-approval-approve")
                                    .px(px(14.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(theme.accent)
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme.accent_fg)
                                    .when(!ready, |d| d.opacity(0.45))
                                    .when(ready, |d| d.cursor_pointer().hover(|h| h.opacity(0.92)))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.approve(false, cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(primary_label)
                            }),
                    ),
            )
    }
}

/// Emitted when `McpActivityModal` closes.
#[derive(Debug, Clone, Copy)]
pub enum McpActivityModalEvent {
    Closed,
}

/// Modal showing active shared MCP sessions, recent audit entries, and an emergency kill switch.
pub struct McpActivityModal {
    theme: Theme,
    ui_font_family: SharedString,
    mono_font_family: SharedString,
    focus_handle: FocusHandle,
    scroll_handle: ScrollHandle,
    needs_initial_focus: bool,
}

impl EventEmitter<McpActivityModalEvent> for McpActivityModal {}

async fn smol_sleep_grace() {
    let (tx, rx) = async_channel::bounded::<()>(1);
    std::thread::spawn(move || {
        std::thread::sleep(APPROVE_GRACE + Duration::from_millis(50));
        let _ = tx.try_send(());
    });
    let _ = rx.recv().await;
}

impl Focusable for McpActivityModal {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl McpActivityModal {
    pub fn new(
        theme: Theme,
        ui_font_family: SharedString,
        mono_font_family: SharedString,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);
        Self {
            theme,
            ui_font_family,
            mono_font_family,
            focus_handle,
            scroll_handle: ScrollHandle::new(),
            needs_initial_focus: true,
        }
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        if event.keystroke.key.as_str() == "escape" {
            cx.emit(McpActivityModalEvent::Closed);
            cx.stop_propagation();
        }
    }
}

impl Render for McpActivityModal {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.needs_initial_focus {
            self.needs_initial_focus = false;
            self.focus_handle.focus(window, cx);
        }

        let theme = self.theme.clone();
        let broker = global_broker();
        let sessions = broker.list_shared_sessions();
        let entries = broker.audit_entries();
        let active_ops = broker.active_operation_count();

        div()
            .id("mcp-activity-backdrop")
            .occlude()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key_down))
            .absolute()
            .inset_0()
            .bg(rgba(0x00000088))
            .flex()
            .items_center()
            .justify_center()
            .p(px(24.0))
            .font_family(self.ui_font_family.clone())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|_, _, _, cx| {
                    cx.emit(McpActivityModalEvent::Closed);
                    cx.stop_propagation();
                }),
            )
            .child(
                div()
                    .w(px(720.0))
                    .max_h(px(620.0))
                    .rounded(px(12.0))
                    .bg(theme.modal_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .shadow_lg()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|_, _, _, cx| cx.stop_propagation()),
                    )
                    .child(
                        div()
                            .px(px(18.0))
                            .py(px(12.0))
                            .bg(theme.modal_sidebar_bg())
                            .border_b_1()
                            .border_color(theme.modal_border())
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .text_size(px(14.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.text_primary)
                                            .child("MCP Activity & Shared Sessions"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_muted)
                                            .child(format!(
                                                "{} shared session(s) · {} active operation(s)",
                                                sessions.len(),
                                                active_ops
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .id("mcp-activity-revoke-all")
                                            .px(px(10.0))
                                            .py(px(5.0))
                                            .rounded(px(6.0))
                                            .bg(rgb(0xdc2626))
                                            .text_size(px(11.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(0xffffff))
                                            .cursor_pointer()
                                            .hover(|h| h.opacity(0.9))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|_, _, _, cx| {
                                                    global_broker().revoke_all(
                                                        "Revoked by user via MCP Activity",
                                                    );
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Kill Active & Revoke All"),
                                    )
                                    .child(
                                        div()
                                            .id("mcp-activity-close")
                                            .px(px(10.0))
                                            .py(px(5.0))
                                            .rounded(px(6.0))
                                            .bg(theme.chrome_bg)
                                            .border_1()
                                            .border_color(theme.modal_border())
                                            .text_size(px(11.5))
                                            .text_color(theme.text_primary)
                                            .cursor_pointer()
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|_, _, _, cx| {
                                                    cx.emit(McpActivityModalEvent::Closed);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Close"),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id("mcp-activity-scroll")
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .track_scroll(&self.scroll_handle)
                            .p(px(16.0))
                            .flex()
                            .flex_col()
                            .gap(px(14.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.text_muted)
                                            .child("SHARED SESSIONS"),
                                    )
                                    .when(sessions.is_empty(), |el| {
                                        el.child(
                                            div()
                                                .p(px(10.0))
                                                .rounded(px(6.0))
                                                .bg(theme.modal_card_bg())
                                                .text_size(px(12.0))
                                                .text_color(theme.text_muted)
                                                .child("No terminal panes are currently shared with MCP."),
                                        )
                                    })
                                    .children(sessions.into_iter().map(|s| {
                                        let pane_id = s.pane_id;
                                        let mins = s.remaining_secs().div_ceil(60);
                                        let tag_bg = if s.kind == SessionTargetKind::Local {
                                            rgb(0xd97706)
                                        } else {
                                            rgb(0x2563eb)
                                        };
                                        div()
                                            .px(px(10.0))
                                            .py(px(8.0))
                                            .rounded(px(6.0))
                                            .bg(theme.modal_card_bg())
                                            .border_1()
                                            .border_color(theme.modal_border())
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .gap(px(8.0))
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(8.0))
                                                    .child(
                                                        div()
                                                            .px(px(5.0))
                                                            .py(px(1.5))
                                                            .rounded(px(4.0))
                                                            .bg(tag_bg)
                                                            .text_size(px(10.0))
                                                            .font_weight(FontWeight::BOLD)
                                                            .text_color(rgb(0xffffff))
                                                            .child(if s.kind == SessionTargetKind::Local {
                                                                "LOCAL"
                                                            } else {
                                                                "SSH"
                                                            }),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(12.0))
                                                            .text_color(theme.text_primary)
                                                            .child(s.label),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(11.0))
                                                            .text_color(theme.text_muted)
                                                            .child(format!("{mins}m left")),
                                                    )
                                                    .when(s.allow_readonly_auto_approve, |el| {
                                                        el.child(
                                                            div()
                                                                .px(px(5.0))
                                                                .py(px(1.0))
                                                                .rounded(px(4.0))
                                                                .bg(rgba(0x22c55e24))
                                                                .text_size(px(10.0))
                                                                .text_color(rgb(0x4ade80))
                                                                .child("RO auto"),
                                                        )
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .id(("mcp-revoke-sess", pane_id.as_u128() as usize))
                                                    .px(px(8.0))
                                                    .py(px(3.0))
                                                    .rounded(px(4.0))
                                                    .bg(theme.chrome_bg)
                                                    .border_1()
                                                    .border_color(theme.modal_border())
                                                    .text_size(px(11.0))
                                                    .text_color(theme.text_secondary)
                                                    .cursor_pointer()
                                                    .hover(|h| h.border_color(rgb(0xef4444)))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(move |_, _, _, cx| {
                                                            global_broker().revoke_session(pane_id);
                                                            cx.notify();
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child("Revoke"),
                                            )
                                    })),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.text_muted)
                                            .child("RECENT MCP ACTIVITY"),
                                    )
                                    .when(entries.is_empty(), |el| {
                                        el.child(
                                            div()
                                                .p(px(10.0))
                                                .rounded(px(6.0))
                                                .bg(theme.modal_card_bg())
                                                .text_size(px(12.0))
                                                .text_color(theme.text_muted)
                                                .child("No MCP tool calls recorded in this session yet."),
                                        )
                                    })
                                    .children(entries.into_iter().take(60).map(|e| {
                                        let badge_color = match e.outcome {
                                            AuditOutcome::Approved | AuditOutcome::AutoApproved => {
                                                rgb(0x4ade80)
                                            }
                                            AuditOutcome::Denied => rgb(0xf59e0b),
                                            AuditOutcome::HardDenied | AuditOutcome::Error => {
                                                rgb(0xf87171)
                                            }
                                        };
                                        div()
                                            .px(px(10.0))
                                            .py(px(6.0))
                                            .rounded(px(6.0))
                                            .bg(theme.modal_card_bg())
                                            .flex()
                                            .flex_col()
                                            .gap(px(2.0))
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(8.0))
                                                    .text_size(px(11.0))
                                                    .child(
                                                        div()
                                                            .font_family(self.mono_font_family.clone())
                                                            .text_color(theme.text_muted)
                                                            .child(e.timestamp_utc),
                                                    )
                                                    .child(
                                                        div()
                                                            .font_weight(FontWeight::BOLD)
                                                            .text_color(badge_color)
                                                            .child(e.outcome.label()),
                                                    )
                                                    .child(
                                                        div()
                                                            .font_family(self.mono_font_family.clone())
                                                            .text_color(theme.accent)
                                                            .child(e.tool),
                                                    )
                                                    .when_some(e.target_kind, |row, kind| {
                                                        row.child(
                                                            div()
                                                                .text_size(px(10.0))
                                                                .font_weight(FontWeight::BOLD)
                                                                .text_color(
                                                                    if kind == SessionTargetKind::Local {
                                                                        rgb(0xf59e0b)
                                                                    } else {
                                                                        rgb(0x60a5fa)
                                                                    },
                                                                )
                                                                .child(
                                                                    if kind == SessionTargetKind::Local {
                                                                        "LOCAL"
                                                                    } else {
                                                                        "SSH"
                                                                    },
                                                                ),
                                                        )
                                                    })
                                                    .child(
                                                        div()
                                                            .text_color(theme.text_secondary)
                                                            .child(e.target_label),
                                                    )
                                                    .child(
                                                        div()
                                                            .ml_auto()
                                                            .text_size(px(10.0))
                                                            .text_color(theme.text_muted)
                                                            .child(e.client_label),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .font_family(self.mono_font_family.clone())
                                                    .text_size(px(11.5))
                                                    .text_color(theme.text_primary)
                                                    .child(e.summary),
                                            )
                                            .when_some(e.detail, |el, d| {
                                                el.child(
                                                    div()
                                                        .text_size(px(10.5))
                                                        .text_color(theme.text_muted)
                                                        .child(d),
                                                )
                                            })
                                    })),
                            ),
                    ),
            )
    }
}
