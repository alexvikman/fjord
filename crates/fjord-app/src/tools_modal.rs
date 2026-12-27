//! Snippets & SSH Port Forwarding management modal backed by `fjord-vault` and `fjord-ssh`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use fjord_ssh::forward::{
    DynamicForwardSpec, LocalForwardSpec, PortForwardManager, RemoteForwardSpec, TunnelStatus,
};
use fjord_ssh::ssh::{SshConfig, validate_ssh_host};
use fjord_vault::{ForwardDirection, PortForwardRule, Snippet, VaultSnapshot};
use gpui::{
    AnyElement, App, Context, EventEmitter, FocusHandle, Focusable, KeyDownEvent, MouseButton,
    SharedString, Task, Window, div, prelude::*, px, rgba,
};
use uuid::Uuid;

use crate::text_input::{TextFieldState, TextFieldStyle, render_text_field};
use crate::theme::Theme;

/// Events emitted by `ToolsModal` up to `Workspace`.
#[derive(Debug, Clone)]
pub enum ToolsModalEvent {
    SaveSnippet(Snippet),
    DeleteSnippet(Uuid),
    RunSnippet(Snippet),
    SaveForward(PortForwardRule),
    DeleteForward(Uuid),
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Snippets,
    PortForwards,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveInput {
    SnippetName,
    SnippetCmd,
    FwdName,
    FwdLocalPort,
    FwdTarget,
}

/// Tabbed overlay for managing encrypted snippets and live SSH port-forwarding tunnels.
pub struct ToolsModal {
    theme: Theme,
    ui_font_family: SharedString,
    focus_handle: FocusHandle,
    needs_initial_focus: bool,
    tab: ActiveTab,
    active_input: ActiveInput,

    snapshot: VaultSnapshot,
    active_ssh: Option<SshConfig>,
    forwards: Arc<PortForwardManager>,

    snippet_name: TextFieldState,
    snippet_cmd: TextFieldState,
    fwd_direction: ForwardDirection,
    fwd_name: TextFieldState,
    fwd_local_port: TextFieldState,
    fwd_target: TextFieldState,
    status: Option<String>,
    error: Option<String>,
    starting_ids: HashSet<Uuid>,
    tunnel_tasks: HashMap<Uuid, Task<()>>,
    _poll_task: Task<()>,
}

impl EventEmitter<ToolsModalEvent> for ToolsModal {}

impl Focusable for ToolsModal {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl ToolsModal {
    pub fn new(
        theme: Theme,
        ui_font_family: SharedString,
        snapshot: VaultSnapshot,
        active_ssh: Option<SshConfig>,
        forwards: Arc<PortForwardManager>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);

        let poll_forwards = Arc::clone(&forwards);
        let poll_task = cx.spawn(async move |weak, cx| {
            let mut last_state: Vec<(String, String)> = poll_forwards.active_summaries();
            last_state.sort();
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(1))
                    .await;
                let mut current: Vec<(String, String)> = poll_forwards.active_summaries();
                current.sort();
                if current != last_state {
                    last_state = current;
                    let still_alive = cx.update(|cx| {
                        if let Some(entity) = weak.upgrade() {
                            entity.update(cx, |_, cx| cx.notify());
                            true
                        } else {
                            false
                        }
                    });
                    if !still_alive {
                        break;
                    }
                } else if weak.upgrade().is_none() {
                    break;
                }
            }
        });

        Self {
            theme,
            ui_font_family,
            focus_handle,
            needs_initial_focus: true,
            tab: ActiveTab::Snippets,
            active_input: ActiveInput::SnippetName,
            snapshot,
            active_ssh,
            forwards,
            snippet_name: TextFieldState::new(),
            snippet_cmd: TextFieldState::new(),
            fwd_direction: ForwardDirection::Local,
            fwd_name: TextFieldState::new(),
            fwd_local_port: TextFieldState::with_text("8080"),
            fwd_target: TextFieldState::with_text("127.0.0.1:80"),
            status: None,
            error: None,
            starting_ids: HashSet::new(),
            tunnel_tasks: HashMap::new(),
            _poll_task: poll_task,
        }
    }

    pub fn update_snapshot(&mut self, snapshot: VaultSnapshot, cx: &mut Context<Self>) {
        self.snapshot = snapshot;
        cx.notify();
    }

    fn active_field_state(&self) -> &TextFieldState {
        match self.active_input {
            ActiveInput::SnippetName => &self.snippet_name,
            ActiveInput::SnippetCmd => &self.snippet_cmd,
            ActiveInput::FwdName => &self.fwd_name,
            ActiveInput::FwdLocalPort => &self.fwd_local_port,
            ActiveInput::FwdTarget => &self.fwd_target,
        }
    }

    fn submit_snippet(&mut self, cx: &mut Context<Self>) {
        let name = self.snippet_name.text().trim().to_string();
        let cmd = self.snippet_cmd.text().trim().to_string();
        if name.is_empty() || cmd.is_empty() {
            self.error = Some("Enter both a snippet name and command".to_string());
            cx.notify();
            return;
        }
        let snippet = Snippet::new(name, cmd, "");
        self.snippet_name.clear();
        self.snippet_cmd.clear();
        self.error = None;
        self.status = Some("Snippet saved to encrypted vault".to_string());
        cx.emit(ToolsModalEvent::SaveSnippet(snippet));
        cx.notify();
    }

    fn submit_forward(&mut self, cx: &mut Context<Self>) {
        let port: u16 = match self.fwd_local_port.text().trim().parse() {
            Ok(p) if p > 0 => p,
            _ => {
                self.error = Some("Invalid bind port".to_string());
                cx.notify();
                return;
            }
        };
        let fwd_name_raw = self.fwd_name.text();
        let fwd_target_raw = self.fwd_target.text();
        let rule = if self.fwd_direction == ForwardDirection::Dynamic {
            let name = if fwd_name_raw.trim().is_empty() {
                format!("Proxy 127.0.0.1:{port}")
            } else {
                fwd_name_raw.trim().to_string()
            };
            PortForwardRule::new_dynamic(name, None, port)
        } else {
            let (target_host, target_port) = match parse_forward_target(&fwd_target_raw) {
                Ok(parsed) => parsed,
                Err(err) => {
                    self.error = Some(err);
                    cx.notify();
                    return;
                }
            };
            let display_host = if target_host.contains(':') {
                format!("[{target_host}]")
            } else {
                target_host.clone()
            };
            let name = if fwd_name_raw.trim().is_empty() {
                let prefix = match self.fwd_direction {
                    ForwardDirection::Local => "Local",
                    ForwardDirection::Remote => "Remote",
                    ForwardDirection::Dynamic => "SOCKS5",
                };
                format!("{prefix} {port} -> {display_host}:{target_port}")
            } else {
                fwd_name_raw.trim().to_string()
            };
            match self.fwd_direction {
                ForwardDirection::Local => {
                    PortForwardRule::new_local(name, None, port, target_host, target_port)
                }
                ForwardDirection::Remote => {
                    PortForwardRule::new_remote(name, None, port, target_host, target_port)
                }
                ForwardDirection::Dynamic => PortForwardRule::new_dynamic(name, None, port),
            }
        };
        self.fwd_name.clear();
        self.error = None;
        self.status = Some("Port forward rule saved".to_string());
        cx.emit(ToolsModalEvent::SaveForward(rule));
        cx.notify();
    }

    fn toggle_tunnel(&mut self, rule: &PortForwardRule, cx: &mut Context<Self>) {
        let rule_id = rule.id;
        let id = rule_id.to_string();
        if self.forwards.is_active(&id) || self.starting_ids.contains(&rule_id) {
            self.forwards.stop(&id);
            self.starting_ids.remove(&rule_id);
            self.tunnel_tasks.remove(&rule_id);
            self.status = Some(format!("Stopped tunnel {}", rule.name));
            self.error = None;
            cx.notify();
            return;
        }

        let Some(ssh_cfg) = self.active_ssh.clone() else {
            self.error = Some("Open an SSH tab first to start a tunnel over it".to_string());
            cx.notify();
            return;
        };

        let direction = rule.direction;
        let bind_host = rule.bind_host.clone();
        let bind_port = rule.bind_port;
        let target_host = rule.target_host.clone();
        let target_port = rule.target_port;
        let summary = rule.summary();
        let forwards = Arc::clone(&self.forwards);

        self.starting_ids.insert(rule_id);
        self.status = Some(format!("Starting tunnel {summary}..."));
        self.error = None;
        cx.notify();

        let task = cx.spawn(async move |weak, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    match direction {
                        ForwardDirection::Local => forwards.start_local(LocalForwardSpec {
                            id,
                            ssh: ssh_cfg,
                            bind_host,
                            bind_port,
                            target_host,
                            target_port,
                        }),
                        ForwardDirection::Remote => forwards
                            .start_remote(RemoteForwardSpec {
                                id,
                                ssh: ssh_cfg,
                                remote_bind_host: bind_host,
                                remote_bind_port: bind_port,
                                local_target_host: target_host,
                                local_target_port: target_port,
                            })
                            .map(|_| ()),
                        ForwardDirection::Dynamic => forwards.start_dynamic(DynamicForwardSpec {
                            id,
                            ssh: ssh_cfg,
                            bind_host,
                            bind_port,
                        }),
                    }
                })
                .await;

            cx.update(|cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.starting_ids.remove(&rule_id);
                        this.tunnel_tasks.remove(&rule_id);
                        match result {
                            Ok(()) => {
                                this.status = Some(format!("Tunnel active: {summary}"));
                                this.error = None;
                            }
                            Err(err) => {
                                this.error = Some(err);
                                this.status = None;
                            }
                        }
                        cx.notify();
                    });
                }
            });
        });
        self.tunnel_tasks.insert(rule_id, task);
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();

        match key {
            "escape" => {
                cx.emit(ToolsModalEvent::Close);
                cx.stop_propagation();
                return;
            }
            "enter" => {
                match self.tab {
                    ActiveTab::Snippets => self.submit_snippet(cx),
                    ActiveTab::PortForwards => self.submit_forward(cx),
                }
                cx.stop_propagation();
                return;
            }
            "tab" => {
                self.active_input = match (self.tab, self.active_input) {
                    (ActiveTab::Snippets, ActiveInput::SnippetName) => ActiveInput::SnippetCmd,
                    (ActiveTab::Snippets, _) => ActiveInput::SnippetName,
                    (ActiveTab::PortForwards, ActiveInput::FwdName) => ActiveInput::FwdLocalPort,
                    (ActiveTab::PortForwards, ActiveInput::FwdLocalPort)
                        if self.fwd_direction != ForwardDirection::Dynamic =>
                    {
                        ActiveInput::FwdTarget
                    }
                    (ActiveTab::PortForwards, _) => ActiveInput::FwdName,
                };
                cx.notify();
                cx.stop_propagation();
                return;
            }
            _ => {}
        }

        let field = self.active_field_state().clone();
        let outcome = field.handle_key_down(event, false, cx);
        if outcome.handled {
            if outcome.text_changed {
                self.error = None;
            }
            cx.notify();
            cx.stop_propagation();
        }
    }

    fn render_field(
        &self,
        id: &'static str,
        field_state: &TextFieldState,
        placeholder: &'static str,
        kind: ActiveInput,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = &self.theme;
        let focused = self.active_input == kind;
        let weak = cx.entity().downgrade();
        render_text_field(
            id,
            field_state,
            placeholder,
            focused,
            TextFieldStyle {
                font_family: self.ui_font_family.clone(),
                font_size: px(12.0),
                height: px(30.0),
                padding_x: px(9.0),
                radius: px(6.0),
                bg: theme.chrome_bg,
                border: theme.tab_border,
                focused_border: theme.accent,
                text_color: theme.text_primary,
                placeholder_color: theme.text_muted,
                caret_color: theme.accent,
                selection_bg: theme.accent.opacity(0.32),
                masked: false,
            },
            move |window, cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.active_input = kind;
                        this.focus_handle.focus(window, cx);
                        cx.notify();
                    });
                }
            },
        )
    }
}

impl Render for ToolsModal {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.needs_initial_focus {
            self.needs_initial_focus = false;
            self.focus_handle.focus(window, cx);
        }

        let theme = self.theme.clone();
        let is_snippets = self.tab == ActiveTab::Snippets;

        let mut snippet_rows = Vec::new();
        for snippet in &self.snapshot.snippets {
            let s_clone = snippet.clone();
            let s_id = snippet.id;
            let t = theme.clone();
            snippet_rows.push(
                div()
                    .id(("tool-snip", s_id.as_u128() as usize))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .px(px(10.0))
                    .py(px(7.0))
                    .rounded(px(6.0))
                    .bg(t.chrome_bg)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .overflow_hidden()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(t.text_primary)
                                    .child(snippet.name.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(t.text_muted)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(snippet.command.clone()),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id(("run-snip", s_id.as_u128() as usize))
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(4.0))
                                    .bg(t.accent)
                                    .text_size(px(11.0))
                                    .text_color(t.accent_fg)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |_, _, _, cx| {
                                            cx.emit(ToolsModalEvent::RunSnippet(s_clone.clone()));
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Run"),
                            )
                            .child(
                                div()
                                    .id(("del-snip", s_id.as_u128() as usize))
                                    .px(px(6.0))
                                    .py(px(3.0))
                                    .rounded(px(4.0))
                                    .text_size(px(11.5))
                                    .text_color(t.text_muted)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(t.button_hover_bg)
                                            .text_color(gpui::rgb(0xe06c75))
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |_, _, _, cx| {
                                            cx.emit(ToolsModalEvent::DeleteSnippet(s_id));
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("×"),
                            ),
                    ),
            );
        }

        let mut forward_rows = Vec::new();
        for rule in &self.snapshot.forwards {
            let r_clone = rule.clone();
            let r_id = rule.id;
            let status = self.forwards.status(&r_id.to_string());
            let active = matches!(status, Some(TunnelStatus::Active));
            let reconnecting_attempt = match status {
                Some(TunnelStatus::Reconnecting { attempt }) => Some(attempt),
                _ => None,
            };
            let starting = self.starting_ids.contains(&r_id)
                || matches!(status, Some(TunnelStatus::Starting));
            let t = theme.clone();
            let subtitle = if let Some(attempt) = reconnecting_attempt {
                format!("{} · Reconnecting (#{attempt})…", rule.summary())
            } else {
                rule.summary()
            };
            forward_rows.push(
                div()
                    .id(("tool-fwd", r_id.as_u128() as usize))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .px(px(10.0))
                    .py(px(7.0))
                    .rounded(px(6.0))
                    .bg(t.chrome_bg)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .flex_1()
                            .overflow_hidden()
                            .child(
                                div()
                                    .w(px(7.0))
                                    .h(px(7.0))
                                    .rounded_full()
                                    .bg(if active {
                                        t.status_active
                                    } else if reconnecting_attempt.is_some() {
                                        gpui::rgb(0xe5c07b).into()
                                    } else if starting {
                                        t.accent
                                    } else {
                                        t.status_exited
                                    }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .flex_1()
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(t.text_primary)
                                            .child(rule.name.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(if reconnecting_attempt.is_some() {
                                                gpui::rgb(0xe5c07b).into()
                                            } else {
                                                t.text_muted
                                            })
                                            .child(subtitle),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id(("toggle-fwd", r_id.as_u128() as usize))
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(4.0))
                                    .bg(if active || reconnecting_attempt.is_some() || starting {
                                        gpui::rgb(0xe06c75).into()
                                    } else {
                                        t.accent
                                    })
                                    .text_size(px(11.0))
                                    .text_color(
                                        if active || reconnecting_attempt.is_some() || starting {
                                            gpui::rgb(0xffffff).into()
                                        } else {
                                            t.accent_fg
                                        },
                                    )
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            this.toggle_tunnel(&r_clone, cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(if active || reconnecting_attempt.is_some() {
                                        "Stop"
                                    } else if starting {
                                        "Cancel"
                                    } else {
                                        "Start"
                                    }),
                            )
                            .child(
                                div()
                                    .id(("del-fwd", r_id.as_u128() as usize))
                                    .px(px(6.0))
                                    .py(px(3.0))
                                    .rounded(px(4.0))
                                    .text_size(px(11.5))
                                    .text_color(t.text_muted)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(t.button_hover_bg)
                                            .text_color(gpui::rgb(0xe06c75))
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            this.starting_ids.remove(&r_id);
                                            this.tunnel_tasks.remove(&r_id);
                                            this.forwards.stop(&r_id.to_string());
                                            cx.emit(ToolsModalEvent::DeleteForward(r_id));
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("×"),
                            ),
                    ),
            );
        }

        let snippet_name_field = self.render_field(
            "snip-name-in",
            &self.snippet_name,
            "Snippet name (e.g. Tail Nginx logs)",
            ActiveInput::SnippetName,
            cx,
        );
        let snippet_cmd_field = self.render_field(
            "snip-cmd-in",
            &self.snippet_cmd,
            "Command (e.g. sudo tail -f /var/log/nginx/error.log)",
            ActiveInput::SnippetCmd,
            cx,
        );
        let fwd_name_field = self.render_field(
            "fwd-name-in",
            &self.fwd_name,
            "Tunnel label (e.g. Postgres DB)",
            ActiveInput::FwdName,
            cx,
        );
        let is_local = self.fwd_direction == ForwardDirection::Local;
        let is_remote = self.fwd_direction == ForwardDirection::Remote;
        let is_dynamic = self.fwd_direction == ForwardDirection::Dynamic;
        let fwd_port_field = self.render_field(
            "fwd-port-in",
            &self.fwd_local_port,
            if is_dynamic {
                "SOCKS5 port (e.g. 1080)"
            } else if is_remote {
                "Remote port (e.g. 9000)"
            } else {
                "Local port (e.g. 5432)"
            },
            ActiveInput::FwdLocalPort,
            cx,
        );
        let fwd_target_field = self.render_field(
            "fwd-target-in",
            &self.fwd_target,
            if is_remote {
                "Local target (e.g. 127.0.0.1:3000)"
            } else {
                "Remote target (e.g. 127.0.0.1:5432)"
            },
            ActiveInput::FwdTarget,
            cx,
        );

        div()
            .id("tools-backdrop")
            .occlude()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key_down))
            .absolute()
            .top(px(0.0))
            .left(px(0.0))
            .right(px(0.0))
            .bottom(px(0.0))
            .bg(rgba(0x090b10b8))
            .flex()
            .items_start()
            .justify_center()
            .pt(px(64.0))
            .font_family(self.ui_font_family.clone())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    this.focus_handle.focus(window, cx);
                    cx.stop_propagation();
                }),
            )
            .child(
                div()
                    .id("tools-card")
                    .occlude()
                    .w(px(540.0))
                    .rounded(px(10.0))
                    .bg(theme.modal_bg())
                    .border_1()
                    .border_color(theme.modal_border())
                    .shadow_lg()
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.focus_handle.focus(window, cx);
                            cx.stop_propagation();
                        }),
                    )
                    // Header with tab switcher
                    .child(
                        div()
                            .px(px(14.0))
                            .py(px(10.0))
                            .border_b_1()
                            .border_color(theme.chrome_border)
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id("tab-snippets")
                                            .px(px(10.0))
                                            .py(px(4.0))
                                            .rounded(px(5.0))
                                            .bg(if is_snippets {
                                                theme.button_hover_bg
                                            } else {
                                                gpui::transparent_black()
                                            })
                                            .text_size(px(12.0))
                                            .text_color(if is_snippets {
                                                theme.text_primary
                                            } else {
                                                theme.text_secondary
                                            })
                                            .cursor_pointer()
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.tab = ActiveTab::Snippets;
                                                    this.active_input = ActiveInput::SnippetName;
                                                    this.error = None;
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Snippets"),
                                    )
                                    .child(
                                        div()
                                            .id("tab-forwards")
                                            .px(px(10.0))
                                            .py(px(4.0))
                                            .rounded(px(5.0))
                                            .bg(if !is_snippets {
                                                theme.button_hover_bg
                                            } else {
                                                gpui::transparent_black()
                                            })
                                            .text_size(px(12.0))
                                            .text_color(if !is_snippets {
                                                theme.text_primary
                                            } else {
                                                theme.text_secondary
                                            })
                                            .cursor_pointer()
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.tab = ActiveTab::PortForwards;
                                                    this.active_input = ActiveInput::FwdName;
                                                    this.error = None;
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Port Forwards"),
                                    ),
                            )
                            .child(
                                div()
                                    .id("tools-close-btn")
                                    .px(px(6.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .text_size(px(13.0))
                                    .text_color(theme.text_muted)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|_, _, _, cx| {
                                            cx.emit(ToolsModalEvent::Close);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("×"),
                            ),
                    )
                    // Body
                    .child(
                        div()
                            .p(px(14.0))
                            .flex()
                            .flex_col()
                            .gap(px(10.0))
                            .when(is_snippets, |body| {
                                body.child(snippet_name_field)
                                    .child(snippet_cmd_field)
                                    .child(
                                        div()
                                            .id("add-snippet-btn")
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .h(px(28.0))
                                            .rounded(px(6.0))
                                            .bg(theme.accent)
                                            .text_size(px(12.0))
                                            .text_color(theme.accent_fg)
                                            .cursor_pointer()
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.submit_snippet(cx);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Save Snippet"),
                                    )
                                    .child(
                                        div()
                                            .id("tools-snippets-scroll")
                                            .max_h(px(240.0))
                                            .overflow_y_scroll()
                                            .flex()
                                            .flex_col()
                                            .gap(px(6.0))
                                            .pt(px(4.0))
                                            .children(snippet_rows),
                                    )
                            })
                            .when(!is_snippets, |body| {
                                body.child(
                                    div()
                                        .flex()
                                        .gap(px(6.0))
                                        .child(
                                            div()
                                                .id("fwd-dir-local")
                                                .flex_1()
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .h(px(26.0))
                                                .rounded(px(6.0))
                                                .border_1()
                                                .border_color(if is_local {
                                                    theme.accent
                                                } else {
                                                    theme.chrome_border
                                                })
                                                .bg(if is_local {
                                                    theme.tab_active_bg
                                                } else {
                                                    theme.chrome_bg
                                                })
                                                .text_size(px(11.5))
                                                .text_color(if is_local {
                                                    theme.text_primary
                                                } else {
                                                    theme.text_muted
                                                })
                                                .cursor_pointer()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.fwd_direction =
                                                            ForwardDirection::Local;
                                                        cx.notify();
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("Local (-L)"),
                                        )
                                        .child(
                                            div()
                                                .id("fwd-dir-remote")
                                                .flex_1()
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .h(px(26.0))
                                                .rounded(px(6.0))
                                                .border_1()
                                                .border_color(if is_remote {
                                                    theme.accent
                                                } else {
                                                    theme.chrome_border
                                                })
                                                .bg(if is_remote {
                                                    theme.tab_active_bg
                                                } else {
                                                    theme.chrome_bg
                                                })
                                                .text_size(px(11.5))
                                                .text_color(if is_remote {
                                                    theme.text_primary
                                                } else {
                                                    theme.text_muted
                                                })
                                                .cursor_pointer()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.fwd_direction =
                                                            ForwardDirection::Remote;
                                                        cx.notify();
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("Remote (-R)"),
                                        )
                                        .child(
                                            div()
                                                .id("fwd-dir-dynamic")
                                                .flex_1()
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .h(px(26.0))
                                                .rounded(px(6.0))
                                                .border_1()
                                                .border_color(if is_dynamic {
                                                    theme.accent
                                                } else {
                                                    theme.chrome_border
                                                })
                                                .bg(if is_dynamic {
                                                    theme.tab_active_bg
                                                } else {
                                                    theme.chrome_bg
                                                })
                                                .text_size(px(11.5))
                                                .text_color(if is_dynamic {
                                                    theme.text_primary
                                                } else {
                                                    theme.text_muted
                                                })
                                                .cursor_pointer()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.fwd_direction =
                                                            ForwardDirection::Dynamic;
                                                        if this.active_input
                                                            == ActiveInput::FwdTarget
                                                        {
                                                            this.active_input =
                                                                ActiveInput::FwdLocalPort;
                                                        }
                                                        if this.fwd_local_port.text() == "8080" {
                                                            this.fwd_local_port.set_text("1080");
                                                        }
                                                        cx.notify();
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("SOCKS5 / HTTP (-D)"),
                                        ),
                                )
                                .child(fwd_name_field)
                                .child(
                                    div()
                                        .flex()
                                        .gap(px(8.0))
                                        .child(
                                            div()
                                                .when(is_dynamic, |el| el.flex_1())
                                                .when(!is_dynamic, |el| el.w(px(150.0)))
                                                .child(fwd_port_field),
                                        )
                                        .when(!is_dynamic, |row| {
                                            row.child(div().flex_1().child(fwd_target_field))
                                        }),
                                )
                                .child(
                                    div()
                                        .id("add-fwd-btn")
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .h(px(28.0))
                                        .rounded(px(6.0))
                                        .bg(theme.accent)
                                        .text_size(px(12.0))
                                        .text_color(theme.accent_fg)
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.submit_forward(cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child(if is_dynamic {
                                            "Add Dynamic Proxy (-D)"
                                        } else if is_remote {
                                            "Add Remote Forward (-R)"
                                        } else {
                                            "Add Local Forward (-L)"
                                        }),
                                )
                                .child(
                                    div()
                                        .id("tools-forwards-scroll")
                                        .max_h(px(240.0))
                                        .overflow_y_scroll()
                                        .flex()
                                        .flex_col()
                                        .gap(px(6.0))
                                        .pt(px(4.0))
                                        .children(forward_rows),
                                )
                            }),
                    )
                    // Footer
                    .child(
                        div()
                            .px(px(14.0))
                            .py(px(8.0))
                            .rounded_b(px(9.0))
                            .bg(theme.chrome_bg)
                            .border_t_1()
                            .border_color(theme.chrome_border)
                            .text_size(px(11.0))
                            .when_some(self.error.clone(), |el, err| {
                                el.text_color(gpui::rgb(0xe06c75)).child(err)
                            })
                            .when(self.error.is_none(), |el| {
                                el.text_color(theme.text_muted).child(
                                    self.status
                                        .clone()
                                        .unwrap_or_else(|| "Stored encrypted in your Fjord vault · Esc to close".to_string()),
                                )
                            }),
                    ),
            )
    }
}

/// Parse a `host:port` or `[ipv6]:port` port-forward target string and validate both host and port.
fn parse_forward_target(raw: &str) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((h, after)) = rest.split_once("]:") else {
            return Err("IPv6 target must use [host]:port (e.g. [::1]:5432)".to_string());
        };
        (h.trim(), after.trim())
    } else {
        let Some((h, p)) = trimmed.rsplit_once(':') else {
            return Err("Target must be host:port (e.g. 127.0.0.1:5432)".to_string());
        };
        if h.contains(':') {
            return Err("IPv6 target must use [host]:port (e.g. [::1]:5432)".to_string());
        }
        (h.trim(), p.trim())
    };
    validate_ssh_host(host)?;
    let port: u16 = port_str
        .parse()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| "Invalid target port".to_string())?;
    Ok((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_hostname_and_bracketed_ipv6_forward_targets() {
        assert_eq!(
            parse_forward_target("127.0.0.1:5432").unwrap(),
            ("127.0.0.1".to_string(), 5432)
        );
        assert_eq!(
            parse_forward_target(" db.internal:3306 ").unwrap(),
            ("db.internal".to_string(), 3306)
        );
        assert_eq!(
            parse_forward_target("[::1]:8080").unwrap(),
            ("::1".to_string(), 8080)
        );
        assert!(parse_forward_target("::1:8080").is_err());
        assert!(parse_forward_target(":5432").is_err());
        assert!(parse_forward_target("127.0.0.1:0").is_err());
        assert!(parse_forward_target("bad host:80").is_err());
    }
}
