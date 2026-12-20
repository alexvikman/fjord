//! Snippets & SSH Port Forwarding management modal backed by `fjord-vault` and `fjord-ssh`.

use std::sync::Arc;

use fjord_ssh::forward::{
    DynamicForwardSpec, LocalForwardSpec, PortForwardManager, RemoteForwardSpec,
};
use fjord_ssh::ssh::SshConfig;
use fjord_vault::{ForwardDirection, PortForwardRule, Snippet, VaultSnapshot};
use gpui::{
    AnyElement, App, Context, EventEmitter, FocusHandle, Focusable, KeyDownEvent, MouseButton,
    SharedString, Task, Window, div, prelude::*, px, rgba,
};
use uuid::Uuid;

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

    snippet_name: String,
    snippet_cmd: String,
    fwd_direction: ForwardDirection,
    fwd_name: String,
    fwd_local_port: String,
    fwd_target: String,
    status: Option<String>,
    error: Option<String>,
    _tunnel_task: Option<Task<()>>,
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
            snippet_name: String::new(),
            snippet_cmd: String::new(),
            fwd_direction: ForwardDirection::Local,
            fwd_name: String::new(),
            fwd_local_port: "8080".to_string(),
            fwd_target: "127.0.0.1:80".to_string(),
            status: None,
            error: None,
            _tunnel_task: None,
        }
    }

    pub fn update_snapshot(&mut self, snapshot: VaultSnapshot, cx: &mut Context<Self>) {
        self.snapshot = snapshot;
        cx.notify();
    }

    fn active_buffer_mut(&mut self) -> &mut String {
        match self.active_input {
            ActiveInput::SnippetName => &mut self.snippet_name,
            ActiveInput::SnippetCmd => &mut self.snippet_cmd,
            ActiveInput::FwdName => &mut self.fwd_name,
            ActiveInput::FwdLocalPort => &mut self.fwd_local_port,
            ActiveInput::FwdTarget => &mut self.fwd_target,
        }
    }

    fn submit_snippet(&mut self, cx: &mut Context<Self>) {
        let name = self.snippet_name.trim().to_string();
        let cmd = self.snippet_cmd.trim().to_string();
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
        let port: u16 = match self.fwd_local_port.trim().parse() {
            Ok(p) if p > 0 => p,
            _ => {
                self.error = Some("Invalid bind port".to_string());
                cx.notify();
                return;
            }
        };
        let rule = if self.fwd_direction == ForwardDirection::Dynamic {
            let name = if self.fwd_name.trim().is_empty() {
                format!("SOCKS5 127.0.0.1:{port}")
            } else {
                self.fwd_name.trim().to_string()
            };
            PortForwardRule::new_dynamic(name, None, port)
        } else {
            let Some((target_host, target_port_str)) = self.fwd_target.trim().rsplit_once(':')
            else {
                self.error = Some("Target must be host:port (e.g. 127.0.0.1:5432)".to_string());
                cx.notify();
                return;
            };
            let target_port: u16 = match target_port_str.parse() {
                Ok(p) if p > 0 => p,
                _ => {
                    self.error = Some("Invalid target port".to_string());
                    cx.notify();
                    return;
                }
            };
            let name = if self.fwd_name.trim().is_empty() {
                let prefix = match self.fwd_direction {
                    ForwardDirection::Local => "Local",
                    ForwardDirection::Remote => "Remote",
                    ForwardDirection::Dynamic => "SOCKS5",
                };
                format!("{prefix} {port} -> {target_host}:{target_port}")
            } else {
                self.fwd_name.trim().to_string()
            };
            match self.fwd_direction {
                ForwardDirection::Local => {
                    PortForwardRule::new_local(name, None, port, target_host.trim(), target_port)
                }
                ForwardDirection::Remote => {
                    PortForwardRule::new_remote(name, None, port, target_host.trim(), target_port)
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
        let id = rule.id.to_string();
        if self.forwards.is_active(&id) {
            self.forwards.stop(&id);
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
        self._tunnel_task = Some(task);
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;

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
                    (ActiveTab::PortForwards, ActiveInput::FwdLocalPort) => ActiveInput::FwdTarget,
                    (ActiveTab::PortForwards, _) => ActiveInput::FwdName,
                };
                cx.notify();
                cx.stop_propagation();
                return;
            }
            "backspace" => {
                let buf = self.active_buffer_mut();
                if mods.platform || mods.control {
                    buf.clear();
                } else {
                    buf.pop();
                }
                self.error = None;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            _ => {}
        }

        if mods.platform || mods.control {
            return;
        }

        if let Some(ch) = event.keystroke.key_char.as_deref()
            && !ch.is_empty() && !ch.chars().all(|c| c.is_control()) {
                self.active_buffer_mut().push_str(ch);
                self.error = None;
                cx.notify();
                cx.stop_propagation();
            }
    }

    fn render_field(
        &self,
        id: &'static str,
        value: &str,
        placeholder: &'static str,
        kind: ActiveInput,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme.clone();
        let focused = self.active_input == kind;
        let empty = value.is_empty();
        let text: SharedString = if empty {
            placeholder.into()
        } else {
            value.to_string().into()
        };

        div()
            .id(id)
            .flex()
            .items_center()
            .h(px(30.0))
            .px(px(9.0))
            .rounded(px(6.0))
            .bg(theme.chrome_bg)
            .border_1()
            .border_color(if focused {
                theme.accent
            } else {
                theme.tab_border
            })
            .text_size(px(12.0))
            .cursor_text()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    this.active_input = kind;
                    this.focus_handle.focus(window, cx);
                    cx.notify();
                    cx.stop_propagation();
                }),
            )
            .when(focused && empty, |el| {
                el.child(div().w(px(1.5)).h(px(13.0)).mr(px(2.0)).bg(theme.accent))
            })
            .child(
                div()
                    .text_color(if empty {
                        theme.text_muted
                    } else {
                        theme.text_primary
                    })
                    .child(text),
            )
            .when(focused && !empty, |el| {
                el.child(div().w(px(1.5)).h(px(13.0)).ml(px(1.0)).bg(theme.accent))
            })
            .into_any_element()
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
                                    .text_color(gpui::rgb(0x0f1218))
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
            let active = self.forwards.is_active(&r_id.to_string());
            let t = theme.clone();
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
                                            .text_color(t.text_muted)
                                            .child(rule.summary()),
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
                                    .bg(if active {
                                        gpui::rgb(0xe06c75).into()
                                    } else {
                                        t.accent
                                    })
                                    .text_size(px(11.0))
                                    .text_color(gpui::rgb(0x0f1218))
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            this.toggle_tunnel(&r_clone, cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(if active { "Stop" } else { "Start" }),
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
                                            .text_color(gpui::rgb(0x0f1218))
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
                                                        if this.fwd_local_port == "8080" {
                                                            this.fwd_local_port =
                                                                "1080".to_string();
                                                        }
                                                        cx.notify();
                                                        cx.stop_propagation();
                                                    }),
                                                )
                                                .child("SOCKS5 (-D)"),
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
                                        .text_color(gpui::rgb(0x0f1218))
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.submit_forward(cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child(if is_dynamic {
                                            "Add SOCKS5 Proxy (-D)"
                                        } else if is_remote {
                                            "Add Remote Forward (-R)"
                                        } else {
                                            "Add Local Forward (-L)"
                                        }),
                                )
                                .child(
                                    div()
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
