//! SFTP file browser modal for inspecting and downloading files from the active SSH server.

use fjord_ssh::sftp::{SftpEntry, download_file_blocking, list_directory_blocking};
use fjord_ssh::ssh::{SshConfig, sanitize_terminal_text};
use gpui::{
    App, Context, EventEmitter, FocusHandle, Focusable, KeyDownEvent, MouseButton, SharedString,
    Task, Window, div, prelude::*, px, rgba,
};

use crate::theme::Theme;

/// Events emitted by `SftpModal`.
#[derive(Debug, Clone)]
pub enum SftpModalEvent {
    Close,
}

/// Interactive SFTP directory browser overlay.
pub struct SftpModal {
    theme: Theme,
    ui_font_family: SharedString,
    focus_handle: FocusHandle,
    needs_initial_focus: bool,
    ssh_config: SshConfig,
    current_path: String,
    entries: Vec<SftpEntry>,
    loading: bool,
    status: Option<String>,
    error: Option<String>,
    _task: Option<Task<()>>,
}

impl EventEmitter<SftpModalEvent> for SftpModal {}

impl Focusable for SftpModal {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl SftpModal {
    pub fn new(
        ssh_config: SshConfig,
        theme: Theme,
        ui_font_family: SharedString,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);

        let mut modal = Self {
            theme,
            ui_font_family,
            focus_handle,
            needs_initial_focus: true,
            ssh_config,
            current_path: ".".to_string(),
            entries: Vec::new(),
            loading: true,
            status: None,
            error: None,
            _task: None,
        };
        modal.navigate_to(".".to_string(), cx);
        modal
    }

    fn navigate_to(&mut self, path: String, cx: &mut Context<Self>) {
        self.loading = true;
        self.error = None;
        self.status = Some(format!("Loading {path}..."));
        cx.notify();

        let cfg = self.ssh_config.clone();
        let task = cx.spawn(async move |weak, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { list_directory_blocking(cfg, path) })
                .await;

            cx.update(|cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.loading = false;
                        match result {
                            Ok(listing) => {
                                this.current_path = listing.path;
                                this.entries = listing.entries;
                                this.status = Some(format!("{} items", this.entries.len()));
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
        self._task = Some(task);
    }

    fn download_entry(&mut self, name: String, cx: &mut Context<Self>) {
        let remote_path = join_remote_path(&self.current_path, &name);
        let dest_dir = dirs::download_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| std::path::PathBuf::from("."));

        self.status = Some(format!("Downloading {}...", sanitize_terminal_text(&name)));
        self.error = None;
        cx.notify();

        let cfg = self.ssh_config.clone();
        let task = cx.spawn(async move |weak, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { download_file_blocking(cfg, remote_path, dest_dir) })
                .await;

            cx.update(|cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        match result {
                            Ok(saved) => {
                                this.status = Some(format!("Saved to {}", saved.display()));
                                this.error = None;
                            }
                            Err(err) => {
                                this.error = Some(err);
                            }
                        }
                        cx.notify();
                    });
                }
            });
        });
        self._task = Some(task);
    }

    fn go_up(&mut self, cx: &mut Context<Self>) {
        let parent = parent_remote_path(&self.current_path);
        self.navigate_to(parent, cx);
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        if event.keystroke.key == "escape" {
            cx.emit(SftpModalEvent::Close);
            cx.stop_propagation();
        }
    }
}

fn join_remote_path(base: &str, name: &str) -> String {
    if base == "/" {
        format!("/{name}")
    } else {
        format!("{}/{}", base.trim_end_matches('/'), name)
    }
}

fn parent_remote_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some(("", _)) | None => "/".to_string(),
        Some((parent, _)) => parent.to_string(),
    }
}

impl Render for SftpModal {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.needs_initial_focus {
            self.needs_initial_focus = false;
            self.focus_handle.focus(window, cx);
        }

        let theme = self.theme.clone();
        let host_label = sanitize_terminal_text(&self.ssh_config.display_target());
        let current_path = self.current_path.clone();
        let display_path = sanitize_terminal_text(&current_path);

        let mut rows = Vec::new();
        for (idx, entry) in self.entries.iter().take(40).enumerate() {
            let name = entry.name.clone();
            let display_name = entry.display_name();
            let is_dir = entry.is_dir;
            let size_str = entry.formatted_size();
            let row_theme = theme.clone();
            let cur = current_path.clone();

            rows.push(
                div()
                    .id(("sftp-entry", idx))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(px(5.0))
                    .cursor_pointer()
                    .hover(|h| h.bg(row_theme.tab_hover_bg))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            if is_dir {
                                let next = join_remote_path(&cur, &name);
                                this.navigate_to(next, cx);
                            } else {
                                this.download_entry(name.clone(), cx);
                            }
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .flex_1()
                            .overflow_hidden()
                            .child(
                                div()
                                    .flex_none()
                                    .text_size(px(11.0))
                                    .text_color(if is_dir {
                                        row_theme.accent
                                    } else {
                                        row_theme.text_muted
                                    })
                                    .child(if is_dir { "▸" } else { "·" }),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(row_theme.text_primary)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(display_name),
                            ),
                    )
                    .child(
                        div()
                            .flex_none()
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(row_theme.text_muted)
                                    .child(size_str),
                            )
                            .when(!is_dir, |el| {
                                el.child(
                                    div()
                                        .px(px(6.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(row_theme.chrome_bg)
                                        .text_size(px(10.0))
                                        .text_color(row_theme.accent)
                                        .child("Download"),
                                )
                            }),
                    ),
            );
        }

        div()
            .id("sftp-backdrop")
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
            .pt(px(56.0))
            .font_family(self.ui_font_family.clone())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|_, _, _, cx| {
                    cx.emit(SftpModalEvent::Close);
                    cx.stop_propagation();
                }),
            )
            .child(
                div()
                    .id("sftp-card")
                    .occlude()
                    .w(px(600.0))
                    .max_h(px(540.0))
                    .rounded(px(10.0))
                    .bg(theme.tab_active_bg)
                    .border_1()
                    .border_color(theme.tab_border)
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
                    // Header
                    .child(
                        div()
                            .px(px(14.0))
                            .py(px(12.0))
                            .border_b_1()
                            .border_color(theme.chrome_border)
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .text_size(px(13.5))
                                            .text_color(theme.text_primary)
                                            .child(format!("SFTP — {host_label}")),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id("sftp-up-btn")
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .bg(theme.chrome_bg)
                                            .border_1()
                                            .border_color(theme.tab_border)
                                            .text_size(px(11.5))
                                            .text_color(theme.text_secondary)
                                            .cursor_pointer()
                                            .hover(|h| {
                                                h.bg(theme.button_hover_bg)
                                                    .text_color(theme.text_primary)
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.go_up(cx);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("↑ Up"),
                                    )
                                    .child(
                                        div()
                                            .id("sftp-refresh-btn")
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .bg(theme.chrome_bg)
                                            .border_1()
                                            .border_color(theme.tab_border)
                                            .text_size(px(11.5))
                                            .text_color(theme.text_secondary)
                                            .cursor_pointer()
                                            .hover(|h| {
                                                h.bg(theme.button_hover_bg)
                                                    .text_color(theme.text_primary)
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    let cur = this.current_path.clone();
                                                    this.navigate_to(cur, cx);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Refresh"),
                                    )
                                    .child(
                                        div()
                                            .id("sftp-close-btn")
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .text_size(px(12.0))
                                            .text_color(theme.text_muted)
                                            .cursor_pointer()
                                            .hover(|h| {
                                                h.bg(theme.button_hover_bg)
                                                    .text_color(theme.text_primary)
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|_, _, _, cx| {
                                                    cx.emit(SftpModalEvent::Close);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("×"),
                                    ),
                            ),
                    )
                    // Current remote path bar
                    .child(
                        div()
                            .px(px(14.0))
                            .py(px(7.0))
                            .bg(theme.chrome_bg)
                            .border_b_1()
                            .border_color(theme.chrome_border)
                            .text_size(px(11.5))
                            .text_color(theme.text_secondary)
                            .child(display_path),
                    )
                    // Entries list
                    .child(
                        div()
                            .flex_1()
                            .overflow_hidden()
                            .p(px(8.0))
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .when(self.loading, |el| {
                                el.child(
                                    div()
                                        .p(px(12.0))
                                        .text_size(px(12.0))
                                        .text_color(theme.text_muted)
                                        .child("Connecting over SFTP..."),
                                )
                            })
                            .when(!self.loading, |el| el.children(rows)),
                    )
                    // Status / error footer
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
                                el.text_color(theme.text_muted)
                                    .child(self.status.clone().unwrap_or_else(|| {
                                        "Click folder to open · Click file to download".to_string()
                                    }))
                            }),
                    ),
            )
    }
}
