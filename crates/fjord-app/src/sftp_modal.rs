//! Full SFTP file browser modal: scrollable directory view, download, native upload & drag-drop,
//! create folder, rename, and confirmed delete.

use std::path::PathBuf;

use fjord_ssh::sftp::{
    SftpEntry, create_directory_blocking, delete_entry_blocking, download_file_blocking,
    list_directory_blocking, rename_entry_blocking, upload_file_blocking,
    validate_remote_entry_name,
};
use fjord_ssh::ssh::{SshConfig, sanitize_terminal_text};
use gpui::{
    AnyElement, App, Context, EventEmitter, ExternalPaths, FocusHandle, Focusable, KeyDownEvent,
    MouseButton, PathPromptOptions, ScrollHandle, SharedString, Task, Window, div, prelude::*, px,
    rgb, rgba,
};

use crate::theme::Theme;

/// Events emitted by `SftpModal`.
#[derive(Debug, Clone)]
pub enum SftpModalEvent {
    Close,
}

#[derive(Debug, Clone)]
enum InlineAction {
    None,
    NewFolder { input: String },
    Rename { old_name: String, input: String },
    ConfirmDelete { name: String, is_dir: bool },
}

/// Interactive SFTP file manager overlay.
pub struct SftpModal {
    theme: Theme,
    ui_font_family: SharedString,
    focus_handle: FocusHandle,
    scroll_handle: ScrollHandle,
    needs_initial_focus: bool,
    ssh_config: SshConfig,
    current_path: String,
    entries: Vec<SftpEntry>,
    loading: bool,
    busy: bool,
    inline_action: InlineAction,
    status: Option<String>,
    error: Option<String>,
    _task: Option<Task<()>>,
    _picker_task: Option<Task<()>>,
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
            scroll_handle: ScrollHandle::new(),
            needs_initial_focus: true,
            ssh_config,
            current_path: ".".to_string(),
            entries: Vec::new(),
            loading: true,
            busy: false,
            inline_action: InlineAction::None,
            status: None,
            error: None,
            _task: None,
            _picker_task: None,
        };
        modal.navigate_to(".".to_string(), cx);
        modal
    }

    fn navigate_to(&mut self, path: String, cx: &mut Context<Self>) {
        self.loading = true;
        self.inline_action = InlineAction::None;
        self.error = None;
        self.status = Some(format!("Loading {}...", sanitize_terminal_text(&path)));
        self.scroll_handle.set_offset(gpui::point(px(0.0), px(0.0)));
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
            .unwrap_or_else(|| PathBuf::from("."));

        self.busy = true;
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
                        this.busy = false;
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

    fn pick_files_to_upload(&mut self, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some("Select file(s) to upload via SFTP".into()),
        });

        let task = cx.spawn(async move |weak, cx| {
            if let Ok(Ok(Some(paths))) = receiver.await
                && !paths.is_empty()
            {
                cx.update(|cx| {
                    if let Some(entity) = weak.upgrade() {
                        entity.update(cx, |this, cx| {
                            this.upload_local_paths(paths, cx);
                        });
                    }
                });
            }
        });
        self._picker_task = Some(task);
    }

    fn upload_local_paths(&mut self, paths: Vec<PathBuf>, cx: &mut Context<Self>) {
        let files: Vec<PathBuf> = paths.into_iter().filter(|p| p.is_file()).collect();
        if files.is_empty() {
            self.error = Some("Select regular files to upload (folders cannot be dropped directly)".to_string());
            cx.notify();
            return;
        }

        let count = files.len();
        let current_dir = self.current_path.clone();
        let cfg = self.ssh_config.clone();
        self.busy = true;
        self.inline_action = InlineAction::None;
        self.error = None;
        self.status = Some(format!(
            "Uploading {count} file{}...",
            if count == 1 { "" } else { "s" }
        ));
        cx.notify();

        let task = cx.spawn(async move |weak, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    let mut uploaded = 0usize;
                    for local_path in files {
                        let raw_name = local_path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .ok_or_else(|| "Invalid local filename".to_string())?;
                        let safe_name = validate_remote_entry_name(raw_name)?;
                        let remote_path = join_remote_path(&current_dir, &safe_name);
                        upload_file_blocking(cfg.clone(), local_path, remote_path)?;
                        uploaded += 1;
                    }
                    let listing = list_directory_blocking(cfg, current_dir)?;
                    Ok::<(usize, fjord_ssh::sftp::SftpListing), String>((uploaded, listing))
                })
                .await;

            cx.update(|cx| {
                if let Some(entity) = weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.busy = false;
                        match result {
                            Ok((uploaded, listing)) => {
                                this.current_path = listing.path;
                                this.entries = listing.entries;
                                this.status = Some(format!(
                                    "Uploaded {uploaded} file{} · {} items",
                                    if uploaded == 1 { "" } else { "s" },
                                    this.entries.len()
                                ));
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

    fn submit_inline_action(&mut self, cx: &mut Context<Self>) {
        match self.inline_action.clone() {
            InlineAction::None => {}
            InlineAction::NewFolder { input } => {
                let safe_name = match validate_remote_entry_name(&input) {
                    Ok(n) => n,
                    Err(err) => {
                        self.error = Some(err);
                        cx.notify();
                        return;
                    }
                };
                let current_dir = self.current_path.clone();
                let target = join_remote_path(&current_dir, &safe_name);
                let cfg = self.ssh_config.clone();

                self.busy = true;
                self.inline_action = InlineAction::None;
                self.error = None;
                self.status = Some(format!("Creating folder {safe_name}..."));
                cx.notify();

                let task = cx.spawn(async move |weak, cx| {
                    let result = cx
                        .background_executor()
                        .spawn(async move {
                            create_directory_blocking(cfg.clone(), target)?;
                            list_directory_blocking(cfg, current_dir)
                        })
                        .await;

                    cx.update(|cx| {
                        if let Some(entity) = weak.upgrade() {
                            entity.update(cx, |this, cx| {
                                this.busy = false;
                                match result {
                                    Ok(listing) => {
                                        this.current_path = listing.path;
                                        this.entries = listing.entries;
                                        this.status = Some(format!(
                                            "Created folder `{safe_name}` · {} items",
                                            this.entries.len()
                                        ));
                                        this.error = None;
                                    }
                                    Err(err) => this.error = Some(err),
                                }
                                cx.notify();
                            });
                        }
                    });
                });
                self._task = Some(task);
            }
            InlineAction::Rename { old_name, input } => {
                let safe_new = match validate_remote_entry_name(&input) {
                    Ok(n) => n,
                    Err(err) => {
                        self.error = Some(err);
                        cx.notify();
                        return;
                    }
                };
                if safe_new == old_name {
                    self.inline_action = InlineAction::None;
                    cx.notify();
                    return;
                }
                let current_dir = self.current_path.clone();
                let old_path = join_remote_path(&current_dir, &old_name);
                let new_path = join_remote_path(&current_dir, &safe_new);
                let cfg = self.ssh_config.clone();

                self.busy = true;
                self.inline_action = InlineAction::None;
                self.error = None;
                self.status = Some(format!("Renaming to {safe_new}..."));
                cx.notify();

                let task = cx.spawn(async move |weak, cx| {
                    let result = cx
                        .background_executor()
                        .spawn(async move {
                            rename_entry_blocking(cfg.clone(), old_path, new_path)?;
                            list_directory_blocking(cfg, current_dir)
                        })
                        .await;

                    cx.update(|cx| {
                        if let Some(entity) = weak.upgrade() {
                            entity.update(cx, |this, cx| {
                                this.busy = false;
                                match result {
                                    Ok(listing) => {
                                        this.current_path = listing.path;
                                        this.entries = listing.entries;
                                        this.status = Some(format!(
                                            "Renamed to `{safe_new}` · {} items",
                                            this.entries.len()
                                        ));
                                        this.error = None;
                                    }
                                    Err(err) => this.error = Some(err),
                                }
                                cx.notify();
                            });
                        }
                    });
                });
                self._task = Some(task);
            }
            InlineAction::ConfirmDelete { name, is_dir } => {
                let current_dir = self.current_path.clone();
                let target = join_remote_path(&current_dir, &name);
                let display_name = sanitize_terminal_text(&name);
                let cfg = self.ssh_config.clone();

                self.busy = true;
                self.inline_action = InlineAction::None;
                self.error = None;
                self.status = Some(format!("Deleting {display_name}..."));
                cx.notify();

                let task = cx.spawn(async move |weak, cx| {
                    let result = cx
                        .background_executor()
                        .spawn(async move {
                            delete_entry_blocking(cfg.clone(), target, is_dir)?;
                            list_directory_blocking(cfg, current_dir)
                        })
                        .await;

                    cx.update(|cx| {
                        if let Some(entity) = weak.upgrade() {
                            entity.update(cx, |this, cx| {
                                this.busy = false;
                                match result {
                                    Ok(listing) => {
                                        this.current_path = listing.path;
                                        this.entries = listing.entries;
                                        this.status = Some(format!(
                                            "Deleted `{display_name}` · {} items",
                                            this.entries.len()
                                        ));
                                        this.error = None;
                                    }
                                    Err(err) => this.error = Some(err),
                                }
                                cx.notify();
                            });
                        }
                    });
                });
                self._task = Some(task);
            }
        }
    }

    fn go_up(&mut self, cx: &mut Context<Self>) {
        let parent = parent_remote_path(&self.current_path);
        self.navigate_to(parent, cx);
    }

    fn active_inline_input_mut(&mut self) -> Option<&mut String> {
        match &mut self.inline_action {
            InlineAction::NewFolder { input } | InlineAction::Rename { input, .. } => Some(input),
            InlineAction::None | InlineAction::ConfirmDelete { .. } => None,
        }
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;

        match key {
            "escape" => {
                if !matches!(self.inline_action, InlineAction::None) {
                    self.inline_action = InlineAction::None;
                    self.error = None;
                    cx.notify();
                } else {
                    cx.emit(SftpModalEvent::Close);
                }
                cx.stop_propagation();
                return;
            }
            "enter" => {
                if !matches!(self.inline_action, InlineAction::None) {
                    self.submit_inline_action(cx);
                    cx.stop_propagation();
                    return;
                }
            }
            "backspace" => {
                if let Some(buf) = self.active_inline_input_mut() {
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
            }
            _ => {}
        }

        let is_paste = key == "v"
            && ((cfg!(target_os = "macos") && mods.platform)
                || (!cfg!(target_os = "macos") && mods.control));
        if is_paste {
            if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text())
                && let Some(buf) = self.active_inline_input_mut()
            {
                buf.push_str(&text.replace(['\r', '\n'], ""));
                self.error = None;
                cx.notify();
            }
            cx.stop_propagation();
            return;
        }

        if mods.platform || mods.control {
            return;
        }

        if let Some(ch) = event.keystroke.key_char.as_deref()
            && !ch.is_empty()
            && !ch.chars().all(|c| c.is_control())
            && let Some(buf) = self.active_inline_input_mut()
        {
            buf.push_str(ch);
            self.error = None;
            cx.notify();
            cx.stop_propagation();
        }
    }

    fn render_inline_action_bar(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let theme = self.theme.clone();
        match &self.inline_action {
            InlineAction::None => None,
            InlineAction::NewFolder { input } | InlineAction::Rename { input, .. } => {
                let (label, btn_label, placeholder) = match &self.inline_action {
                    InlineAction::NewFolder { .. } => ("New Folder", "Create", "folder-name"),
                    InlineAction::Rename { .. } => ("Rename", "Save", "new-name"),
                    _ => unreachable!(),
                };
                let empty = input.is_empty();
                let value_display: SharedString = if empty {
                    placeholder.into()
                } else {
                    input.clone().into()
                };

                Some(
                    div()
                        .px(px(14.0))
                        .py(px(8.0))
                        .bg(theme.chrome_bg)
                        .border_b_1()
                        .border_color(theme.accent)
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex_none()
                                .text_size(px(11.5))
                                .text_color(theme.text_secondary)
                                .child(label),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .h(px(26.0))
                                .px(px(8.0))
                                .rounded(px(5.0))
                                .bg(theme.tab_active_bg)
                                .border_1()
                                .border_color(theme.accent)
                                .flex()
                                .items_center()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_size(px(12.0))
                                .when(empty, |el| {
                                    el.child(div().w(px(1.5)).h(px(12.0)).mr(px(2.0)).bg(theme.accent))
                                })
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis()
                                        .text_color(if empty {
                                            theme.text_muted
                                        } else {
                                            theme.text_primary
                                        })
                                        .child(value_display),
                                )
                                .when(!empty, |el| {
                                    el.child(div().w(px(1.5)).h(px(12.0)).ml(px(1.0)).bg(theme.accent))
                                }),
                        )
                        .child(
                            div()
                                .id("sftp-inline-submit")
                                .flex_none()
                                .px(px(10.0))
                                .py(px(4.0))
                                .rounded(px(5.0))
                                .bg(theme.accent)
                                .text_size(px(11.5))
                                .text_color(theme.accent_fg)
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.submit_inline_action(cx);
                                        cx.stop_propagation();
                                    }),
                                )
                                .child(btn_label),
                        )
                        .child(
                            div()
                                .id("sftp-inline-cancel")
                                .flex_none()
                                .px(px(8.0))
                                .py(px(4.0))
                                .rounded(px(5.0))
                                .text_size(px(11.5))
                                .text_color(theme.text_muted)
                                .cursor_pointer()
                                .hover(|h| {
                                    h.bg(theme.button_hover_bg)
                                        .text_color(theme.text_primary)
                                })
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.inline_action = InlineAction::None;
                                        this.error = None;
                                        cx.notify();
                                        cx.stop_propagation();
                                    }),
                                )
                                .child("Cancel"),
                        )
                        .into_any_element(),
                )
            }
            InlineAction::ConfirmDelete { name, is_dir } => {
                let kind_word = if *is_dir { "empty folder" } else { "file" };
                let safe_name = sanitize_terminal_text(name);
                Some(
                    div()
                        .px(px(14.0))
                        .py(px(8.0))
                        .bg(rgba(0x3a141c88))
                        .border_b_1()
                        .border_color(rgb(0xe06c75))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .text_size(px(12.0))
                                .text_color(theme.text_primary)
                                .child(format!("Delete remote {kind_word} `{safe_name}`?")),
                        )
                        .child(
                            div()
                                .flex_none()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .id("sftp-del-cancel")
                                        .px(px(8.0))
                                        .py(px(4.0))
                                        .rounded(px(5.0))
                                        .text_size(px(11.5))
                                        .text_color(theme.text_secondary)
                                        .cursor_pointer()
                                        .hover(|h| h.bg(theme.button_hover_bg))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.inline_action = InlineAction::None;
                                                cx.notify();
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Cancel"),
                                )
                                .child(
                                    div()
                                        .id("sftp-del-confirm")
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(px(5.0))
                                        .bg(rgb(0xd9364f))
                                        .text_size(px(11.5))
                                        .text_color(rgb(0xffffff))
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.submit_inline_action(cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child("Confirm Delete"),
                                ),
                        )
                        .into_any_element(),
                )
            }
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
        let inline_bar = self.render_inline_action_bar(cx);

        let mut rows = Vec::with_capacity(self.entries.len());
        for (idx, entry) in self.entries.iter().enumerate() {
            let name = entry.name.clone();
            let rename_name = entry.name.clone();
            let delete_name = entry.name.clone();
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
                    .gap(px(8.0))
                    .px(px(10.0))
                    .py(px(5.0))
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
                            .min_w_0()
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
                                    .flex_1()
                                    .min_w_0()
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
                            .gap(px(6.0))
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
                            })
                            .child(
                                div()
                                    .id(("sftp-rename", idx))
                                    .px(px(6.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .bg(row_theme.chrome_bg)
                                    .text_size(px(10.0))
                                    .text_color(row_theme.text_secondary)
                                    .cursor_pointer()
                                    .hover(|h| {
                                        h.bg(row_theme.button_hover_bg)
                                            .text_color(row_theme.text_primary)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, window, cx| {
                                            this.inline_action = InlineAction::Rename {
                                                old_name: rename_name.clone(),
                                                input: rename_name.clone(),
                                            };
                                            this.error = None;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Rename"),
                            )
                            .child(
                                div()
                                    .id(("sftp-delete", idx))
                                    .px(px(6.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .bg(row_theme.chrome_bg)
                                    .text_size(px(10.0))
                                    .text_color(rgb(0xe06c75))
                                    .cursor_pointer()
                                    .hover(|h| h.bg(row_theme.button_hover_bg))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, window, cx| {
                                            this.inline_action = InlineAction::ConfirmDelete {
                                                name: delete_name.clone(),
                                                is_dir,
                                            };
                                            this.error = None;
                                            this.focus_handle.focus(window, cx);
                                            cx.notify();
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Delete"),
                            ),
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
            .bg(theme.overlay_backdrop)
            .flex()
            .items_start()
            .justify_center()
            .pt(px(46.0))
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
                    .w(px(680.0))
                    .h(px(560.0))
                    .rounded(px(10.0))
                    .bg(theme.tab_active_bg)
                    .border_1()
                    .border_color(theme.tab_border)
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .on_drop(cx.listener(|this, paths: &ExternalPaths, _, cx| {
                        this.upload_local_paths(paths.paths().to_vec(), cx);
                    }))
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
                            .flex_none()
                            .px(px(14.0))
                            .py(px(11.0))
                            .border_b_1()
                            .border_color(theme.chrome_border)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .text_size(px(13.0))
                                    .text_color(theme.text_primary)
                                    .child(format!("SFTP — {host_label}")),
                            )
                            .child(
                                div()
                                    .flex_none()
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
                                            .text_size(px(11.0))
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
                                            .id("sftp-upload-btn")
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .bg(theme.accent)
                                            .text_size(px(11.0))
                                            .text_color(theme.accent_fg)
                                            .cursor_pointer()
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    this.pick_files_to_upload(cx);
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("Upload…"),
                                    )
                                    .child(
                                        div()
                                            .id("sftp-mkdir-btn")
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .bg(theme.chrome_bg)
                                            .border_1()
                                            .border_color(theme.tab_border)
                                            .text_size(px(11.0))
                                            .text_color(theme.text_secondary)
                                            .cursor_pointer()
                                            .hover(|h| {
                                                h.bg(theme.button_hover_bg)
                                                    .text_color(theme.text_primary)
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, window, cx| {
                                                    this.inline_action = InlineAction::NewFolder {
                                                        input: String::new(),
                                                    };
                                                    this.error = None;
                                                    this.focus_handle.focus(window, cx);
                                                    cx.notify();
                                                    cx.stop_propagation();
                                                }),
                                            )
                                            .child("+ Folder"),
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
                                            .text_size(px(11.0))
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
                                            .px(px(7.0))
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
                            .flex_none()
                            .px(px(14.0))
                            .py(px(7.0))
                            .bg(theme.chrome_bg)
                            .border_b_1()
                            .border_color(theme.chrome_border)
                            .text_size(px(11.5))
                            .text_color(theme.text_secondary)
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .child(display_path),
                    )
                    // Optional inline action bar (New Folder / Rename / Confirm Delete)
                    .when_some(inline_bar, |card, bar| card.child(bar))
                    // Scrollable entries list (full directory, no artificial item limit)
                    .child(
                        div()
                            .id("sftp-entries-scroll")
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .track_scroll(&self.scroll_handle)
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
                            .when(!self.loading && rows.is_empty(), |el| {
                                el.child(
                                    div()
                                        .p(px(16.0))
                                        .text_size(px(12.0))
                                        .text_color(theme.text_muted)
                                        .child("Empty directory · Drop files here or click Upload…"),
                                )
                            })
                            .when(!self.loading && !rows.is_empty(), |el| el.children(rows)),
                    )
                    // Status / error footer
                    .child(
                        div()
                            .flex_none()
                            .px(px(14.0))
                            .py(px(8.0))
                            .bg(theme.chrome_bg)
                            .border_t_1()
                            .border_color(theme.chrome_border)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .text_size(px(11.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .when_some(self.error.clone(), |el, err| {
                                        el.text_color(rgb(0xe06c75)).child(err)
                                    })
                                    .when(self.error.is_none(), |el| {
                                        el.text_color(theme.text_muted).child(
                                            self.status.clone().unwrap_or_else(|| {
                                                "Click folder to open · Click file to download · Drop files to upload"
                                                    .to_string()
                                            }),
                                        )
                                    }),
                            )
                            .when(self.busy, |el| {
                                el.child(
                                    div()
                                        .flex_none()
                                        .text_size(px(10.5))
                                        .text_color(theme.accent)
                                        .child("Working…"),
                                )
                            }),
                    ),
            )
    }
}
