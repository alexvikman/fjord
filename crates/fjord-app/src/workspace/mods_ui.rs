//! Native GPUI renderer for declarative `UiNode` layout trees, live script mods, and 2D GPU canvases.

use gpui::{
    AnyElement, Bounds, Context, Font, FontWeight, MouseButton, PathBuilder, SharedString,
    TextAlign, TextRun, Window, canvas, div, fill, point, prelude::*, px, size,
};

use super::*;
use crate::ui_mods::{
    CanvasOp, ModMount, ModRenderContext, ModTabSummary, ModThemeColors, UiNode, UiStyle,
    interpolate_ui_text, resolve_ui_color,
};

fn fnv1a_step(hash: u64, bytes: &[u8]) -> u64 {
    let mut h = hash;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    h
}

fn fnv1a_seed(tag: &str, extra: u64) -> u64 {
    let h = fnv1a_step(0xcbf2_9ce4_8422_2325, tag.as_bytes());
    fnv1a_step(h, &extra.to_le_bytes())
}

fn child_seed(parent: u64, index: usize) -> u64 {
    fnv1a_step(parent, &(index as u64).to_le_bytes())
}

impl Workspace {
    /// Build the safe, zero-secret UI metadata context passed to script mods & text templates.
    pub(super) fn build_mod_render_context(&self, window: &Window, cx: &App) -> ModRenderContext {
        let vp = window.viewport_size();
        let time_s = self.started_at.elapsed().as_secs_f64();
        let now = jiff::Zoned::now();
        let time_hms = format!("{:02}:{:02}:{:02}", now.hour(), now.minute(), now.second());
        let time_hm = format!("{:02}:{:02}", now.hour(), now.minute());
        let date_ymd = format!("{:04}-{:02}-{:02}", now.year(), now.month(), now.day());

        let mut tabs = Vec::with_capacity(self.tabs.len());
        let mut active_title = "Terminal".to_string();
        let mut active_kind = "local".to_string();
        let mut active_uptime_secs = 0u64;
        let mut active_cwd = String::new();
        let mut active_is_busy = false;

        for (idx, tab) in self.tabs.iter().enumerate() {
            let is_active = idx == self.active_tab;
            let (title, kind, is_busy, is_exited, uptime_secs, cwd) = if tab.is_settings() {
                ("Settings".to_string(), "settings".to_string(), false, false, 0, String::new())
            } else if tab.is_connections() {
                (
                    "Connections".to_string(),
                    "connections".to_string(),
                    false,
                    false,
                    0,
                    String::new(),
                )
            } else if let Some(sftp) = &tab.sftp {
                let sv = sftp.view.read(cx);
                (
                    format!("SFTP · {}", sv.display_host()),
                    "sftp".to_string(),
                    sv.active_transfer_count() > 0,
                    sv.has_error(),
                    0,
                    String::new(),
                )
            } else if let Some(view) = tab.active_view() {
                let v = view.read(cx);
                let auto = v.default_tab_title().to_string();
                let t = tab.custom_title.clone().unwrap_or(auto);
                let k = match v.kind() {
                    SessionKind::Ssh => "ssh",
                    SessionKind::Local => "local",
                };
                let cwd_str = v
                    .current_working_dir()
                    .map(|p| crate::diagnostics::shorten_path_for_debug(&p))
                    .unwrap_or_default();
                (
                    t,
                    k.to_string(),
                    v.is_busy(),
                    v.is_exited(),
                    v.session_elapsed().as_secs(),
                    cwd_str,
                )
            } else {
                ("Terminal".to_string(), "local".to_string(), false, false, 0, String::new())
            };

            if is_active {
                active_title = title.clone();
                active_kind = kind.clone();
                active_uptime_secs = uptime_secs;
                active_cwd = cwd;
                active_is_busy = is_busy;
            }
            tabs.push(ModTabSummary {
                index: idx,
                title,
                kind,
                is_active,
                is_busy,
                is_exited,
                pane_count: tab.pane_count().max(1),
                uptime_secs,
            });
        }

        ModRenderContext {
            time_s,
            width: f32::from(vp.width),
            height: f32::from(vp.height),
            tab_count: self.tabs.len(),
            active_tab: self.active_tab,
            active_title,
            active_kind,
            active_uptime_secs,
            active_cwd,
            active_is_busy,
            sidebar_open: self.sidebar_open,
            time_hms,
            time_hm,
            date_ymd,
            theme: ModThemeColors::from_theme(&self.theme),
            tabs,
            state: Default::default(),
        }
    }

    /// Start or re-arm the live filesystem watcher on `<vault_dir>` for customization dotfiles
    /// (`settings.json`, `os/*.json`, `layout.json`, `themes/*.json`, `mods/*.{json,rhai}`) so
    /// manual editor edits or cloud-sync updates hot-reload Fjord automatically (~220ms debounce).
    pub(super) fn arm_customization_watcher(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self._customization_watcher = None;
        self._customization_watch_task = None;

        let (tx, rx) = async_channel::bounded::<()>(4);
        let Ok(watcher) = fjord_vault::watch_customization_dir(&self.config.vault_dir, move || {
            let _ = tx.try_send(());
        }) else {
            return;
        };

        let task = cx.spawn_in(window, async move |this, cx| {
            while rx.recv().await.is_ok() {
                // Debounce bursts (e.g. saving both .rhai and .json or cloud-sync churn).
                cx.background_executor()
                    .timer(Duration::from_millis(220))
                    .await;
                while rx.try_recv().is_ok() {}
                let keep = this
                    .update_in(cx, |this, window, cx| {
                        this.reload_config_and_themes_all_windows(window, cx);
                    })
                    .is_ok();
                if !keep {
                    break;
                }
            }
        });

        self._customization_watcher = Some(watcher);
        self._customization_watch_task = Some(task);
    }

    /// Start or stop the live animation ticker depending on whether any enabled script mod
    /// requests `fps > 0` (and safe mode is off). Zero CPU usage when no animated mod is enabled.
    pub(super) fn sync_mod_animation_loop(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let fps = if self.mods_safe_mode {
            0
        } else {
            self.mod_registry.max_active_fps()
        };
        if fps == 0 {
            self._mod_anim_task = None;
            return;
        }
        let interval_ms = (1000 / u64::from(fps)).clamp(33, 1000);
        let task = window.spawn(cx, async move |cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(interval_ms))
                    .await;
                let keep_going = cx
                    .update(|window, cx| {
                        // Throttle when window is inactive so backgrounded apps stay power-friendly.
                        if window.is_window_active() {
                            cx.refresh_windows();
                        }
                        true
                    })
                    .unwrap_or(false);
                if !keep_going {
                    break;
                }
            }
        });
        self._mod_anim_task = Some(task);
    }

    /// Execute an allowlisted declarative button action from a custom layout or script mod.
    pub(super) fn execute_declarative_ui_action(
        &mut self,
        action: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let a = action.trim();
        match a {
            "new_tab" => self.add_local_tab(window, cx),
            "split_right" => self.split_active_pane_local(SplitAxis::Vertical, window, cx),
            "split_down" => self.split_active_pane_local(SplitAxis::Horizontal, window, cx),
            "toggle_sidebar" => self.on_toggle_sidebar(&ToggleSidebar, window, cx),
            "open_settings" => self.open_settings(window, cx),
            "open_connections" => self.open_connection_manager(window, cx),
            "open_palette" => self.open_command_palette(window, cx),
            "open_tools" => self.open_tools(window, cx),
            "open_sftp" => self.open_sftp(window, cx),
            "toggle_pane_zoom" => self.toggle_pane_zoom(window, cx),
            "show_ssh_event_log" => self.open_ssh_event_log(window, cx),
            "restart_session" => self.restart_active_session(window, cx),
            "trigger_ssh_rekey" => self.trigger_active_ssh_rekey(window, cx),
            "reset_ui_layout" => {
                self.config.ui_layout = fjord_vault::UiLayoutConfig::default();
                let _ = self.config.save();
                self.apply_config_to_views(window, cx);
            }
            _ => {
                if let Some(idx_str) = a.strip_prefix("select_tab:")
                    && let Ok(idx) = idx_str.parse::<usize>()
                    && idx < self.tabs.len()
                {
                    self.select_tab(idx, window, cx);
                } else if let Some(idx_str) = a.strip_prefix("close_tab:")
                    && let Ok(idx) = idx_str.parse::<usize>()
                    && idx < self.tabs.len()
                {
                    let tab_id = self.tabs[idx].id;
                    self.close_tab_by_id(tab_id, window, cx);
                } else if let Ok(Some((mod_id, next_state))) =
                    crate::ui_mods::apply_mod_state_action(&self.config.mods_dir(), a)
                {
                    if let Some(m) = self
                        .mod_registry
                        .mods
                        .iter_mut()
                        .find(|m| m.manifest.id == mod_id)
                    {
                        m.update_state(next_state);
                    }
                    cx.notify();
                }
            }
        }
    }

    /// Render all enabled script mods mounted on `mount`.
    pub(super) fn render_mounted_mods(
        &self,
        mount: ModMount,
        mod_ctx: &ModRenderContext,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        self.render_mounted_mods_with_salt(mount, 0, mod_ctx, Some(window), cx)
    }

    /// Render inline pane-header script mods (`pane_header_left` / `pane_header_right`) with a
    /// pane-specific salt so buttons in split panes never collide in GPUI element IDs.
    pub(super) fn render_mounted_mods_inline(
        &self,
        mount: ModMount,
        salt: u64,
        mod_ctx: &ModRenderContext,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        self.render_mounted_mods_with_salt(mount, salt, mod_ctx, None, cx)
    }

    fn render_mounted_mods_with_salt(
        &self,
        mount: ModMount,
        salt: u64,
        mod_ctx: &ModRenderContext,
        window: Option<&Window>,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        if self.mods_safe_mode || !self.mod_registry.has_active_mount(mount) {
            return Vec::new();
        }
        let mount_tag = match mount {
            ModMount::Background => "bg",
            ModMount::TopBar => "top",
            ModMount::BottomBar => "bot",
            ModMount::LeftPanel => "left",
            ModMount::RightPanel => "right",
            ModMount::PaneHeaderLeft => "phl",
            ModMount::PaneHeaderRight => "phr",
            ModMount::Manual => "man",
        };
        let mut none_slot: Option<AnyElement> = None;
        self.mod_registry
            .eval_mount(mount, mod_ctx)
            .into_iter()
            .map(|(id, node)| {
                let base_seed = fnv1a_step(fnv1a_seed(mount_tag, salt), id.as_bytes());
                self.render_ui_node(
                    &node,
                    mod_ctx,
                    &mut none_slot,
                    base_seed,
                    window,
                    cx,
                )
            })
            .collect()
    }

    /// Recursively render a validated declarative `UiNode` tree into native GPUI elements.
    pub(super) fn render_ui_node(
        &self,
        node: &UiNode,
        mod_ctx: &ModRenderContext,
        terminal_slot: &mut Option<AnyElement>,
        seed: u64,
        window: Option<&Window>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = &self.theme;
        match node {
            UiNode::Row { style, children } => {
                let rendered_children: Vec<AnyElement> = children
                    .iter()
                    .enumerate()
                    .map(|(i, c)| {
                        self.render_ui_node(
                            c,
                            mod_ctx,
                            terminal_slot,
                            child_seed(seed, i),
                            window,
                            cx,
                        )
                    })
                    .collect();
                let mut el = div().flex().flex_row().min_w_0();
                el = apply_ui_style(el, style, theme);
                el.children(rendered_children).into_any_element()
            }
            UiNode::Col { style, children } => {
                let rendered_children: Vec<AnyElement> = children
                    .iter()
                    .enumerate()
                    .map(|(i, c)| {
                        self.render_ui_node(
                            c,
                            mod_ctx,
                            terminal_slot,
                            child_seed(seed, i),
                            window,
                            cx,
                        )
                    })
                    .collect();
                let mut el = div().flex().flex_col().min_h_0();
                el = apply_ui_style(el, style, theme);
                el.children(rendered_children).into_any_element()
            }
            UiNode::Text {
                text,
                size: font_sz,
                weight,
                color,
                mono,
                style,
            } => {
                let content = interpolate_ui_text(text, mod_ctx);
                let sz = font_sz.unwrap_or(12.0).clamp(8.0, 48.0);
                let text_color = color
                    .as_deref()
                    .and_then(|c| resolve_ui_color(c, theme))
                    .unwrap_or(theme.text_primary);
                let fw = match weight.as_deref().map(str::trim) {
                    Some("bold") => FontWeight::BOLD,
                    Some("semibold") => FontWeight::SEMIBOLD,
                    Some("medium") => FontWeight::MEDIUM,
                    _ => FontWeight::NORMAL,
                };
                let mut el = div()
                    .font_family(if *mono {
                        self.mono_font_family.clone()
                    } else {
                        self.ui_font_family.clone()
                    })
                    .text_size(px(sz))
                    .font_weight(fw)
                    .text_color(text_color);
                el = apply_ui_style(el, style, theme);
                el.child(content).into_any_element()
            }
            UiNode::Badge {
                label,
                color,
                bg,
                mono,
            } => {
                let content = interpolate_ui_text(label, mod_ctx);
                let fg = color
                    .as_deref()
                    .and_then(|c| resolve_ui_color(c, theme))
                    .unwrap_or(theme.accent);
                let bg_col = bg
                    .as_deref()
                    .and_then(|c| resolve_ui_color(c, theme))
                    .unwrap_or_else(|| fg.opacity(0.18));
                div()
                    .flex_none()
                    .px(px(6.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(bg_col)
                    .border_1()
                    .border_color(fg.opacity(0.45))
                    .font_family(if *mono {
                        self.mono_font_family.clone()
                    } else {
                        self.ui_font_family.clone()
                    })
                    .text_size(px(10.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(fg)
                    .child(content)
                    .into_any_element()
            }
            UiNode::Button {
                label,
                action,
                color,
                bg,
                style,
            } => {
                let content = interpolate_ui_text(label, mod_ctx);
                let action_owned = action.clone();
                let fg = color
                    .as_deref()
                    .and_then(|c| resolve_ui_color(c, theme))
                    .unwrap_or(theme.text_primary);
                let bg_col = bg
                    .as_deref()
                    .and_then(|c| resolve_ui_color(c, theme))
                    .unwrap_or(theme.tab_hover_bg);
                let hover_bg = theme.button_hover_bg;
                let mut el = div()
                    .id(("ui-mod-btn", seed as usize))
                    .flex_none()
                    .px(px(8.0))
                    .py(px(3.0))
                    .rounded(px(5.0))
                    .bg(bg_col)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .font_family(self.ui_font_family.clone())
                    .text_size(px(11.5))
                    .text_color(fg)
                    .cursor_pointer()
                    .hover(move |h| h.bg(hover_bg));
                el = apply_ui_style(el, style, theme);
                el.on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| {
                        this.execute_declarative_ui_action(&action_owned, window, cx);
                        cx.stop_propagation();
                    }),
                )
                .child(content)
                .into_any_element()
            }
            UiNode::Spacer => div().flex_1().into_any_element(),
            UiNode::Divider { vertical, color } => {
                let c = color
                    .as_deref()
                    .and_then(|c| resolve_ui_color(c, theme))
                    .unwrap_or(theme.chrome_border);
                if *vertical {
                    div().w(px(1.0)).h_full().bg(c).into_any_element()
                } else {
                    div().h(px(1.0)).w_full().bg(c).into_any_element()
                }
            }
            UiNode::TabStrip {
                orientation,
                tab_height,
                width,
                show_sidebar_button,
            } => {
                let Some(win) = window else {
                    return div().into_any_element();
                };
                let vertical = orientation
                    .as_deref()
                    .is_some_and(|o| o.eq_ignore_ascii_case("vertical"));
                if vertical {
                    self.render_vertical_tab_bar_custom(
                        true,
                        *width,
                        *tab_height,
                        *show_sidebar_button,
                        win,
                        cx,
                    )
                } else {
                    self.render_tab_bar(win, cx).into_any_element()
                }
            }
            UiNode::TerminalCanvas => terminal_slot
                .take()
                .unwrap_or_else(|| div().flex_1().into_any_element()),
            UiNode::HostsSidebar => {
                if self.sidebar_open {
                    self.sidebar.clone().into_any_element()
                } else {
                    div().w(px(0.0)).into_any_element()
                }
            }
            UiNode::ModSlot { mod_id } => {
                if !self.mods_safe_mode
                    && let Some(sub_node) = self.mod_registry.eval_by_id(mod_id, mod_ctx)
                {
                    let mut none_slot = None;
                    let slot_seed = fnv1a_step(seed, mod_id.as_bytes());
                    self.render_ui_node(
                        &sub_node,
                        mod_ctx,
                        &mut none_slot,
                        slot_seed,
                        window,
                        cx,
                    )
                } else {
                    div().into_any_element()
                }
            }
            UiNode::Canvas { width, height, ops } => {
                self.render_gpu_mod_canvas(*width, *height, ops.clone())
            }
        }
    }

    /// Paint a lightweight list of 2D GPU primitives (`Rect` & `Text`) directly onto a GPUI `canvas`.
    fn render_gpu_mod_canvas(
        &self,
        width: Option<f32>,
        height: Option<f32>,
        ops: Vec<CanvasOp>,
    ) -> AnyElement {
        let theme = self.theme.clone();
        let mono_family = self.mono_font_family.clone();
        let mut c = canvas(
            |_, _, _| {},
            move |bounds: Bounds<Pixels>, (), window: &mut Window, cx: &mut App| {
                let origin = bounds.origin;
                let font = Font {
                    family: mono_family.clone(),
                    ..Default::default()
                };
                for op in &ops {
                    match op {
                        CanvasOp::Rect {
                            x,
                            y,
                            w,
                            h,
                            color,
                            radius,
                        } => {
                            if let Some(hsla) = resolve_ui_color(color, &theme) {
                                let rect_bounds = Bounds::new(
                                    point(origin.x + px(*x), origin.y + px(*y)),
                                    size(px(w.max(0.0)), px(h.max(0.0))),
                                );
                                window.paint_quad(
                                    fill(rect_bounds, hsla)
                                        .corner_radii(px(radius.clamp(0.0, 64.0))),
                                );
                            }
                        }
                        CanvasOp::Circle {
                            cx: ccx,
                            cy: ccy,
                            r,
                            color,
                        } => {
                            if let Some(hsla) = resolve_ui_color(color, &theme) {
                                let radius = r.clamp(0.0, 2048.0);
                                let rect_bounds = Bounds::new(
                                    point(
                                        origin.x + px(*ccx - radius),
                                        origin.y + px(*ccy - radius),
                                    ),
                                    size(px(radius * 2.0), px(radius * 2.0)),
                                );
                                window.paint_quad(
                                    fill(rect_bounds, hsla).corner_radii(px(radius)),
                                );
                            }
                        }
                        CanvasOp::Line {
                            x1,
                            y1,
                            x2,
                            y2,
                            color,
                            width,
                        } => {
                            if let Some(hsla) = resolve_ui_color(color, &theme) {
                                let mut pb = PathBuilder::stroke(px(width.clamp(0.5, 32.0)));
                                pb.move_to(point(origin.x + px(*x1), origin.y + px(*y1)));
                                pb.line_to(point(origin.x + px(*x2), origin.y + px(*y2)));
                                if let Ok(path) = pb.build() {
                                    window.paint_path(path, hsla);
                                }
                            }
                        }
                        CanvasOp::Text {
                            x,
                            y,
                            text,
                            color,
                            size: sz,
                        } => {
                            if text.is_empty() {
                                continue;
                            }
                            if let Some(hsla) = resolve_ui_color(color, &theme) {
                                let font_sz = px(sz.clamp(8.0, 64.0));
                                let run = TextRun {
                                    len: text.len(),
                                    font: font.clone(),
                                    color: hsla,
                                    background_color: None,
                                    underline: None,
                                    strikethrough: None,
                                };
                                let shaped = window.text_system().shape_line(
                                    SharedString::from(text.clone()),
                                    font_sz,
                                    &[run],
                                    None,
                                );
                                let _ = shaped.paint(
                                    point(origin.x + px(*x), origin.y + px(*y)),
                                    font_sz * 1.2,
                                    TextAlign::Left,
                                    None,
                                    window,
                                    cx,
                                );
                            }
                        }
                    }
                }
            },
        );
        if let Some(w) = width {
            c = c.w(px(w.clamp(1.0, 4096.0)));
        } else {
            c = c.w_full();
        }
        if let Some(h) = height {
            c = c.h(px(h.clamp(1.0, 4096.0)));
        } else {
            c = c.h_full();
        }
        c.into_any_element()
    }
}

fn apply_ui_style<E: Styled>(mut el: E, style: &UiStyle, theme: &Theme) -> E {
    if let Some(w) = style.width {
        el = el.w(px(w.clamp(0.0, 4096.0)));
    }
    if let Some(h) = style.height {
        el = el.h(px(h.clamp(0.0, 4096.0)));
    }
    if let Some(mw) = style.min_w {
        el = el.min_w(px(mw.clamp(0.0, 4096.0)));
    }
    if let Some(mw) = style.max_w {
        el = el.max_w(px(mw.clamp(0.0, 4096.0)));
    }
    if style.flex_1 {
        el = el.flex_1();
    }
    if let Some(g) = style.gap {
        el = el.gap(px(g.clamp(0.0, 64.0)));
    }
    if let Some(p) = style.p {
        el = el.p(px(p.clamp(0.0, 64.0)));
    }
    if let Some(px_val) = style.px {
        el = el.px(px(px_val.clamp(0.0, 64.0)));
    }
    if let Some(py_val) = style.py {
        el = el.py(px(py_val.clamp(0.0, 64.0)));
    }
    if let Some(ref bg) = style.bg
        && let Some(c) = resolve_ui_color(bg, theme)
    {
        el = el.bg(c);
    }
    if let Some(ref bc) = style.border_color
        && let Some(c) = resolve_ui_color(bc, theme)
    {
        let bw = style.border_width.unwrap_or(1.0).clamp(0.0, 8.0);
        if bw > 0.0 {
            el = el.border(px(bw)).border_color(c);
        }
    }
    if let Some(r) = style.radius {
        el = el.rounded(px(r.clamp(0.0, 64.0)));
    }
    if let Some(ref align) = style.align {
        el = match align.trim() {
            "start" => el.items_start(),
            "center" => el.items_center(),
            "end" => el.items_end(),
            _ => el,
        };
    }
    if let Some(ref justify) = style.justify {
        el = match justify.trim() {
            "start" => el.justify_start(),
            "center" => el.justify_center(),
            "end" => el.justify_end(),
            "between" => el.justify_between(),
            _ => el,
        };
    }
    if let Some(op) = style.opacity {
        el = el.opacity(op.clamp(0.0, 1.0));
    }
    if style.scroll_y {
        el = el.overflow_hidden();
    }
    el
}
