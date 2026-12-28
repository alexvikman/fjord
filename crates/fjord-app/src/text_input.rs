//! Reusable interactive single-line text input widget with mouse drag selection,
//! click-to-place caret, double/triple-click selection, horizontal scrolling, and full
//! keyboard editing (`Left`/`Right`/`Home`/`End`/word jump, `Shift` selection,
//! `Cmd`/`Ctrl` + `A`/`C`/`X`/`V`, `Backspace`/`Delete`).

use std::cell::RefCell;
use std::ops::Range;
use std::rc::Rc;

use gpui::{
    AnyElement, App, Bounds, ClipboardItem, ContentMask, DispatchPhase, ElementId, Font, FontWeight,
    Hsla, InputHandler, KeyDownEvent, MouseButton, MouseMoveEvent, MouseUpEvent, Pixels, Point,
    ShapedLine, SharedString, TextAlign, TextRun, UTF16Selection, Window, canvas, div, fill, point,
    prelude::*, px, size,
};
use zeroize::Zeroize;

/// Outcome returned by [`TextFieldState::handle_key_down`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyEditOutcome {
    /// True if the keystroke was consumed by the text field (caller should `stop_propagation`).
    pub handled: bool,
    /// True if the underlying text value changed (caller may clear errors / refresh search).
    pub text_changed: bool,
}

#[derive(Default)]
struct TextFieldLayout {
    bounds: Option<Bounds<Pixels>>,
    shaped: Option<ShapedLine>,
    scroll_x: f32,
    masked: bool,
}

#[derive(Default)]
struct TextFieldCore {
    value: String,
    /// Active caret byte offset in `value` (always on a UTF-8 char boundary).
    cursor: usize,
    /// Selection anchor byte offset in `value` (always on a UTF-8 char boundary).
    anchor: usize,
    /// Active OS IME composition marked byte range in `value` (when composing accents/CJK).
    marked_range: Option<Range<usize>>,
    /// Horizontal pixel scroll offset so long values remain editable without clipping the caret.
    scroll_x: f32,
    /// True while the user is drag-selecting with the primary mouse button.
    dragging: bool,
    layout: TextFieldLayout,
}

impl Drop for TextFieldCore {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// Interactive single-line text field state (cheaply cloneable via internal `Rc<RefCell<...>>`).
#[derive(Clone, Default)]
pub struct TextFieldState {
    core: Rc<RefCell<TextFieldCore>>,
}

impl TextFieldState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_text(text: impl Into<String>) -> Self {
        let value = text.into();
        let len = value.len();
        Self {
            core: Rc::new(RefCell::new(TextFieldCore {
                value,
                cursor: len,
                anchor: len,
                marked_range: None,
                scroll_x: 0.0,
                dragging: false,
                layout: TextFieldLayout::default(),
            })),
        }
    }

    pub fn text(&self) -> String {
        self.core.borrow().value.clone()
    }

    pub fn is_empty(&self) -> bool {
        self.core.borrow().value.is_empty()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.core.borrow().value.len()
    }

    pub fn set_text(&self, text: impl Into<String>) {
        let mut core = self.core.borrow_mut();
        core.value.zeroize();
        core.value = text.into();
        let len = core.value.len();
        core.cursor = len;
        core.anchor = len;
        core.marked_range = None;
        core.scroll_x = 0.0;
        core.dragging = false;
    }

    /// Truncate the field in-place to at most `max_chars` Unicode scalar values, zeroizing the
    /// truncated tail bytes so discarded secret characters do not linger in spare heap capacity.
    pub fn truncate_chars(&self, max_chars: usize) {
        let mut core = self.core.borrow_mut();
        if let Some((byte_idx, _)) = core.value.char_indices().nth(max_chars) {
            let kept = core.value[..byte_idx].to_string();
            core.value.zeroize();
            core.value = kept;
            let len = core.value.len();
            core.cursor = core.cursor.min(len);
            core.anchor = core.anchor.min(len);
        }
    }

    pub fn clear(&self) {
        let mut core = self.core.borrow_mut();
        core.value.zeroize();
        core.cursor = 0;
        core.anchor = 0;
        core.marked_range = None;
        core.scroll_x = 0.0;
        core.dragging = false;
    }

    /// Scrub secret text from heap memory (for password / passphrase fields).
    pub fn zeroize(&self) {
        let mut core = self.core.borrow_mut();
        core.value.zeroize();
        core.cursor = 0;
        core.anchor = 0;
        core.marked_range = None;
        core.scroll_x = 0.0;
        core.dragging = false;
    }

    /// Take the current text (moving out without an extra copy) and reset cursor/selection.
    pub fn take_text(&self) -> String {
        let mut core = self.core.borrow_mut();
        let out = std::mem::take(&mut core.value);
        core.cursor = 0;
        core.anchor = 0;
        core.marked_range = None;
        core.scroll_x = 0.0;
        core.dragging = false;
        out
    }

    pub fn select_all(&self) {
        let mut core = self.core.borrow_mut();
        core.anchor = 0;
        core.cursor = core.value.len();
    }

    #[cfg(test)]
    pub fn selection_range(&self) -> std::ops::Range<usize> {
        let core = self.core.borrow();
        let a = core.anchor.min(core.value.len());
        let b = core.cursor.min(core.value.len());
        if a <= b { a..b } else { b..a }
    }

    pub fn selected_text(&self) -> String {
        let core = self.core.borrow();
        let (start, end) = ordered_range(&core.value, core.anchor, core.cursor);
        core.value[start..end].to_string()
    }

    pub fn has_selection(&self) -> bool {
        let core = self.core.borrow();
        core.anchor != core.cursor
    }

    pub fn is_dragging(&self) -> bool {
        self.core.borrow().dragging
    }

    /// Handle a primary-button mouse press inside the field (single, double, or triple click).
    pub fn mouse_down(&self, position: Point<Pixels>, click_count: usize, shift: bool) {
        let mut core = self.core.borrow_mut();
        let idx = hit_test_index(&core, position);
        match click_count {
            0 | 1 => {
                core.cursor = idx;
                if !shift {
                    core.anchor = idx;
                }
                core.dragging = true;
            }
            2 => {
                if core.layout.masked {
                    // Never expose word/punctuation boundaries in masked password fields.
                    core.anchor = 0;
                    core.cursor = core.value.len();
                } else {
                    let (start, end) = word_bounds_at(&core.value, idx);
                    core.anchor = start;
                    core.cursor = end;
                }
                core.dragging = false;
            }
            _ => {
                core.anchor = 0;
                core.cursor = core.value.len();
                core.dragging = false;
            }
        }
    }

    /// Update active drag selection from a window-space mouse move event.
    pub fn mouse_drag(&self, position: Point<Pixels>) -> bool {
        let mut core = self.core.borrow_mut();
        if !core.dragging {
            return false;
        }
        let idx = hit_test_index(&core, position);
        if idx != core.cursor {
            core.cursor = idx;
            return true;
        }
        false
    }

    /// Finish active drag selection on mouse up.
    pub fn mouse_up(&self) -> bool {
        let mut core = self.core.borrow_mut();
        if core.dragging {
            core.dragging = false;
            true
        } else {
            false
        }
    }

    /// Handle editing, cursor navigation, selection, and clipboard shortcuts.
    ///
    /// Leaves navigation/submission keys (`enter`, `escape`, `tab`, `up`, `down`) unhandled
    /// so enclosing modals and forms keep full control of them.
    pub fn handle_key_down(
        &self,
        event: &KeyDownEvent,
        masked: bool,
        cx: &mut App,
    ) -> KeyEditOutcome {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;

        let primary_mod = if cfg!(target_os = "macos") {
            mods.platform && !mods.control && !mods.alt
        } else {
            mods.control && !mods.platform && !mods.alt
        };

        // While an OS IME composition (dead key, accent picker, or CJK preedit) is active,
        // let the OS `InputHandler` own non-shortcut keystrokes until composition commits.
        if self.core.borrow().marked_range.is_some() && !primary_mod && key != "escape" {
            return KeyEditOutcome::default();
        }
        // Never expose word/punctuation boundaries in masked secret fields via word-wise navigation/deletion.
        let word_mod = if masked {
            false
        } else if cfg!(target_os = "macos") {
            mods.alt && !mods.platform && !mods.control
        } else {
            mods.control && !mods.platform && !mods.alt
        };

        // Clipboard & select-all shortcuts (do not steal Shift-modified shortcuts like Cmd+Shift+C)
        if primary_mod {
            if !mods.shift && key.eq_ignore_ascii_case("a") {
                self.select_all();
                return KeyEditOutcome {
                    handled: true,
                    text_changed: false,
                };
            }
            if !mods.shift && key.eq_ignore_ascii_case("c") {
                self.copy_selection(masked, cx);
                return KeyEditOutcome {
                    handled: true,
                    text_changed: false,
                };
            }
            if !mods.shift && key.eq_ignore_ascii_case("x") {
                let mut changed = false;
                if self.copy_selection(masked, cx) {
                    changed = self.delete_selection();
                }
                return KeyEditOutcome {
                    handled: true,
                    text_changed: changed,
                };
            }
            if key.eq_ignore_ascii_case("v") {
                let changed = self.paste_from_clipboard(masked, cx);
                return KeyEditOutcome {
                    handled: true,
                    text_changed: changed,
                };
            }
        }

        // macOS Cmd+Left / Cmd+Right / Cmd+Backspace line shortcuts
        if cfg!(target_os = "macos") && mods.platform && !mods.control && !mods.alt {
            match key {
                "left" => {
                    self.move_to_start(mods.shift);
                    return KeyEditOutcome {
                        handled: true,
                        text_changed: false,
                    };
                }
                "right" => {
                    self.move_to_end(mods.shift);
                    return KeyEditOutcome {
                        handled: true,
                        text_changed: false,
                    };
                }
                "backspace" => {
                    let changed = self.delete_to_start();
                    return KeyEditOutcome {
                        handled: true,
                        text_changed: changed,
                    };
                }
                _ => {}
            }
        }

        match key {
            "left" => {
                self.move_left(mods.shift, word_mod);
                return KeyEditOutcome {
                    handled: true,
                    text_changed: false,
                };
            }
            "right" => {
                self.move_right(mods.shift, word_mod);
                return KeyEditOutcome {
                    handled: true,
                    text_changed: false,
                };
            }
            "home" => {
                self.move_to_start(mods.shift);
                return KeyEditOutcome {
                    handled: true,
                    text_changed: false,
                };
            }
            "end" => {
                self.move_to_end(mods.shift);
                return KeyEditOutcome {
                    handled: true,
                    text_changed: false,
                };
            }
            "backspace" => {
                let changed = self.backspace(word_mod);
                return KeyEditOutcome {
                    handled: true,
                    text_changed: changed,
                };
            }
            "delete" => {
                let changed = self.delete_forward(word_mod);
                return KeyEditOutcome {
                    handled: true,
                    text_changed: changed,
                };
            }
            "enter" | "escape" | "tab" | "up" | "down" => {
                return KeyEditOutcome::default();
            }
            _ => {}
        }

        // Ignore non-AltGr Ctrl/Platform shortcuts so app-level shortcuts still propagate.
        let is_altgr = mods.control && mods.alt && !mods.platform;
        if mods.platform || (mods.control && !is_altgr) {
            return KeyEditOutcome::default();
        }

        // Printable text insertion (supports dead keys, Option/AltGr symbols like `\`, `@`, `~`, `åäö`).
        let insert = if let Some(ch) = event.keystroke.key_char.as_deref() {
            let cleaned = sanitize_single_line(ch);
            if cleaned.is_empty() {
                None
            } else {
                Some(cleaned)
            }
        } else if !mods.alt && key == "space" {
            Some(" ".to_string())
        } else if !mods.alt && key.len() == 1 {
            Some(if mods.shift {
                key.to_ascii_uppercase()
            } else {
                key.to_string()
            })
        } else {
            None
        };

        if let Some(mut text) = insert {
            self.replace_selection_with(&text);
            if masked {
                text.zeroize();
            }
            return KeyEditOutcome {
                handled: true,
                text_changed: true,
            };
        }

        KeyEditOutcome::default()
    }

    pub fn move_left(&self, extend_selection: bool, by_word: bool) {
        let mut core = self.core.borrow_mut();
        let len = core.value.len();
        core.cursor = core.cursor.min(len);
        core.anchor = core.anchor.min(len);
        if !extend_selection && core.anchor != core.cursor && !by_word {
            let start = core.anchor.min(core.cursor);
            core.cursor = start;
            core.anchor = start;
            return;
        }
        let next = if by_word {
            prev_word_boundary(&core.value, core.cursor)
        } else {
            prev_char_boundary(&core.value, core.cursor)
        };
        core.cursor = next;
        if !extend_selection {
            core.anchor = next;
        }
    }

    pub fn move_right(&self, extend_selection: bool, by_word: bool) {
        let mut core = self.core.borrow_mut();
        let len = core.value.len();
        core.cursor = core.cursor.min(len);
        core.anchor = core.anchor.min(len);
        if !extend_selection && core.anchor != core.cursor && !by_word {
            let end = core.anchor.max(core.cursor);
            core.cursor = end;
            core.anchor = end;
            return;
        }
        let next = if by_word {
            next_word_boundary(&core.value, core.cursor)
        } else {
            next_char_boundary(&core.value, core.cursor)
        };
        core.cursor = next;
        if !extend_selection {
            core.anchor = next;
        }
    }

    pub fn move_to_start(&self, extend_selection: bool) {
        let mut core = self.core.borrow_mut();
        core.cursor = 0;
        if !extend_selection {
            core.anchor = 0;
        }
    }

    pub fn move_to_end(&self, extend_selection: bool) {
        let mut core = self.core.borrow_mut();
        let len = core.value.len();
        core.cursor = len;
        if !extend_selection {
            core.anchor = len;
        }
    }

    pub fn replace_selection_with(&self, insert: &str) {
        let mut core = self.core.borrow_mut();
        let (start, end) = ordered_range(&core.value, core.anchor, core.cursor);
        core.value.replace_range(start..end, insert);
        let new_pos = start + insert.len();
        core.cursor = new_pos;
        core.anchor = new_pos;
    }

    /// Copy the currently selected text to the system clipboard (no-op for masked fields or empty selection).
    pub fn copy_selection(&self, masked: bool, cx: &mut App) -> bool {
        if masked || !self.has_selection() {
            return false;
        }
        let text = self.selected_text();
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        true
    }

    /// Insert sanitized single-line clipboard text, replacing any active selection.
    /// Returns `true` if any sanitized characters were inserted.
    pub fn paste_text(&self, raw: &str, masked: bool) -> bool {
        let mut sanitized = sanitize_single_line(raw);
        let changed = if !sanitized.is_empty() {
            self.replace_selection_with(&sanitized);
            true
        } else {
            false
        };
        if masked {
            sanitized.zeroize();
        }
        changed
    }

    /// Read text from the system clipboard and paste it as sanitized single-line input.
    /// Returns `true` if the field text changed.
    pub fn paste_from_clipboard(&self, masked: bool, cx: &mut App) -> bool {
        let mut changed = false;
        if let Some(item) = cx.read_from_clipboard()
            && let Some(mut raw) = item.text()
        {
            changed = self.paste_text(&raw, masked);
            if masked {
                raw.zeroize();
            }
        }
        changed
    }

    pub fn delete_selection(&self) -> bool {
        let mut core = self.core.borrow_mut();
        let (start, end) = ordered_range(&core.value, core.anchor, core.cursor);
        if start == end {
            return false;
        }
        core.value.replace_range(start..end, "");
        core.cursor = start;
        core.anchor = start;
        true
    }

    pub fn backspace(&self, by_word: bool) -> bool {
        if self.delete_selection() {
            return true;
        }
        let mut core = self.core.borrow_mut();
        let cur = core.cursor.min(core.value.len());
        if cur == 0 {
            return false;
        }
        let prev = if by_word {
            prev_word_boundary(&core.value, cur)
        } else {
            prev_char_boundary(&core.value, cur)
        };
        core.value.replace_range(prev..cur, "");
        core.cursor = prev;
        core.anchor = prev;
        true
    }

    pub fn delete_forward(&self, by_word: bool) -> bool {
        if self.delete_selection() {
            return true;
        }
        let mut core = self.core.borrow_mut();
        let len = core.value.len();
        let cur = core.cursor.min(len);
        if cur >= len {
            return false;
        }
        let next = if by_word {
            next_word_boundary(&core.value, cur)
        } else {
            next_char_boundary(&core.value, cur)
        };
        core.value.replace_range(cur..next, "");
        core.cursor = cur;
        core.anchor = cur;
        true
    }

    pub fn delete_to_start(&self) -> bool {
        if self.delete_selection() {
            return true;
        }
        let mut core = self.core.borrow_mut();
        let cur = core.cursor.min(core.value.len());
        if cur == 0 {
            return false;
        }
        core.value.replace_range(0..cur, "");
        core.cursor = 0;
        core.anchor = 0;
        true
    }
}

/// Visual styling options for [`render_text_field`].
#[derive(Clone)]
pub struct TextFieldStyle {
    pub font_family: SharedString,
    pub font_size: Pixels,
    pub height: Pixels,
    pub padding_x: Pixels,
    pub radius: Pixels,
    pub bg: Hsla,
    pub border: Hsla,
    pub focused_border: Hsla,
    pub text_color: Hsla,
    pub placeholder_color: Hsla,
    pub caret_color: Hsla,
    pub selection_bg: Hsla,
    pub masked: bool,
}

/// Render an interactive, selectable single-line text field.
///
/// The `on_focus` callback is invoked when the user presses the primary mouse button inside
/// the field (after updating the caret/selection), so the parent view can activate the field
/// and focus its `FocusHandle`.
pub fn render_text_field<F>(
    id: impl Into<ElementId>,
    field: &TextFieldState,
    placeholder: impl Into<SharedString>,
    focused: bool,
    style: TextFieldStyle,
    on_focus: F,
) -> AnyElement
where
    F: Fn(&mut Window, &mut App) + 'static,
{
    type FocusCallback = Rc<dyn Fn(&mut Window, &mut App)>;

    let placeholder: SharedString = placeholder.into();
    let on_focus: FocusCallback = Rc::new(on_focus);
    let field_for_down = field.clone();
    let field_for_right = field.clone();
    let field_for_move = field.clone();
    let field_for_up = field.clone();
    let field_for_up_out = field.clone();
    let field_for_canvas = field.clone();
    let focus_for_down = Rc::clone(&on_focus);
    let focus_for_right = Rc::clone(&on_focus);
    let focus_for_move = Rc::clone(&on_focus);
    let focus_for_up = Rc::clone(&on_focus);
    let focus_for_up_out = Rc::clone(&on_focus);
    let focus_for_canvas = Rc::clone(&on_focus);
    let style_for_canvas = style.clone();
    let masked_for_right = style.masked;
    let is_dark_for_right = style.bg.l < 0.5;

    div()
        .id(id)
        .h(style.height)
        .px(style.padding_x)
        .rounded(style.radius)
        .bg(style.bg)
        .border_1()
        .border_color(if focused {
            style.focused_border
        } else {
            style.border
        })
        .flex()
        .items_center()
        .overflow_hidden()
        .cursor_text()
        .on_mouse_down(MouseButton::Left, move |event, window, cx| {
            field_for_down.mouse_down(event.position, event.click_count, event.modifiers.shift);
            focus_for_down(window, cx);
            cx.stop_propagation();
        })
        .on_mouse_down(MouseButton::Right, move |event, window, cx| {
            use crate::native_menu::{self, NativeMenuItem};

            focus_for_right(window, cx);
            if !native_menu::is_supported() {
                cx.stop_propagation();
                return;
            }
            let has_sel = field_for_right.has_selection();
            let can_cut_copy = has_sel && !masked_for_right;
            let can_paste = cx
                .read_from_clipboard()
                .and_then(|item| item.text())
                .is_some_and(|t| !t.is_empty());
            let has_text = !field_for_right.is_empty();
            let items = vec![
                NativeMenuItem::action_enabled(1, "Cut", can_cut_copy),
                NativeMenuItem::action_enabled(2, "Copy", can_cut_copy),
                NativeMenuItem::action_enabled(3, "Paste", can_paste),
                NativeMenuItem::Separator,
                NativeMenuItem::action_enabled(4, "Select All", has_text),
            ];
            if let Some(menu_task) = native_menu::popup_context_menu(
                window,
                event.position,
                is_dark_for_right,
                items,
                cx,
            ) {
                let field_menu = field_for_right.clone();
                let focus_menu = Rc::clone(&focus_for_right);
                window
                    .spawn(cx, async move |cx| {
                        let Some(choice) = menu_task.await else {
                            return;
                        };
                        let _ = cx.update(|window, cx| {
                            match choice {
                                1 => {
                                    if field_menu.copy_selection(masked_for_right, cx) {
                                        field_menu.delete_selection();
                                    }
                                }
                                2 => {
                                    field_menu.copy_selection(masked_for_right, cx);
                                }
                                3 => {
                                    field_menu.paste_from_clipboard(masked_for_right, cx);
                                }
                                4 => {
                                    field_menu.select_all();
                                }
                                _ => {}
                            }
                            focus_menu(window, cx);
                        });
                    })
                    .detach();
            }
            cx.stop_propagation();
        })
        .on_mouse_move(move |event, window, cx| {
            if field_for_move.is_dragging() {
                if event.pressed_button != Some(MouseButton::Left) {
                    if field_for_move.mouse_up() {
                        focus_for_move(window, cx);
                    }
                } else if field_for_move.mouse_drag(event.position) {
                    focus_for_move(window, cx);
                }
            }
        })
        .on_mouse_up(MouseButton::Left, move |_event, window, cx| {
            if field_for_up.mouse_up() {
                focus_for_up(window, cx);
            }
        })
        .on_mouse_up_out(MouseButton::Left, move |_event, window, cx| {
            if field_for_up_out.mouse_up() {
                focus_for_up_out(window, cx);
            }
        })
        .child(
            canvas(
                move |bounds, window, _cx| {
                    let mut core = field_for_canvas.core.borrow_mut();
                    let is_empty = core.value.is_empty();
                    let display_text: SharedString = if is_empty {
                        placeholder.clone()
                    } else if style_for_canvas.masked {
                        "•".repeat(core.value.chars().count()).into()
                    } else {
                        core.value.clone().into()
                    };

                    let run_color = if is_empty {
                        style_for_canvas.placeholder_color
                    } else {
                        style_for_canvas.text_color
                    };

                    let font = Font {
                        family: style_for_canvas.font_family.clone(),
                        features: Default::default(),
                        fallbacks: None,
                        weight: FontWeight::NORMAL,
                        style: Default::default(),
                    };

                    let runs = if display_text.is_empty() {
                        Vec::new()
                    } else {
                        vec![TextRun {
                            len: display_text.len(),
                            font,
                            color: run_color,
                            background_color: None,
                            underline: None,
                            strikethrough: None,
                        }]
                    };

                    let shaped = window.text_system().shape_line(
                        display_text,
                        style_for_canvas.font_size,
                        &runs,
                        None,
                    );

                    // Keep the caret inside the visible horizontal viewport when text overflows.
                    let view_w = f32::from(bounds.size.width).max(1.0);
                    let len = core.value.len();
                    let cur = core.cursor.min(len);
                    let anc = core.anchor.min(len);
                    let cur_disp = byte_to_display_byte(&core.value, cur, style_for_canvas.masked);
                    let anc_disp = byte_to_display_byte(&core.value, anc, style_for_canvas.masked);

                    let cursor_x = if is_empty {
                        0.0
                    } else {
                        f32::from(shaped.x_for_index(cur_disp))
                    };
                    let total_w = if is_empty {
                        0.0
                    } else {
                        f32::from(shaped.width)
                    };

                    let mut scroll_x = core.scroll_x;
                    if total_w <= view_w - 2.0 {
                        scroll_x = 0.0;
                    } else {
                        let margin = 4.0;
                        if cursor_x - scroll_x > view_w - margin {
                            scroll_x = cursor_x - (view_w - margin);
                        } else if cursor_x - scroll_x < margin {
                            scroll_x = (cursor_x - margin).max(0.0);
                        }
                        let max_scroll = (total_w - view_w + 4.0).max(0.0);
                        scroll_x = scroll_x.clamp(0.0, max_scroll);
                    }
                    core.scroll_x = scroll_x;

                    let sel_range = if !is_empty && cur_disp != anc_disp {
                        let s = anc_disp.min(cur_disp);
                        let e = anc_disp.max(cur_disp);
                        let sx = f32::from(shaped.x_for_index(s));
                        let ex = f32::from(shaped.x_for_index(e));
                        Some((sx, ex))
                    } else {
                        None
                    };

                    let marked_x = if !is_empty
                        && let Some(mr) = core.marked_range.as_ref()
                        && mr.start < mr.end
                        && mr.end <= len
                    {
                        let ms = byte_to_display_byte(&core.value, mr.start, style_for_canvas.masked);
                        let me = byte_to_display_byte(&core.value, mr.end, style_for_canvas.masked);
                        Some((
                            f32::from(shaped.x_for_index(ms)),
                            f32::from(shaped.x_for_index(me)),
                        ))
                    } else {
                        None
                    };

                    let dragging = core.dragging;
                    core.layout = TextFieldLayout {
                        bounds: Some(bounds),
                        shaped: if is_empty { None } else { Some(shaped.clone()) },
                        scroll_x,
                        masked: style_for_canvas.masked,
                    };

                    (
                        field_for_canvas.clone(),
                        shaped,
                        is_empty,
                        cursor_x,
                        sel_range,
                        marked_x,
                        scroll_x,
                        dragging,
                        style_for_canvas.clone(),
                    )
                },
                move |bounds, state, window, cx| {
                    let (
                        field_ref,
                        shaped,
                        is_empty,
                        cursor_x,
                        sel_range,
                        marked_x,
                        scroll_x,
                        dragging,
                        st,
                    ) = state;

                    // Register OS IME / dead-key / macOS accent-popup input handler on the
                    // currently focused handle so native text composition works automatically.
                    if focused && let Some(focus_handle) = window.focused(cx) {
                        window.handle_input(
                            &focus_handle,
                            TextFieldInputHandler {
                                field: field_ref.clone(),
                                masked: st.masked,
                                on_change: Rc::clone(&focus_for_canvas),
                            },
                            cx,
                        );
                    }

                    // Keep drag selection responsive even when the cursor moves outside the input
                    // box, notifying the owning view entity so GPUI repaints the selection quad.
                    if focused || dragging {
                        let drag_field = field_ref.clone();
                        let drag_notify = Rc::clone(&focus_for_canvas);
                        window.on_mouse_event(move |event: &MouseMoveEvent, phase, window, cx| {
                            if phase == DispatchPhase::Bubble && drag_field.is_dragging() {
                                if event.pressed_button != Some(MouseButton::Left) {
                                    if drag_field.mouse_up() {
                                        drag_notify(window, cx);
                                    }
                                } else if drag_field.mouse_drag(event.position) {
                                    drag_notify(window, cx);
                                }
                            }
                        });
                        let up_field = field_ref.clone();
                        let up_notify = Rc::clone(&focus_for_canvas);
                        window.on_mouse_event(move |_event: &MouseUpEvent, phase, window, cx| {
                            if phase == DispatchPhase::Bubble && up_field.mouse_up() {
                                up_notify(window, cx);
                            }
                        });
                    }

                    let line_h = bounds.size.height;
                    let text_h = (st.font_size * 1.25).min(line_h);
                    let caret_h = (st.font_size * 1.15).clamp(px(12.0), line_h - px(4.0));
                    let caret_top = bounds.origin.y + (line_h - caret_h) * 0.5;
                    let text_origin = point(
                        bounds.origin.x - px(scroll_x),
                        bounds.origin.y + (line_h - text_h) * 0.5,
                    );

                    window.with_content_mask(Some(ContentMask { bounds }), |window| {
                        // Paint selection highlight behind text.
                        if focused && let Some((sx, ex)) = sel_range {
                            let sel_left = bounds.origin.x + px(sx - scroll_x);
                            let sel_w = px((ex - sx).max(2.0));
                            let sel_h = (st.font_size * 1.25).min(line_h - px(4.0));
                            let sel_top = bounds.origin.y + (line_h - sel_h) * 0.5;
                            window.paint_quad(fill(
                                Bounds::new(point(sel_left, sel_top), size(sel_w, sel_h)),
                                st.selection_bg,
                            ));
                        }

                        // Paint shaped text or placeholder.
                        if !is_empty || !shaped.text.is_empty() {
                            let _ = shaped.paint(
                                text_origin,
                                text_h,
                                TextAlign::Left,
                                None,
                                window,
                                cx,
                            );
                        }

                        // Paint IME composition underline when a dead-key or CJK preedit is active.
                        if focused && let Some((mx0, mx1)) = marked_x {
                            let u_left = bounds.origin.x + px(mx0 - scroll_x);
                            let u_w = px((mx1 - mx0).max(2.0));
                            let u_top = text_origin.y + text_h - px(1.0);
                            window.paint_quad(fill(
                                Bounds::new(point(u_left, u_top), size(u_w, px(1.5))),
                                st.text_color.opacity(0.75),
                            ));
                        }

                        // Paint crisp vertical caret when focused.
                        if focused {
                            let caret_x =
                                (bounds.origin.x + px(cursor_x - scroll_x)).min(bounds.right() - px(1.5));
                            window.paint_quad(fill(
                                Bounds::new(point(caret_x, caret_top), size(px(1.5), caret_h)),
                                st.caret_color,
                            ));
                        }
                    });
                },
            )
            .flex_1()
            .h_full(),
        )
        .into_any_element()
}

type TextFieldChangeCallback = Rc<dyn Fn(&mut Window, &mut App)>;

struct TextFieldInputHandler {
    field: TextFieldState,
    masked: bool,
    on_change: TextFieldChangeCallback,
}

fn utf8_offset_to_utf16(s: &str, byte_offset: usize) -> usize {
    let clamped = clamp_char_boundary(s, byte_offset);
    s[..clamped].encode_utf16().count()
}

fn utf16_offset_to_utf8(s: &str, utf16_offset: usize) -> usize {
    let mut u16_pos = 0usize;
    for (byte_idx, ch) in s.char_indices() {
        if u16_pos >= utf16_offset {
            return byte_idx;
        }
        u16_pos += ch.len_utf16();
    }
    s.len()
}

fn utf16_range_to_utf8_range(s: &str, range_utf16: Range<usize>) -> (Range<usize>, Range<usize>) {
    let start_b = utf16_offset_to_utf8(s, range_utf16.start);
    let end_b = utf16_offset_to_utf8(s, range_utf16.end).max(start_b);
    let adj_start = utf8_offset_to_utf16(s, start_b);
    let adj_end = utf8_offset_to_utf16(s, end_b);
    (start_b..end_b, adj_start..adj_end)
}

impl InputHandler for TextFieldInputHandler {
    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut App,
    ) -> Option<UTF16Selection> {
        let core = self.field.core.borrow();
        let (start_b, end_b) = ordered_range(&core.value, core.anchor, core.cursor);
        Some(UTF16Selection {
            range: utf8_offset_to_utf16(&core.value, start_b)
                ..utf8_offset_to_utf16(&core.value, end_b),
            reversed: core.cursor < core.anchor,
        })
    }

    fn marked_text_range(&mut self, _window: &mut Window, _cx: &mut App) -> Option<Range<usize>> {
        let core = self.field.core.borrow();
        let mr = core.marked_range.as_ref()?;
        if mr.start >= mr.end || mr.end > core.value.len() {
            return None;
        }
        Some(utf8_offset_to_utf16(&core.value, mr.start)..utf8_offset_to_utf16(&core.value, mr.end))
    }

    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        adjusted_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut App,
    ) -> Option<String> {
        if self.masked {
            return None;
        }
        let core = self.field.core.borrow();
        let (utf8_r, adj_u16) = utf16_range_to_utf8_range(&core.value, range_utf16);
        *adjusted_range = Some(adj_u16);
        Some(core.value[utf8_r].to_string())
    }

    fn replace_text_in_range(
        &mut self,
        replacement_range: Option<Range<usize>>,
        text: &str,
        window: &mut Window,
        cx: &mut App,
    ) {
        let mut cleaned = sanitize_single_line(text);
        {
            let mut core = self.field.core.borrow_mut();
            let replace_b = if let Some(r_u16) = replacement_range {
                utf16_range_to_utf8_range(&core.value, r_u16).0
            } else if let Some(mr) = core.marked_range.take() {
                let s = clamp_char_boundary(&core.value, mr.start);
                let e = clamp_char_boundary(&core.value, mr.end).max(s);
                s..e
            } else {
                let (s, e) = ordered_range(&core.value, core.anchor, core.cursor);
                s..e
            };
            core.marked_range = None;
            let insert_start = replace_b.start;
            core.value.replace_range(replace_b, &cleaned);
            let next_pos = insert_start + cleaned.len();
            core.cursor = next_pos;
            core.anchor = next_pos;
        }
        if self.masked {
            cleaned.zeroize();
        }
        (self.on_change)(window, cx);
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut App,
    ) {
        let mut cleaned = sanitize_single_line(new_text);
        {
            let mut core = self.field.core.borrow_mut();
            let replace_b = if let Some(r_u16) = range_utf16 {
                utf16_range_to_utf8_range(&core.value, r_u16).0
            } else if let Some(mr) = core.marked_range.take() {
                let s = clamp_char_boundary(&core.value, mr.start);
                let e = clamp_char_boundary(&core.value, mr.end).max(s);
                s..e
            } else {
                let (s, e) = ordered_range(&core.value, core.anchor, core.cursor);
                s..e
            };
            let insert_start = replace_b.start;
            core.value.replace_range(replace_b, &cleaned);
            let insert_end = insert_start + cleaned.len();
            core.marked_range = if cleaned.is_empty() {
                None
            } else {
                Some(insert_start..insert_end)
            };
            if let Some(sel_u16) = new_selected_range {
                let sel_s = insert_start + utf16_offset_to_utf8(&cleaned, sel_u16.start);
                let sel_e = insert_start + utf16_offset_to_utf8(&cleaned, sel_u16.end);
                core.anchor = sel_s.min(insert_end);
                core.cursor = sel_e.min(insert_end);
            } else {
                core.anchor = insert_end;
                core.cursor = insert_end;
            }
        }
        if self.masked {
            cleaned.zeroize();
        }
        (self.on_change)(window, cx);
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut App) {
        let had = self.field.core.borrow_mut().marked_range.take().is_some();
        if had {
            (self.on_change)(window, cx);
        }
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        _window: &mut Window,
        _cx: &mut App,
    ) -> Option<Bounds<Pixels>> {
        let core = self.field.core.borrow();
        let bounds = core.layout.bounds?;
        let (utf8_r, _) = utf16_range_to_utf8_range(&core.value, range_utf16);
        let (x0, x1) = match &core.layout.shaped {
            Some(shaped) => {
                let s_disp = byte_to_display_byte(&core.value, utf8_r.start, core.layout.masked);
                let e_disp = byte_to_display_byte(&core.value, utf8_r.end, core.layout.masked);
                (
                    f32::from(shaped.x_for_index(s_disp)),
                    f32::from(shaped.x_for_index(e_disp)),
                )
            }
            None => (0.0, 0.0),
        };
        let left = (bounds.origin.x + px(x0 - core.layout.scroll_x))
            .clamp(bounds.origin.x, bounds.right());
        let width = px((x1 - x0).max(2.0));
        Some(Bounds::new(
            point(left, bounds.origin.y),
            size(width, bounds.size.height),
        ))
    }

    fn character_index_for_point(
        &mut self,
        position: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut App,
    ) -> Option<usize> {
        let core = self.field.core.borrow();
        let byte_idx = hit_test_index(&core, position);
        Some(utf8_offset_to_utf16(&core.value, byte_idx))
    }
}

fn hit_test_index(core: &TextFieldCore, position: Point<Pixels>) -> usize {
    if core.value.is_empty() {
        return 0;
    }
    let Some(bounds) = core.layout.bounds else {
        return core.value.len();
    };
    let Some(shaped) = &core.layout.shaped else {
        return core.value.len();
    };
    let rel_x = f32::from(position.x - bounds.origin.x) + core.layout.scroll_x;
    if rel_x <= 0.0 {
        return 0;
    }
    let display_idx = shaped.closest_index_for_x(px(rel_x));
    display_byte_to_byte(&core.value, display_idx, core.layout.masked)
}

fn byte_to_display_byte(value: &str, byte_idx: usize, masked: bool) -> usize {
    let clamped = clamp_char_boundary(value, byte_idx);
    if !masked {
        return clamped;
    }
    value[..clamped].chars().count() * '•'.len_utf8()
}

fn display_byte_to_byte(value: &str, display_byte: usize, masked: bool) -> usize {
    if !masked {
        return clamp_char_boundary(value, display_byte);
    }
    let char_idx = display_byte / '•'.len_utf8();
    value
        .char_indices()
        .nth(char_idx)
        .map(|(i, _)| i)
        .unwrap_or(value.len())
}

fn clamp_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ordered_range(value: &str, a: usize, b: usize) -> (usize, usize) {
    let a = clamp_char_boundary(value, a);
    let b = clamp_char_boundary(value, b);
    if a <= b { (a, b) } else { (b, a) }
}

fn sanitize_single_line(s: &str) -> String {
    s.chars()
        .filter(|&c| {
            !matches!(
                c,
                '\r' | '\n'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{061c}'
                    | '\u{2028}'
                    | '\u{2029}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
            ) && !c.is_control()
        })
        .collect()
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    let cur = clamp_char_boundary(s, idx);
    if cur == 0 {
        return 0;
    }
    s[..cur]
        .char_indices()
        .next_back()
        .map(|(i, _)| i)
        .unwrap_or(0)
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    let cur = clamp_char_boundary(s, idx);
    if cur >= s.len() {
        return s.len();
    }
    let ch = s[cur..].chars().next().unwrap();
    cur + ch.len_utf8()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CharClass {
    Whitespace,
    Word,
    Punct,
}

fn char_class(c: char) -> CharClass {
    if c.is_whitespace() {
        CharClass::Whitespace
    } else if c.is_alphanumeric() || c == '_' {
        CharClass::Word
    } else {
        CharClass::Punct
    }
}

fn prev_word_boundary(s: &str, idx: usize) -> usize {
    let cur = clamp_char_boundary(s, idx);
    let mut iter = s[..cur].char_indices().rev().peekable();
    while let Some(&(_, c)) = iter.peek() {
        if char_class(c) == CharClass::Whitespace {
            iter.next();
        } else {
            break;
        }
    }
    let Some((mut pos, first)) = iter.next() else {
        return 0;
    };
    let cls = char_class(first);
    for (i, c) in iter {
        if char_class(c) == cls {
            pos = i;
        } else {
            break;
        }
    }
    pos
}

fn next_word_boundary(s: &str, idx: usize) -> usize {
    let cur = clamp_char_boundary(s, idx);
    let mut iter = s[cur..].char_indices().peekable();
    while let Some(&(_, c)) = iter.peek() {
        if char_class(c) == CharClass::Whitespace {
            iter.next();
        } else {
            break;
        }
    }
    let Some(&(_, first)) = iter.peek() else {
        return s.len();
    };
    let cls = char_class(first);
    for (rel_i, c) in iter {
        if char_class(c) != cls {
            return cur + rel_i;
        }
    }
    s.len()
}

fn word_bounds_at(s: &str, idx: usize) -> (usize, usize) {
    if s.is_empty() {
        return (0, 0);
    }
    let cur = clamp_char_boundary(s, idx);
    let target_pos = if cur < s.len() {
        cur
    } else {
        prev_char_boundary(s, cur)
    };
    let Some(ch) = s[target_pos..].chars().next() else {
        return (0, 0);
    };
    let cls = char_class(ch);
    let mut start = target_pos;
    for (i, c) in s[..target_pos].char_indices().rev() {
        if char_class(c) == cls {
            start = i;
        } else {
            break;
        }
    }
    let mut end = target_pos + ch.len_utf8();
    for (rel_i, c) in s[end..].char_indices() {
        if char_class(c) == cls {
            end = end + rel_i + c.len_utf8();
        } else {
            break;
        }
    }
    (start, end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supports_selection_word_jump_and_utf8_editing() {
        let field = TextFieldState::with_text(r"C:\Users\Åsa\Dropbox\Fjord");
        assert_eq!(field.text(), r"C:\Users\Åsa\Dropbox\Fjord");

        // Word selection on "Fjord"
        let (ws, we) = word_bounds_at(&field.text(), field.len() - 2);
        assert_eq!(&field.text()[ws..we], "Fjord");

        // Move left by word with Shift selects "Fjord"
        field.move_left(true, true);
        assert_eq!(field.selected_text(), "Fjord");

        // Replace selection with new folder name
        field.replace_selection_with("Vault");
        assert_eq!(field.text(), r"C:\Users\Åsa\Dropbox\Vault");
        assert!(!field.has_selection());

        // Move to start, select 2 chars right, delete forward
        field.move_to_start(false);
        field.move_right(true, false);
        field.move_right(true, false);
        assert_eq!(field.selected_text(), "C:");
        assert!(field.delete_selection());
        assert_eq!(field.text(), r"\Users\Åsa\Dropbox\Vault");

        // Masked display byte mapping handles multi-byte UTF-8 cleanly
        let masked_val = "lösen1";
        let b = byte_to_display_byte(masked_val, "lös".len(), true);
        assert_eq!(b, 3 * '•'.len_utf8());
        assert_eq!(display_byte_to_byte(masked_val, b, true), "lös".len());

        // Zeroize wipes text and resets cursor
        field.zeroize();
        assert!(field.is_empty());
        assert_eq!(field.selection_range(), 0..0);

        // Single-line paste sanitizer strips newlines, controls, and Unicode Bidi overrides.
        assert_eq!(
            sanitize_single_line("prod\r\n\u{202e}evil\u{2028}host\x1b[31m"),
            "prodevilhost[31m"
        );

        // In-place char truncation handles multi-byte UTF-8 and clamps cursor cleanly.
        let secret = TextFieldState::with_text("åäö-secret-pass");
        secret.truncate_chars(5);
        assert_eq!(secret.text(), "åäö-s");
        assert_eq!(secret.selection_range(), secret.len()..secret.len());

        // Double-click on a masked field must select the whole secret instead of leaking word breaks.
        let masked_field = TextFieldState::with_text("word1 word2-word3");
        masked_field.core.borrow_mut().layout.masked = true;
        masked_field.mouse_down(point(px(0.0), px(0.0)), 2, false);
        assert_eq!(masked_field.selection_range(), 0..masked_field.len());

        // ordered_range always clamps mid-UTF-8 byte offsets safely to char boundaries.
        let multi = "Åäö🚀";
        assert_eq!(ordered_range(multi, 1, 7), (0, 6));

        // paste_text sanitizes control/newline characters and replaces active selection.
        let search_field = TextFieldState::with_text("old query");
        search_field.select_all();
        assert!(search_field.paste_text("error:\n404\r\n", false));
        assert_eq!(search_field.text(), "error:404");
        assert!(!search_field.paste_text("\r\n\x00", false));
        assert_eq!(search_field.text(), "error:404");
    }

    #[test]
    fn utf16_range_conversion_handles_nordic_and_surrogate_pairs() {
        // "Å" (2B, 1 u16) + "🚀" (4B, 2 u16) + "é" (2B, 1 u16) = 8 bytes, 4 UTF-16 code units
        let s = "Å🚀é";
        assert_eq!(utf8_offset_to_utf16(s, 0), 0);
        assert_eq!(utf8_offset_to_utf16(s, 2), 1);
        assert_eq!(utf8_offset_to_utf16(s, 6), 3);
        assert_eq!(utf8_offset_to_utf16(s, 8), 4);

        assert_eq!(utf16_offset_to_utf8(s, 0), 0);
        assert_eq!(utf16_offset_to_utf8(s, 1), 2);
        assert_eq!(utf16_offset_to_utf8(s, 3), 6);
        assert_eq!(utf16_offset_to_utf8(s, 4), 8);

        let (utf8_r, adj_u16) = utf16_range_to_utf8_range(s, 1..4);
        assert_eq!(&s[utf8_r], "🚀é");
        assert_eq!(adj_u16, 1..4);
    }
}
