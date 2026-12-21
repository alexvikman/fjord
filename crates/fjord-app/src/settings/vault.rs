//! Vault & Sync section: sync folder, unlock, biometric/auto-lock, and Synced Devices.

use super::*;

impl SettingsModal {
    pub(super) fn render_vault(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme.clone();
        let sync_input = self.render_text_input(
            "settings-sync-input",
            &self.sync_path_buf,
            "~/Dropbox/Fjord",
            ActiveField::SyncFolder,
            cx,
        );
        let remember = self.draft.remember_in_keychain;

        let target_dir = expand_user_path(&self.sync_path_buf.text());
        let target_non_empty = !target_dir.as_os_str().is_empty();
        let folder_changed = target_non_empty && target_dir != self.initial_vault_dir;
        let target_vault_exists = target_non_empty && VaultStore::open(&target_dir).exists();
        let show_unlock_prompt = folder_changed || (!self.vault_unlocked && target_vault_exists);
        let can_bio = !folder_changed && !self.vault_unlocked && self.sidebar.read(cx).can_biometric_unlock();
        let bio_verifying = self.sidebar.read(cx).biometric_verifying();
        let bio_name = crate::security::biometric_unlock_label();
        let pass_focused = self.active_field == ActiveField::VaultPassphrase;
        let pass_weak = cx.entity().downgrade();
        let pass_input = render_text_field(
            "settings-vault-passphrase",
            &self.vault_passphrase_buf,
            if target_vault_exists {
                "Enter master passphrase to unlock…"
            } else {
                "Choose a master passphrase (min 8 chars)…"
            },
            pass_focused,
            TextFieldStyle {
                font_family: self.ui_font_family.clone(),
                font_size: px(12.0),
                height: px(32.0),
                padding_x: px(10.0),
                radius: px(6.0),
                bg: theme.chrome_bg,
                border: theme.tab_border,
                focused_border: theme.accent,
                text_color: theme.text_primary,
                placeholder_color: theme.text_muted,
                caret_color: theme.accent,
                selection_bg: theme.accent.opacity(0.32),
                masked: true,
            },
            move |window, cx| {
                if let Some(entity) = pass_weak.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.active_field = ActiveField::VaultPassphrase;
                        this.focus_handle.focus(window, cx);
                        cx.notify();
                    });
                }
            },
        );
        let vault_err = self.vault_error.clone();

        div()
            .flex()
            .flex_col()
            .gap(px(14.0))
            .pb(px(12.0))
            .child(
                div()
                    .p(px(10.0))
                    .rounded(px(7.0))
                    .bg(theme.chrome_bg)
                    .border_1()
                    .border_color(theme.chrome_border)
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .w(px(7.0))
                            .h(px(7.0))
                            .rounded_full()
                            .bg(if self.vault_unlocked && !folder_changed {
                                theme.status_active
                            } else {
                                rgb(0xe5c07b).into()
                            }),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child(if folder_changed && target_vault_exists {
                                "Existing encrypted vault found in selected folder — unlock below to switch"
                            } else if folder_changed {
                                "New sync folder selected — create a vault below or click Save"
                            } else if self.vault_unlocked {
                                "Encrypted Vault Unlocked (Argon2id + XChaCha20-Poly1305)"
                            } else if target_vault_exists {
                                "Existing encrypted vault is locked — enter your master passphrase below"
                            } else {
                                "Vault is currently locked or not configured"
                            }),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Sync Folder Path"),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child(
                                "Point this to a Dropbox, iCloud Drive, OneDrive, Syncthing, or Git folder to sync encrypted objects across macOS and Windows.",
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .w_full()
                            .child(div().flex_1().min_w_0().child(sync_input))
                            .child(
                                div()
                                    .id("settings-browse-sync-btn")
                                    .flex_none()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .h(px(32.0))
                                    .px(px(11.0))
                                    .rounded(px(6.0))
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
                                            this.browse_sync_folder(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child("Browse…"),
                            ),
                    ),
            )
            .when(show_unlock_prompt, |col| {
                let heading = if target_vault_exists {
                    if folder_changed {
                        "Unlock Existing Vault & Switch Folder"
                    } else {
                        "Unlock Encrypted Vault"
                    }
                } else {
                    "Create Encrypted Vault in Selected Folder"
                };
                let subtitle = if target_vault_exists {
                    "An encrypted Fjord vault was detected in this folder. Enter its master passphrase to unlock your saved hosts and groups right away."
                } else {
                    "No vault files exist in this folder yet. Set a master passphrase to initialize a new encrypted vault here."
                };
                let action_label = if target_vault_exists {
                    if folder_changed {
                        "Unlock & Use Folder"
                    } else {
                        "Unlock"
                    }
                } else {
                    "Create Vault"
                };

                col.child(
                    div()
                        .p(px(12.0))
                        .rounded(px(8.0))
                        .bg(theme.chrome_bg)
                        .border_1()
                        .border_color(if target_vault_exists {
                            theme.accent
                        } else {
                            theme.chrome_border
                        })
                        .flex()
                        .flex_col()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .child(
                                    div()
                                        .text_size(px(12.5))
                                        .text_color(theme.text_primary)
                                        .child(heading),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(theme.text_muted)
                                        .child(subtitle),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .w_full()
                                .child(div().flex_1().min_w_0().child(pass_input))
                                .child(
                                    div()
                                        .id("settings-vault-unlock-btn")
                                        .flex_none()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .h(px(32.0))
                                        .px(px(12.0))
                                        .rounded(px(6.0))
                                        .bg(theme.accent)
                                        .text_size(px(12.0))
                                        .text_color(theme.accent_fg)
                                        .cursor_pointer()
                                        .hover(|h| h.opacity(0.9))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                this.submit_vault_unlock(cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child(action_label),
                                ),
                        )
                        .when(can_bio, |card| {
                            card.child(
                                div()
                                    .id("settings-vault-bio-unlock-btn")
                                    .h(px(30.0))
                                    .px(px(12.0))
                                    .rounded(px(6.0))
                                    .bg(theme.pill_tab_active_bg())
                                    .border_1()
                                    .border_color(theme.pill_tab_active_border())
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_primary)
                                    .cursor_pointer()
                                    .hover(|h| h.bg(theme.button_hover_bg))
                                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                        cx.stop_propagation();
                                    })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.sidebar.update(cx, |sb, cx| {
                                            sb.start_biometric_unlock(cx);
                                        });
                                        cx.stop_propagation();
                                    }))
                                    .child(if bio_verifying {
                                        format!("Verifying {bio_name}…")
                                    } else {
                                        format!("Unlock with {bio_name}")
                                    }),
                            )
                        })
                        .when_some(vault_err, |card, err| {
                            card.child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(if theme.is_ui_dark() {
                                        rgb(0xf87171)
                                    } else {
                                        rgb(0xc62828)
                                    })
                                    .child(err),
                            )
                        }),
                )
            })
            .child(
                div()
                    .id("settings-remember-keychain")
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.draft.remember_in_keychain = !this.draft.remember_in_keychain;
                            if !this.draft.remember_in_keychain {
                                this.draft.require_biometric_unlock = false;
                            }
                            this.mark_dirty(cx);
                            cx.stop_propagation();
                        }),
                    )
                    .child(
                        div()
                            .w(px(14.0))
                            .h(px(14.0))
                            .rounded(px(3.5))
                            .border_1()
                            .border_color(if remember {
                                theme.accent
                            } else {
                                theme.tab_border
                            })
                            .bg(if remember {
                                theme.accent
                            } else {
                                theme.chrome_bg
                            })
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(10.0))
                            .text_color(theme.accent_fg)
                            .when(remember, |el| el.child("✓")),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_secondary)
                            .child(if cfg!(target_os = "macos") {
                                "Remember unlock key in macOS Keychain"
                            } else if cfg!(target_os = "windows") {
                                "Remember unlock key in Windows Credential Manager"
                            } else {
                                "Remember unlock key in OS Keyring"
                            }),
                    ),
            )
            .when(cfg!(any(target_os = "macos", target_os = "windows")), |el| {
                let bio_on = self.draft.require_biometric_unlock;
                let bio_name = crate::security::biometric_unlock_label();
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(
                            div()
                                .id("settings-biometric-unlock")
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.draft.require_biometric_unlock =
                                            !this.draft.require_biometric_unlock;
                                        if this.draft.require_biometric_unlock {
                                            this.draft.remember_in_keychain = true;
                                        }
                                        this.mark_dirty(cx);
                                        cx.stop_propagation();
                                    }),
                                )
                                .child(
                                    div()
                                        .w(px(14.0))
                                        .h(px(14.0))
                                        .rounded(px(3.5))
                                        .border_1()
                                        .border_color(if bio_on {
                                            theme.accent
                                        } else {
                                            theme.tab_border
                                        })
                                        .bg(if bio_on {
                                            theme.accent
                                        } else {
                                            theme.chrome_bg
                                        })
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_size(px(10.0))
                                        .text_color(theme.accent_fg)
                                        .when(bio_on, |el| el.child("✓")),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(theme.text_primary)
                                        .child(format!("Require {bio_name} to unlock vault")),
                                ),
                        )
                        .child(
                            div()
                                .pl(px(22.0))
                                .text_size(px(11.0))
                                .text_color(theme.text_muted)
                                .child(format!(
                                    "Prompt for {bio_name} before reading the saved key on launch or after locking the vault."
                                )),
                        ),
                )
            })
            // Auto-lock vault after inactivity
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.text_primary)
                            .child("Auto-Lock Vault After Inactivity"),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(theme.text_muted)
                            .child("Locks the vault when idle and on app restart, wiping the vault key from RAM and clearing pooled SSH sessions."),
                    )
                    .child({
                        let current = self.draft.vault_auto_lock_mins;
                        let presets: &[(u16, &str)] = &[
                            (0, "Off"),
                            (5, "5 min"),
                            (15, "15 min"),
                            (30, "30 min"),
                            (60, "60 min"),
                        ];
                        let mut row = div().flex().flex_row().flex_wrap().gap(px(6.0));
                        for &(mins, label) in presets {
                            let active = current == mins;
                            row = row.child(
                                div()
                                    .id(SharedString::from(format!("vault-autolock-{mins}")))
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .bg(if active {
                                        theme.tab_active_bg
                                    } else {
                                        theme.badge_bg
                                    })
                                    .border_1()
                                    .border_color(if active {
                                        theme.accent
                                    } else {
                                        theme.chrome_border
                                    })
                                    .text_size(px(11.5))
                                    .text_color(if active {
                                        theme.text_primary
                                    } else {
                                        theme.text_secondary
                                    })
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            this.draft.vault_auto_lock_mins = mins;
                                            this.mark_dirty(cx);
                                            cx.stop_propagation();
                                        }),
                                    )
                                    .child(label),
                            );
                        }
                        row
                    }),
            )
            // Synced Devices & 3-layer Vault Backup (global + per-OS + per-device sessions)
            .when(self.vault_unlocked, |col| {
                let devices = self.sidebar.read(cx).snapshot().devices.clone();
                let this_device_id = self.draft.device_id;
                let this_os = current_os_id();
                let os_label = |os: &str| match os {
                    "macos" => "macOS",
                    "windows" => "Windows",
                    _ => "Linux",
                };
                let fmt_updated = |ms: u64| -> String {
                    if ms == 0 {
                        return "Pending sync".to_string();
                    }
                    let (y, m, d, h, min) = native_menu::local_calendar_parts(ms / 1000);
                    const MONS: [&str; 12] = [
                        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
                        "Nov", "Dec",
                    ];
                    let mon = MONS.get(m.saturating_sub(1) as usize).copied().unwrap_or("Jan");
                    format!("{d} {mon} {y:04} at {h:02}:{min:02}")
                };

                let mut device_rows = div().flex().flex_col().gap(px(6.0));
                if devices.is_empty() {
                    device_rows = device_rows.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme.text_muted)
                            .child("This machine will be backed up automatically when tabs or settings change."),
                    );
                } else {
                    for (idx, dev) in devices.into_iter().enumerate() {
                        let is_self = dev.id == this_device_id;
                        let same_os = dev.os == this_os;
                        let dev_id = dev.id;
                        let session_summary = dev
                            .window_state_json
                            .as_deref()
                            .and_then(summarize_saved_app_state_json)
                            .map(|(w, t)| {
                                format!(
                                    "{w} {} · {t} {}",
                                    if w == 1 { "window" } else { "windows" },
                                    if t == 1 { "tab" } else { "tabs" }
                                )
                            })
                            .unwrap_or_else(|| "No saved session yet".to_string());
                        let can_restore = !is_self && same_os && dev.window_state_json.is_some();

                        device_rows = device_rows.child(
                            div()
                                .id(("vault-device-row", idx))
                                .px(px(10.0))
                                .py(px(8.0))
                                .rounded(px(6.0))
                                .bg(theme.modal_card_bg())
                                .border_1()
                                .border_color(if is_self {
                                    theme.accent.opacity(0.45)
                                } else {
                                    theme.modal_border()
                                })
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(10.0))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .gap(px(2.0))
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(6.0))
                                                .child(
                                                    div()
                                                        .text_size(px(12.0))
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(theme.text_primary)
                                                        .child(dev.name.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .px(px(5.0))
                                                        .py(px(1.0))
                                                        .rounded(px(4.0))
                                                        .bg(theme.tab_hover_bg)
                                                        .text_size(px(10.0))
                                                        .text_color(theme.text_secondary)
                                                        .child(os_label(&dev.os)),
                                                )
                                                .when(is_self, |row| {
                                                    row.child(
                                                        div()
                                                            .px(px(5.0))
                                                            .py(px(1.0))
                                                            .rounded(px(4.0))
                                                            .bg(theme.accent.opacity(0.18))
                                                            .text_size(px(10.0))
                                                            .text_color(theme.accent)
                                                            .child("This Device"),
                                                    )
                                                }),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(10.5))
                                                .text_color(theme.text_muted)
                                                .child(format!(
                                                    "{session_summary} · Updated {}",
                                                    fmt_updated(dev.updated_at)
                                                )),
                                        ),
                                )
                                .when(!is_self, |row| {
                                    row.child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .when(can_restore, |btns| {
                                                btns.child(
                                                    div()
                                                        .id(("vault-dev-restore", idx))
                                                        .px(px(9.0))
                                                        .py(px(4.0))
                                                        .rounded(px(5.0))
                                                        .bg(theme.accent)
                                                        .text_size(px(11.0))
                                                        .text_color(theme.accent_fg)
                                                        .cursor_pointer()
                                                        .hover(|h| h.opacity(0.9))
                                                        .on_mouse_down(
                                                            MouseButton::Left,
                                                            cx.listener(move |this, _, _, cx| {
                                                                this.status_note = Some(
                                                                    "Restoring saved tabs from device backup…"
                                                                        .to_string(),
                                                                );
                                                                cx.emit(
                                                                    SettingsEvent::RestoreDeviceSession(
                                                                        dev_id,
                                                                    ),
                                                                );
                                                                cx.stop_propagation();
                                                            }),
                                                        )
                                                        .child("Restore Tabs"),
                                                )
                                            })
                                            .when(!same_os, |btns| {
                                                btns.child(
                                                    div()
                                                        .text_size(px(10.5))
                                                        .text_color(theme.text_muted)
                                                        .child("Different OS"),
                                                )
                                            })
                                            .child(
                                                div()
                                                    .id(("vault-dev-remove", idx))
                                                    .px(px(8.0))
                                                    .py(px(4.0))
                                                    .rounded(px(5.0))
                                                    .bg(theme.tab_hover_bg)
                                                    .text_size(px(11.0))
                                                    .text_color(theme.text_secondary)
                                                    .cursor_pointer()
                                                    .hover(|h| {
                                                        h.bg(theme.button_hover_bg)
                                                            .text_color(theme.text_primary)
                                                    })
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(move |_, _, _, cx| {
                                                            cx.emit(
                                                                SettingsEvent::DeleteDeviceBackup(
                                                                    dev_id,
                                                                ),
                                                            );
                                                            cx.stop_propagation();
                                                        }),
                                                    )
                                                    .child("Remove"),
                                            ),
                                    )
                                }),
                        );
                    }
                }

                col.child(
                    div()
                        .pt(px(10.0))
                        .border_t_1()
                        .border_color(theme.chrome_border)
                        .flex()
                        .flex_col()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme.text_primary)
                                        .child("Synced Devices & OS Profiles"),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(theme.text_muted)
                                        .child(format!(
                                            "Global settings (settings.json) and {} preferences (os/{this_os}.json) live in your sync folder and load immediately on launch. Hosts, snippets, and per-device tab layouts (devices/) stay end-to-end encrypted.",
                                            os_label(this_os)
                                        )),
                                ),
                        )
                        .child(device_rows),
                )
            })
            .child(
                div()
                    .pt(px(10.0))
                    .border_t_1()
                    .border_color(theme.chrome_border)
                    .flex()
                    .gap(px(8.0))
                    .child(
                        div()
                            .id("settings-import-ssh-btn")
                            .px(px(12.0))
                            .py(px(6.0))
                            .rounded(px(6.0))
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
                                    this.status_note =
                                        Some("Imported hosts from ~/.ssh/config".to_string());
                                    cx.emit(SettingsEvent::ImportSshConfig);
                                    cx.notify();
                                    cx.stop_propagation();
                                }),
                            )
                            .child("Import ~/.ssh/config"),
                    )
                    .child(
                        div()
                            .id("settings-rerun-setup-btn")
                            .px(px(12.0))
                            .py(px(6.0))
                            .rounded(px(6.0))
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
                                cx.listener(|_, _, _, cx| {
                                    cx.emit(SettingsEvent::OpenSetupScreen);
                                    cx.stop_propagation();
                                }),
                            )
                            .child("Open Welcome & Vault Setup"),
                    ),
            )
            .into_any_element()
    }

}
