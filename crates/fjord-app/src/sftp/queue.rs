//! Concurrent SFTP transfer queue, 4-worker pump, recursive directory staging, and conflict resolution.

use super::*;

impl SftpBrowserView {
    pub(super) fn enqueue_local_paths_for_upload(
        &mut self,
        paths: Vec<PathBuf>,
        cx: &mut Context<Self>,
    ) {
        self.enqueue_local_paths_for_upload_to(paths, None, cx);
    }

    pub(super) fn enqueue_local_paths_for_upload_to(
        &mut self,
        paths: Vec<PathBuf>,
        target_remote_base: Option<String>,
        cx: &mut Context<Self>,
    ) {
        if paths.is_empty() {
            return;
        }
        crate::diagnostics::record_breadcrumb("sftp:enqueue_upload");
        let remote_base = target_remote_base.unwrap_or_else(|| self.remote_path.clone());
        let mut added = 0usize;
        let mut dirs_to_walk: Vec<(PathBuf, String)> = Vec::new();
        for path in paths {
            let Ok(lmeta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if lmeta.file_type().is_symlink() {
                self.push_log(
                    LogLevel::Warn,
                    format!("Skipped symlink during upload: {}", path.display()),
                );
                continue;
            }
            let Some(root_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Ok(safe_root) = validate_remote_entry_name(root_name) else {
                self.push_log(
                    LogLevel::Warn,
                    format!("Skipped unsafe filename: {root_name}"),
                );
                continue;
            };
            if lmeta.is_file() {
                let remote_dest = join_remote_path(&remote_base, &safe_root);
                let local_mtime = lmeta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs());
                self.push_transfer(
                    TransferDirection::Upload,
                    path,
                    remote_dest,
                    safe_root,
                    Some(lmeta.len()),
                    local_mtime,
                );
                added += 1;
            } else if lmeta.is_dir() {
                dirs_to_walk.push((path, safe_root));
            }
        }
        if added > 0 {
            self.push_log(
                LogLevel::Info,
                format!(
                    "Queued {added} file{} for upload to {}",
                    if added == 1 { "" } else { "s" },
                    remote_base
                ),
            );
            self.pump_queue(cx);
            cx.emit(SftpViewEvent::StateChanged);
            cx.notify();
        }
        if !dirs_to_walk.is_empty() {
            let dir_count = dirs_to_walk.len();
            let scan_cancel = Arc::new(AtomicBool::new(false));
            self.active_scan_cancels.push(Arc::clone(&scan_cancel));
            self.local_scans_in_flight += 1;
            self.push_log(
                LogLevel::Info,
                format!(
                    "Uploading {dir_count} local folder{} (streaming discovery)…",
                    if dir_count == 1 { "" } else { "s" }
                ),
            );
            cx.notify();

            let dir_session = self.browse_session.clone_for_worker();
            let remote_base_bg = remote_base.clone();
            let worker_tx = self.worker_tx.clone();
            let scan_cancel_bg = Arc::clone(&scan_cancel);
            let task_id = self.alloc_bg_task_id();
            let task = cx.spawn(async move |weak, cx| {
                let (total_files, created_dirs, dir_err, was_cancelled) = cx
                    .background_executor()
                    .spawn(async move {
                        let (total_files, empty_dir_segs) = walk_local_tree_streaming(
                            dirs_to_walk,
                            &scan_cancel_bg,
                            |rel_dir, batch| {
                                let _ = worker_tx.try_send(WorkerEvent::ScanProgress {
                                    label: rel_dir.join("/"),
                                });
                                if batch.is_empty() {
                                    return true;
                                }
                                if scan_cancel_bg.load(Ordering::Acquire) {
                                    return false;
                                }
                                let mapped = batch
                                    .into_iter()
                                    .map(|(path, rel, size, mtime)| {
                                        let mut remote_dest = remote_base_bg.clone();
                                        for seg in &rel {
                                            remote_dest = join_remote_path(&remote_dest, seg);
                                        }
                                        (path, remote_dest, rel.join("/"), size, mtime)
                                    })
                                    .collect();
                                worker_tx
                                    .send_blocking(WorkerEvent::ScanDiscovered {
                                        direction: TransferDirection::Upload,
                                        files: mapped,
                                        created_dirs: 0,
                                    })
                                    .is_ok()
                            },
                        );

                        let cancelled = scan_cancel_bg.load(Ordering::Acquire);
                        let empty_remote_dirs: Vec<String> = empty_dir_segs
                            .into_iter()
                            .map(|segs| {
                                let mut dst = remote_base_bg.clone();
                                for seg in &segs {
                                    dst = join_remote_path(&dst, seg);
                                }
                                dst
                            })
                            .collect();
                        let (created, err) = if cancelled || empty_remote_dirs.is_empty() {
                            (0, None)
                        } else {
                            match dir_session.ensure_remote_dirs_blocking(empty_remote_dirs) {
                                Ok(n) => (n, None),
                                Err(e) => (0, Some(e)),
                            }
                        };
                        (total_files, created, err, cancelled)
                    })
                    .await;
                cx.update(|cx| {
                    if let Some(entity) = weak.upgrade() {
                        entity.update(cx, |this, cx| {
                            this.bg_tasks.remove(&task_id);
                            this.local_scans_in_flight =
                                this.local_scans_in_flight.saturating_sub(1);
                            this.active_scan_cancels
                                .retain(|c| !Arc::ptr_eq(c, &scan_cancel));
                            if this.local_scans_in_flight == 0 && this.remote_scans_in_flight == 0 {
                                this.active_scan_label = None;
                            }
                            if let Some(err) = dir_err {
                                this.push_log(
                                    LogLevel::Warn,
                                    format!("Could not create some empty remote folders: {err}"),
                                );
                            }
                            if was_cancelled {
                                this.push_log(
                                    LogLevel::Warn,
                                    format!(
                                        "Stopped scanning local folder(s) after discovering {total_files} file(s)"
                                    ),
                                );
                            } else if total_files > 0 {
                                this.push_log(
                                    LogLevel::Info,
                                    format!(
                                        "Finished discovering {total_files} file{} from local folder(s) for upload to {remote_base}",
                                        if total_files == 1 { "" } else { "s" }
                                    ),
                                );
                                this.pump_queue(cx);
                            } else if created_dirs > 0 {
                                this.push_log(
                                    LogLevel::Success,
                                    format!(
                                        "Created {created_dirs} empty remote folder{} under {remote_base}",
                                        if created_dirs == 1 { "" } else { "s" }
                                    ),
                                );
                                let path = this.remote_path.clone();
                                this.navigate_remote(path, cx);
                            } else {
                                this.push_log(
                                    LogLevel::Info,
                                    "No regular files found in selected local folder(s)".to_string(),
                                );
                            }
                            cx.emit(SftpViewEvent::StateChanged);
                            cx.notify();
                        });
                    }
                });
            });
            self.bg_tasks.insert(task_id, task);
        }
    }

    pub(super) fn enqueue_remote_entries_for_download(
        &mut self,
        entries: Vec<SftpEntry>,
        cx: &mut Context<Self>,
    ) {
        self.enqueue_remote_entries_for_download_to(entries, None, None, cx);
    }

    pub(super) fn enqueue_remote_entries_for_download_to(
        &mut self,
        entries: Vec<SftpEntry>,
        source_remote_base: Option<String>,
        target_local_base: Option<PathBuf>,
        cx: &mut Context<Self>,
    ) {
        if entries.is_empty() {
            return;
        }
        crate::diagnostics::record_breadcrumb("sftp:enqueue_download");
        let remote_base = source_remote_base.unwrap_or_else(|| self.remote_path.clone());
        let local_base = target_local_base.unwrap_or_else(|| self.local_path.clone());
        let mut dirs_to_walk = Vec::new();
        let mut added = 0usize;

        for entry in entries {
            if entry.is_dir && !entry.is_symlink {
                dirs_to_walk.push(entry.name);
            } else if !entry.is_dir {
                let Ok(safe_name) = sanitize_download_name(&entry.name) else {
                    self.push_log(
                        LogLevel::Warn,
                        format!("Skipped unsafe remote filename: {}", entry.display_name()),
                    );
                    continue;
                };
                let remote_src = join_remote_path(&remote_base, &entry.name);
                let local_dest = local_base.join(&safe_name);
                self.push_transfer(
                    TransferDirection::Download,
                    local_dest,
                    remote_src,
                    safe_name,
                    Some(entry.size),
                    entry.mtime,
                );
                added += 1;
            }
        }

        if added > 0 {
            self.push_log(
                LogLevel::Info,
                format!(
                    "Queued {added} file{} for download to {}",
                    if added == 1 { "" } else { "s" },
                    local_base.display()
                ),
            );
            self.pump_queue(cx);
            cx.emit(SftpViewEvent::StateChanged);
            cx.notify();
        }

        if !dirs_to_walk.is_empty() {
            let session = self.browse_session.clone_for_worker();
            let scan_cancel = Arc::new(AtomicBool::new(false));
            self.active_scan_cancels.push(Arc::clone(&scan_cancel));
            self.remote_scans_in_flight += 1;
            self.push_log(
                LogLevel::Info,
                format!(
                    "Downloading {} remote folder{} (streaming discovery)…",
                    dirs_to_walk.len(),
                    if dirs_to_walk.len() == 1 { "" } else { "s" }
                ),
            );
            cx.notify();

            let worker_tx = self.worker_tx.clone();
            let scan_cancel_bg = Arc::clone(&scan_cancel);
            let task_id = self.alloc_bg_task_id();
            let task = cx.spawn(async move |weak, cx| {
                let walked = cx
                    .background_executor()
                    .spawn(async move {
                        let mut total_files = 0usize;
                        let mut created_dirs = 0usize;
                        for dir_name in dirs_to_walk {
                            if scan_cancel_bg.load(Ordering::Acquire) {
                                break;
                            }
                            let Ok(safe_root) = sanitize_download_name(&dir_name) else {
                                continue;
                            };
                            let (local_root_dir, root_created) =
                                helpers::ensure_confined_dir_nofollow(
                                    &local_base,
                                    std::slice::from_ref(&safe_root),
                                )?;
                            if root_created {
                                created_dirs += 1;
                            }
                            let remote_dir = join_remote_path(&remote_base, &dir_name);
                            let remote_dir_prefix = remote_dir.trim_end_matches('/').to_string();
                            let _ = worker_tx.try_send(WorkerEvent::ScanProgress {
                                label: safe_root.clone(),
                            });

                            session.walk_remote_tree_streaming(
                                remote_dir,
                                Arc::clone(&scan_cancel_bg),
                                |cur_dir, batch| {
                                    if scan_cancel_bg.load(Ordering::Acquire) {
                                        return false;
                                    }
                                    let rel_display = cur_dir
                                        .strip_prefix(&remote_dir_prefix)
                                        .map(|s| s.trim_start_matches('/'))
                                        .filter(|s| !s.is_empty())
                                        .map(|s| format!("{safe_root}/{s}"))
                                        .unwrap_or_else(|| safe_root.clone());
                                    let _ = worker_tx.try_send(WorkerEvent::ScanProgress {
                                        label: rel_display,
                                    });

                                    let mut batch_files = Vec::new();
                                    let mut batch_dirs_created = 0usize;
                                    for node in batch {
                                        if node.is_dir {
                                            if let Ok((_, created)) =
                                                helpers::ensure_confined_dir_nofollow(
                                                    &local_root_dir,
                                                    &node.rel_components,
                                                )
                                                && created
                                            {
                                                batch_dirs_created += 1;
                                                created_dirs += 1;
                                            }
                                        } else {
                                            let parent_segs = &node.rel_components
                                                [..node.rel_components.len().saturating_sub(1)];
                                            let Some(leaf_name) = node.rel_components.last() else {
                                                continue;
                                            };
                                            if let Ok((local_parent, _)) =
                                                helpers::ensure_confined_dir_nofollow(
                                                    &local_root_dir,
                                                    parent_segs,
                                                )
                                            {
                                                let local_dest = local_parent.join(leaf_name);
                                                let label = format!(
                                                    "{safe_root}/{}",
                                                    node.rel_components.join("/")
                                                );
                                                batch_files.push((
                                                    local_dest,
                                                    node.remote_path,
                                                    label,
                                                    node.size,
                                                    node.mtime,
                                                ));
                                                total_files += 1;
                                            }
                                        }
                                    }

                                    if !batch_files.is_empty() || batch_dirs_created > 0 {
                                        if scan_cancel_bg.load(Ordering::Acquire) {
                                            return false;
                                        }
                                        if worker_tx
                                            .send_blocking(WorkerEvent::ScanDiscovered {
                                                direction: TransferDirection::Download,
                                                files: batch_files,
                                                created_dirs: batch_dirs_created,
                                            })
                                            .is_err()
                                        {
                                            return false;
                                        }
                                    }
                                    true
                                },
                            )?;
                        }
                        let cancelled = scan_cancel_bg.load(Ordering::Acquire);
                        Ok::<_, String>((total_files, created_dirs, cancelled))
                    })
                    .await;

                cx.update(|cx| {
                    if let Some(entity) = weak.upgrade() {
                        entity.update(cx, |this, cx| {
                            this.bg_tasks.remove(&task_id);
                            this.remote_scans_in_flight =
                                this.remote_scans_in_flight.saturating_sub(1);
                            this.active_scan_cancels
                                .retain(|c| !Arc::ptr_eq(c, &scan_cancel));
                            if this.local_scans_in_flight == 0 && this.remote_scans_in_flight == 0 {
                                this.active_scan_label = None;
                            }
                            match walked {
                                Ok((count, created_dirs, was_cancelled)) => {
                                    if was_cancelled {
                                        this.push_log(
                                            LogLevel::Warn,
                                            format!(
                                                "Stopped scanning remote folder(s) after discovering {count} file(s)"
                                            ),
                                        );
                                    } else if count > 0 {
                                        this.push_log(
                                            LogLevel::Info,
                                            format!(
                                                "Finished discovering {count} file{} from remote folder(s)",
                                                if count == 1 { "" } else { "s" }
                                            ),
                                        );
                                        this.pump_queue(cx);
                                    } else if created_dirs > 0 {
                                        this.push_log(
                                            LogLevel::Success,
                                            format!(
                                                "Created {created_dirs} empty local folder{}",
                                                if created_dirs == 1 { "" } else { "s" }
                                            ),
                                        );
                                        this.refresh_local();
                                    }
                                    if created_dirs > 0 && count > 0 {
                                        this.pending_local_refresh = true;
                                    }
                                }
                                Err(err) => {
                                    this.push_log(
                                        LogLevel::Error,
                                        format!("Recursive remote scan failed: {err}"),
                                    );
                                }
                            }
                            cx.emit(SftpViewEvent::StateChanged);
                            cx.notify();
                        });
                    }
                });
            });
            self.bg_tasks.insert(task_id, task);
        }
    }

    pub(super) fn push_transfer(
        &mut self,
        direction: TransferDirection,
        local_path: PathBuf,
        remote_path: String,
        display_name: String,
        total: Option<u64>,
        source_mtime: Option<u64>,
    ) {
        let id = Uuid::new_v4();
        let idx = self.queue.len();
        self.queue.push(TransferItem {
            id,
            direction,
            local_path,
            remote_path,
            display_name,
            status: TransferStatus::Queued,
            transferred: 0,
            total,
            source_mtime,
            speed_bps: 0.0,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            conflict_override: None,
            detail: None,
        });
        self.queue_index.insert(id, idx);
        self.queue_counts.inc(&TransferStatus::Queued);
    }

    pub(super) fn pump_queue(&mut self, cx: &mut Context<Self>) {
        if self.queue_paused {
            return;
        }
        let limit = self.max_concurrent_transfers();
        while let Some(worker_slot) = self
            .worker_busy
            .iter()
            .take(limit)
            .position(|busy| !*busy)
        {
            // Advance O(1) amortized cursor to the next Queued item.
            while self.next_queued_cursor < self.queue.len()
                && self.queue[self.next_queued_cursor].status != TransferStatus::Queued
            {
                self.next_queued_cursor += 1;
            }
            if self.next_queued_cursor >= self.queue.len() {
                break;
            }
            let idx = self.next_queued_cursor;
            self.next_queued_cursor += 1;

            self.set_item_status(idx, TransferStatus::Running);
            let item = &mut self.queue[idx];
            item.speed_bps = 0.0;
            item.detail = None;
            item.cancel_flag = Arc::new(AtomicBool::new(false));

            let id = item.id;
            let direction = item.direction;
            let local_path = item.local_path.clone();
            let remote_path = item.remote_path.clone();
            let display_name = item.display_name.clone();
            let source_size = item.total;
            let source_mtime = item.source_mtime;
            let cancel = Arc::clone(&item.cancel_flag);
            let policy = item.conflict_override.or(self.default_conflict_policy);
            // Reuse this worker slot's persistent SFTP session (zero extra SSH channel opens!).
            let session = self.worker_sessions[worker_slot].clone();
            let tx = self.worker_tx.clone();
            self.worker_busy[worker_slot] = true;

            cx.background_executor()
                .spawn(async move {
                    // Pre-flight conflict check when no conflict policy has been chosen yet.
                    if cancel.load(Ordering::Acquire) {
                        let _ = tx
                            .send(WorkerEvent::Failed {
                                worker_slot,
                                id,
                                error: "Transfer cancelled".to_string(),
                                cancelled: true,
                            })
                            .await;
                        return;
                    }
                    let resolved_policy = match policy {
                        Some(p) => p,
                        None => match direction {
                            TransferDirection::Download => {
                                if let Ok(meta) = std::fs::symlink_metadata(&local_path) {
                                    if meta.file_type().is_dir() {
                                        let _ = tx
                                            .send(WorkerEvent::Failed {
                                                worker_slot,
                                                id,
                                                error: format!(
                                                    "Cannot overwrite local directory with file: {}",
                                                    local_path.display()
                                                ),
                                                cancelled: false,
                                            })
                                            .await;
                                        return;
                                    }
                                    if meta.file_type().is_symlink() {
                                        let _ = tx
                                            .send(WorkerEvent::Failed {
                                                worker_slot,
                                                id,
                                                error: "Refusing to overwrite symlink at destination"
                                                    .to_string(),
                                                cancelled: false,
                                            })
                                            .await;
                                        return;
                                    }
                                    let dest_size = Some(meta.len());
                                    let dest_mtime = meta
                                        .modified()
                                        .ok()
                                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                        .map(|d| d.as_secs());
                                    let can_resume = meta.is_file()
                                        && source_size.is_some_and(|s| meta.len() < s);
                                    let _ = tx
                                        .send(WorkerEvent::Conflict {
                                            worker_slot,
                                            info: ConflictInfo {
                                                item_id: id,
                                                direction,
                                                file_name: display_name,
                                                source_size,
                                                dest_size,
                                                source_mtime,
                                                dest_mtime,
                                                can_resume,
                                            },
                                        })
                                        .await;
                                    return;
                                }
                                TransferConflictPolicy::Overwrite
                            }
                            TransferDirection::Upload => {
                                match session.stat_blocking(remote_path.clone()) {
                                    _ if cancel.load(Ordering::Acquire) => {
                                        let _ = tx
                                            .send(WorkerEvent::Failed {
                                                worker_slot,
                                                id,
                                                error: "Transfer cancelled".to_string(),
                                                cancelled: true,
                                            })
                                            .await;
                                        return;
                                    }
                                    Ok(Some(stat)) if stat.is_dir => {
                                        let _ = tx
                                            .send(WorkerEvent::Failed {
                                                worker_slot,
                                                id,
                                                error: format!(
                                                    "Cannot overwrite remote directory with file: {remote_path}"
                                                ),
                                                cancelled: false,
                                            })
                                            .await;
                                        return;
                                    }
                                    Ok(Some(stat)) => {
                                        let can_resume =
                                            source_size.is_some_and(|s| stat.size < s);
                                        let _ = tx
                                            .send(WorkerEvent::Conflict {
                                                worker_slot,
                                                info: ConflictInfo {
                                                    item_id: id,
                                                    direction,
                                                    file_name: display_name,
                                                    source_size,
                                                    dest_size: Some(stat.size),
                                                    source_mtime,
                                                    dest_mtime: stat.mtime,
                                                    can_resume,
                                                },
                                            })
                                            .await;
                                        return;
                                    }
                                    Ok(None) => TransferConflictPolicy::Overwrite,
                                    Err(err) => {
                                        let _ = tx
                                            .send(WorkerEvent::Failed {
                                                worker_slot,
                                                id,
                                                error: err,
                                                cancelled: false,
                                            })
                                            .await;
                                        return;
                                    }
                                }
                            }
                        },
                    };

                    let progress_tx = tx.clone();
                    let result = match direction {
                        TransferDirection::Download => {
                            let dest_dir = local_path
                                .parent()
                                .unwrap_or_else(|| Path::new("."))
                                .to_path_buf();
                            session.download_file_streaming(
                                remote_path,
                                dest_dir,
                                resolved_policy,
                                source_size,
                                source_mtime,
                                Arc::clone(&cancel),
                                |progress| {
                                    let _ = progress_tx
                                        .try_send(WorkerEvent::Progress { id, progress });
                                },
                            )
                        }
                        TransferDirection::Upload => session.upload_file_streaming(
                            local_path,
                            remote_path,
                            resolved_policy,
                            Arc::clone(&cancel),
                            |progress| {
                                let _ =
                                    progress_tx.try_send(WorkerEvent::Progress { id, progress });
                            },
                        ),
                    };

                    // Always await delivery of terminal events so a full channel can never leak a worker slot!
                    match result {
                        Ok(outcome) => {
                            let _ = tx
                                .send(WorkerEvent::Completed {
                                    worker_slot,
                                    id,
                                    outcome,
                                })
                                .await;
                        }
                        Err(error) => {
                            let cancelled = cancel.load(Ordering::Acquire)
                                || error.eq_ignore_ascii_case("Transfer cancelled");
                            let _ = tx
                                .send(WorkerEvent::Failed {
                                    worker_slot,
                                    id,
                                    error,
                                    cancelled,
                                })
                                .await;
                        }
                    }
                })
                .detach();
        }
    }

    pub(super) fn handle_worker_events(&mut self, events: Vec<WorkerEvent>, cx: &mut Context<Self>) {
        let mut need_pump = false;
        let mut state_changed = false;

        // Enter batch-summary logging mode whenever a large transfer batch is in flight so
        // thousands of tiny files don't spam/evict the activity log with per-file lines.
        if self.batch_log.is_none() && self.queue_counts.active() > BATCH_LOG_THRESHOLD {
            self.batch_log = Some(BatchLogSummary::new());
        }

        for ev in events {
            match ev {
                WorkerEvent::Progress { id, progress } => {
                    if let Some(&idx) = self.queue_index.get(&id)
                        && let Some(item) = self.queue.get_mut(idx)
                    {
                        item.transferred = progress.transferred;
                        if progress.total.is_some() {
                            item.total = progress.total;
                        }
                        let secs = progress.elapsed_ms as f64 / 1000.0;
                        if secs > 0.05 && progress.session_transferred > 0 {
                            item.speed_bps = progress.session_transferred as f64 / secs;
                        }
                    }
                }
                WorkerEvent::Conflict { worker_slot, info } => {
                    if let Some(slot) = self.worker_busy.get_mut(worker_slot) {
                        *slot = false;
                    }
                    let already_cancelled = self
                        .queue_index
                        .get(&info.item_id)
                        .and_then(|&idx| self.queue.get(idx))
                        .is_some_and(|item| {
                            item.status == TransferStatus::Cancelled
                                || item.cancel_flag.load(Ordering::Acquire)
                        });
                    if already_cancelled {
                        if let Some(&idx) = self.queue_index.get(&info.item_id) {
                            self.set_item_status(idx, TransferStatus::Cancelled);
                            self.queue[idx].detail = Some("Cancelled".to_string());
                        }
                        need_pump = true;
                        state_changed = true;
                        continue;
                    }
                    if let Some(&idx) = self.queue_index.get(&info.item_id) {
                        self.set_item_status(idx, TransferStatus::AwaitingConflict);
                    }
                    if let Some(policy) = self.default_conflict_policy {
                        self.apply_conflict_decision(info.item_id, policy, false, cx);
                    } else if self.active_conflict.is_none() {
                        self.active_conflict = Some(info);
                    } else {
                        self.pending_conflicts.push_back(info);
                    }
                    need_pump = true;
                    state_changed = true;
                }
                WorkerEvent::Completed {
                    worker_slot,
                    id,
                    outcome,
                } => {
                    if let Some(slot) = self.worker_busy.get_mut(worker_slot) {
                        *slot = false;
                    }
                    need_pump = true;
                    state_changed = true;
                    if let Some(&idx) = self.queue_index.get(&id)
                        && idx < self.queue.len()
                    {
                        let dir = self.queue[idx].direction;
                        let name = self.queue[idx].display_name.clone();
                        let elapsed = outcome.elapsed_ms as f64 / 1000.0;
                        if outcome.skipped {
                            let reason = outcome
                                .skip_reason
                                .unwrap_or_else(|| "already exists".to_string());
                            self.set_item_status(idx, TransferStatus::Skipped);
                            self.queue[idx].detail = Some(format!("Skipped ({reason})"));
                            if let Some(batch) = self.batch_log.as_mut() {
                                batch.record_skip();
                            } else {
                                self.push_log(
                                    LogLevel::Warn,
                                    format!("SKIP {name} ({reason})"),
                                );
                            }
                        } else {
                            self.set_item_status(idx, TransferStatus::Completed);
                            if let Some(total) = self.queue[idx].total {
                                self.queue[idx].transferred = total;
                            } else {
                                self.queue[idx].transferred =
                                    outcome.bytes_transferred + outcome.resumed_from;
                            }
                            let mut notes = Vec::new();
                            if outcome.resumed_from > 0 {
                                notes.push(format!(
                                    "resumed from {}",
                                    format_bytes(outcome.resumed_from)
                                ));
                            }
                            if outcome.retries > 0 {
                                notes.push(format!(
                                    "reconnected ×{}",
                                    outcome.retries
                                ));
                            }
                            let suffix = if notes.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", notes.join(", "))
                            };
                            self.queue[idx].detail = Some(format!(
                                "{} in {:.1}s{suffix}",
                                format_bytes(outcome.bytes_transferred),
                                elapsed.max(0.1)
                            ));
                            if let Some(batch) = self.batch_log.as_mut() {
                                batch.record_transfer(
                                    dir,
                                    outcome.bytes_transferred,
                                    outcome.elapsed_ms,
                                );
                            } else {
                                let verb = match dir {
                                    TransferDirection::Upload => "UPLOAD",
                                    TransferDirection::Download => "DOWNLOAD",
                                };
                                self.push_log(
                                    LogLevel::Success,
                                    format!(
                                        "{verb} {name} -> {} ({} in {:.1}s){suffix}",
                                        outcome.dest_path,
                                        format_bytes(outcome.bytes_transferred),
                                        elapsed.max(0.1)
                                    ),
                                );
                            }
                            match dir {
                                TransferDirection::Download => self.pending_local_refresh = true,
                                TransferDirection::Upload => self.pending_remote_refresh = true,
                            }
                        }
                    }
                }
                WorkerEvent::Failed {
                    worker_slot,
                    id,
                    error,
                    cancelled,
                } => {
                    if let Some(slot) = self.worker_busy.get_mut(worker_slot) {
                        *slot = false;
                    }
                    need_pump = true;
                    state_changed = true;
                    if let Some(&idx) = self.queue_index.get(&id)
                        && idx < self.queue.len()
                    {
                        let name = self.queue[idx].display_name.clone();
                        if cancelled {
                            self.set_item_status(idx, TransferStatus::Cancelled);
                            self.queue[idx].detail = Some("Cancelled".to_string());
                            self.push_log(LogLevel::Warn, format!("CANCELLED {name}"));
                        } else {
                            self.set_item_status(idx, TransferStatus::Failed(error.clone()));
                            self.queue[idx].detail = Some(error.clone());
                            // Always log individual failures immediately even in batch mode.
                            self.push_log(LogLevel::Error, format!("FAILED {name}: {error}"));
                        }
                    }
                }
                WorkerEvent::ExternalStarted {
                    id,
                    display_name,
                    remote_path,
                    local_path,
                    total,
                    source_mtime,
                    cancel_flag,
                } => {
                    let idx = self.queue.len();
                    self.queue.push(TransferItem {
                        id,
                        direction: TransferDirection::Download,
                        local_path,
                        remote_path,
                        display_name,
                        status: TransferStatus::Running,
                        transferred: 0,
                        total,
                        source_mtime,
                        speed_bps: 0.0,
                        cancel_flag,
                        conflict_override: Some(TransferConflictPolicy::Overwrite),
                        detail: None,
                    });
                    self.queue_index.insert(id, idx);
                    self.queue_counts.inc(&TransferStatus::Running);
                    state_changed = true;
                }
                WorkerEvent::ExternalCompleted { id, outcome } => {
                    state_changed = true;
                    if let Some(&idx) = self.queue_index.get(&id)
                        && idx < self.queue.len()
                    {
                        let name = self.queue[idx].display_name.clone();
                        let elapsed = outcome.elapsed_ms as f64 / 1000.0;
                        self.set_item_status(idx, TransferStatus::Completed);
                        if let Some(total) = self.queue[idx].total {
                            self.queue[idx].transferred = total;
                        } else {
                            self.queue[idx].transferred =
                                outcome.bytes_transferred + outcome.resumed_from;
                        }
                        self.queue[idx].detail = Some(format!(
                            "{} in {:.1}s",
                            format_bytes(outcome.bytes_transferred),
                            elapsed.max(0.1)
                        ));
                        if let Some(batch) = self.batch_log.as_mut() {
                            batch.record_transfer(
                                TransferDirection::Download,
                                outcome.bytes_transferred,
                                outcome.elapsed_ms,
                            );
                        } else {
                            self.push_log(
                                LogLevel::Success,
                                format!(
                                    "DOWNLOAD {name} -> {} ({} in {:.1}s)",
                                    outcome.dest_path,
                                    format_bytes(outcome.bytes_transferred),
                                    elapsed.max(0.1)
                                ),
                            );
                        }
                        if self.queue[idx]
                            .local_path
                            .parent()
                            .is_some_and(|p| p == self.local_path)
                        {
                            self.pending_local_refresh = true;
                        }
                    }
                }
                WorkerEvent::ExternalFailed {
                    id,
                    error,
                    cancelled,
                } => {
                    state_changed = true;
                    if let Some(&idx) = self.queue_index.get(&id)
                        && idx < self.queue.len()
                    {
                        let name = self.queue[idx].display_name.clone();
                        if cancelled {
                            self.set_item_status(idx, TransferStatus::Cancelled);
                            self.queue[idx].detail = Some("Cancelled".to_string());
                            self.push_log(LogLevel::Warn, format!("CANCELLED {name}"));
                        } else {
                            self.set_item_status(idx, TransferStatus::Failed(error.clone()));
                            self.queue[idx].detail = Some(error.clone());
                            self.push_log(LogLevel::Error, format!("FAILED {name}: {error}"));
                        }
                    }
                }
                WorkerEvent::ScanProgress { label } => {
                    self.active_scan_label = Some(label);
                }
                WorkerEvent::ScanDiscovered {
                    direction,
                    files,
                    created_dirs,
                } => {
                    let count = files.len();
                    if count > 0 {
                        self.queue.reserve(count);
                        self.queue_index.reserve(count);
                        for (local_path, remote_path, label, size, mtime) in files {
                            self.push_transfer(
                                direction,
                                local_path,
                                remote_path,
                                label,
                                Some(size),
                                mtime,
                            );
                        }
                        if self.batch_log.is_none()
                            && self.queue_counts.active() > BATCH_LOG_THRESHOLD
                        {
                            self.batch_log = Some(BatchLogSummary::new());
                        }
                        need_pump = true;
                        state_changed = true;
                    }
                    if created_dirs > 0 && direction == TransferDirection::Download {
                        self.pending_local_refresh = true;
                    }
                }
            }
        }

        if self.active_conflict.is_none() {
            self.advance_pending_conflict(cx);
        }

        if need_pump {
            self.pump_queue(cx);
        }

        let all_idle = self.queue_counts.active() == 0
            && self.remote_scans_in_flight == 0
            && self.local_scans_in_flight == 0;
        if all_idle && self.active_conflict.is_none() && self.pending_conflicts.is_empty() {
            // Reset batch-scoped "Apply to all" once the batch finishes so future transfers ask again.
            self.default_conflict_policy = None;
        }

        // Flush periodic or final batch-summary log line.
        if let Some(mut batch) = self.batch_log.take() {
            if all_idle {
                if let Some(line) = batch.format_final_line() {
                    self.push_log(LogLevel::Success, line);
                }
            } else {
                if batch.pending_events() > 0
                    && batch.last_flushed.elapsed() >= BATCH_LOG_FLUSH_INTERVAL
                    && let Some(line) = batch.format_progress_line()
                {
                    self.push_log(LogLevel::Info, line);
                }
                self.batch_log = Some(batch);
            }
        }

        // Debounce directory refreshes so uploading/downloading 1,000 tiny files triggers
        // 1–2 refreshes instead of 1,000 `READDIR` RPCs.
        let should_refresh =
            all_idle || self.last_auto_refresh.elapsed() >= AUTO_REFRESH_INTERVAL;
        if should_refresh && (self.pending_local_refresh || self.pending_remote_refresh) {
            self.last_auto_refresh = Instant::now();
            if self.pending_local_refresh {
                self.pending_local_refresh = false;
                self.refresh_local();
            }
            if self.pending_remote_refresh && !self.remote_loading {
                self.pending_remote_refresh = false;
                let path = self.remote_path.clone();
                self.navigate_remote(path, cx);
            }
        }

        if state_changed && (all_idle || self.last_state_emit.elapsed() >= STATE_EMIT_INTERVAL) {
            self.last_state_emit = Instant::now();
            cx.emit(SftpViewEvent::StateChanged);
        }
        cx.notify();
    }

    pub(super) fn advance_pending_conflict(&mut self, cx: &mut Context<Self>) {
        if self.active_conflict.is_some() {
            return;
        }
        if let Some(policy) = self.default_conflict_policy {
            let drained: Vec<ConflictInfo> = self.pending_conflicts.drain(..).collect();
            for info in drained {
                if self
                    .queue_index
                    .get(&info.item_id)
                    .and_then(|&idx| self.queue.get(idx))
                    .is_some_and(|i| i.status == TransferStatus::AwaitingConflict)
                {
                    self.apply_conflict_decision(info.item_id, policy, false, cx);
                }
            }
            return;
        }
        while let Some(next) = self.pending_conflicts.pop_front() {
            if self
                .queue_index
                .get(&next.item_id)
                .and_then(|&idx| self.queue.get(idx))
                .is_some_and(|i| i.status == TransferStatus::AwaitingConflict)
            {
                self.active_conflict = Some(next);
                break;
            }
        }
    }

    pub(super) fn apply_conflict_decision(
        &mut self,
        item_id: Uuid,
        policy: TransferConflictPolicy,
        apply_all: bool,
        cx: &mut Context<Self>,
    ) {
        if apply_all {
            self.default_conflict_policy = Some(policy);
            self.pending_conflicts.clear();
        }
        if self
            .active_conflict
            .as_ref()
            .is_some_and(|c| c.item_id == item_id)
        {
            self.active_conflict = None;
        }
        if apply_all {
            for idx in 0..self.queue.len() {
                if self.queue[idx].id == item_id
                    || self.queue[idx].status == TransferStatus::AwaitingConflict
                {
                    self.queue[idx].conflict_override = Some(policy);
                    if self.queue[idx].status == TransferStatus::AwaitingConflict {
                        self.set_item_status(idx, TransferStatus::Queued);
                        self.next_queued_cursor = self.next_queued_cursor.min(idx);
                    }
                }
            }
        } else if let Some(&idx) = self.queue_index.get(&item_id)
            && idx < self.queue.len()
        {
            self.queue[idx].conflict_override = Some(policy);
            if self.queue[idx].status == TransferStatus::AwaitingConflict {
                self.set_item_status(idx, TransferStatus::Queued);
                self.next_queued_cursor = self.next_queued_cursor.min(idx);
            }
        }
        self.conflict_apply_all = false;
        self.advance_pending_conflict(cx);
        self.pump_queue(cx);
        cx.notify();
    }

    pub(super) fn cancel_all_active_transfers(&mut self, cx: &mut Context<Self>) {
        let mut cancelled_any = false;
        for cancel in &self.active_scan_cancels {
            if !cancel.swap(true, Ordering::AcqRel) {
                cancelled_any = true;
            }
        }
        for idx in 0..self.queue.len() {
            match self.queue[idx].status {
                TransferStatus::Queued | TransferStatus::AwaitingConflict => {
                    self.queue[idx].cancel_flag.store(true, Ordering::Release);
                    self.set_item_status(idx, TransferStatus::Cancelled);
                    self.queue[idx].detail = Some("Cancelled".to_string());
                    cancelled_any = true;
                }
                TransferStatus::Running => {
                    self.queue[idx].cancel_flag.store(true, Ordering::Release);
                    cancelled_any = true;
                }
                _ => {}
            }
        }
        self.active_conflict = None;
        self.pending_conflicts.clear();
        if cancelled_any {
            self.push_log(LogLevel::Warn, "Cancelled active transfers".to_string());
            cx.emit(SftpViewEvent::StateChanged);
            cx.notify();
        }
    }

    /// Cancel every in-flight scan and transfer, clear any pending conflicts, and empty the entire
    /// transfer queue in one click.
    pub(super) fn clear_all_transfers(&mut self, cx: &mut Context<Self>) {
        let removed = self.queue.len();
        let mut cancelled_scans = false;
        for cancel in &self.active_scan_cancels {
            if !cancel.swap(true, Ordering::AcqRel) {
                cancelled_scans = true;
            }
        }
        for item in &self.queue {
            if matches!(
                item.status,
                TransferStatus::Queued
                    | TransferStatus::Running
                    | TransferStatus::AwaitingConflict
            ) {
                item.cancel_flag.store(true, Ordering::Release);
            }
        }
        self.queue.clear();
        self.queue_index.clear();
        self.queue_counts = QueueCounts::default();
        self.next_queued_cursor = 0;
        self.active_conflict = None;
        self.pending_conflicts.clear();
        self.default_conflict_policy = None;
        self.batch_log = None;
        self.queue_paused = false;

        if removed > 0 || cancelled_scans {
            self.push_log(
                LogLevel::Info,
                format!(
                    "Cleared transfer queue ({removed} item{})",
                    if removed == 1 { "" } else { "s" }
                ),
            );
            cx.emit(SftpViewEvent::StateChanged);
            cx.notify();
        }
    }

}
