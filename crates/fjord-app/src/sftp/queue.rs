//! Decoupled concurrent SFTP transfer queue, persistent worker pool with multi-file small-file
//! pipelining, streaming recursive directory discovery, and conflict resolution.

use super::*;
use std::sync::atomic::AtomicUsize;

#[derive(Debug, Clone)]
pub(super) struct QueuedTransferJob {
    pub(super) id: Uuid,
    pub(super) direction: TransferDirection,
    pub(super) local_path: PathBuf,
    pub(super) remote_path: String,
    pub(super) display_name: String,
    pub(super) source_size: Option<u64>,
    pub(super) source_mtime: Option<u64>,
    pub(super) cancel_flag: Arc<AtomicBool>,
    pub(super) conflict_override: Option<TransferConflictPolicy>,
}

/// Lock-light work queue shared directly by the persistent background SFTP workers so transfers
/// proceed continuously at full network speed without ever blocking on the GPUI UI thread,
/// the 33ms UI coalescing interval, or Activity Log formatting.
pub(super) struct TransferDispatchState {
    pending: parking_lot::Mutex<VecDeque<QueuedTransferJob>>,
    paused: AtomicBool,
    active_limit: AtomicUsize,
    default_conflict_policy: parking_lot::Mutex<Option<TransferConflictPolicy>>,
    shutdown: AtomicBool,
    /// Dedicated 1-slot coalescing wake channel per worker slot so inactive slots
    /// (`slot >= active_limit`) can never steal wakeups from active slots (`0..active_limit`).
    slot_wake_tx: Vec<async_channel::Sender<()>>,
    slot_wake_rx: Vec<async_channel::Receiver<()>>,
}

impl TransferDispatchState {
    pub(super) fn new(
        max_concurrent: usize,
        default_conflict_policy: Option<TransferConflictPolicy>,
    ) -> Self {
        let mut slot_wake_tx = Vec::with_capacity(MAX_WORKER_POOL_CAP);
        let mut slot_wake_rx = Vec::with_capacity(MAX_WORKER_POOL_CAP);
        for _ in 0..MAX_WORKER_POOL_CAP {
            let (tx, rx) = async_channel::bounded(1);
            slot_wake_tx.push(tx);
            slot_wake_rx.push(rx);
        }
        Self {
            pending: parking_lot::Mutex::new(VecDeque::new()),
            paused: AtomicBool::new(false),
            active_limit: AtomicUsize::new(max_concurrent.clamp(1, MAX_WORKER_POOL_CAP)),
            default_conflict_policy: parking_lot::Mutex::new(default_conflict_policy),
            shutdown: AtomicBool::new(false),
            slot_wake_tx,
            slot_wake_rx,
        }
    }

    pub(super) fn sync_config(
        &self,
        paused: bool,
        max_concurrent: usize,
        default_conflict_policy: Option<TransferConflictPolicy>,
    ) {
        self.paused.store(paused, Ordering::Release);
        self.active_limit
            .store(max_concurrent.clamp(1, MAX_WORKER_POOL_CAP), Ordering::Release);
        *self.default_conflict_policy.lock() = default_conflict_policy;
    }

    pub(super) fn push_job(&self, job: QueuedTransferJob) {
        self.pending.lock().push_back(job);
    }

    pub(super) fn clear_pending(&self) {
        self.pending.lock().clear();
    }

    pub(super) fn wake_workers(&self) {
        if self.paused.load(Ordering::Acquire) || self.shutdown.load(Ordering::Acquire) {
            return;
        }
        let limit = self
            .active_limit
            .load(Ordering::Acquire)
            .min(self.slot_wake_tx.len());
        for tx in &self.slot_wake_tx[..limit] {
            let _ = tx.try_send(());
        }
    }

    pub(super) fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.pending.lock().clear();
        for tx in &self.slot_wake_tx {
            tx.close();
        }
    }

    fn is_small_batch_eligible(
        job: &QueuedTransferJob,
        default_policy: Option<TransferConflictPolicy>,
    ) -> bool {
        let Some(size) = job.source_size else {
            return false;
        };
        if size > SMALL_FILE_BATCH_MAX_BYTES {
            return false;
        }
        let eff_policy = job.conflict_override.or(default_policy);
        !matches!(eff_policy, Some(TransferConflictPolicy::Resume))
    }

    /// Pop either a batch of up to `SMALL_FILE_BATCH_MAX_ITEMS` small files of the same direction
    /// or a single regular job. Any already-cancelled jobs encountered at the head are returned
    /// separately so the UI marks them cancelled without touching the network.
    fn pop_next_work(
        &self,
        worker_slot: usize,
    ) -> (Vec<QueuedTransferJob>, Vec<Uuid>) {
        if self.paused.load(Ordering::Acquire)
            || self.shutdown.load(Ordering::Acquire)
            || worker_slot >= self.active_limit.load(Ordering::Acquire)
        {
            return (Vec::new(), Vec::new());
        }
        let default_policy = *self.default_conflict_policy.lock();
        let mut q = self.pending.lock();
        let mut cancelled_ids = Vec::new();
        let first = loop {
            let Some(job) = q.pop_front() else {
                return (Vec::new(), cancelled_ids);
            };
            if job.cancel_flag.load(Ordering::Acquire) {
                cancelled_ids.push(job.id);
                continue;
            }
            break job;
        };

        let mut batch = vec![first];
        if Self::is_small_batch_eligible(&batch[0], default_policy) {
            let dir = batch[0].direction;
            while batch.len() < SMALL_FILE_BATCH_MAX_ITEMS {
                let Some(front) = q.front() else {
                    break;
                };
                if front.cancel_flag.load(Ordering::Acquire) {
                    if let Some(c) = q.pop_front() {
                        cancelled_ids.push(c.id);
                    }
                    continue;
                }
                if front.direction != dir || !Self::is_small_batch_eligible(front, default_policy)
                {
                    break;
                }
                if let Some(next) = q.pop_front() {
                    batch.push(next);
                }
            }
        }
        (batch, cancelled_ids)
    }
}

pub(super) fn spawn_persistent_worker(
    worker_slot: usize,
    session: SftpSession,
    dispatch: Arc<TransferDispatchState>,
    tx: async_channel::Sender<WorkerEvent>,
    cx: &mut Context<SftpBrowserView>,
) {
    cx.background_executor()
        .spawn(async move {
            loop {
                if dispatch.shutdown.load(Ordering::Acquire) {
                    break;
                }
                let (batch, cancelled_ids) = dispatch.pop_next_work(worker_slot);
                if !cancelled_ids.is_empty() {
                    let results = cancelled_ids
                        .into_iter()
                        .map(|id| {
                            (
                                id,
                                BatchItemResult::Failed {
                                    error: "Transfer cancelled".to_string(),
                                    cancelled: true,
                                },
                            )
                        })
                        .collect();
                    let _ = tx.send(WorkerEvent::BatchFinished { results }).await;
                }
                if batch.is_empty() {
                    let Some(slot_rx) = dispatch.slot_wake_rx.get(worker_slot) else {
                        break;
                    };
                    if slot_rx.recv().await.is_err() {
                        break;
                    }
                    continue;
                }

                let default_policy = *dispatch.default_conflict_policy.lock();
                if batch.len() >= 2 {
                    run_small_file_batch(&session, batch, default_policy, &tx).await;
                } else if let Some(job) = batch.into_iter().next() {
                    run_single_transfer_job(&session, job, default_policy, &tx).await;
                }
            }
        })
        .detach();
}

async fn run_small_file_batch(
    session: &SftpSession,
    batch: Vec<QueuedTransferJob>,
    default_policy: Option<TransferConflictPolicy>,
    tx: &async_channel::Sender<WorkerEvent>,
) {
    let ids: Vec<Uuid> = batch.iter().map(|j| j.id).collect();
    let _ = tx.try_send(WorkerEvent::BatchStarted { ids });

    let direction = batch[0].direction;
    match direction {
        TransferDirection::Download => {
            let mut ready_jobs: Vec<QueuedTransferJob> = Vec::with_capacity(batch.len());
            let mut ready_reqs: Vec<SmallDownloadRequest> = Vec::with_capacity(batch.len());
            let mut immediate_results: Vec<(Uuid, BatchItemResult)> = Vec::new();
            let mut conflicts: Vec<ConflictInfo> = Vec::new();

            for job in batch {
                if job.cancel_flag.load(Ordering::Acquire) {
                    immediate_results.push((
                        job.id,
                        BatchItemResult::Failed {
                            error: "Transfer cancelled".to_string(),
                            cancelled: true,
                        },
                    ));
                    continue;
                }
                let policy = match job.conflict_override.or(default_policy) {
                    Some(p) => p,
                    None => {
                        if let Ok(meta) = std::fs::symlink_metadata(&job.local_path) {
                            if meta.file_type().is_dir() {
                                immediate_results.push((
                                    job.id,
                                    BatchItemResult::Failed {
                                        error: format!(
                                            "Cannot overwrite local directory with file: {}",
                                            job.local_path.display()
                                        ),
                                        cancelled: false,
                                    },
                                ));
                                continue;
                            }
                            if meta.file_type().is_symlink() {
                                immediate_results.push((
                                    job.id,
                                    BatchItemResult::Failed {
                                        error: "Refusing to overwrite symlink at destination"
                                            .to_string(),
                                        cancelled: false,
                                    },
                                ));
                                continue;
                            }
                            let dest_size = Some(meta.len());
                            let dest_mtime = meta
                                .modified()
                                .ok()
                                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                .map(|d| d.as_secs());
                            let can_resume = meta.is_file()
                                && job.source_size.is_some_and(|s| meta.len() < s);
                            conflicts.push(ConflictInfo {
                                item_id: job.id,
                                direction: job.direction,
                                file_name: job.display_name,
                                source_size: job.source_size,
                                dest_size,
                                source_mtime: job.source_mtime,
                                dest_mtime,
                                can_resume,
                            });
                            continue;
                        }
                        TransferConflictPolicy::Overwrite
                    }
                };
                ready_reqs.push(SmallDownloadRequest {
                    remote_path: job.remote_path.clone(),
                    dest_path: job.local_path.clone(),
                    known_size: job.source_size.unwrap_or(0),
                    known_mtime: job.source_mtime,
                    policy,
                });
                ready_jobs.push(job);
            }

            for info in conflicts {
                let _ = tx.send(WorkerEvent::Conflict { info }).await;
            }
            if !immediate_results.is_empty() {
                let _ = tx
                    .send(WorkerEvent::BatchFinished {
                        results: immediate_results,
                    })
                    .await;
            }
            if ready_jobs.is_empty() {
                return;
            }

            let batch_cancel = Arc::new(AtomicBool::new(false));
            match session.download_small_files_batch(ready_reqs, Arc::clone(&batch_cancel)) {
                Ok(outcomes) => {
                    let mut results = Vec::with_capacity(outcomes.len());
                    for (job, res) in ready_jobs.into_iter().zip(outcomes) {
                        let item_res = match res {
                            Ok(outcome) => BatchItemResult::Completed(outcome),
                            Err(error) => {
                                let cancelled = job.cancel_flag.load(Ordering::Acquire)
                                    || error.eq_ignore_ascii_case("Transfer cancelled");
                                BatchItemResult::Failed { error, cancelled }
                            }
                        };
                        results.push((job.id, item_res));
                    }
                    let _ = tx.send(WorkerEvent::BatchFinished { results }).await;
                }
                Err(_) => {
                    // Transport drop or SCP-only server: fall back cleanly to per-file streaming
                    // (which includes automatic retry + resume + SCP fallback).
                    for job in ready_jobs {
                        run_single_transfer_job(session, job, default_policy, tx).await;
                    }
                }
            }
        }
        TransferDirection::Upload => {
            // If any jobs need conflict checking, pipeline a single `SSH_FXP_STAT` batch!
            let mut need_stat_indices = Vec::new();
            let mut stat_paths = Vec::new();
            for (i, job) in batch.iter().enumerate() {
                if !job.cancel_flag.load(Ordering::Acquire)
                    && job.conflict_override.or(default_policy).is_none()
                {
                    need_stat_indices.push(i);
                    stat_paths.push(job.remote_path.clone());
                }
            }
            let stat_map: HashMap<usize, Result<Option<fjord_ssh::sftp::SftpStat>, String>> =
                if stat_paths.is_empty() {
                    HashMap::new()
                } else {
                    match session.stat_paths_batch(stat_paths) {
                        Ok(res) => need_stat_indices.into_iter().zip(res).collect(),
                        Err(_) => {
                            for job in batch {
                                run_single_transfer_job(session, job, default_policy, tx).await;
                            }
                            return;
                        }
                    }
                };

            let mut ready_jobs = Vec::with_capacity(batch.len());
            let mut ready_reqs = Vec::with_capacity(batch.len());
            let mut fallback_jobs = Vec::new();
            let mut immediate_results = Vec::new();
            let mut conflicts = Vec::new();

            for (i, job) in batch.into_iter().enumerate() {
                if job.cancel_flag.load(Ordering::Acquire) {
                    immediate_results.push((
                        job.id,
                        BatchItemResult::Failed {
                            error: "Transfer cancelled".to_string(),
                            cancelled: true,
                        },
                    ));
                    continue;
                }
                let eff_policy = match job.conflict_override.or(default_policy) {
                    Some(p) => p,
                    None => match stat_map.get(&i) {
                        Some(Ok(Some(stat))) if stat.is_dir => {
                            immediate_results.push((
                                job.id,
                                BatchItemResult::Failed {
                                    error: format!(
                                        "Cannot overwrite remote directory with file: {}",
                                        job.remote_path
                                    ),
                                    cancelled: false,
                                },
                            ));
                            continue;
                        }
                        Some(Ok(Some(stat))) => {
                            let can_resume =
                                job.source_size.is_some_and(|s| stat.size < s);
                            conflicts.push(ConflictInfo {
                                item_id: job.id,
                                direction: job.direction,
                                file_name: job.display_name,
                                source_size: job.source_size,
                                dest_size: Some(stat.size),
                                source_mtime: job.source_mtime,
                                dest_mtime: stat.mtime,
                                can_resume,
                            });
                            continue;
                        }
                        Some(Ok(None)) => TransferConflictPolicy::Overwrite,
                        Some(Err(err)) => {
                            immediate_results.push((
                                job.id,
                                BatchItemResult::Failed {
                                    error: err.clone(),
                                    cancelled: false,
                                },
                            ));
                            continue;
                        }
                        None => TransferConflictPolicy::Overwrite,
                    },
                };

                // Batch uploader handles unconditional overwrites (including newly verified missing
                // targets); conditional policies (`Skip` / `Rename` / `OverwriteIfNewer`) use the
                // single-file streaming path.
                if eff_policy == TransferConflictPolicy::Overwrite {
                    ready_reqs.push(SmallUploadRequest {
                        local_path: job.local_path.clone(),
                        remote_path: job.remote_path.clone(),
                        policy: eff_policy,
                    });
                    ready_jobs.push(job);
                } else {
                    fallback_jobs.push(job);
                }
            }

            for info in conflicts {
                let _ = tx.send(WorkerEvent::Conflict { info }).await;
            }
            if !immediate_results.is_empty() {
                let _ = tx
                    .send(WorkerEvent::BatchFinished {
                        results: immediate_results,
                    })
                    .await;
            }
            if !ready_jobs.is_empty() {
                let batch_cancel = Arc::new(AtomicBool::new(false));
                match session.upload_small_files_batch(ready_reqs, Arc::clone(&batch_cancel)) {
                    Ok(outcomes) => {
                        let mut results = Vec::with_capacity(outcomes.len());
                        for (job, res) in ready_jobs.into_iter().zip(outcomes) {
                            let item_res = match res {
                                Ok(outcome) => BatchItemResult::Completed(outcome),
                                Err(error) => {
                                    let cancelled = job.cancel_flag.load(Ordering::Acquire)
                                        || error.eq_ignore_ascii_case("Transfer cancelled");
                                    BatchItemResult::Failed { error, cancelled }
                                }
                            };
                            results.push((job.id, item_res));
                        }
                        let _ = tx.send(WorkerEvent::BatchFinished { results }).await;
                    }
                    Err(_) => {
                        for job in ready_jobs {
                            run_single_transfer_job(session, job, default_policy, tx).await;
                        }
                    }
                }
            }
            for job in fallback_jobs {
                run_single_transfer_job(session, job, default_policy, tx).await;
            }
        }
    }
}

async fn run_single_transfer_job(
    session: &SftpSession,
    job: QueuedTransferJob,
    default_policy: Option<TransferConflictPolicy>,
    tx: &async_channel::Sender<WorkerEvent>,
) {
    let id = job.id;
    let cancel = job.cancel_flag;
    if cancel.load(Ordering::Acquire) {
        let _ = tx
            .send(WorkerEvent::BatchFinished {
                results: vec![(
                    id,
                    BatchItemResult::Failed {
                        error: "Transfer cancelled".to_string(),
                        cancelled: true,
                    },
                )],
            })
            .await;
        return;
    }

    let _ = tx.try_send(WorkerEvent::BatchStarted { ids: vec![id] });

    let policy = job.conflict_override.or(default_policy);
    let resolved_policy = match policy {
        Some(p) => p,
        None => match job.direction {
            TransferDirection::Download => {
                if let Ok(meta) = std::fs::symlink_metadata(&job.local_path) {
                    if meta.file_type().is_dir() {
                        let _ = tx
                            .send(WorkerEvent::BatchFinished {
                                results: vec![(
                                    id,
                                    BatchItemResult::Failed {
                                        error: format!(
                                            "Cannot overwrite local directory with file: {}",
                                            job.local_path.display()
                                        ),
                                        cancelled: false,
                                    },
                                )],
                            })
                            .await;
                        return;
                    }
                    if meta.file_type().is_symlink() {
                        let _ = tx
                            .send(WorkerEvent::BatchFinished {
                                results: vec![(
                                    id,
                                    BatchItemResult::Failed {
                                        error: "Refusing to overwrite symlink at destination"
                                            .to_string(),
                                        cancelled: false,
                                    },
                                )],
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
                    let can_resume =
                        meta.is_file() && job.source_size.is_some_and(|s| meta.len() < s);
                    let _ = tx
                        .send(WorkerEvent::Conflict {
                            info: ConflictInfo {
                                item_id: id,
                                direction: job.direction,
                                file_name: job.display_name,
                                source_size: job.source_size,
                                dest_size,
                                source_mtime: job.source_mtime,
                                dest_mtime,
                                can_resume,
                            },
                        })
                        .await;
                    return;
                }
                TransferConflictPolicy::Overwrite
            }
            TransferDirection::Upload => match session.stat_blocking(job.remote_path.clone()) {
                _ if cancel.load(Ordering::Acquire) => {
                    let _ = tx
                        .send(WorkerEvent::BatchFinished {
                            results: vec![(
                                id,
                                BatchItemResult::Failed {
                                    error: "Transfer cancelled".to_string(),
                                    cancelled: true,
                                },
                            )],
                        })
                        .await;
                    return;
                }
                Ok(Some(stat)) if stat.is_dir => {
                    let _ = tx
                        .send(WorkerEvent::BatchFinished {
                            results: vec![(
                                id,
                                BatchItemResult::Failed {
                                    error: format!(
                                        "Cannot overwrite remote directory with file: {}",
                                        job.remote_path
                                    ),
                                    cancelled: false,
                                },
                            )],
                        })
                        .await;
                    return;
                }
                Ok(Some(stat)) => {
                    let can_resume = job.source_size.is_some_and(|s| stat.size < s);
                    let _ = tx
                        .send(WorkerEvent::Conflict {
                            info: ConflictInfo {
                                item_id: id,
                                direction: job.direction,
                                file_name: job.display_name,
                                source_size: job.source_size,
                                dest_size: Some(stat.size),
                                source_mtime: job.source_mtime,
                                dest_mtime: stat.mtime,
                                can_resume,
                            },
                        })
                        .await;
                    return;
                }
                Ok(None) => TransferConflictPolicy::Overwrite,
                Err(error) => {
                    let _ = tx
                        .send(WorkerEvent::BatchFinished {
                            results: vec![(
                                id,
                                BatchItemResult::Failed {
                                    error,
                                    cancelled: false,
                                },
                            )],
                        })
                        .await;
                    return;
                }
            },
        },
    };

    let progress_tx = tx.clone();
    let result = match job.direction {
        TransferDirection::Download => {
            let dest_dir = job
                .local_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            session.download_file_streaming(
                job.remote_path,
                dest_dir,
                resolved_policy,
                job.source_size,
                job.source_mtime,
                Arc::clone(&cancel),
                |progress| {
                    let _ = progress_tx.try_send(WorkerEvent::Progress { id, progress });
                },
            )
        }
        TransferDirection::Upload => session.upload_file_streaming(
            job.local_path,
            job.remote_path,
            resolved_policy,
            Arc::clone(&cancel),
            |progress| {
                let _ = progress_tx.try_send(WorkerEvent::Progress { id, progress });
            },
        ),
    };

    let item_res = match result {
        Ok(outcome) => BatchItemResult::Completed(outcome),
        Err(error) => {
            let cancelled =
                cancel.load(Ordering::Acquire) || error.eq_ignore_ascii_case("Transfer cancelled");
            BatchItemResult::Failed { error, cancelled }
        }
    };
    let _ = tx
        .send(WorkerEvent::BatchFinished {
            results: vec![(id, item_res)],
        })
        .await;
}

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
        self.push_transfer_with_override(
            direction,
            local_path,
            remote_path,
            display_name,
            total,
            source_mtime,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_transfer_with_override(
        &mut self,
        direction: TransferDirection,
        local_path: PathBuf,
        remote_path: String,
        display_name: String,
        total: Option<u64>,
        source_mtime: Option<u64>,
        conflict_override: Option<TransferConflictPolicy>,
    ) {
        let id = Uuid::new_v4();
        let idx = self.queue.len();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        self.dispatch.push_job(QueuedTransferJob {
            id,
            direction,
            local_path: local_path.clone(),
            remote_path: remote_path.clone(),
            display_name: display_name.clone(),
            source_size: total,
            source_mtime,
            cancel_flag: Arc::clone(&cancel_flag),
            conflict_override,
        });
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
            cancel_flag,
            conflict_override,
            detail: None,
        });
        self.queue_index.insert(id, idx);
        self.queue_counts.inc(&TransferStatus::Queued);
    }

    fn dispatch_existing_item(&mut self, idx: usize) {
        let item = &mut self.queue[idx];
        item.transferred = 0;
        item.speed_bps = 0.0;
        item.detail = None;
        item.cancel_flag = Arc::new(AtomicBool::new(false));
        self.dispatch.push_job(QueuedTransferJob {
            id: item.id,
            direction: item.direction,
            local_path: item.local_path.clone(),
            remote_path: item.remote_path.clone(),
            display_name: item.display_name.clone(),
            source_size: item.total,
            source_mtime: item.source_mtime,
            cancel_flag: Arc::clone(&item.cancel_flag),
            conflict_override: item.conflict_override,
        });
    }

    pub(super) fn requeue_transfer_item(&mut self, item_id: Uuid) {
        if let Some(&idx) = self.queue_index.get(&item_id)
            && idx < self.queue.len()
        {
            self.set_item_status(idx, TransferStatus::Queued);
            self.queue[idx].conflict_override = None;
            self.dispatch_existing_item(idx);
        }
    }

    pub(super) fn retry_all_failed_transfers(&mut self, cx: &mut Context<Self>) {
        for idx in 0..self.queue.len() {
            if matches!(self.queue[idx].status, TransferStatus::Failed(_)) {
                self.set_item_status(idx, TransferStatus::Queued);
                self.queue[idx].conflict_override = None;
                self.dispatch_existing_item(idx);
            }
        }
        self.pump_queue(cx);
        cx.emit(SftpViewEvent::StateChanged);
        cx.notify();
    }

    pub(super) fn pump_queue(&mut self, _cx: &mut Context<Self>) {
        self.dispatch.sync_config(
            self.queue_paused,
            self.max_concurrent_transfers(),
            self.default_conflict_policy,
        );
        self.dispatch.wake_workers();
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
                WorkerEvent::BatchStarted { ids } => {
                    for id in ids {
                        if let Some(&idx) = self.queue_index.get(&id)
                            && idx < self.queue.len()
                            && self.queue[idx].status == TransferStatus::Queued
                        {
                            self.set_item_status(idx, TransferStatus::Running);
                        }
                    }
                }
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
                WorkerEvent::Conflict { info } => {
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
                    state_changed = true;
                }
                WorkerEvent::BatchFinished { results } => {
                    state_changed = true;
                    for (id, item_res) in results {
                        let Some(&idx) = self.queue_index.get(&id) else {
                            continue;
                        };
                        if idx >= self.queue.len() {
                            continue;
                        }
                        match item_res {
                            BatchItemResult::Completed(outcome) => {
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
                                        notes.push(format!("reconnected ×{}", outcome.retries));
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
                                        TransferDirection::Download => {
                                            self.pending_local_refresh = true
                                        }
                                        TransferDirection::Upload => {
                                            self.pending_remote_refresh = true
                                        }
                                    }
                                }
                            }
                            BatchItemResult::Failed { error, cancelled } => {
                                let name = self.queue[idx].display_name.clone();
                                if cancelled {
                                    self.set_item_status(idx, TransferStatus::Cancelled);
                                    self.queue[idx].detail = Some("Cancelled".to_string());
                                    self.push_log(LogLevel::Warn, format!("CANCELLED {name}"));
                                } else {
                                    self.set_item_status(idx, TransferStatus::Failed(error.clone()));
                                    self.queue[idx].detail = Some(error.clone());
                                    // Always log individual failures immediately even in batch mode.
                                    self.push_log(
                                        LogLevel::Error,
                                        format!("FAILED {name}: {error}"),
                                    );
                                }
                            }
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
            // Reset batch-scoped "Apply to all" once the batch finishes back to the configured pref.
            self.default_conflict_policy = parse_default_conflict_policy(&self.prefs.conflict_policy);
            self.dispatch.sync_config(
                self.queue_paused,
                self.max_concurrent_transfers(),
                self.default_conflict_policy,
            );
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

        let target_indices: Vec<usize> = if apply_all {
            (0..self.queue.len())
                .filter(|&idx| {
                    self.queue[idx].id == item_id
                        || self.queue[idx].status == TransferStatus::AwaitingConflict
                })
                .collect()
        } else {
            self.queue_index
                .get(&item_id)
                .copied()
                .filter(|&idx| idx < self.queue.len())
                .into_iter()
                .collect()
        };

        let mut need_pump = false;
        for idx in target_indices {
            self.queue[idx].conflict_override = Some(policy);
            if self.queue[idx].status == TransferStatus::AwaitingConflict {
                if policy == TransferConflictPolicy::Skip {
                    let name = self.queue[idx].display_name.clone();
                    self.set_item_status(idx, TransferStatus::Skipped);
                    self.queue[idx].detail = Some("Skipped (already exists)".to_string());
                    if let Some(batch) = self.batch_log.as_mut() {
                        batch.record_skip();
                    } else {
                        self.push_log(LogLevel::Warn, format!("SKIP {name} (already exists)"));
                    }
                } else {
                    self.set_item_status(idx, TransferStatus::Queued);
                    self.dispatch_existing_item(idx);
                    need_pump = true;
                }
            }
        }

        self.conflict_apply_all = false;
        self.advance_pending_conflict(cx);
        if need_pump {
            self.pump_queue(cx);
        }
        let all_idle = self.queue_counts.active() == 0
            && self.remote_scans_in_flight == 0
            && self.local_scans_in_flight == 0;
        if all_idle && self.active_conflict.is_none() && self.pending_conflicts.is_empty() {
            self.default_conflict_policy = parse_default_conflict_policy(&self.prefs.conflict_policy);
            self.dispatch.sync_config(
                self.queue_paused,
                self.max_concurrent_transfers(),
                self.default_conflict_policy,
            );
            if let Some(batch) = self.batch_log.take()
                && let Some(line) = batch.format_final_line()
            {
                self.push_log(LogLevel::Success, line);
            }
        }
        cx.emit(SftpViewEvent::StateChanged);
        cx.notify();
    }

    pub(super) fn cancel_all_active_transfers(&mut self, cx: &mut Context<Self>) {
        let mut cancelled_any = false;
        self.dispatch.clear_pending();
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
        self.dispatch.clear_pending();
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
        self.active_conflict = None;
        self.pending_conflicts.clear();
        self.default_conflict_policy = parse_default_conflict_policy(&self.prefs.conflict_policy);
        self.batch_log = None;
        self.queue_paused = false;
        self.dispatch.sync_config(
            false,
            self.max_concurrent_transfers(),
            self.default_conflict_policy,
        );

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wake_workers_targets_only_active_slots_so_inactive_slots_cannot_steal_tokens() {
        let dispatch = TransferDispatchState::new(4, None);

        // Repeatedly wake active slots while inactive slots 4..8 never drain.
        for _ in 0..3 {
            dispatch.wake_workers();
            for (slot, rx) in dispatch.slot_wake_rx.iter().enumerate().take(4) {
                assert!(
                    rx.try_recv().is_ok(),
                    "active worker slot {slot} must receive a wake token"
                );
            }
            for (slot, rx) in dispatch.slot_wake_rx.iter().enumerate().skip(4) {
                assert!(
                    rx.try_recv().is_err(),
                    "inactive worker slot {slot} must not steal wake tokens"
                );
            }
        }

        // Raising concurrency to 6 wakes slots 0..6 and still leaves 6..8 idle.
        dispatch.sync_config(false, 6, None);
        dispatch.wake_workers();
        for rx in dispatch.slot_wake_rx.iter().take(6) {
            assert!(rx.try_recv().is_ok());
        }
        for rx in dispatch.slot_wake_rx.iter().skip(6) {
            assert!(rx.try_recv().is_err());
        }
    }
}
