//! Central MCP broker coordinating shared terminal grants, client pairing, human-in-the-loop
//! approval queues, execution dispatch, audit logging, and instant per-pane / global revocation.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fjord_ssh::ExecOptions;
use fjord_term::TerminalMcpHandle;
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::sync::oneshot;
use uuid::Uuid;

use super::local_exec::{
    LocalFileReadOutcome, exec_local_command, read_local_file, read_local_file_detailed,
    shell_single_quote, write_local_file,
};
use super::policy::{
    DiffLine, LocalProtectedPaths, PolicyVerdict, SUDO_ATOMIC_INSTALL_SCRIPT,
    command_supports_sudo_stdin, command_uses_sudo, compact_diff_hunks, compute_line_diff,
    evaluate_command, evaluate_file_edit, evaluate_read_file, format_for_approval_display,
    resolve_local_path, sanitize_mcp_output, sanitize_single_line_label,
};
use super::protocol::{
    JsonRpcRequest, JsonRpcResponse, initialize_result, tool_definitions, tool_text_result,
};
use super::{
    ApprovalDecision, ApprovalKind, AuditEntry, AuditOutcome, FileEditExistingState,
    McpPolicyConfig, PendingApproval, SessionTargetKind, SharedSessionInfo,
};

const MAX_AUDIT_ENTRIES: usize = 200;
const APPROVAL_WAIT_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_DIFF_LINES_FOR_APPROVAL: usize = 5_000;

/// OS-verified + self-reported identity of a connected local MCP bridge client.
#[derive(Debug, Clone)]
pub struct ClientContext {
    pub client_id: Uuid,
    pub client_name: String,
    pub peer_pid: Option<u32>,
    pub peer_exe: Option<String>,
    pub parent_pid: Option<u32>,
    pub parent_exe: Option<String>,
    /// Set to `true` by the transport when the client socket closes or the MCP server stops.
    pub disconnected: Arc<AtomicBool>,
    /// Set to `true` after a pairing rejection so the transport closes the connection immediately.
    pub pairing_rejected: bool,
}

impl ClientContext {
    pub fn display_label(&self) -> String {
        match self.parent_pid.or(self.peer_pid) {
            Some(pid) => format!("{} (PID {pid})", self.client_name),
            None => self.client_name.clone(),
        }
    }
}

struct SharedSessionEntry {
    pane_id: Uuid,
    kind: SessionTargetKind,
    label: String,
    handle: TerminalMcpHandle,
    expires_at: Instant,
    allow_readonly_auto_approve: bool,
    active_ops: usize,
}

struct QueuedApproval {
    approval: PendingApproval,
    reply_tx: oneshot::Sender<ApprovalDecision>,
}

struct BrokerState {
    config: McpPolicyConfig,
    paired_clients: HashSet<Uuid>,
    sessions: HashMap<Uuid, SharedSessionEntry>,
    pending_approvals: VecDeque<QueuedApproval>,
    /// Maps `op_id -> (pane_id, cancel_flag)` so revoking a single pane cancels its running ops.
    active_cancels: HashMap<Uuid, (Uuid, Arc<AtomicBool>)>,
    audit_log: VecDeque<AuditEntry>,
    ui_waiters: Vec<async_channel::Sender<()>>,
    last_pairing_denial: Option<Instant>,
}

/// Process-wide coordinator bridging the background MCP socket server with Fjord GPUI windows.
pub struct McpBroker {
    state: Mutex<BrokerState>,
    revision: AtomicU64,
}

static GLOBAL_BROKER: OnceLock<Arc<McpBroker>> = OnceLock::new();

/// Access the process-wide `McpBroker`.
pub fn global_broker() -> Arc<McpBroker> {
    Arc::clone(GLOBAL_BROKER.get_or_init(|| Arc::new(McpBroker::new())))
}

impl McpBroker {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(BrokerState {
                config: McpPolicyConfig::default(),
                paired_clients: HashSet::new(),
                sessions: HashMap::new(),
                pending_approvals: VecDeque::new(),
                active_cancels: HashMap::new(),
                audit_log: VecDeque::with_capacity(MAX_AUDIT_ENTRIES),
                ui_waiters: Vec::new(),
                last_pairing_denial: None,
            }),
            revision: AtomicU64::new(1),
        }
    }

    /// Subscribe a GPUI window to wake immediately whenever MCP state or pending approvals change.
    pub fn subscribe_ui(&self) -> async_channel::Receiver<()> {
        let (tx, rx) = async_channel::bounded(8);
        let mut st = self.state.lock();
        st.ui_waiters.retain(|w| !w.is_closed());
        st.ui_waiters.push(tx);
        rx
    }

    pub fn notify_ui(&self) {
        self.revision.fetch_add(1, Ordering::Release);
        let mut st = self.state.lock();
        st.ui_waiters.retain(|tx| !tx.is_closed());
        for tx in &st.ui_waiters {
            let _ = tx.try_send(());
        }
    }

    /// Apply updated machine-local MCP settings from `LocalAppConfig`.
    pub fn update_config(&self, cfg: McpPolicyConfig) {
        let should_revoke_all = !cfg.enabled;
        let disallow_local = !cfg.allow_local_sessions;
        let disallow_ro = !cfg.allow_readonly_auto_approve;

        let mut local_panes_to_revoke = Vec::new();
        {
            let mut st = self.state.lock();
            st.config = cfg;
            if disallow_local {
                for (&pane_id, s) in &st.sessions {
                    if s.kind == SessionTargetKind::Local {
                        local_panes_to_revoke.push(pane_id);
                    }
                }
            }
            if disallow_ro {
                for s in st.sessions.values_mut() {
                    s.allow_readonly_auto_approve = false;
                }
            }
        }
        if should_revoke_all {
            self.revoke_all("MCP server disabled in settings");
        } else {
            for pane_id in local_panes_to_revoke {
                self.revoke_session(pane_id);
            }
            self.notify_ui();
        }
    }

    pub fn config(&self) -> McpPolicyConfig {
        self.state.lock().config.clone()
    }

    fn protected_paths(&self) -> LocalProtectedPaths {
        let cfg = self.config();
        let mut dirs_list = vec![cfg.vault_dir];
        if let Some(cfg_dir) = dirs::config_dir() {
            dirs_list.push(cfg_dir.join("Fjord"));
        }
        if let Ok(run_dir) = crate::ipc::ipc_runtime_dir() {
            dirs_list.push(run_dir);
        }
        if let Some(data_dir) = dirs::data_local_dir() {
            dirs_list.push(data_dir.join("Fjord"));
        }
        LocalProtectedPaths::from_dirs(dirs_list)
    }

    /// Share an open terminal pane with MCP for `duration`.
    pub fn share_session(
        &self,
        pane_id: Uuid,
        kind: SessionTargetKind,
        label: String,
        handle: TerminalMcpHandle,
        duration: Duration,
        allow_readonly_auto_approve: bool,
    ) -> Result<(), String> {
        {
            let mut st = self.state.lock();
            if !st.config.enabled {
                return Err(
                    "MCP server is disabled. Enable it in Settings → MCP Server first.".to_string(),
                );
            }
            if kind == SessionTargetKind::Local && !st.config.allow_local_sessions {
                return Err(
                    "Sharing local terminal tabs is disabled in Settings → MCP Server.".to_string(),
                );
            }
            let effective_ro =
                allow_readonly_auto_approve && st.config.allow_readonly_auto_approve;
            st.sessions.insert(
                pane_id,
                SharedSessionEntry {
                    pane_id,
                    kind,
                    label: sanitize_single_line_label(&label, 128),
                    handle,
                    expires_at: Instant::now() + duration,
                    allow_readonly_auto_approve: effective_ro,
                    active_ops: 0,
                },
            );
        }
        self.notify_ui();
        Ok(())
    }

    /// Toggle read-only auto-approve on an already-shared pane.
    pub fn set_session_readonly_auto_approve(&self, pane_id: Uuid, enabled: bool) {
        {
            let mut st = self.state.lock();
            let allowed = st.config.allow_readonly_auto_approve;
            if let Some(entry) = st.sessions.get_mut(&pane_id) {
                entry.allow_readonly_auto_approve = enabled && allowed;
            }
        }
        self.notify_ui();
    }

    /// Revoke MCP access for a single pane, cancel all active operations targeting it, and deny
    /// any pending approvals targeting it.
    pub fn revoke_session(&self, pane_id: Uuid) {
        let mut denied_senders = Vec::new();
        let mut pane_cancels = Vec::new();
        {
            let mut st = self.state.lock();
            st.sessions.remove(&pane_id);
            for (op_pane, flag) in st.active_cancels.values() {
                if *op_pane == pane_id {
                    pane_cancels.push(Arc::clone(flag));
                }
            }
            let mut kept = VecDeque::new();
            while let Some(item) = st.pending_approvals.pop_front() {
                let targets_pane = match &item.approval.kind {
                    ApprovalKind::RunCommand { pane_id: p, .. }
                    | ApprovalKind::ReadFile { pane_id: p, .. }
                    | ApprovalKind::FileEdit { pane_id: p, .. } => *p == pane_id,
                    ApprovalKind::ClientPairing { .. } => false,
                };
                if targets_pane {
                    denied_senders.push(item.reply_tx);
                } else {
                    kept.push_back(item);
                }
            }
            st.pending_approvals = kept;
        }
        for flag in pane_cancels {
            flag.store(true, Ordering::SeqCst);
        }
        for tx in denied_senders {
            let _ = tx.send(ApprovalDecision::Denied {
                reason: "Session sharing was revoked by user".to_string(),
            });
        }
        self.notify_ui();
    }

    /// Emergency kill switch & Vault Auto-Lock hook: revokes every grant, cancels all running
    /// commands, clears paired clients, and denies all pending approvals.
    pub fn revoke_all(&self, reason: &str) {
        let mut denied_senders = Vec::new();
        let cancels: Vec<Arc<AtomicBool>>;
        {
            let mut st = self.state.lock();
            st.sessions.clear();
            st.paired_clients.clear();
            while let Some(item) = st.pending_approvals.pop_front() {
                denied_senders.push(item.reply_tx);
            }
            cancels = st
                .active_cancels
                .values()
                .map(|(_, flag)| Arc::clone(flag))
                .collect();
        }
        for flag in cancels {
            flag.store(true, Ordering::SeqCst);
        }
        for tx in denied_senders {
            let _ = tx.send(ApprovalDecision::Denied {
                reason: reason.to_string(),
            });
        }
        self.notify_ui();
    }

    /// Prune expired or exited shared sessions and return snapshots of active shared sessions.
    pub fn list_shared_sessions(&self) -> Vec<SharedSessionInfo> {
        let now = Instant::now();
        let mut expired = false;
        let out = {
            let mut st = self.state.lock();
            let before = st.sessions.len();
            st.sessions
                .retain(|_, s| s.expires_at > now && !s.handle.is_exited());
            if st.sessions.len() != before {
                expired = true;
            }
            st.sessions
                .values()
                .map(|s| SharedSessionInfo {
                    pane_id: s.pane_id,
                    kind: s.kind,
                    label: s.label.clone(),
                    cwd: if s.kind == SessionTargetKind::Local {
                        s.handle
                            .working_dir()
                            .map(|p| p.to_string_lossy().into_owned())
                    } else {
                        None
                    },
                    expires_at: s.expires_at,
                    allow_readonly_auto_approve: s.allow_readonly_auto_approve,
                    active_ops: s.active_ops,
                })
                .collect()
        };
        if expired {
            self.notify_ui();
        }
        out
    }

    pub fn shared_session_info(&self, pane_id: Uuid) -> Option<SharedSessionInfo> {
        self.list_shared_sessions()
            .into_iter()
            .find(|s| s.pane_id == pane_id)
    }

    pub fn active_operation_count(&self) -> usize {
        self.state.lock().active_cancels.len()
    }

    /// Peek at the front pending approval (if any) for the GPUI window to render.
    pub fn peek_pending_approval(&self) -> Option<(Uuid, String, ApprovalKind)> {
        let st = self.state.lock();
        st.pending_approvals.front().map(|q| {
            (
                q.approval.id,
                q.approval.client_label.clone(),
                q.approval.kind.clone(),
            )
        })
    }

    /// Returns `true` if `approval_id` is still waiting in the pending queue.
    pub fn is_approval_pending(&self, approval_id: Uuid) -> bool {
        self.state
            .lock()
            .pending_approvals
            .iter()
            .any(|q| q.approval.id == approval_id)
    }

    /// Resolve a pending approval by ID from Fjord's GPUI modal.
    pub fn resolve_approval(&self, approval_id: Uuid, decision: ApprovalDecision) {
        let removed = {
            let mut st = self.state.lock();
            if let Some(pos) = st
                .pending_approvals
                .iter()
                .position(|q| q.approval.id == approval_id)
            {
                st.pending_approvals.remove(pos)
            } else {
                None
            }
        };
        if let Some(item) = removed {
            let _ = item.reply_tx.send(decision);
        }
        self.notify_ui();
    }

    /// Snapshot of recent MCP activity audit entries (newest first).
    pub fn audit_entries(&self) -> Vec<AuditEntry> {
        let st = self.state.lock();
        st.audit_log.iter().rev().cloned().collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        client_label: &str,
        target_kind: Option<SessionTargetKind>,
        target_label: impl Into<String>,
        tool: impl Into<String>,
        summary: impl Into<String>,
        outcome: AuditOutcome,
        detail: Option<String>,
    ) {
        {
            let mut st = self.state.lock();
            if st.audit_log.len() >= MAX_AUDIT_ENTRIES {
                st.audit_log.pop_front();
            }
            st.audit_log.push_back(AuditEntry {
                timestamp_utc: format_utc_hms_now(),
                client_label: sanitize_single_line_label(client_label, 96),
                target_kind,
                target_label: sanitize_single_line_label(&target_label.into(), 128),
                tool: tool.into(),
                summary: summary.into(),
                outcome,
                detail,
            });
        }
        self.notify_ui();
    }

    fn request_user_approval(
        &self,
        client_label: &str,
        disconnected: &AtomicBool,
        kind: ApprovalKind,
    ) -> ApprovalDecision {
        let (tx, rx) = oneshot::channel();
        let id = Uuid::new_v4();
        {
            let mut st = self.state.lock();
            st.pending_approvals.push_back(QueuedApproval {
                approval: PendingApproval {
                    id,
                    client_label: client_label.to_string(),
                    kind,
                },
                reply_tx: tx,
            });
        }
        self.notify_ui();

        let deadline = Instant::now() + APPROVAL_WAIT_TIMEOUT;
        let mut rx = rx;
        loop {
            match rx.try_recv() {
                Ok(decision) => return decision,
                Err(oneshot::error::TryRecvError::Closed) => {
                    return ApprovalDecision::Denied {
                        reason: "Approval prompt was cancelled".to_string(),
                    };
                }
                Err(oneshot::error::TryRecvError::Empty) => {
                    if disconnected.load(Ordering::Relaxed) || Instant::now() >= deadline {
                        let mut st = self.state.lock();
                        if let Some(pos) = st
                            .pending_approvals
                            .iter()
                            .position(|q| q.approval.id == id)
                        {
                            st.pending_approvals.remove(pos);
                        }
                        drop(st);
                        self.notify_ui();
                        return ApprovalDecision::Denied {
                            reason: if disconnected.load(Ordering::Relaxed) {
                                "MCP client disconnected while waiting for approval".to_string()
                            } else {
                                "Approval timed out waiting for user response in Fjord".to_string()
                            },
                        };
                    }
                    std::thread::sleep(Duration::from_millis(30));
                }
            }
        }
    }

    /// Clean up a disconnected MCP client's pairing state.
    pub fn on_client_disconnected(&self, client_id: Uuid) {
        let mut st = self.state.lock();
        st.paired_clients.remove(&client_id);
    }

    /// Handle a single JSON-RPC 2.0 MCP request from a connected client.
    pub fn handle_rpc(
        &self,
        client: &mut ClientContext,
        req: JsonRpcRequest,
    ) -> Option<JsonRpcResponse> {
        let id = req.id.clone();
        if id.is_none() && req.method.starts_with("notifications/") {
            return None;
        }

        if req.jsonrpc != "2.0" {
            return Some(JsonRpcResponse::err(id, -32600, "Unsupported jsonrpc version"));
        }

        match req.method.as_str() {
            "initialize" => {
                if let Some(name) = req
                    .params
                    .get("clientInfo")
                    .and_then(|ci| ci.get("name"))
                    .and_then(Value::as_str)
                {
                    let clean = sanitize_single_line_label(name, 64);
                    if !clean.is_empty() {
                        client.client_name = clean;
                    }
                }
                Some(JsonRpcResponse::ok(
                    id,
                    initialize_result(env!("CARGO_PKG_VERSION")),
                ))
            }
            "ping" => Some(JsonRpcResponse::ok(id, json!({}))),
            "tools/list" => Some(JsonRpcResponse::ok(id, tool_definitions())),
            "tools/call" => {
                let res = self.handle_tool_call(client, &req.params);
                Some(JsonRpcResponse::ok(id, res))
            }
            other => Some(JsonRpcResponse::err(
                id,
                -32601,
                format!("Method not found: {other}"),
            )),
        }
    }

    fn ensure_client_paired(&self, client: &mut ClientContext) -> Result<(), String> {
        if !self.config().enabled {
            return Err(
                "Fjord MCP Server is disabled. Enable it in Fjord → Settings → MCP Server."
                    .to_string(),
            );
        }
        if client.pairing_rejected {
            return Err("Client connection was previously denied in Fjord.".to_string());
        }
        if self.state.lock().paired_clients.contains(&client.client_id) {
            return Ok(());
        }
        // Anti-spam cooldown after a pairing denial (2 s).
        if let Some(last_denied) = self.state.lock().last_pairing_denial
            && last_denied.elapsed() < Duration::from_secs(2)
        {
            client.pairing_rejected = true;
            return Err("Pairing temporarily rate-limited after denial.".to_string());
        }

        let client_label = client.display_label();
        match self.request_user_approval(
            &client_label,
            &client.disconnected,
            ApprovalKind::ClientPairing {
                client_name: client.client_name.clone(),
                peer_pid: client.peer_pid,
                peer_exe: client.peer_exe.clone(),
                parent_pid: client.parent_pid,
                parent_exe: client.parent_exe.clone(),
            },
        ) {
            ApprovalDecision::Approved { .. } => {
                self.state.lock().paired_clients.insert(client.client_id);
                self.record_audit(
                    &client_label,
                    None,
                    "Fjord MCP",
                    "client_pair",
                    format!("Paired client {client_label}"),
                    AuditOutcome::Approved,
                    client.parent_exe.clone().or_else(|| client.peer_exe.clone()),
                );
                Ok(())
            }
            ApprovalDecision::Denied { reason } => {
                client.pairing_rejected = true;
                self.state.lock().last_pairing_denial = Some(Instant::now());
                self.record_audit(
                    &client_label,
                    None,
                    "Fjord MCP",
                    "client_pair",
                    format!("Rejected client {client_label}"),
                    AuditOutcome::Denied,
                    Some(reason.clone()),
                );
                Err(format!("Client connection denied in Fjord: {reason}"))
            }
        }
    }

    fn lookup_shared_session(
        &self,
        session_id_str: &str,
    ) -> Result<(Uuid, SessionTargetKind, String, TerminalMcpHandle, bool), String> {
        let pane_id = Uuid::parse_str(session_id_str.trim())
            .map_err(|_| "Invalid `session_id` UUID".to_string())?;
        let now = Instant::now();
        let mut st = self.state.lock();
        if let Some(entry) = st.sessions.get(&pane_id) {
            if entry.expires_at <= now || entry.handle.is_exited() {
                st.sessions.remove(&pane_id);
                return Err(
                    "Session grant has expired or the terminal exited. Re-share the pane in Fjord."
                        .to_string(),
                );
            }
            Ok((
                entry.pane_id,
                entry.kind,
                entry.label.clone(),
                entry.handle.clone(),
                entry.allow_readonly_auto_approve && st.config.allow_readonly_auto_approve,
            ))
        } else {
            Err(
                "Session is not shared with MCP. Click 'Share with MCP' on the desired pane in Fjord."
                    .to_string(),
            )
        }
    }

    fn handle_tool_call(&self, client: &mut ClientContext, params: &Value) -> Value {
        if let Err(err) = self.ensure_client_paired(client) {
            return tool_text_result(err, true);
        }
        let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
            return tool_text_result("Missing tool `name`", true);
        };
        let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
        let client_label = client.display_label();
        let disc = Arc::clone(&client.disconnected);

        match tool_name {
            "list_shared_sessions" => self.tool_list_shared_sessions(&client_label),
            "read_terminal_output" => self.tool_read_terminal_output(&client_label, &args),
            "run_command" => self.tool_run_command(&client_label, &disc, &args),
            "read_file" => self.tool_read_file(&client_label, &disc, &args),
            "propose_file_edit" => self.tool_propose_file_edit(&client_label, &disc, &args),
            other => tool_text_result(format!("Unknown MCP tool `{other}`"), true),
        }
    }

    fn tool_list_shared_sessions(&self, client_label: &str) -> Value {
        let sessions = self.list_shared_sessions();
        let items: Vec<Value> = sessions
            .iter()
            .map(|s| {
                json!({
                    "session_id": s.pane_id.to_string(),
                    "target_type": s.kind.as_str(),
                    "label": s.label,
                    "cwd": s.cwd,
                    "remaining_secs": s.remaining_secs(),
                    "readonly_auto_approve": s.allow_readonly_auto_approve,
                    "active_operations": s.active_ops,
                })
            })
            .collect();
        self.record_audit(
            client_label,
            None,
            "Fjord MCP",
            "list_shared_sessions",
            format!("Listed {} shared session(s)", items.len()),
            AuditOutcome::AutoApproved,
            None,
        );
        let payload = json!({
            "shared_sessions": items,
            "note": if items.is_empty() {
                "No terminal panes are currently shared. Ask the user to click 'Share with MCP' on a pane in Fjord."
            } else {
                "Only explicitly shared panes are listed."
            }
        });
        tool_text_result(
            serde_json::to_string_pretty(&payload).unwrap_or_default(),
            false,
        )
    }

    fn tool_read_terminal_output(&self, client_label: &str, args: &Value) -> Value {
        let Some(sid) = args.get("session_id").and_then(Value::as_str) else {
            return tool_text_result("Missing required `session_id`", true);
        };
        let lines = args
            .get("lines")
            .and_then(Value::as_u64)
            .unwrap_or(100)
            .clamp(1, 500) as usize;
        let (_pane_id, kind, label, handle, _ro_auto) = match self.lookup_shared_session(sid) {
            Ok(v) => v,
            Err(err) => return tool_text_result(err, true),
        };
        let raw = handle.recent_output(lines);
        let (clean, truncated) = sanitize_mcp_output(&raw, 64 * 1024);
        self.record_audit(
            client_label,
            Some(kind),
            label.clone(),
            "read_terminal_output",
            format!("Read last {lines} lines"),
            AuditOutcome::AutoApproved,
            None,
        );
        let payload = json!({
            "target_type": kind.as_str(),
            "target_label": label,
            "lines_requested": lines,
            "truncated": truncated,
            "untrusted_terminal_output": clean,
        });
        tool_text_result(
            serde_json::to_string_pretty(&payload).unwrap_or_default(),
            false,
        )
    }

    fn tool_run_command(
        &self,
        client_label: &str,
        disconnected: &AtomicBool,
        args: &Value,
    ) -> Value {
        let Some(sid) = args.get("session_id").and_then(Value::as_str) else {
            return tool_text_result("Missing required `session_id`", true);
        };
        let Some(command) = args.get("command").and_then(Value::as_str) else {
            return tool_text_result("Missing required `command`", true);
        };
        let reason = args
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if reason.is_empty() {
            return tool_text_result("Missing required non-empty `reason`", true);
        }
        let timeout_secs = args
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(30)
            .clamp(1, 120);

        let (pane_id, kind, label, handle, session_ro_auto) =
            match self.lookup_shared_session(sid) {
                Ok(v) => v,
                Err(err) => return tool_text_result(err, true),
            };
        let is_local = kind == SessionTargetKind::Local;
        let cwd: Option<PathBuf> = if is_local { handle.working_dir() } else { None };
        let resolved_cwd = cwd.as_ref().map(|p| p.to_string_lossy().into_owned());
        let protected = self.protected_paths();
        let verdict = evaluate_command(command, is_local, cwd.as_deref(), &protected);
        let uses_sudo = command_uses_sudo(command);
        let allows_sudo_password_input = command_supports_sudo_stdin(command);
        let (command_display, had_hidden_chars) = format_for_approval_display(command);
        let audit_summary = command_display.replace('\n', " ⏎ ");

        let (sudo_password, audit_outcome) = match verdict {
            PolicyVerdict::HardDenied { reason: deny_reason } => {
                self.record_audit(
                    client_label,
                    Some(kind),
                    label,
                    "run_command",
                    audit_summary,
                    AuditOutcome::HardDenied,
                    Some(deny_reason.clone()),
                );
                return tool_text_result(
                    format!("Blocked by Fjord security policy: {deny_reason}"),
                    true,
                );
            }
            PolicyVerdict::SafeReadOnly if session_ro_auto && !uses_sudo => {
                (None, AuditOutcome::AutoApproved)
            }
            PolicyVerdict::SafeReadOnly | PolicyVerdict::RequiresApproval { .. } => {
                let is_safe_ro = matches!(verdict, PolicyVerdict::SafeReadOnly);
                let policy_note = match &verdict {
                    PolicyVerdict::SafeReadOnly => {
                        "Classified as safe read-only command (manual approval required because read-only auto-approve is off for this session).".to_string()
                    }
                    PolicyVerdict::RequiresApproval { reason } => reason.clone(),
                    PolicyVerdict::HardDenied { .. } => unreachable!(),
                };
                let can_enable_readonly_auto =
                    is_safe_ro && !uses_sudo && self.config().allow_readonly_auto_approve;
                match self.request_user_approval(
                    client_label,
                    disconnected,
                    ApprovalKind::RunCommand {
                        pane_id,
                        target_kind: kind,
                        target_label: label.clone(),
                        resolved_cwd,
                        command_display,
                        had_hidden_chars,
                        reason: sanitize_single_line_label(reason, 256),
                        uses_sudo,
                        allows_sudo_password_input,
                        policy_note,
                        can_enable_readonly_auto,
                    },
                ) {
                    ApprovalDecision::Approved {
                        sudo_password,
                        enable_readonly_auto_approve,
                    } => {
                        if enable_readonly_auto_approve && can_enable_readonly_auto {
                            self.set_session_readonly_auto_approve(pane_id, true);
                        }
                        let effective_pwd = if allows_sudo_password_input {
                            sudo_password
                        } else {
                            None
                        };
                        (effective_pwd, AuditOutcome::Approved)
                    }
                    ApprovalDecision::Denied { reason: deny_reason } => {
                        self.record_audit(
                            client_label,
                            Some(kind),
                            label,
                            "run_command",
                            audit_summary,
                            AuditOutcome::Denied,
                            Some(deny_reason.clone()),
                        );
                        return tool_text_result(
                            format!("Command denied by user: {deny_reason}"),
                            true,
                        );
                    }
                }
            }
        };

        if let Err(err) = self.lookup_shared_session(sid) {
            return tool_text_result(err, true);
        }

        let op_id = Uuid::new_v4();
        let cancel = Arc::new(AtomicBool::new(false));
        {
            let mut st = self.state.lock();
            st.active_cancels.insert(op_id, (pane_id, Arc::clone(&cancel)));
            if let Some(s) = st.sessions.get_mut(&pane_id) {
                s.active_ops += 1;
            }
        }
        self.notify_ui();

        let had_sudo_password = sudo_password.is_some();
        let opts = ExecOptions {
            timeout: Duration::from_secs(timeout_secs),
            max_stdout_bytes: 64 * 1024,
            max_stderr_bytes: 32 * 1024,
            sudo_password,
        };
        let exec_res = if is_local {
            exec_local_command(command, cwd.as_deref(), opts, Arc::clone(&cancel))
        } else {
            handle
                .exec_remote(command, opts, Arc::clone(&cancel))
                .map_err(|e| e.to_string())
        };

        {
            let mut st = self.state.lock();
            st.active_cancels.remove(&op_id);
            if let Some(s) = st.sessions.get_mut(&pane_id) {
                s.active_ops = s.active_ops.saturating_sub(1);
            }
        }
        self.notify_ui();

        match exec_res {
            Ok(out) => {
                let (clean_stdout, out_trunc) = sanitize_mcp_output(&out.stdout, 64 * 1024);
                let (clean_stderr, err_trunc) = sanitize_mcp_output(&out.stderr, 32 * 1024);
                let summary_detail = format!(
                    "exit={:?} timed_out={} cancelled={}",
                    out.exit_code, out.timed_out, out.cancelled
                );
                self.record_audit(
                    client_label,
                    Some(kind),
                    label.clone(),
                    "run_command",
                    audit_summary,
                    audit_outcome,
                    Some(summary_detail),
                );
                let stderr_lower = clean_stderr.to_ascii_lowercase();
                let sudo_auth_failed = uses_sudo
                    && out.exit_code != Some(0)
                    && (stderr_lower.contains("password")
                        || stderr_lower.contains("terminal")
                        || stderr_lower.contains("interactive authentication"));
                let sudo_hint: Option<&'static str> = if sudo_auth_failed && !allows_sudo_password_input {
                    Some(
                        "Fjord disabled local sudo password entry because this command chains operators (`&&`, `;`, `|`), uses quotes, or invokes a shell/interpreter. Re-run as a single standalone `sudo <binary> <args>` command (without chaining) so the user can enter their sudo password in Fjord's approval modal.",
                    )
                } else if sudo_auth_failed && !had_sudo_password {
                    Some(
                        "The sudo password field was left blank in Fjord's approval prompt. Re-run the command so the user can enter their sudo password in Fjord.",
                    )
                } else {
                    None
                };
                let mut payload = json!({
                    "target_type": kind.as_str(),
                    "target_label": label,
                    "exit_code": out.exit_code,
                    "signal": out.signal,
                    "timed_out": out.timed_out,
                    "cancelled": out.cancelled,
                    "truncated": out.truncated || out_trunc || err_trunc,
                    "untrusted_stdout": clean_stdout,
                    "untrusted_stderr": clean_stderr,
                });
                if let Some(hint) = sudo_hint
                    && let Some(obj) = payload.as_object_mut()
                {
                    obj.insert("fjord_hint".to_string(), json!(hint));
                }
                let is_err = out.cancelled || out.timed_out;
                tool_text_result(
                    serde_json::to_string_pretty(&payload).unwrap_or_default(),
                    is_err,
                )
            }
            Err(err) => {
                self.record_audit(
                    client_label,
                    Some(kind),
                    label,
                    "run_command",
                    audit_summary,
                    AuditOutcome::Error,
                    Some(err.clone()),
                );
                tool_text_result(format!("Command execution failed: {err}"), true)
            }
        }
    }

    fn tool_read_file(
        &self,
        client_label: &str,
        disconnected: &AtomicBool,
        args: &Value,
    ) -> Value {
        let Some(sid) = args.get("session_id").and_then(Value::as_str) else {
            return tool_text_result("Missing required `session_id`", true);
        };
        let Some(path) = args.get("path").and_then(Value::as_str) else {
            return tool_text_result("Missing required `path`", true);
        };
        let max_bytes = args
            .get("max_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(65_536)
            .clamp(1, 262_144) as usize;

        let (pane_id, kind, label, handle, session_ro_auto) =
            match self.lookup_shared_session(sid) {
                Ok(v) => v,
                Err(err) => return tool_text_result(err, true),
            };
        let is_local = kind == SessionTargetKind::Local;
        let cwd = if is_local { handle.working_dir() } else { None };
        let protected = self.protected_paths();

        // For remote SSH sessions, resolve the canonical path via SFTP `SSH_FXP_REALPATH`
        // BEFORE evaluating `is_sensitive_path` so remote symlinks cannot bypass sensitive-path checks.
        let remote_canon = if !is_local {
            handle.realpath_remote(path).ok()
        } else {
            None
        };
        let mut verdict = evaluate_read_file(
            path,
            is_local,
            cwd.as_deref(),
            &protected,
            remote_canon.as_deref(),
        );
        // Fail-closed: if remote SFTP `realpath` could not resolve the path, require manual approval.
        if !is_local && remote_canon.is_none() && matches!(verdict, PolicyVerdict::SafeReadOnly) {
            verdict = PolicyVerdict::RequiresApproval {
                reason: "Could not resolve canonical remote path via SFTP realpath".to_string(),
            };
        }

        let display_path = if is_local {
            resolve_local_path(path, cwd.as_deref())
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| path.to_string())
        } else {
            match &remote_canon {
                Some(c) if c != path => format!("{path} → {c}"),
                _ => path.to_string(),
            }
        };
        let safe_path_label = sanitize_single_line_label(&display_path, 256);

        let audit_outcome = match verdict {
            PolicyVerdict::HardDenied { reason } => {
                self.record_audit(
                    client_label,
                    Some(kind),
                    label,
                    "read_file",
                    safe_path_label,
                    AuditOutcome::HardDenied,
                    Some(reason.clone()),
                );
                return tool_text_result(
                    format!("Blocked by Fjord security policy: {reason}"),
                    true,
                );
            }
            PolicyVerdict::SafeReadOnly if session_ro_auto => AuditOutcome::AutoApproved,
            PolicyVerdict::SafeReadOnly | PolicyVerdict::RequiresApproval { .. } => {
                let policy_note = match &verdict {
                    PolicyVerdict::SafeReadOnly => {
                        "Read-only file inspection (manual approval required because read-only auto-approve is off for this session).".to_string()
                    }
                    PolicyVerdict::RequiresApproval { reason } => reason.clone(),
                    PolicyVerdict::HardDenied { .. } => unreachable!(),
                };
                match self.request_user_approval(
                    client_label,
                    disconnected,
                    ApprovalKind::ReadFile {
                        pane_id,
                        target_kind: kind,
                        target_label: label.clone(),
                        path: display_path.clone(),
                        policy_note,
                    },
                ) {
                    ApprovalDecision::Approved { .. } => AuditOutcome::Approved,
                    ApprovalDecision::Denied { reason } => {
                        self.record_audit(
                            client_label,
                            Some(kind),
                            label,
                            "read_file",
                            safe_path_label,
                            AuditOutcome::Denied,
                            Some(reason.clone()),
                        );
                        return tool_text_result(
                            format!("File read denied by user: {reason}"),
                            true,
                        );
                    }
                }
            }
        };

        // Re-verify session grant is still active after waiting for approval.
        if let Err(err) = self.lookup_shared_session(sid) {
            return tool_text_result(err, true);
        }

        let op_id = Uuid::new_v4();
        let cancel = Arc::new(AtomicBool::new(false));
        {
            let mut st = self.state.lock();
            st.active_cancels.insert(op_id, (pane_id, Arc::clone(&cancel)));
            if let Some(s) = st.sessions.get_mut(&pane_id) {
                s.active_ops += 1;
            }
        }
        self.notify_ui();

        let read_res = if is_local {
            read_local_file(path, cwd.as_deref(), max_bytes, &protected)
        } else {
            handle
                .read_remote_file(path, max_bytes)
                .map_err(|e| e.to_string())
        };

        {
            let mut st = self.state.lock();
            st.active_cancels.remove(&op_id);
            if let Some(s) = st.sessions.get_mut(&pane_id) {
                s.active_ops = s.active_ops.saturating_sub(1);
            }
        }
        self.notify_ui();

        match read_res {
            Ok(file) => {
                let text = String::from_utf8_lossy(&file.bytes).into_owned();
                self.record_audit(
                    client_label,
                    Some(kind),
                    label.clone(),
                    "read_file",
                    safe_path_label,
                    audit_outcome,
                    Some(format!("{} bytes", file.bytes.len())),
                );
                let payload = json!({
                    "target_type": kind.as_str(),
                    "target_label": label,
                    "path": path,
                    "bytes_read": file.bytes.len(),
                    "total_size": file.total_size,
                    "truncated": file.truncated,
                    "untrusted_content": text,
                });
                tool_text_result(
                    serde_json::to_string_pretty(&payload).unwrap_or_default(),
                    false,
                )
            }
            Err(err) => {
                self.record_audit(
                    client_label,
                    Some(kind),
                    label,
                    "read_file",
                    safe_path_label,
                    AuditOutcome::Error,
                    Some(err.clone()),
                );
                tool_text_result(format!("Failed to read `{path}`: {err}"), true)
            }
        }
    }

    fn tool_propose_file_edit(
        &self,
        client_label: &str,
        disconnected: &AtomicBool,
        args: &Value,
    ) -> Value {
        let Some(sid) = args.get("session_id").and_then(Value::as_str) else {
            return tool_text_result("Missing required `session_id`", true);
        };
        let Some(path) = args.get("path").and_then(Value::as_str) else {
            return tool_text_result("Missing required `path`", true);
        };
        let Some(new_content) = args.get("new_content").and_then(Value::as_str) else {
            return tool_text_result("Missing required `new_content`", true);
        };
        let reason = args
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if reason.is_empty() {
            return tool_text_result("Missing required non-empty `reason`", true);
        }
        let use_sudo = args
            .get("use_sudo")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        if new_content.len() > 512 * 1024 {
            return tool_text_result("Proposed file content exceeds 512 KiB limit", true);
        }

        let (pane_id, kind, label, handle, _session_ro_auto) =
            match self.lookup_shared_session(sid) {
                Ok(v) => v,
                Err(err) => return tool_text_result(err, true),
            };
        let is_local = kind == SessionTargetKind::Local;
        let cwd = if is_local { handle.working_dir() } else { None };
        let protected = self.protected_paths();

        if let PolicyVerdict::HardDenied { reason: deny_reason } =
            evaluate_file_edit(path, is_local, use_sudo, cwd.as_deref(), &protected)
        {
            let safe_path_label = sanitize_single_line_label(path, 256);
            self.record_audit(
                client_label,
                Some(kind),
                label,
                "propose_file_edit",
                safe_path_label,
                AuditOutcome::HardDenied,
                Some(deny_reason.clone()),
            );
            return tool_text_result(
                format!("Blocked by Fjord security policy: {deny_reason}"),
                true,
            );
        }

        let display_path = if is_local {
            resolve_local_path(path, cwd.as_deref())
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| path.to_string())
        } else {
            path.to_string()
        };
        let safe_path_label = sanitize_single_line_label(&display_path, 256);

        // Refuse symlink targets upfront for privileged `use_sudo` writes (in addition to inside root).
        if use_sudo {
            if is_local {
                if let Ok(resolved) = resolve_local_path(path, cwd.as_deref())
                    && std::fs::symlink_metadata(&resolved)
                        .is_ok_and(|m| m.file_type().is_symlink())
                {
                    return tool_text_result(
                        format!(
                            "Refusing privileged (`use_sudo`) write to symlink `{}`",
                            resolved.display()
                        ),
                        true,
                    );
                }
            } else if let Ok(Some(st)) = handle.lstat_remote(path)
                && st.is_symlink
            {
                return tool_text_result(
                    format!("Refusing privileged (`use_sudo`) write to remote symlink `{path}`"),
                    true,
                );
            }
        }

        // Read existing file using typed metadata/status so unreadable files NEVER appear as "(new file)".
        let (old_text, existing_state) = if is_local {
            match read_local_file_detailed(path, cwd.as_deref(), 512 * 1024, &protected) {
                LocalFileReadOutcome::Found(fc) => {
                    if fc.truncated {
                        return tool_text_result(
                            format!(
                                "Refusing `propose_file_edit` on `{display_path}`: existing file exceeds 512 KiB and cannot be safely diffed in full."
                            ),
                            true,
                        );
                    }
                    (
                        String::from_utf8_lossy(&fc.bytes).into_owned(),
                        FileEditExistingState::Existing,
                    )
                }
                LocalFileReadOutcome::NotFound => (String::new(), FileEditExistingState::NewFile),
                LocalFileReadOutcome::Error(err) => {
                    (String::new(), FileEditExistingState::Unreadable(err))
                }
            }
        } else {
            match handle.lstat_remote(path) {
                Ok(None) => (String::new(), FileEditExistingState::NewFile),
                Ok(Some(st)) => {
                    if st.is_dir {
                        return tool_text_result(
                            format!("Refusing `propose_file_edit`: remote path `{path}` is a directory"),
                            true,
                        );
                    }
                    if st.size > 512 * 1024 {
                        return tool_text_result(
                            format!(
                                "Refusing `propose_file_edit` on `{path}`: existing remote file ({} bytes) exceeds 512 KiB and cannot be safely diffed in full.",
                                st.size
                            ),
                            true,
                        );
                    }
                    match handle.read_remote_file(path, 512 * 1024) {
                        Ok(fc) => {
                            if fc.truncated {
                                return tool_text_result(
                                    format!(
                                        "Refusing `propose_file_edit` on `{path}`: existing remote file exceeds 512 KiB and cannot be safely diffed in full."
                                    ),
                                    true,
                                );
                            }
                            (
                                String::from_utf8_lossy(&fc.bytes).into_owned(),
                                FileEditExistingState::Existing,
                            )
                        }
                        Err(err) => (
                            String::new(),
                            FileEditExistingState::Unreadable(err.to_string()),
                        ),
                    }
                }
                Err(err) => (
                    String::new(),
                    FileEditExistingState::Unreadable(err.to_string()),
                ),
            }
        };

        let full_diff = compute_line_diff(&old_text, new_content);
        let added_lines = full_diff
            .iter()
            .filter(|l| matches!(l, DiffLine::Added(_)))
            .count();
        let removed_lines = full_diff
            .iter()
            .filter(|l| matches!(l, DiffLine::Removed(_)))
            .count();
        let (diff_lines, had_hidden_chars) = compact_diff_hunks(&full_diff, 3);
        if diff_lines.len() > MAX_DIFF_LINES_FOR_APPROVAL {
            return tool_text_result(
                format!(
                    "Proposed diff has {} lines, exceeding the {} line interactive review limit.",
                    diff_lines.len(),
                    MAX_DIFF_LINES_FOR_APPROVAL
                ),
                true,
            );
        }

        let line_ending_note = compute_line_ending_note(&old_text, new_content);

        let sudo_password = match self.request_user_approval(
            client_label,
            disconnected,
            ApprovalKind::FileEdit {
                pane_id,
                target_kind: kind,
                target_label: label.clone(),
                path: display_path.clone(),
                reason: sanitize_single_line_label(reason, 256),
                use_sudo,
                existing_state,
                had_hidden_chars,
                line_ending_note,
                diff_lines,
                added_lines,
                removed_lines,
            },
        ) {
            ApprovalDecision::Approved { sudo_password, .. } => sudo_password,
            ApprovalDecision::Denied { reason: deny_reason } => {
                self.record_audit(
                    client_label,
                    Some(kind),
                    label,
                    "propose_file_edit",
                    safe_path_label,
                    AuditOutcome::Denied,
                    Some(deny_reason.clone()),
                );
                return tool_text_result(
                    format!("File edit denied by user: {deny_reason}"),
                    true,
                );
            }
        };

        if let Err(err) = self.lookup_shared_session(sid) {
            return tool_text_result(err, true);
        }

        let op_id = Uuid::new_v4();
        let cancel = Arc::new(AtomicBool::new(false));
        {
            let mut st = self.state.lock();
            st.active_cancels.insert(op_id, (pane_id, Arc::clone(&cancel)));
            if let Some(s) = st.sessions.get_mut(&pane_id) {
                s.active_ops += 1;
            }
        }
        self.notify_ui();

        let write_res: Result<(), String> = if is_local {
            write_local_file(
                path,
                cwd.as_deref(),
                new_content.as_bytes(),
                use_sudo,
                sudo_password,
                &protected,
                Arc::clone(&cancel),
            )
            .map(|_| ())
        } else if use_sudo {
            // Stage content in a brand-new `0600` (`O_CREAT | O_EXCL`) temp file via SFTP, then
            // install atomically via `sudo` using positional args (`$1`, `$2`, `$3`) — refusing
            // symlinks as `root`, preserving permissions on existing files, `0600` on new files,
            // and unconditionally removing the staging file on every exit path.
            let suffix = Uuid::new_v4().simple().to_string();
            let remote_tmp = format!("/tmp/.fjord-mcp-edit-{suffix}");
            match handle.write_remote_file_private_new(&remote_tmp, new_content.as_bytes()) {
                Ok(()) => {
                    let had_sudo_password = sudo_password.is_some();
                    let q_script = shell_single_quote(SUDO_ATOMIC_INSTALL_SCRIPT);
                    let q_tmp = shell_single_quote(&remote_tmp);
                    let q_dst = shell_single_quote(path);
                    let q_suf = shell_single_quote(&suffix);
                    let cmd = if had_sudo_password {
                        format!("sudo /bin/sh -c {q_script} _ {q_tmp} {q_dst} {q_suf}")
                    } else {
                        format!("sudo -n -- /bin/sh -c {q_script} _ {q_tmp} {q_dst} {q_suf}")
                    };
                    let res = handle
                        .exec_remote(
                            &cmd,
                            ExecOptions {
                                timeout: Duration::from_secs(30),
                                sudo_password,
                                ..ExecOptions::default()
                            },
                            Arc::clone(&cancel),
                        )
                        .map_err(|e| e.to_string());
                    if handle.remove_remote_file(&remote_tmp).is_err() {
                        let _ = handle.exec_remote(
                            &format!("rm -f -- {q_tmp}"),
                            ExecOptions::default(),
                            Arc::new(AtomicBool::new(false)),
                        );
                    }
                    match res {
                        Ok(out) if out.exit_code == Some(0) => Ok(()),
                        Ok(out) => {
                            let stderr = out.stderr.trim();
                            let lower = stderr.to_ascii_lowercase();
                            let hint = if !had_sudo_password
                                && (lower.contains("password")
                                    || lower.contains("terminal")
                                    || lower.contains("interactive authentication"))
                            {
                                " (Enter your sudo password in Fjord's approval prompt and retry.)"
                            } else {
                                ""
                            };
                            Err(format!(
                                "Privileged remote write failed (exit {:?}): {stderr}{hint}",
                                out.exit_code
                            ))
                        }
                        Err(err) => Err(err),
                    }
                }
                Err(err) => {
                    Err(format!("Failed to stage private remote temp file via SFTP: {err}"))
                }
            }
        } else {
            handle
                .write_remote_file(path, new_content.as_bytes())
                .map_err(|e| e.to_string())
        };

        {
            let mut st = self.state.lock();
            st.active_cancels.remove(&op_id);
            if let Some(s) = st.sessions.get_mut(&pane_id) {
                s.active_ops = s.active_ops.saturating_sub(1);
            }
        }
        self.notify_ui();

        match write_res {
            Ok(()) => {
                self.record_audit(
                    client_label,
                    Some(kind),
                    label.clone(),
                    "propose_file_edit",
                    format!("{safe_path_label} (+{added_lines} / -{removed_lines})"),
                    AuditOutcome::Approved,
                    if use_sudo {
                        Some("sudo".to_string())
                    } else {
                        None
                    },
                );
                let payload = json!({
                    "ok": true,
                    "target_type": kind.as_str(),
                    "target_label": label,
                    "path": path,
                    "bytes_written": new_content.len(),
                    "added_lines": added_lines,
                    "removed_lines": removed_lines,
                    "used_sudo": use_sudo,
                });
                tool_text_result(
                    serde_json::to_string_pretty(&payload).unwrap_or_default(),
                    false,
                )
            }
            Err(err) => {
                self.record_audit(
                    client_label,
                    Some(kind),
                    label,
                    "propose_file_edit",
                    safe_path_label,
                    AuditOutcome::Error,
                    Some(err.clone()),
                );
                tool_text_result(format!("Failed to write `{path}`: {err}"), true)
            }
        }
    }
}

fn compute_line_ending_note(old_text: &str, new_text: &str) -> Option<String> {
    let mut notes = Vec::new();
    let old_crlf = old_text.contains("\r\n");
    let new_crlf = new_text.contains("\r\n");
    if old_crlf != new_crlf && !old_text.is_empty() {
        notes.push(if new_crlf {
            "Line endings change LF → CRLF"
        } else {
            "Line endings change CRLF → LF"
        });
    }
    let old_nl = old_text.ends_with('\n');
    let new_nl = new_text.ends_with('\n');
    if old_nl != new_nl && !old_text.is_empty() {
        notes.push(if new_nl {
            "Adds trailing newline"
        } else {
            "Removes trailing newline"
        });
    }
    if notes.is_empty() {
        None
    } else {
        Some(notes.join(" · "))
    }
}

fn format_utc_hms_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revoke_all_clears_paired_clients_and_denies_pending_approvals() {
        let broker = Arc::new(McpBroker::new());
        let cfg = McpPolicyConfig {
            enabled: true,
            ..McpPolicyConfig::default()
        };
        broker.update_config(cfg);

        let b2 = Arc::clone(&broker);
        let disc = Arc::new(AtomicBool::new(false));
        let waiter = std::thread::spawn(move || {
            b2.request_user_approval(
                "Antigravity (PID 42)",
                &disc,
                ApprovalKind::ClientPairing {
                    client_name: "Antigravity".to_string(),
                    peer_pid: Some(42),
                    peer_exe: Some("/usr/local/bin/fjord-app".to_string()),
                    parent_pid: Some(41),
                    parent_exe: Some("/Applications/Antigravity.app".to_string()),
                },
            )
        });

        for _ in 0..50 {
            if broker.peek_pending_approval().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(broker.peek_pending_approval().is_some());

        broker.revoke_all("Vault locked");
        let decision = waiter.join().unwrap();
        assert!(matches!(decision, ApprovalDecision::Denied { .. }));
        assert!(broker.peek_pending_approval().is_none());
    }

    #[test]
    fn disconnect_cancels_pending_approval_and_cleans_queue() {
        let broker = Arc::new(McpBroker::new());
        let disc = Arc::new(AtomicBool::new(false));
        let b2 = Arc::clone(&broker);
        let d2 = Arc::clone(&disc);
        let waiter = std::thread::spawn(move || {
            b2.request_user_approval(
                "Client (PID 7)",
                &d2,
                ApprovalKind::ClientPairing {
                    client_name: "Client".to_string(),
                    peer_pid: Some(7),
                    peer_exe: None,
                    parent_pid: None,
                    parent_exe: None,
                },
            )
        });
        for _ in 0..50 {
            if broker.peek_pending_approval().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        disc.store(true, Ordering::SeqCst);
        let decision = waiter.join().unwrap();
        assert!(matches!(decision, ApprovalDecision::Denied { .. }));
        assert!(broker.peek_pending_approval().is_none());
    }

    #[test]
    fn revoke_session_cancels_active_operations_for_that_pane_only() {
        let broker = McpBroker::new();
        let pane_a = Uuid::new_v4();
        let pane_b = Uuid::new_v4();
        let cancel_a = Arc::new(AtomicBool::new(false));
        let cancel_b = Arc::new(AtomicBool::new(false));
        {
            let mut st = broker.state.lock();
            st.active_cancels
                .insert(Uuid::new_v4(), (pane_a, Arc::clone(&cancel_a)));
            st.active_cancels
                .insert(Uuid::new_v4(), (pane_b, Arc::clone(&cancel_b)));
        }

        broker.revoke_session(pane_a);
        assert!(cancel_a.load(Ordering::SeqCst));
        assert!(!cancel_b.load(Ordering::SeqCst));
    }

    #[test]
    fn debug_impls_redact_sudo_password() {
        let opts = ExecOptions {
            sudo_password: Some(zeroize::Zeroizing::new("super-secret-pwd".to_string())),
            ..ExecOptions::default()
        };
        let dec = ApprovalDecision::Approved {
            sudo_password: Some(zeroize::Zeroizing::new("super-secret-pwd".to_string())),
            enable_readonly_auto_approve: false,
        };
        assert!(!format!("{opts:?}").contains("super-secret-pwd"));
        assert!(!format!("{dec:?}").contains("super-secret-pwd"));
        assert!(format!("{opts:?}").contains("[REDACTED]"));
        assert!(format!("{dec:?}").contains("[REDACTED]"));
    }

    #[test]
    fn initialize_and_tools_list_work_over_json_rpc() {
        let broker = McpBroker::new();
        let mut client = ClientContext {
            client_id: Uuid::new_v4(),
            client_name: "TestClient".to_string(),
            peer_pid: Some(100),
            peer_exe: None,
            parent_pid: None,
            parent_exe: None,
            disconnected: Arc::new(AtomicBool::new(false)),
            pairing_rejected: false,
        };
        let init_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "initialize".to_string(),
            params: json!({"clientInfo": {"name": "Antigravity"}}),
        };
        let resp = broker.handle_rpc(&mut client, init_req).unwrap();
        assert!(resp.error.is_none());
        assert_eq!(client.client_name, "Antigravity");

        let list_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(2)),
            method: "tools/list".to_string(),
            params: json!({}),
        };
        let list_resp = broker.handle_rpc(&mut client, list_req).unwrap();
        let tools = list_resp
            .result
            .unwrap()
            .get("tools")
            .and_then(Value::as_array)
            .cloned()
            .unwrap();
        assert_eq!(tools.len(), 5);
    }
}
