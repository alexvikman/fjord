//! Isolated user-private local MCP transport + `fjord-app mcp` stdio bridge.
//!
//! Security model (completely separate from `ipc.rs` so `fjord://` URLs and CLI IPC still
//! cannot execute commands):
//! - Unix/macOS: `<runtime_dir>/mcp.sock` inside a `0o700` user-owned directory with `0o600`
//!   permissions, symlink refusal, kernel peer-UID check (`getpeereid` / `SO_PEERCRED`),
//!   kernel-verified peer PID + OS-derived parent PID/executable (never trusting client-supplied
//!   PIDs), and 5-second pre-auth hello timeout.
//! - Windows: ephemeral `127.0.0.1:0` loopback listener with mutual SHA-256 challenge-response
//!   authentication (`HELLO`/`AUTH`/`CLIENT_AUTH`), liveness `PROBE` before replacing stale
//!   descriptors, and atomic temp-file + rename for `<runtime_dir>/mcp.token`.
//! - Atomic CAS (`try_update`) + RAII guard for connection slots, disconnect detection during
//!   pending approvals, immediate socket close on pairing rejection, and active-client shutdown
//!   when `mcp_enabled` is turned off.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};
use uuid::Uuid;

use super::broker::{ClientContext, McpBroker};
use super::protocol::{JsonRpcRequest, JsonRpcResponse, MAX_MCP_LINE_BYTES};

const MAX_CONCURRENT_MCP_CLIENTS: usize = 8;
const HELLO_READ_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_POLL_TIMEOUT: Duration = Duration::from_millis(250);

/// Guard representing the active Fjord GUI MCP socket server; cleans up its endpoint and stops
/// its listener and active client loops on drop.
pub struct McpServerHandle {
    cleanup_path: PathBuf,
    stop: Arc<AtomicBool>,
}

impl Drop for McpServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_file(&self.cleanup_path);
    }
}

/// RAII connection slot guard preventing counter leaks on spawn failure or panic.
struct ActiveConnGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveConnGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if cur < limit { Some(cur + 1) } else { None }
            })
            .ok()
            .map(|_| Self {
                counter: Arc::clone(counter),
            })
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Start the isolated MCP socket server inside the running Fjord GUI instance.
pub fn start_mcp_server(broker: Arc<McpBroker>) -> Result<McpServerHandle, String> {
    let dir = crate::ipc::ipc_runtime_dir()?;
    platform::start_server_in(&dir, broker)
}

/// Entrypoint for `fjord-app mcp`: bridges newline-delimited JSON-RPC 2.0 on stdio to the
/// running Fjord GUI instance over its private MCP socket.
pub fn run_stdio_bridge() -> i32 {
    let dir = match crate::ipc::ipc_runtime_dir() {
        Ok(d) => d,
        Err(err) => {
            eprintln!("fjord mcp: {err}");
            return 1;
        }
    };

    let mut conn = match platform::connect_in(&dir) {
        Ok(stream) => stream,
        Err(err) => {
            return run_disconnected_stdio_fallback(&err);
        }
    };

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut stdin_reader = BufReader::new(stdin.lock());
    let mut stdout_lock = stdout.lock();

    let mut line_buf = Vec::with_capacity(4096);
    loop {
        line_buf.clear();
        let n = match read_bounded_line(&mut stdin_reader, &mut line_buf, MAX_MCP_LINE_BYTES) {
            Ok(n) => n,
            Err(err) => {
                debug!("fjord mcp stdin read ended: {err}");
                break;
            }
        };
        if n == 0 {
            break;
        }
        let line = match std::str::from_utf8(&line_buf) {
            Ok(s) => s.trim(),
            Err(_) => {
                let err_resp = JsonRpcResponse::err(None, -32700, "Invalid UTF-8 in JSON-RPC line");
                let _ = write_json_line(&mut stdout_lock, &err_resp);
                continue;
            }
        };
        if line.is_empty() {
            continue;
        }

        let is_notification = serde_json::from_str::<JsonRpcRequest>(line)
            .ok()
            .is_some_and(|r| r.id.is_none() && r.method.starts_with("notifications/"));

        if let Err(err) = conn.send_line(line) {
            let id = serde_json::from_str::<JsonRpcRequest>(line)
                .ok()
                .and_then(|r| r.id);
            if !is_notification {
                let resp = JsonRpcResponse::err(
                    id,
                    -32000,
                    format!("Lost connection to Fjord MCP server: {err}"),
                );
                let _ = write_json_line(&mut stdout_lock, &resp);
            }
            break;
        }

        if is_notification {
            continue;
        }

        match conn.recv_line() {
            Ok(Some(reply_line)) => {
                if stdout_lock
                    .write_all(reply_line.as_bytes())
                    .and_then(|()| stdout_lock.write_all(b"\n"))
                    .and_then(|()| stdout_lock.flush())
                    .is_err()
                {
                    break;
                }
            }
            Ok(None) => break,
            Err(err) => {
                let id = serde_json::from_str::<JsonRpcRequest>(line)
                    .ok()
                    .and_then(|r| r.id);
                let resp = JsonRpcResponse::err(
                    id,
                    -32000,
                    format!("Fjord MCP server read error: {err}"),
                );
                let _ = write_json_line(&mut stdout_lock, &resp);
                break;
            }
        }
    }
    0
}

fn run_disconnected_stdio_fallback(connect_err: &str) -> i32 {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut out = stdout.lock();
    let mut buf = Vec::with_capacity(4096);
    loop {
        buf.clear();
        let Ok(n) = read_bounded_line(&mut reader, &mut buf, MAX_MCP_LINE_BYTES) else {
            break;
        };
        if n == 0 {
            break;
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<JsonRpcRequest>(trimmed) else {
            let _ = write_json_line(&mut out, &JsonRpcResponse::err(None, -32700, "Parse error"));
            continue;
        };
        if req.id.is_none() && req.method.starts_with("notifications/") {
            continue;
        }
        let resp = match req.method.as_str() {
            "initialize" => JsonRpcResponse::ok(
                req.id,
                super::protocol::initialize_result(env!("CARGO_PKG_VERSION")),
            ),
            "ping" => JsonRpcResponse::ok(req.id, serde_json::json!({})),
            "tools/list" => JsonRpcResponse::ok(req.id, super::protocol::tool_definitions()),
            "tools/call" => JsonRpcResponse::ok(
                req.id,
                super::protocol::tool_text_result(
                    format!(
                        "Fjord is not running or its MCP server is disabled ({connect_err}). Open Fjord and enable Settings → MCP Server."
                    ),
                    true,
                ),
            ),
            other => JsonRpcResponse::err(req.id, -32601, format!("Method not found: {other}")),
        };
        if write_json_line(&mut out, &resp).is_err() {
            break;
        }
    }
    0
}

fn write_json_line<W: Write, T: Serialize>(w: &mut W, value: &T) -> std::io::Result<()> {
    serde_json::to_writer(&mut *w, value)?;
    w.write_all(b"\n")?;
    w.flush()
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, String> {
    out.clear();
    let mut total = 0usize;
    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| format!("I/O error reading line: {e}"))?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max_bytes {
                return Err("MCP message exceeds maximum size limit".to_string());
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        let len = available.len();
        if total + len > max_bytes {
            return Err("MCP message exceeds maximum size limit".to_string());
        }
        out.extend_from_slice(available);
        reader.consume(len);
        total += len;
    }
}

/// Minimal Unix bridge hello (carries NO trustable PIDs; identity comes strictly from the kernel).
#[cfg(unix)]
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnixBridgeHello {
    version: u8,
}

/// Best-effort OS-verified lookup of executable path AND real parent PID (`ppid`) for a
/// kernel-verified local PID. Never trusts client-supplied values.
fn resolve_process_identity(pid: u32) -> (Option<String>, Option<u32>, Option<String>) {
    let exe = resolve_process_exe_path(pid);
    let ppid = resolve_parent_pid(pid);
    let parent_exe = ppid.and_then(resolve_process_exe_path);
    (exe, ppid, parent_exe)
}

fn resolve_process_exe_path(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| super::policy::sanitize_single_line_label(&p.to_string_lossy(), 256))
            .filter(|s| !s.is_empty())
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/bin/ps")
            .args(["-p", &pid.to_string(), "-o", "comm="])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = super::policy::sanitize_single_line_label(
            &String::from_utf8_lossy(&out.stdout),
            256,
        );
        if s.is_empty() { None } else { Some(s) }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}

fn resolve_parent_pid(pid: u32) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let after_comm = stat.rsplit_once(')')?.1;
        // Fields after `)`: state, ppid, ...
        let ppid_str = after_comm.split_whitespace().nth(1)?;
        ppid_str.parse::<u32>().ok().filter(|&p| p > 1)
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/bin/ps")
            .args(["-p", &pid.to_string(), "-o", "ppid="])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|&p| p > 1)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}

trait StreamControl: Sized {
    fn set_timeout(&self, timeout: Option<Duration>);
    fn try_clone_stream(&self) -> std::io::Result<Self>;
    fn is_peer_closed(&self) -> bool;
}

fn serve_authenticated_client<S>(
    mut reader: BufReader<S>,
    peer_pid: Option<u32>,
    server_stop: Arc<AtomicBool>,
    broker: Arc<McpBroker>,
) where
    S: std::io::Read + std::io::Write + StreamControl + Send + 'static,
{
    let (peer_exe, parent_pid, parent_exe) = peer_pid
        .map(resolve_process_identity)
        .unwrap_or((None, None, None));

    let disconnected = Arc::new(AtomicBool::new(false));
    let client_id = Uuid::new_v4();
    let mut client = ClientContext {
        client_id,
        client_name: "MCP Client".to_string(),
        peer_pid,
        peer_exe,
        parent_pid,
        parent_exe,
        disconnected: Arc::clone(&disconnected),
        pairing_rejected: false,
    };

    // Clone stream for a lightweight peer-disconnect / server-stop watchdog during long approvals.
    let watchdog_done = Arc::new(AtomicBool::new(false));
    let watchdog_handle = reader
        .get_ref()
        .try_clone_stream()
        .ok()
        .map(|probe_stream| {
            let disc = Arc::clone(&disconnected);
            let stop = Arc::clone(&server_stop);
            let done = Arc::clone(&watchdog_done);
            std::thread::spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    if stop.load(Ordering::Relaxed) || probe_stream.is_peer_closed() {
                        disc.store(true, Ordering::SeqCst);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            })
        });

    reader.get_ref().set_timeout(Some(IDLE_POLL_TIMEOUT));
    let mut line_buf = Vec::with_capacity(4096);

    loop {
        if server_stop.load(Ordering::Relaxed) || disconnected.load(Ordering::Relaxed) {
            break;
        }
        line_buf.clear();
        match read_bounded_line_polling(&mut reader, &mut line_buf, MAX_MCP_LINE_BYTES, &server_stop) {
            Ok(0) => break,
            Ok(_) => {
                let Ok(text) = std::str::from_utf8(&line_buf) else {
                    continue;
                };
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let req = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
                    Ok(r) => r,
                    Err(err) => {
                        let resp = JsonRpcResponse::err(
                            None,
                            -32700,
                            format!("Invalid JSON-RPC request: {err}"),
                        );
                        if write_json_line(reader.get_mut(), &resp).is_err() {
                            break;
                        }
                        continue;
                    }
                };
                if let Some(resp) = broker.handle_rpc(&mut client, req)
                    && write_json_line(reader.get_mut(), &resp).is_err()
                {
                    break;
                }
                // Close connection immediately after a rejected pairing attempt to prevent spam.
                if client.pairing_rejected {
                    break;
                }
            }
            Err(err) => {
                debug!("MCP client stream ended: {err}");
                break;
            }
        }
    }

    disconnected.store(true, Ordering::SeqCst);
    watchdog_done.store(true, Ordering::SeqCst);
    if let Some(h) = watchdog_handle {
        let _ = h.join();
    }
    broker.on_client_disconnected(client_id);
}

/// Read a bounded line while periodically waking on `WouldBlock`/`TimedOut` to observe `stop`.
fn read_bounded_line_polling<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
    stop: &AtomicBool,
) -> Result<usize, String> {
    out.clear();
    let mut total = 0usize;
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(0);
        }
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(err) => return Err(format!("I/O error reading line: {err}")),
        };
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max_bytes {
                return Err("MCP message exceeds maximum size limit".to_string());
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        let len = available.len();
        if total + len > max_bytes {
            return Err("MCP message exceeds maximum size limit".to_string());
        }
        out.extend_from_slice(available);
        reader.consume(len);
        total += len;
    }
}

// ---------------------------------------------------------------------------
// Unix / macOS implementation: User-private `mcp.sock` + kernel peer UID & PID
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};

    impl StreamControl for UnixStream {
        fn set_timeout(&self, timeout: Option<Duration>) {
            let _ = self.set_read_timeout(timeout);
        }

        fn try_clone_stream(&self) -> std::io::Result<Self> {
            self.try_clone()
        }

        #[allow(unsafe_code)]
        fn is_peer_closed(&self) -> bool {
            // Non-blocking 1-byte MSG_PEEK: returns 0 on EOF (peer closed), -1 + EAGAIN when alive.
            let mut byte: u8 = 0;
            // SAFETY: `recv` with `MSG_PEEK | MSG_DONTWAIT` reads at most 1 byte into `byte`
            // without consuming data from the socket receive buffer.
            let n = unsafe {
                libc::recv(
                    self.as_raw_fd(),
                    (&mut byte as *mut u8).cast(),
                    1,
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                )
            };
            n == 0
        }
    }

    pub fn socket_path(dir: &Path) -> PathBuf {
        dir.join("mcp.sock")
    }

    pub struct ClientConn {
        reader: BufReader<UnixStream>,
        buf: Vec<u8>,
    }

    impl ClientConn {
        pub fn send_line(&mut self, line: &str) -> Result<(), String> {
            let w = self.reader.get_mut();
            w.write_all(line.as_bytes())
                .and_then(|()| w.write_all(b"\n"))
                .and_then(|()| w.flush())
                .map_err(|e| format!("{e}"))
        }

        pub fn recv_line(&mut self) -> Result<Option<String>, String> {
            self.buf.clear();
            let n = read_bounded_line(&mut self.reader, &mut self.buf, MAX_MCP_LINE_BYTES)?;
            if n == 0 {
                return Ok(None);
            }
            let s = std::str::from_utf8(&self.buf)
                .map_err(|_| "Invalid UTF-8 from MCP server".to_string())?;
            Ok(Some(s.trim_end_matches(['\r', '\n']).to_string()))
        }
    }

    #[allow(unsafe_code)]
    fn ensure_private_dir(dir: &Path) -> Result<(), String> {
        use std::os::unix::fs::DirBuilderExt;
        // SAFETY: `geteuid()` has no preconditions.
        let current_uid = unsafe { libc::geteuid() };
        if std::fs::symlink_metadata(dir).is_err() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("Failed to create MCP runtime directory: {e}"))?;
        }
        let meta = std::fs::symlink_metadata(dir)
            .map_err(|e| format!("Failed to inspect MCP runtime directory: {e}"))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err("Refusing symlinked or non-directory MCP runtime path".to_string());
        }
        if meta.uid() != current_uid {
            return Err("Refusing MCP runtime directory owned by another user".to_string());
        }
        if (meta.mode() & 0o077) != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("Failed to set 0700 on MCP runtime directory: {e}"))?;
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn verify_peer_and_pid(stream: &UnixStream) -> Result<Option<u32>, String> {
        // SAFETY: POSIX/macOS/Linux credential syscalls on a live `UnixStream` fd with matched buffers.
        let current_uid = unsafe { libc::geteuid() };
        #[cfg(target_os = "macos")]
        {
            let mut peer_uid: libc::uid_t = 0;
            let mut peer_gid: libc::gid_t = 0;
            let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut peer_uid, &mut peer_gid) };
            if rc != 0 {
                return Err("Failed to query MCP peer credentials".to_string());
            }
            if peer_uid != current_uid {
                return Err("Rejected MCP connection from different OS user".to_string());
            }
            let mut peer_pid: libc::pid_t = 0;
            let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
            let pid_rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_LOCAL,
                    libc::LOCAL_PEERPID,
                    (&mut peer_pid as *mut libc::pid_t).cast(),
                    &mut len,
                )
            };
            let pid = if pid_rc == 0 && peer_pid > 0 {
                u32::try_from(peer_pid).ok()
            } else {
                None
            };
            Ok(pid)
        }
        #[cfg(target_os = "linux")]
        {
            let mut cred = libc::ucred {
                pid: 0,
                uid: u32::MAX,
                gid: u32::MAX,
            };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut cred as *mut libc::ucred).cast(),
                    &mut len,
                )
            };
            if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
                return Err("Failed to query SO_PEERCRED on MCP socket".to_string());
            }
            if cred.uid != current_uid {
                return Err("Rejected MCP connection from different OS user".to_string());
            }
            Ok(u32::try_from(cred.pid).ok().filter(|&p| p > 0))
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let mut peer_uid: libc::uid_t = 0;
            let mut peer_gid: libc::gid_t = 0;
            let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut peer_uid, &mut peer_gid) };
            if rc != 0 || peer_uid != current_uid {
                return Err("Rejected MCP connection from unverified peer".to_string());
            }
            Ok(None)
        }
    }

    pub fn start_server_in(
        dir: &Path,
        broker: Arc<McpBroker>,
    ) -> Result<McpServerHandle, String> {
        ensure_private_dir(dir)?;
        let sock_path = socket_path(dir);

        if let Ok(meta) = std::fs::symlink_metadata(&sock_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err("Refusing to overwrite non-socket file at MCP socket path".to_string());
            }
            if UnixStream::connect(&sock_path).is_ok() {
                return Err("Another Fjord MCP server is already active".to_string());
            }
            std::fs::remove_file(&sock_path)
                .map_err(|e| format!("Failed to remove stale MCP socket: {e}"))?;
        }

        let listener = UnixListener::bind(&sock_path)
            .map_err(|e| format!("Failed to bind MCP Unix socket: {e}"))?;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to set 0600 permissions on MCP socket: {e}"))?;
        let _ = listener.set_nonblocking(true);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        info!("Started local MCP socket server");

        std::thread::Builder::new()
            .name("fjord-mcp-server".to_string())
            .spawn(move || {
                let active = Arc::new(AtomicUsize::new(0));
                while !stop_flag.load(Ordering::Relaxed) {
                    let stream = match listener.accept() {
                        Ok((s, _)) => {
                            let _ = s.set_nonblocking(false);
                            s
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(100));
                            continue;
                        }
                        Err(err) => {
                            debug!("MCP accept error: {err}");
                            std::thread::sleep(Duration::from_millis(100));
                            continue;
                        }
                    };
                    let peer_pid = match verify_peer_and_pid(&stream) {
                        Ok(pid) => pid,
                        Err(err) => {
                            warn!("{err}");
                            continue;
                        }
                    };
                    let Some(guard) =
                        ActiveConnGuard::try_acquire(&active, MAX_CONCURRENT_MCP_CLIENTS)
                    else {
                        warn!("Rejecting MCP connection: max concurrent clients reached");
                        continue;
                    };
                    let broker_ref = Arc::clone(&broker);
                    let client_stop = Arc::clone(&stop_flag);
                    if let Err(err) = std::thread::Builder::new()
                        .name("fjord-mcp-client".to_string())
                        .spawn(move || {
                            let _guard = guard;
                            stream.set_timeout(Some(HELLO_READ_TIMEOUT));
                            let mut hello_reader = BufReader::new(stream);
                            let mut hello_buf = Vec::with_capacity(256);
                            let ok = match read_bounded_line(&mut hello_reader, &mut hello_buf, 1024) {
                                Ok(n) if n > 0 => {
                                    serde_json::from_slice::<UnixBridgeHello>(&hello_buf).is_ok()
                                }
                                _ => false,
                            };
                            if !ok {
                                warn!("Rejected MCP client with invalid or timed-out hello");
                                return;
                            }
                            serve_authenticated_client(
                                hello_reader,
                                peer_pid,
                                client_stop,
                                broker_ref,
                            );
                        })
                    {
                        warn!("Failed to spawn MCP client worker thread: {err}");
                    }
                }
            })
            .map_err(|e| format!("Failed to spawn MCP server thread: {e}"))?;

        Ok(McpServerHandle {
            cleanup_path: sock_path,
            stop,
        })
    }

    pub fn connect_in(dir: &Path) -> Result<ClientConn, String> {
        ensure_private_dir(dir)?;
        let sock_path = socket_path(dir);
        let meta = std::fs::symlink_metadata(&sock_path)
            .map_err(|_| "Fjord MCP socket not found".to_string())?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err("Refusing non-socket or symlinked MCP endpoint".to_string());
        }
        let mut stream = UnixStream::connect(&sock_path)
            .map_err(|e| format!("Could not connect to Fjord MCP socket: {e}"))?;
        let _ = verify_peer_and_pid(&stream)?;
        let hello = UnixBridgeHello { version: 1 };
        write_json_line(&mut stream, &hello)
            .map_err(|e| format!("Failed to send MCP hello: {e}"))?;
        Ok(ClientConn {
            reader: BufReader::new(stream),
            buf: Vec::with_capacity(4096),
        })
    }
}

// ---------------------------------------------------------------------------
// Windows implementation: Mutual challenge-response loopback TCP + atomic token
// ---------------------------------------------------------------------------

#[cfg(not(unix))]
mod platform {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::Read as _;
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};

    impl StreamControl for TcpStream {
        fn set_timeout(&self, timeout: Option<Duration>) {
            let _ = self.set_read_timeout(timeout);
        }

        fn try_clone_stream(&self) -> std::io::Result<Self> {
            self.try_clone()
        }

        fn is_peer_closed(&self) -> bool {
            let mut byte = [0u8; 1];
            let _ = self.set_nonblocking(true);
            let closed = matches!(self.peek(&mut byte), Ok(0));
            let _ = self.set_nonblocking(false);
            closed
        }
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WindowsMcpEndpoint {
        port: u16,
        token: String,
    }

    pub fn endpoint_path(dir: &Path) -> PathBuf {
        dir.join("mcp.token")
    }

    pub struct ClientConn {
        reader: BufReader<TcpStream>,
        buf: Vec<u8>,
    }

    impl ClientConn {
        pub fn send_line(&mut self, line: &str) -> Result<(), String> {
            let w = self.reader.get_mut();
            w.write_all(line.as_bytes())
                .and_then(|()| w.write_all(b"\n"))
                .and_then(|()| w.flush())
                .map_err(|e| format!("{e}"))
        }

        pub fn recv_line(&mut self) -> Result<Option<String>, String> {
            self.buf.clear();
            let n = read_bounded_line(&mut self.reader, &mut self.buf, MAX_MCP_LINE_BYTES)?;
            if n == 0 {
                return Ok(None);
            }
            let s = std::str::from_utf8(&self.buf)
                .map_err(|_| "Invalid UTF-8 from MCP server".to_string())?;
            Ok(Some(s.trim_end_matches(['\r', '\n']).to_string()))
        }
    }

    fn random_token_hex() -> Result<String, String> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|e| format!("CSPRNG error: {e}"))?;
        let mut out = String::with_capacity(64);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        Ok(out)
    }

    fn compute_mac(token: &str, domain: &str, client_nonce: &str, server_nonce: &str) -> String {
        let mut h = Sha256::new();
        h.update(domain.as_bytes());
        h.update(b":");
        h.update(token.as_bytes());
        h.update(b":");
        h.update(client_nonce.as_bytes());
        h.update(b":");
        h.update(server_nonce.as_bytes());
        let digest = h.finalize();
        let mut out = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    fn read_descriptor(path: &Path) -> Result<WindowsMcpEndpoint, String> {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|_| "Fjord MCP endpoint file not found".to_string())?;
        if meta.file_type().is_symlink() {
            return Err("Refusing symlinked MCP endpoint file".to_string());
        }
        let bytes = std::fs::read(path)
            .map_err(|_| "Fjord MCP endpoint file not found".to_string())?;
        serde_json::from_slice(&bytes).map_err(|_| "Corrupt Fjord MCP endpoint file".to_string())
    }

    /// Server-side mutual challenge-response (`PROBE`/`HELLO` -> `AUTH` -> `CLIENT_AUTH`).
    /// Returns `Ok(None)` for a liveness probe, or `Ok(Some(reader))` preserving any pipelined
    /// JSON-RPC bytes buffered after `CLIENT_AUTH`.
    fn server_handshake(
        stream: TcpStream,
        token: &str,
    ) -> Result<Option<BufReader<TcpStream>>, String> {
        let _ = stream.set_read_timeout(Some(HELLO_READ_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HELLO_READ_TIMEOUT));
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader
            .by_ref()
            .take(512)
            .read_line(&mut line)
            .map_err(|e| format!("MCP hello read failed: {e}"))?;
        if n == 0 {
            return Err("EOF before MCP hello".to_string());
        }
        let trimmed = line.trim();
        let (is_probe, client_nonce) = if let Some(rest) = trimmed.strip_prefix("PROBE ") {
            (true, rest.trim().to_string())
        } else if let Some(rest) = trimmed.strip_prefix("HELLO ") {
            (false, rest.trim().to_string())
        } else {
            return Err("Invalid MCP handshake prefix".to_string());
        };
        if client_nonce.len() < 32 || client_nonce.len() > 128 {
            return Err("Invalid MCP client nonce length".to_string());
        }
        let server_nonce = random_token_hex()?;
        let server_mac = compute_mac(token, "fjord-mcp-server-v1", &client_nonce, &server_nonce);
        writeln!(reader.get_mut(), "AUTH {server_nonce} {server_mac}")
            .and_then(|()| reader.get_mut().flush())
            .map_err(|e| format!("MCP handshake reply failed: {e}"))?;
        if is_probe {
            return Ok(None);
        }
        let mut reply = String::new();
        let n2 = reader
            .by_ref()
            .take(512)
            .read_line(&mut reply)
            .map_err(|e| format!("MCP client auth read failed: {e}"))?;
        if n2 == 0 {
            return Err("EOF before MCP client auth".to_string());
        }
        let Some(client_mac) = reply.trim().strip_prefix("CLIENT_AUTH ") else {
            return Err("Missing CLIENT_AUTH prefix".to_string());
        };
        let expected_client_mac =
            compute_mac(token, "fjord-mcp-client-v1", &client_nonce, &server_nonce);
        if !constant_time_eq(client_mac.trim().as_bytes(), expected_client_mac.as_bytes()) {
            return Err("MCP client failed mutual token authentication".to_string());
        }
        Ok(Some(reader))
    }

    pub fn start_server_in(
        dir: &Path,
        broker: Arc<McpBroker>,
    ) -> Result<McpServerHandle, String> {
        if let Ok(meta) = std::fs::symlink_metadata(dir) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err("Refusing symlinked or non-directory MCP runtime path".to_string());
            }
        } else {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("Failed to create MCP runtime directory: {e}"))?;
        }
        let ep_path = endpoint_path(dir);

        // Probe existing descriptor via challenge-response so we never overwrite an active Fjord
        // instance (and never trust a squatted stale port).
        if let Ok(existing) = read_descriptor(&ep_path) {
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, existing.port));
            if let Ok(mut probe) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
                let _ = probe.set_read_timeout(Some(Duration::from_millis(300)));
                let _ = probe.set_write_timeout(Some(Duration::from_millis(300)));
                if let Ok(nonce) = random_token_hex()
                    && writeln!(probe, "PROBE {nonce}").is_ok()
                    && probe.flush().is_ok()
                {
                    let reader = BufReader::new(&probe);
                    let mut line = String::new();
                    if reader.take(512).read_line(&mut line).is_ok() {
                        let mut parts = line.split_whitespace();
                        if parts.next() == Some("AUTH")
                            && let (Some(sn), Some(mac)) = (parts.next(), parts.next())
                            && sn.len() >= 32
                            && constant_time_eq(
                                mac.as_bytes(),
                                compute_mac(&existing.token, "fjord-mcp-server-v1", &nonce, sn)
                                    .as_bytes(),
                            )
                        {
                            return Err("Another Fjord MCP server is already active".to_string());
                        }
                    }
                }
            }
        }

        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .map_err(|e| format!("Failed to bind MCP loopback listener: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("Failed to query MCP local addr: {e}"))?
            .port();
        let token = random_token_hex()?;
        if let Ok(meta) = std::fs::symlink_metadata(&ep_path)
            && meta.file_type().is_symlink()
        {
            return Err("Refusing symlinked MCP token file".to_string());
        }
        let ep = WindowsMcpEndpoint {
            port,
            token: token.clone(),
        };
        let bytes = serde_json::to_vec(&ep).map_err(|e| format!("{e}"))?;
        // Atomic write via sibling temp file + rename.
        let tmp_path = dir.join(format!(".mcp-token-{}.tmp", Uuid::new_v4().simple()));
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .and_then(|mut f| f.write_all(&bytes))
            .map_err(|e| format!("Failed to write temporary MCP endpoint token: {e}"))?;
        let _ = std::fs::remove_file(&ep_path);
        if let Err(err) = std::fs::rename(&tmp_path, &ep_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("Failed to install MCP endpoint token: {err}"));
        }

        let _ = listener.set_nonblocking(true);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        info!("Started local Windows MCP loopback server");

        std::thread::Builder::new()
            .name("fjord-mcp-server".to_string())
            .spawn(move || {
                let active = Arc::new(AtomicUsize::new(0));
                while !stop_flag.load(Ordering::Relaxed) {
                    let stream = match listener.accept() {
                        Ok((s, _)) => {
                            let _ = s.set_nonblocking(false);
                            s
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(100));
                            continue;
                        }
                        Err(_) => {
                            std::thread::sleep(Duration::from_millis(100));
                            continue;
                        }
                    };
                    let Some(guard) =
                        ActiveConnGuard::try_acquire(&active, MAX_CONCURRENT_MCP_CLIENTS)
                    else {
                        continue;
                    };
                    let broker_ref = Arc::clone(&broker);
                    let tok = token.clone();
                    let client_stop = Arc::clone(&stop_flag);
                    if let Err(err) = std::thread::Builder::new()
                        .name("fjord-mcp-client".to_string())
                        .spawn(move || {
                            let _guard = guard;
                            match server_handshake(stream, &tok) {
                                Ok(None) => (), // liveness probe only
                                Ok(Some(reader)) => {
                                    serve_authenticated_client(
                                        reader,
                                        None,
                                        client_stop,
                                        broker_ref,
                                    );
                                }
                                Err(err) => warn!("Rejected Windows MCP client: {err}"),
                            }
                        })
                    {
                        warn!("Failed to spawn MCP client worker thread: {err}");
                    }
                }
            })
            .map_err(|e| format!("Failed to spawn MCP server thread: {e}"))?;

        Ok(McpServerHandle {
            cleanup_path: ep_path,
            stop,
        })
    }

    pub fn connect_in(dir: &Path) -> Result<ClientConn, String> {
        let ep = read_descriptor(&endpoint_path(dir))?;
        let mut stream = TcpStream::connect_timeout(
            &SocketAddr::from((Ipv4Addr::LOCALHOST, ep.port)),
            Duration::from_secs(2),
        )
        .map_err(|e| format!("Could not connect to Fjord MCP server: {e}"))?;
        let _ = stream.set_read_timeout(Some(HELLO_READ_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HELLO_READ_TIMEOUT));

        // Mutual challenge-response: NEVER send raw token over the wire; verify server first!
        let client_nonce = random_token_hex()?;
        writeln!(stream, "HELLO {client_nonce}")
            .and_then(|()| stream.flush())
            .map_err(|e| format!("Failed to send MCP hello: {e}"))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader
            .by_ref()
            .take(512)
            .read_line(&mut line)
            .map_err(|e| format!("MCP server handshake read failed: {e}"))?;
        if n == 0 {
            return Err("MCP server closed connection during handshake".to_string());
        }
        let mut parts = line.split_whitespace();
        if parts.next() != Some("AUTH") {
            return Err("MCP peer failed mutual authentication banner".to_string());
        }
        let (Some(server_nonce), Some(server_mac)) = (parts.next(), parts.next()) else {
            return Err("MCP peer omitted server auth fields".to_string());
        };
        if server_nonce.len() < 32 {
            return Err("MCP server nonce too short".to_string());
        }
        let expected_server_mac =
            compute_mac(&ep.token, "fjord-mcp-server-v1", &client_nonce, server_nonce);
        if !constant_time_eq(server_mac.as_bytes(), expected_server_mac.as_bytes()) {
            return Err("MCP server failed token authentication (stale/hijacked port)".to_string());
        }
        let client_mac =
            compute_mac(&ep.token, "fjord-mcp-client-v1", &client_nonce, server_nonce);
        writeln!(reader.get_mut(), "CLIENT_AUTH {client_mac}")
            .and_then(|()| reader.get_mut().flush())
            .map_err(|e| format!("Failed to send MCP client auth: {e}"))?;
        let _ = reader.get_ref().set_read_timeout(None);
        let _ = reader.get_ref().set_write_timeout(None);

        Ok(ClientConn {
            reader,
            buf: Vec::with_capacity(4096),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_socket_roundtrip_initialize_and_tools_list() {
        let short_id = &Uuid::new_v4().simple().to_string()[..8];
        #[cfg(unix)]
        let dir = PathBuf::from(format!("/tmp/fjord-mcp-{short_id}"));
        #[cfg(not(unix))]
        let dir = std::env::temp_dir().join(format!("fjord-mcp-{short_id}"));
        let broker = Arc::new(McpBroker::new());
        let _server = platform::start_server_in(&dir, Arc::clone(&broker)).unwrap();

        let mut conn = platform::connect_in(&dir).unwrap();
        conn.send_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"Antigravity"}}}"#,
        )
        .unwrap();
        let reply = conn.recv_line().unwrap().unwrap();
        let parsed: JsonRpcResponse = serde_json::from_str(&reply).unwrap();
        assert!(parsed.error.is_none());

        conn.send_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#)
            .unwrap();
        let list_reply = conn.recv_line().unwrap().unwrap();
        let list_parsed: JsonRpcResponse = serde_json::from_str(&list_reply).unwrap();
        let tools = list_parsed
            .result
            .unwrap()
            .get("tools")
            .and_then(|v| v.as_array())
            .unwrap()
            .len();
        assert_eq!(tools, 5);

        drop(_server);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
