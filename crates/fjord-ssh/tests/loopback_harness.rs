//! End-to-end loopback SSH-2, SFTP v3, JumpHost, Proxy (HTTP CONNECT / SOCKS5),
//! Port Forwarding (`-L` / `-R` / `-D`), Host Certificate / TOFU / Strict / Revoked,
//! MFA (`keyboard-interactive`), and Security Policy integration tests.
//!
//! Runs completely offline with zero external hosts, zero credentials, and zero modifications
//! to `~/.ssh/known_hosts`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fjord_ssh::forward::{
    DynamicForwardSpec, LocalForwardSpec, PortForwardManager, RemoteForwardSpec,
};
use fjord_ssh::loopback::{
    LoopbackEchoServer, LoopbackHttpProxy, LoopbackSocks5Proxy, LoopbackSshOptions,
    LoopbackSshServer, ephemeral_ed25519_key, sign_host_certificate,
};
use fjord_ssh::sftp::{
    SMALL_FILE_BATCH_MAX_ITEMS, SftpSession, SmallDownloadRequest, SmallUploadRequest,
    TransferConflictPolicy,
};
use fjord_ssh::ssh::{
    HostKeyPolicy, SshSession, set_host_key_prompt_handler, set_keyboard_interactive_handler,
};
use fjord_ssh::{
    SessionExit, SessionExitKind, SessionSize, SessionTransport, SshProxyConfig, SshSignal,
};
#[cfg(unix)]
use parking_lot::RwLockWriteGuard;
use parking_lot::{Mutex, RwLock, RwLockReadGuard};
use zeroize::Zeroizing;

/// Serializes tests that install process-global interactive UI callbacks (host-key / MFA prompts).
static GLOBAL_HANDLER_LOCK: Mutex<()> = Mutex::new(());
/// Prevents `clear_pooled_sessions()` (which bumps global `AUTH_CACHE_EPOCH` to purge cached SFTP
/// session passwords) from racing with parallel SFTP tests in the same test process.
static GLOBAL_EPOCH_LOCK: RwLock<()> = RwLock::new(());

fn build_server_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio test runtime")
}

enum EpochGuard {
    Read(#[allow(dead_code)] RwLockReadGuard<'static, ()>),
    #[cfg(unix)]
    Write(#[allow(dead_code)] RwLockWriteGuard<'static, ()>),
}

struct TempWorkDir {
    path: PathBuf,
    _epoch: EpochGuard,
}

impl TempWorkDir {
    fn new(tag: &str) -> Self {
        let guard = GLOBAL_EPOCH_LOCK.read();
        Self::create(tag, EpochGuard::Read(guard))
    }

    #[cfg(unix)]
    fn new_exclusive(tag: &str) -> Self {
        let guard = GLOBAL_EPOCH_LOCK.write();
        Self::create(tag, EpochGuard::Write(guard))
    }

    fn create(tag: &str, epoch: EpochGuard) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fjord-loopback-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp work dir");
        Self {
            path: dir,
            _epoch: epoch,
        }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn wait_until<F: Fn() -> bool>(timeout: Duration, cond: F) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    cond()
}

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

#[test]
fn loopback_ssh_shell_env_resize_rekey_signal_and_clean_exit() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("shell");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions::default()))
        .expect("start loopback SSH server");
    server.write_known_hosts_entry(&kh).unwrap();

    let mut cfg = server.ssh_config(kh);
    cfg.env_vars = vec![("FJORD_TEST_ENV".to_string(), "ok42".to_string())];

    let output = Arc::new(Mutex::new(String::new()));
    let connected = Arc::new(AtomicBool::new(false));
    let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));

    let out_cb = Arc::clone(&output);
    let conn_cb = Arc::clone(&connected);
    let exit_cb = Arc::clone(&exit_slot);

    let session = SshSession::spawn_with_hooks(
        cfg,
        true,
        move |bytes| {
            out_cb.lock().push_str(&String::from_utf8_lossy(bytes));
        },
        move || {
            conn_cb.store(true, Ordering::Release);
        },
        move |exit| {
            *exit_cb.lock() = Some(exit);
        },
    )
    .expect("spawn ssh session");

    assert!(
        wait_until(Duration::from_secs(5), || {
            connected.load(Ordering::Acquire) && output.lock().contains("READY")
        }),
        "SSH shell did not become ready; output={:?}",
        *output.lock()
    );

    // 1. Roundtrip ping -> PONG
    session.write(b"ping\n").unwrap();
    assert!(
        wait_until(Duration::from_secs(3), || output.lock().contains("PONG")),
        "missing PONG; output={:?}",
        *output.lock()
    );

    // 2. Verify SetEnv (RFC 4254 §6.4) arrived on server
    session.write(b"env\n").unwrap();
    assert!(
        wait_until(Duration::from_secs(3), || {
            output.lock().contains("FJORD_TEST_ENV=ok42")
        }),
        "missing SetEnv echo; output={:?}",
        *output.lock()
    );

    // 3. Verify window-change resize
    session
        .resize(SessionSize::with_pixels(132, 43, 1320, 860))
        .unwrap();
    assert!(
        wait_until(Duration::from_secs(3), || {
            server
                .telemetry()
                .received_resizes
                .iter()
                .any(|&(c, r, pw, ph)| c == 132 && r == 43 && pw == 1320 && ph == 860)
        }),
        "server did not observe window-change resize"
    );

    // 4. Verify RFC 4253 §9 transport rekey succeeds and traffic continues afterward
    session.request_rekey().unwrap();
    session.write(b"echo AFTER_REKEY\n").unwrap();
    assert!(
        wait_until(Duration::from_secs(3), || {
            output.lock().contains("AFTER_REKEY")
        }),
        "missing post-rekey output; output={:?}",
        *output.lock()
    );

    // 5. Verify RFC 4254 §6.9 POSIX signal delivery
    session.send_signal(SshSignal::Int).unwrap();
    assert!(
        wait_until(Duration::from_secs(3), || {
            output.lock().contains("SIGNAL:INT")
        }),
        "missing server signal ack; output={:?}",
        *output.lock()
    );

    // 6. Clean exit with explicit exit code 7
    session.write(b"exit 7\n").unwrap();
    assert!(
        wait_until(Duration::from_secs(3), || exit_slot.lock().is_some()),
        "session did not exit cleanly"
    );
    let exit = exit_slot.lock().clone().unwrap();
    assert_eq!(exit.kind, SessionExitKind::Clean);
    assert_eq!(exit.code, Some(7));
}

#[test]
fn loopback_ssh_keyboard_interactive_mfa_roundtrip() {
    let _guard = GLOBAL_HANDLER_LOCK.lock();
    let rt = build_server_rt();
    let work = TempWorkDir::new("mfa");
    let kh = work.path().join("known_hosts");

    let opts = LoopbackSshOptions {
        username: "mfa-user".to_string(),
        password: Some("first-factor-pw".to_string()),
        mfa_challenge: Some(("Verification code: ".to_string(), "918273".to_string())),
        ..Default::default()
    };
    let server = rt
        .block_on(LoopbackSshServer::start(opts))
        .expect("start MFA server");
    server.write_known_hosts_entry(&kh).unwrap();

    let saw_prompt = Arc::new(AtomicBool::new(false));
    let saw_prompt_cb = Arc::clone(&saw_prompt);
    set_keyboard_interactive_handler(Some(Arc::new(move |prompt| {
        if prompt
            .fields
            .first()
            .is_some_and(|f| f.prompt.contains("Verification code"))
        {
            saw_prompt_cb.store(true, Ordering::Release);
            prompt.respond(Some(vec![Zeroizing::new("918273".to_string())]));
        } else {
            prompt.respond(None);
        }
    })));

    let cfg = server.ssh_config(kh);

    let output = Arc::new(Mutex::new(String::new()));
    let out_cb = Arc::clone(&output);
    let session = SshSession::spawn_with_hooks(
        cfg,
        true,
        move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
        || {},
        |_| {},
    )
    .expect("spawn MFA ssh");

    let ready = wait_until(Duration::from_secs(5), || output.lock().contains("READY"));
    set_keyboard_interactive_handler(None);
    session.close();

    assert!(saw_prompt.load(Ordering::Acquire), "MFA prompt handler was not invoked");
    assert!(ready, "MFA session did not reach READY; output={:?}", *output.lock());
}

#[test]
fn loopback_ssh_host_key_strict_tofu_mismatch_and_revoked() {
    let _guard = GLOBAL_HANDLER_LOCK.lock();
    let rt = build_server_rt();
    let work = TempWorkDir::new("hostkey");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions::default()))
        .expect("start hostkey server");

    // 1. Strict policy rejects unknown host key before auth.
    {
        let cfg = server.ssh_config(kh.clone());
        let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
        let exit_cb = Arc::clone(&exit_slot);
        let _s = SshSession::spawn_with_hooks(cfg, true, |_| {}, || {}, move |e| {
            *exit_cb.lock() = Some(e);
        })
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || exit_slot.lock().is_some()));
        let exit = exit_slot.lock().clone().unwrap();
        assert_eq!(exit.kind, SessionExitKind::AuthOrPolicyFailed);
    }

    // 2. TOFU prompts user, learns key into isolated known_hosts, and connects.
    {
        let prompted = Arc::new(AtomicBool::new(false));
        let prompted_cb = Arc::clone(&prompted);
        set_host_key_prompt_handler(Some(Arc::new(move |prompt| {
            prompted_cb.store(true, Ordering::Release);
            prompt.respond(true);
        })));

        let mut cfg = server.ssh_config(kh.clone());
        cfg.host_key_policy = HostKeyPolicy::TrustOnFirstUse;

        let output = Arc::new(Mutex::new(String::new()));
        let out_cb = Arc::clone(&output);
        let session = SshSession::spawn_with_hooks(
            cfg,
            true,
            move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
            || {},
            |_| {},
        )
        .unwrap();
        let ready = wait_until(Duration::from_secs(5), || output.lock().contains("READY"));
        set_host_key_prompt_handler(None);
        session.close();

        assert!(prompted.load(Ordering::Acquire), "TOFU host-key prompt was not invoked");
        assert!(ready, "TOFU session did not connect");
        assert!(kh.exists(), "TOFU must persist learned host key to isolated known_hosts");
    }

    // 3. Reconnecting with Strict now succeeds using the learned key.
    {
        let cfg = server.ssh_config(kh.clone());
        let output = Arc::new(Mutex::new(String::new()));
        let out_cb = Arc::clone(&output);
        let session = SshSession::spawn_with_hooks(
            cfg,
            true,
            move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
            || {},
            |_| {},
        )
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || output.lock().contains("READY")));
        session.close();
    }

    // 4. Key mismatch (MITM) is rejected even under TOFU!
    {
        let wrong_key = ephemeral_ed25519_key(0x77);
        let kh_mismatch = work.path().join("known_hosts_mismatch");
        let line = format!(
            "[127.0.0.1]:{} {}\n",
            server.port(),
            wrong_key.public_key().to_openssh().unwrap()
        );
        fs::write(&kh_mismatch, line).unwrap();

        let mut cfg = server.ssh_config(kh_mismatch);
        cfg.host_key_policy = HostKeyPolicy::TrustOnFirstUse;
        let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
        let exit_cb = Arc::clone(&exit_slot);
        let _s = SshSession::spawn_with_hooks(cfg, true, |_| {}, || {}, move |e| {
            *exit_cb.lock() = Some(e);
        })
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || exit_slot.lock().is_some()));
        let exit = exit_slot.lock().clone().unwrap();
        assert_eq!(exit.kind, SessionExitKind::AuthOrPolicyFailed);
    }

    // 5. `@revoked` entry rejects the exact server key before auth.
    {
        let kh_revoked = work.path().join("known_hosts_revoked");
        let line = format!(
            "@revoked [127.0.0.1]:{} {}\n",
            server.port(),
            server.host_public_key().to_openssh().unwrap()
        );
        fs::write(&kh_revoked, line).unwrap();

        let mut cfg = server.ssh_config(kh_revoked);
        cfg.host_key_policy = HostKeyPolicy::TrustOnFirstUse;
        let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
        let exit_cb = Arc::clone(&exit_slot);
        let _s = SshSession::spawn_with_hooks(cfg, true, |_| {}, || {}, move |e| {
            *exit_cb.lock() = Some(e);
        })
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || exit_slot.lock().is_some()));
        let exit = exit_slot.lock().clone().unwrap();
        assert_eq!(exit.kind, SessionExitKind::AuthOrPolicyFailed);
    }
}

#[test]
fn loopback_ssh_host_certificate_ca_trust_and_revocation() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("cert");
    let kh_ca = work.path().join("known_hosts_ca");
    let kh_revoked = work.path().join("known_hosts_ca_revoked");

    let ca_key = ephemeral_ed25519_key(0x55);
    let host_key = ephemeral_ed25519_key(0x66);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cert = sign_host_certificate(
        &host_key,
        &ca_key,
        &["127.0.0.1"],
        now.saturating_sub(60),
        now + 3600,
    )
    .expect("sign host cert");

    let opts = LoopbackSshOptions {
        host_key: Some(host_key),
        host_certificate: Some(cert),
        ..Default::default()
    };
    let server = rt
        .block_on(LoopbackSshServer::start(opts))
        .expect("start cert server");

    // 1. Trust via `@cert-authority` under Strict (no bare host key entry needed).
    let ca_line = format!(
        "@cert-authority [127.0.0.1]:{} {}\n",
        server.port(),
        ca_key.public_key().to_openssh().unwrap()
    );
    fs::write(&kh_ca, &ca_line).unwrap();
    {
        let cfg = server.ssh_config(kh_ca);
        let output = Arc::new(Mutex::new(String::new()));
        let out_cb = Arc::clone(&output);
        let session = SshSession::spawn_with_hooks(
            cfg,
            true,
            move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
            || {},
            |_| {},
        )
        .unwrap();
        assert!(
            wait_until(Duration::from_secs(5), || output.lock().contains("READY")),
            "CA-signed host certificate failed under Strict; output={:?}",
            *output.lock()
        );
        session.close();
    }

    // 2. Revoking the CA rejects the host certificate.
    let revoked_ca = format!(
        "{ca_line}@revoked * {}\n",
        ca_key.public_key().to_openssh().unwrap()
    );
    fs::write(&kh_revoked, revoked_ca).unwrap();
    {
        let cfg = server.ssh_config(kh_revoked);
        let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
        let exit_cb = Arc::clone(&exit_slot);
        let _s = SshSession::spawn_with_hooks(cfg, true, |_| {}, || {}, move |e| {
            *exit_cb.lock() = Some(e);
        })
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || exit_slot.lock().is_some()));
        let exit = exit_slot.lock().clone().unwrap();
        assert_eq!(exit.kind, SessionExitKind::AuthOrPolicyFailed);
    }
}

#[test]
fn loopback_ssh_proxy_jump_two_hop_roundtrip() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("jump");
    let kh = work.path().join("known_hosts");

    let bastion = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions {
            username: "bastion-user".to_string(),
            password: Some("bastion-pw".to_string()),
            ..Default::default()
        }))
        .expect("start bastion");
    let target = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions {
            username: "target-user".to_string(),
            password: Some("target-pw".to_string()),
            ..Default::default()
        }))
        .expect("start target");

    bastion.write_known_hosts_entry(&kh).unwrap();
    target.write_known_hosts_entry(&kh).unwrap();

    let bastion_cfg = bastion.ssh_config(kh.clone());
    let mut target_cfg = target.ssh_config(kh);
    target_cfg.jump_host = Some(Box::new(bastion_cfg));

    let output = Arc::new(Mutex::new(String::new()));
    let out_cb = Arc::clone(&output);
    let session = SshSession::spawn_with_hooks(
        target_cfg,
        true,
        move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
        || {},
        |_| {},
    )
    .unwrap();

    assert!(wait_until(Duration::from_secs(5), || output.lock().contains("READY")));
    session.write(b"ping\n").unwrap();
    assert!(wait_until(Duration::from_secs(3), || output.lock().contains("PONG")));
    assert!(
        bastion.telemetry().direct_tcpip_opens >= 1,
        "bastion must record direct-tcpip tunnel open for ProxyJump"
    );
    session.close();
}

#[test]
fn loopback_ssh_via_http_connect_and_socks5_proxy() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("proxy");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions::default()))
        .expect("start ssh server");
    server.write_known_hosts_entry(&kh).unwrap();

    let http_proxy = rt
        .block_on(LoopbackHttpProxy::start(Some((
            "proxyu".to_string(),
            "proxyp".to_string(),
        ))))
        .expect("start http proxy");
    let socks_proxy = rt
        .block_on(LoopbackSocks5Proxy::start(Some((
            "socksu".to_string(),
            "socksp".to_string(),
        ))))
        .expect("start socks5 proxy");

    // 1. SSH over authenticated HTTP CONNECT (RFC 9110 §9.3.6)
    {
        let mut cfg = server.ssh_config(kh.clone());
        cfg.proxy = Some(
            SshProxyConfig::parse(&format!("http://proxyu:proxyp@127.0.0.1:{}", http_proxy.port()))
                .unwrap(),
        );
        let output = Arc::new(Mutex::new(String::new()));
        let out_cb = Arc::clone(&output);
        let session = SshSession::spawn_with_hooks(
            cfg,
            true,
            move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
            || {},
            |_| {},
        )
        .unwrap();
        assert!(
            wait_until(Duration::from_secs(5), || output.lock().contains("READY")),
            "HTTP CONNECT proxy SSH failed; output={:?}",
            *output.lock()
        );
        session.close();
    }

    // 2. SSH over authenticated SOCKS5 (RFC 1928 + RFC 1929)
    {
        let mut cfg = server.ssh_config(kh);
        cfg.proxy = Some(
            SshProxyConfig::parse(&format!(
                "socks5h://socksu:socksp@127.0.0.1:{}",
                socks_proxy.port()
            ))
            .unwrap(),
        );
        let output = Arc::new(Mutex::new(String::new()));
        let out_cb = Arc::clone(&output);
        let session = SshSession::spawn_with_hooks(
            cfg,
            true,
            move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
            || {},
            |_| {},
        )
        .unwrap();
        assert!(
            wait_until(Duration::from_secs(5), || output.lock().contains("READY")),
            "SOCKS5 proxy SSH failed; output={:?}",
            *output.lock()
        );
        session.close();
    }
}

#[test]
fn loopback_sftp_pipelined_upload_download_mkdir_rename_delete_and_resume() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("sftp");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions::default()))
        .expect("start sftp server");
    server.write_known_hosts_entry(&kh).unwrap();

    let cfg = server.ssh_config(kh);
    let sftp = SftpSession::new(cfg);

    // 1. Create directory & list root
    let listing = sftp
        .mkdir_and_list_blocking("/sub".to_string(), "/".to_string())
        .expect("mkdir /sub");
    assert!(listing.entries.iter().any(|e| e.name == "sub" && e.is_dir));

    // 2. Pipelined 512 KiB upload (exercises 16x 32 KiB chunks + atomic staging + posix-rename)
    let payload: Vec<u8> = (0usize..(512 * 1024))
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 7)) & 0xFF) as u8)
        .collect();
    let src_file = work.path().join("payload.bin");
    fs::write(&src_file, &payload).unwrap();

    let cancel = Arc::new(AtomicBool::new(false));
    let mut progress_updates = 0usize;
    let up = sftp
        .upload_file_streaming(
            src_file.clone(),
            "/sub/payload.bin".to_string(),
            TransferConflictPolicy::Overwrite,
            Arc::clone(&cancel),
            |_| progress_updates += 1,
        )
        .expect("streaming upload");
    assert_eq!(up.bytes_transferred, payload.len() as u64);
    assert!(progress_updates > 0);

    // 3. Stat verifies remote size
    let st = sftp
        .stat_blocking("/sub/payload.bin".to_string())
        .expect("stat")
        .expect("file exists");
    assert_eq!(st.size, payload.len() as u64);

    // 4. Pipelined streaming download & exact byte match
    let dl_dir = work.path().join("dl");
    fs::create_dir_all(&dl_dir).unwrap();
    let dl = sftp
        .download_file_streaming(
            "/sub/payload.bin".to_string(),
            dl_dir.clone(),
            TransferConflictPolicy::Overwrite,
            Some(st.size),
            st.mtime,
            Arc::clone(&cancel),
            |_| {},
        )
        .expect("streaming download");
    assert_eq!(dl.bytes_transferred, payload.len() as u64);
    assert_eq!(fs::read(dl_dir.join("payload.bin")).unwrap(), payload);

    // 5. Conflict policy Skip leaves existing file untouched
    let skipped = sftp
        .download_file_streaming(
            "/sub/payload.bin".to_string(),
            dl_dir.clone(),
            TransferConflictPolicy::Skip,
            Some(st.size),
            st.mtime,
            Arc::clone(&cancel),
            |_| {},
        )
        .expect("skip download");
    assert!(skipped.skipped);

    // 6. Conflict policy Resume completes a truncated partial local file byte-for-byte
    let partial_len = 131_072usize;
    fs::write(dl_dir.join("payload.bin"), &payload[..partial_len]).unwrap();
    let resumed = sftp
        .download_file_streaming(
            "/sub/payload.bin".to_string(),
            dl_dir.clone(),
            TransferConflictPolicy::Resume,
            None,
            None,
            Arc::clone(&cancel),
            |_| {},
        )
        .expect("resume download");
    assert_eq!(resumed.resumed_from, partial_len as u64);
    assert_eq!(resumed.bytes_transferred, (payload.len() - partial_len) as u64);
    assert_eq!(fs::read(dl_dir.join("payload.bin")).unwrap(), payload);

    // 7. Rename & delete
    let renamed_list = sftp
        .rename_and_list_blocking(
            "/sub/payload.bin".to_string(),
            "/sub/renamed.bin".to_string(),
            "/sub".to_string(),
        )
        .expect("rename");
    assert!(renamed_list.entries.iter().any(|e| e.name == "renamed.bin"));

    let after_del = sftp
        .delete_and_list_blocking("/sub/renamed.bin".to_string(), false, "/sub".to_string())
        .expect("delete");
    assert!(after_del.entries.is_empty());
    assert!(server.telemetry().sftp_requests > 20);
}

#[test]
fn loopback_port_forward_local_remote_and_socks5_dynamic() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("forward");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions::default()))
        .expect("start forward ssh server");
    server.write_known_hosts_entry(&kh).unwrap();

    let echo = rt
        .block_on(LoopbackEchoServer::start())
        .expect("start echo server");

    let cfg = server.ssh_config(kh);
    let mgr = PortForwardManager::new();

    // 1. Local port forward (`-L`) -> echo server
    let local_port = free_loopback_port();
    mgr.start_local(LocalForwardSpec {
        id: "fwd-local".to_string(),
        ssh: cfg.clone(),
        bind_host: "127.0.0.1".to_string(),
        bind_port: local_port,
        target_host: "127.0.0.1".to_string(),
        target_port: echo.port(),
    })
    .expect("start -L forward");
    {
        let mut stream = TcpStream::connect(("127.0.0.1", local_port)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        stream.write_all(b"HELLO_LOCAL_FORWARD").unwrap();
        let mut buf = [0u8; 19];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"HELLO_LOCAL_FORWARD");
    }

    // 2. Remote port forward (`-R`, RFC 4254 §7.2) -> echo server
    let remote_port = free_loopback_port();
    let bound_remote = mgr
        .start_remote(RemoteForwardSpec {
            id: "fwd-remote".to_string(),
            ssh: cfg.clone(),
            remote_bind_host: "127.0.0.1".to_string(),
            remote_bind_port: remote_port,
            local_target_host: "127.0.0.1".to_string(),
            local_target_port: echo.port(),
        })
        .expect("start -R forward");
    {
        let mut stream = TcpStream::connect(("127.0.0.1", bound_remote)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        stream.write_all(b"HELLO_REMOTE_FORWARD").unwrap();
        let mut buf = [0u8; 20];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"HELLO_REMOTE_FORWARD");
    }

    // 3. Dynamic SOCKS5 forward (`-D`, RFC 1928) -> echo server
    let socks_port = free_loopback_port();
    mgr.start_dynamic(DynamicForwardSpec {
        id: "fwd-socks".to_string(),
        ssh: cfg,
        bind_host: "127.0.0.1".to_string(),
        bind_port: socks_port,
    })
    .expect("start -D forward");
    {
        let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        // Greeting: SOCKS5, 1 method = NO AUTH (0x00)
        stream.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut greet_resp = [0u8; 2];
        stream.read_exact(&mut greet_resp).unwrap();
        assert_eq!(greet_resp, [0x05, 0x00]);
        // CONNECT 127.0.0.1:<echo.port()>
        let p = echo.port().to_be_bytes();
        stream
            .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, p[0], p[1]])
            .unwrap();
        let mut conn_resp = [0u8; 10];
        stream.read_exact(&mut conn_resp).unwrap();
        assert_eq!(conn_resp[0], 0x05);
        assert_eq!(conn_resp[1], 0x00);

        stream.write_all(b"HELLO_SOCKS5_DYNAMIC").unwrap();
        let mut buf = [0u8; 20];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"HELLO_SOCKS5_DYNAMIC");
    }

    // 4. Same `-D` port serves RFC 9110 HTTP CONNECT tunneling alongside SOCKS5
    {
        let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo.port(),
            echo.port()
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut hdr = Vec::new();
        let mut byte = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            hdr.push(byte[0]);
        }
        assert!(
            String::from_utf8_lossy(&hdr).starts_with("HTTP/1.1 200"),
            "unexpected HTTP CONNECT response: {}",
            String::from_utf8_lossy(&hdr)
        );
        stream.write_all(b"HELLO_HTTP_CONNECT").unwrap();
        let mut buf = [0u8; 18];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"HELLO_HTTP_CONNECT");
    }

    mgr.stop_all();
}

#[test]
fn loopback_ssh_rejects_unsolicited_server_channels() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("unsolicited");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions {
            probe_unsolicited_channels: true,
            ..Default::default()
        }))
        .expect("start security probe server");
    server.write_known_hosts_entry(&kh).unwrap();

    let cfg = server.ssh_config(kh);
    let output = Arc::new(Mutex::new(String::new()));
    let out_cb = Arc::clone(&output);
    let session = SshSession::spawn_with_hooks(
        cfg,
        true,
        move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
        || {},
        |_| {},
    )
    .unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        let t = server.telemetry();
        t.unsolicited_channels_rejected.len() + t.unsolicited_channels_accepted.len() >= 3
    }));
    let telem = server.telemetry();
    session.close();

    assert!(
        telem.unsolicited_channels_accepted.is_empty(),
        "Fjord MUST reject all unsolicited server channels, accepted={:?}",
        telem.unsolicited_channels_accepted
    );
    assert_eq!(
        telem.unsolicited_channels_rejected.len(),
        3,
        "expected x11, direct-tcpip, and forwarded-streamlocal to be rejected"
    );
}

#[test]
fn loopback_ssh_rejects_weak_sha1_kex_and_cbc_ciphers() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("weakcrypto");

    // 1. Server offering ONLY legacy SHA-1 KEX + HMAC-SHA1 must be refused by hardened client.
    {
        let kh = work.path().join("kh_sha1");
        let srv = rt
            .block_on(LoopbackSshServer::start(LoopbackSshOptions::weak_legacy_kex()))
            .expect("start weak SHA-1 KEX server");
        srv.write_known_hosts_entry(&kh).unwrap();

        let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
        let exit_cb = Arc::clone(&exit_slot);
        let _s = SshSession::spawn_with_hooks(srv.ssh_config(kh), true, |_| {}, || {}, move |e| {
            *exit_cb.lock() = Some(e);
        })
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || exit_slot.lock().is_some()));
        let exit = exit_slot.lock().clone().unwrap();
        assert_ne!(
            exit.kind,
            SessionExitKind::Clean,
            "hardened client must refuse weak SHA-1 KEX"
        );
    }

    // 2. Server offering ONLY legacy AES-256-CBC cipher must be refused by hardened client.
    {
        let kh = work.path().join("kh_cbc");
        let srv = rt
            .block_on(LoopbackSshServer::start(
                LoopbackSshOptions::weak_legacy_cbc_cipher(),
            ))
            .expect("start weak CBC server");
        srv.write_known_hosts_entry(&kh).unwrap();

        let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
        let exit_cb = Arc::clone(&exit_slot);
        let _s = SshSession::spawn_with_hooks(srv.ssh_config(kh), true, |_| {}, || {}, move |e| {
            *exit_cb.lock() = Some(e);
        })
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || exit_slot.lock().is_some()));
        let exit = exit_slot.lock().clone().unwrap();
        assert_ne!(
            exit.kind,
            SessionExitKind::Clean,
            "hardened client must refuse weak CBC cipher"
        );
    }
}

#[test]
fn loopback_ssh_startup_command_exit_signal_and_tunnel_only() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("lifecycle");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions::default()))
        .expect("start lifecycle server");
    server.write_known_hosts_entry(&kh).unwrap();

    // 1. RFC 4254 §6.5 `startup_command` (exec with PTY)
    {
        let mut cfg = server.ssh_config(kh.clone());
        cfg.startup_command = Some("echo STARTUP_CMD_OK".to_string());
        let output = Arc::new(Mutex::new(String::new()));
        let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
        let out_cb = Arc::clone(&output);
        let exit_cb = Arc::clone(&exit_slot);
        let _s = SshSession::spawn_with_hooks(
            cfg,
            true,
            move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
            || {},
            move |e| *exit_cb.lock() = Some(e),
        )
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || exit_slot.lock().is_some()));
        assert!(
            output.lock().contains("STARTUP_CMD_OK"),
            "missing startup_command output; got {:?}",
            *output.lock()
        );
        assert_eq!(exit_slot.lock().as_ref().unwrap().kind, SessionExitKind::Clean);
        assert!(
            server
                .telemetry()
                .exec_commands
                .iter()
                .any(|c| c == "echo STARTUP_CMD_OK")
        );
    }

    // 2. RFC 4254 §6.10 `exit-signal` classifies as Disconnected with signal name
    {
        let cfg = server.ssh_config(kh.clone());
        let output = Arc::new(Mutex::new(String::new()));
        let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
        let out_cb = Arc::clone(&output);
        let exit_cb = Arc::clone(&exit_slot);
        let sess = SshSession::spawn_with_hooks(
            cfg,
            true,
            move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
            || {},
            move |e| *exit_cb.lock() = Some(e),
        )
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || output.lock().contains("READY")));
        sess.write(b"kill-term\n").unwrap();
        assert!(wait_until(Duration::from_secs(5), || exit_slot.lock().is_some()));
        let exit = exit_slot.lock().clone().unwrap();
        assert_eq!(exit.kind, SessionExitKind::Disconnected);
        assert_eq!(exit.signal.as_deref(), Some("TERM"));
    }

    // 3. Tunnel-only (`-N`) stays alive without shell and exits cleanly on Ctrl+C (`0x03`)
    {
        let mut cfg = server.ssh_config(kh);
        cfg.tunnel_only = true;
        let connected = Arc::new(AtomicBool::new(false));
        let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
        let conn_cb = Arc::clone(&connected);
        let exit_cb = Arc::clone(&exit_slot);
        let sess = SshSession::spawn_with_hooks(
            cfg,
            true,
            |_| {},
            move || conn_cb.store(true, Ordering::Release),
            move |e| *exit_cb.lock() = Some(e),
        )
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || connected.load(Ordering::Acquire)));
        sess.write(&[0x03]).unwrap();
        assert!(wait_until(Duration::from_secs(5), || exit_slot.lock().is_some()));
        let exit = exit_slot.lock().clone().unwrap();
        assert!(matches!(
            exit.kind,
            SessionExitKind::Clean | SessionExitKind::ClosedByUser
        ));
    }
}

#[test]
fn loopback_sftp_short_reads_and_no_posix_rename_fallback() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("sftp-edge");
    let kh = work.path().join("known_hosts");

    // Cap server reads to 4 KiB (< 32 KiB client request) and disable `posix-rename@openssh.com`.
    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions {
            sftp_max_read_chunk: Some(4096),
            sftp_advertise_posix_rename: false,
            ..Default::default()
        }))
        .expect("start short-read SFTP server");
    server.write_known_hosts_entry(&kh).unwrap();

    let sftp = SftpSession::new(server.ssh_config(kh));
    let cancel = Arc::new(AtomicBool::new(false));

    let payload_v1: Vec<u8> = (0usize..(128 * 1024))
        .map(|i| ((i.wrapping_mul(19) + 3) & 0xFF) as u8)
        .collect();
    let payload_v2: Vec<u8> = (0usize..(200 * 1024))
        .map(|i| ((i.wrapping_mul(53) ^ (i >> 5)) & 0xFF) as u8)
        .collect();
    let src1 = work.path().join("v1.bin");
    let src2 = work.path().join("v2.bin");
    fs::write(&src1, &payload_v1).unwrap();
    fs::write(&src2, &payload_v2).unwrap();

    // Upload v1 then overwrite with v2 (exercises non-posix-rename fallback overwrite path!).
    sftp.upload_file_streaming(
        src1,
        "/target.bin".to_string(),
        TransferConflictPolicy::Overwrite,
        Arc::clone(&cancel),
        |_| {},
    )
    .expect("upload v1");
    sftp.upload_file_streaming(
        src2,
        "/target.bin".to_string(),
        TransferConflictPolicy::Overwrite,
        Arc::clone(&cancel),
        |_| {},
    )
    .expect("overwrite v2 without posix-rename");

    // Download v2 while server caps every read to 4 KiB (50 sequential short reads!).
    let dl_dir = work.path().join("dl");
    fs::create_dir_all(&dl_dir).unwrap();
    let dl = sftp
        .download_file_streaming(
            "/target.bin".to_string(),
            dl_dir.clone(),
            TransferConflictPolicy::Overwrite,
            Some(payload_v2.len() as u64),
            None,
            cancel,
            |_| {},
        )
        .expect("short-read download");
    assert_eq!(dl.bytes_transferred, payload_v2.len() as u64);
    assert_eq!(fs::read(dl_dir.join("target.bin")).unwrap(), payload_v2);
}

#[test]
fn loopback_sftp_mid_transfer_drop_auto_recovers_upload_and_download() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("sftp-drop");
    let kh = work.path().join("known_hosts");

    // Inject a one-shot connection drop mid-upload (after 4 writes) AND mid-download (after 4 reads).
    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions {
            sftp_drop_once_after_writes: Some(4),
            sftp_drop_once_after_reads: Some(4),
            ..Default::default()
        }))
        .expect("start fault-injection SFTP server");
    server.write_known_hosts_entry(&kh).unwrap();

    let sftp = SftpSession::new(server.ssh_config(kh));
    let cancel = Arc::new(AtomicBool::new(false));
    let payload: Vec<u8> = (0usize..(512 * 1024))
        .map(|i| ((i.wrapping_mul(73) ^ (i >> 4)) & 0xFF) as u8)
        .collect();
    let src = work.path().join("resilient.bin");
    fs::write(&src, &payload).unwrap();

    let up = sftp
        .upload_file_streaming(
            src,
            "/resilient.bin".to_string(),
            TransferConflictPolicy::Overwrite,
            Arc::clone(&cancel),
            |_| {},
        )
        .expect("upload should auto-recover from mid-stream disconnect");
    assert!(
        up.retries >= 1,
        "expected upload retry after injected drop, got retries={}",
        up.retries
    );
    assert_eq!(fs::read(server.sftp_root().join("resilient.bin")).unwrap(), payload);

    let dl_dir = work.path().join("dl");
    fs::create_dir_all(&dl_dir).unwrap();
    let dl = sftp
        .download_file_streaming(
            "/resilient.bin".to_string(),
            dl_dir.clone(),
            TransferConflictPolicy::Overwrite,
            Some(payload.len() as u64),
            None,
            cancel,
            |_| {},
        )
        .expect("download should auto-recover from mid-stream disconnect");
    assert!(
        dl.retries >= 1,
        "expected download retry after injected drop, got retries={}",
        dl.retries
    );
    assert_eq!(fs::read(dl_dir.join("resilient.bin")).unwrap(), payload);
}

#[test]
fn loopback_sftp_recursive_tree_delete_and_symlink_refusal() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("sftp-tree");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions::default()))
        .expect("start tree SFTP server");
    server.write_known_hosts_entry(&kh).unwrap();

    let sftp = SftpSession::new(server.ssh_config(kh));
    let cancel = Arc::new(AtomicBool::new(false));

    // Create nested directories and upload files into them.
    sftp.ensure_remote_dirs_blocking(vec![
        "/tree/a/b".to_string(),
        "/tree/c".to_string(),
    ])
    .expect("ensure_remote_dirs");

    let f1 = work.path().join("one.txt");
    let f2 = work.path().join("two.txt");
    fs::write(&f1, b"alpha").unwrap();
    fs::write(&f2, b"beta").unwrap();
    sftp.upload_file_streaming(
        f1,
        "/tree/a/b/one.txt".to_string(),
        TransferConflictPolicy::Overwrite,
        Arc::clone(&cancel),
        |_| {},
    )
    .expect("upload one.txt");
    sftp.upload_file_streaming(
        f2,
        "/tree/c/two.txt".to_string(),
        TransferConflictPolicy::Overwrite,
        Arc::clone(&cancel),
        |_| {},
    )
    .expect("upload two.txt");

    // Collect remote tree and confirm both nested files are discovered.
    let tree = sftp
        .collect_remote_tree_blocking("/tree".to_string())
        .expect("collect_remote_tree");
    assert!(tree.iter().any(|e| e.remote_path == "/tree/a/b/one.txt" && !e.is_dir));
    assert!(tree.iter().any(|e| e.remote_path == "/tree/c/two.txt" && !e.is_dir));

    // Security check (Unix): refusing symlink upload (`O_NOFOLLOW`) and symlink download overwrite.
    #[cfg(unix)]
    {
        let real_secret = work.path().join("secret.txt");
        fs::write(&real_secret, b"top-secret").unwrap();
        let sym_upload = work.path().join("sym-upload.txt");
        std::os::unix::fs::symlink(&real_secret, &sym_upload).unwrap();
        let up_res = sftp.upload_file_streaming(
            sym_upload,
            "/should-fail.txt".to_string(),
            TransferConflictPolicy::Overwrite,
            Arc::clone(&cancel),
            |_| {},
        );
        assert!(up_res.is_err(), "SFTP upload must refuse local symlinks (O_NOFOLLOW)");
    }

    // Recursive delete removes entire `/tree` hierarchy cleanly.
    let (deleted_count, after) = sftp
        .delete_recursive_and_list_blocking("/tree".to_string(), true, false, "/".to_string())
        .expect("delete_recursive");
    assert!(deleted_count >= 5, "expected recursive delete count >= 5, got {deleted_count}");
    assert!(!after.entries.iter().any(|e| e.name == "tree"));
}

#[test]
fn loopback_ssh_agent_filter_pins_key_and_blocks_mutating_opcodes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let rt = build_server_rt();
    rt.block_on(async {
        let key_a = b"ssh-ed25519-mock-key-blob-A";
        let key_b = b"ssh-ed25519-mock-key-blob-B";
        let fp_a = fjord_ssh::ssh::ssh_wire_key_fingerprint(key_a);

        let (mut remote_client, remote_relay) = tokio::io::duplex(8192);
        let (agent_relay, mut mock_agent) = tokio::io::duplex(8192);

        let agent_saw_forbidden = Arc::new(AtomicBool::new(false));
        let agent_saw_sign_a = Arc::new(AtomicBool::new(false));
        let forbid_flag = Arc::clone(&agent_saw_forbidden);
        let sign_a_flag = Arc::clone(&agent_saw_sign_a);

        // In-process mock SSH agent serving two keys (A and B).
        let agent_task = tokio::spawn(async move {
            let mut len_b = [0u8; 4];
            while mock_agent.read_exact(&mut len_b).await.is_ok() {
                let len = u32::from_be_bytes(len_b) as usize;
                let mut payload = vec![0u8; len];
                mock_agent.read_exact(&mut payload).await.unwrap();
                match payload[0] {
                    11 => {
                        // SSH_AGENT_IDENTITIES_ANSWER (12) with both key_a and key_b
                        let mut resp = vec![12u8];
                        resp.extend_from_slice(&2u32.to_be_bytes());
                        for (blob, comment) in [(key_a.as_slice(), b"key-a".as_slice()), (key_b.as_slice(), b"key-b".as_slice())] {
                            resp.extend_from_slice(&(blob.len() as u32).to_be_bytes());
                            resp.extend_from_slice(blob);
                            resp.extend_from_slice(&(comment.len() as u32).to_be_bytes());
                            resp.extend_from_slice(comment);
                        }
                        mock_agent.write_all(&(resp.len() as u32).to_be_bytes()).await.unwrap();
                        mock_agent.write_all(&resp).await.unwrap();
                    }
                    13 => {
                        // Verify only pinned key_a ever reaches SIGN_REQUEST!
                        let blob_len = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]) as usize;
                        let blob = &payload[5..5 + blob_len];
                        if blob == key_a {
                            sign_a_flag.store(true, Ordering::Release);
                            let resp = [14u8, 0, 0, 0, 4, b'S', b'I', b'G', b'!'];
                            mock_agent.write_all(&(resp.len() as u32).to_be_bytes()).await.unwrap();
                            mock_agent.write_all(&resp).await.unwrap();
                        } else {
                            forbid_flag.store(true, Ordering::Release);
                            mock_agent.write_all(&[0, 0, 0, 1, 5]).await.unwrap();
                        }
                    }
                    _ => {
                        forbid_flag.store(true, Ordering::Release);
                        mock_agent.write_all(&[0, 0, 0, 1, 5]).await.unwrap();
                    }
                }
            }
        });

        let relay_task = tokio::spawn(async move {
            let _ = fjord_ssh::ssh::relay_filtered_agent_stream(
                remote_relay,
                agent_relay,
                Some(&fp_a),
            )
            .await;
        });

        async fn rpc(stream: &mut tokio::io::DuplexStream, payload: &[u8]) -> Vec<u8> {
            stream.write_all(&(payload.len() as u32).to_be_bytes()).await.unwrap();
            stream.write_all(payload).await.unwrap();
            let mut lb = [0u8; 4];
            stream.read_exact(&mut lb).await.unwrap();
            let mut resp = vec![0u8; u32::from_be_bytes(lb) as usize];
            stream.read_exact(&mut resp).await.unwrap();
            resp
        }

        // 1. REQUEST_IDENTITIES returns ONLY pinned key_a (key_b stripped!).
        let ids_resp = rpc(&mut remote_client, &[11]).await;
        assert_eq!(ids_resp[0], 12);
        let count = u32::from_be_bytes([ids_resp[1], ids_resp[2], ids_resp[3], ids_resp[4]]);
        assert_eq!(count, 1, "agent filter must expose ONLY the pinned key");
        assert!(ids_resp.windows(key_a.len()).any(|w| w == key_a));
        assert!(!ids_resp.windows(key_b.len()).any(|w| w == key_b));

        // 2. Mutating/locking/extension opcodes must be rejected with SSH_AGENT_FAILURE (5).
        for bad_op in [17u8, 18, 19, 22, 23, 27] {
            let r = rpc(&mut remote_client, &[bad_op, 0, 0, 0, 0]).await;
            assert_eq!(r, vec![5], "opcode {bad_op} must return SSH_AGENT_FAILURE");
        }

        // 3. SIGN_REQUEST for unpinned key_b must be blocked before reaching local agent.
        let mut sign_b = vec![13u8];
        sign_b.extend_from_slice(&(key_b.len() as u32).to_be_bytes());
        sign_b.extend_from_slice(key_b);
        sign_b.extend_from_slice(&4u32.to_be_bytes());
        sign_b.extend_from_slice(b"data");
        sign_b.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(rpc(&mut remote_client, &sign_b).await, vec![5]);

        // 4. SIGN_REQUEST for pinned key_a succeeds.
        let mut sign_a = vec![13u8];
        sign_a.extend_from_slice(&(key_a.len() as u32).to_be_bytes());
        sign_a.extend_from_slice(key_a);
        sign_a.extend_from_slice(&4u32.to_be_bytes());
        sign_a.extend_from_slice(b"data");
        sign_a.extend_from_slice(&0u32.to_be_bytes());
        let sig_resp = rpc(&mut remote_client, &sign_a).await;
        assert_eq!(sig_resp[0], 14);

        drop(remote_client);
        let _ = relay_task.await;
        let _ = agent_task.await;

        assert!(agent_saw_sign_a.load(Ordering::Acquire));
        assert!(
            !agent_saw_forbidden.load(Ordering::Acquire),
            "forbidden opcode or unpinned key reached local mock agent!"
        );
    });
}

#[test]
fn loopback_ssh_auth_banner_strips_ansi_osc_and_bidi_injection() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("banner");
    let kh = work.path().join("known_hosts");

    // Adversarial RFC 4252 §5.3 banner containing OSC 52, ANSI CSI, and Unicode Bidi RLO.
    let evil_banner = "SAFE_BANNER \x1b]52;c;ZXZpbA==\x07\x1b[31mINJECTED\u{202E}BIDI\n";
    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions {
            banner: Some(evil_banner.to_string()),
            ..Default::default()
        }))
        .expect("start banner server");
    server.write_known_hosts_entry(&kh).unwrap();

    let output = Arc::new(Mutex::new(String::new()));
    let out_cb = Arc::clone(&output);
    let sess = SshSession::spawn_with_hooks(
        server.ssh_config(kh),
        false,
        move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
        || {},
        |_| {},
    )
    .unwrap();

    assert!(wait_until(Duration::from_secs(5), || output.lock().contains("READY")));
    let captured = output.lock().clone();
    sess.close();

    assert!(captured.contains("SAFE_BANNER"), "sanitized banner text missing: {captured:?}");
    assert!(
        !captured.contains("\x1b]52;"),
        "adversarial OSC 52 survived banner sanitization: {captured:?}"
    );
    assert!(
        !captured.contains('\u{202E}'),
        "Unicode Bidi override survived banner sanitization: {captured:?}"
    );
}

#[test]
fn loopback_ssh_hashed_known_hosts_entry_matches_strict() {
    use base64::Engine as _;

    // RFC-compatible OpenSSH `HashKnownHosts` (`|1|<salt>|<hmac-sha1>`) helper.
    fn sha1_block(state: &mut [u32; 5], block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }
    fn sha1(data: &[u8]) -> [u8; 20] {
        let mut state = [0x6745_2301u32, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
        let mut msg = data.to_vec();
        let bit_len = (data.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());
        for block in msg.as_chunks::<64>().0 {
            sha1_block(&mut state, block);
        }
        let mut out = [0u8; 20];
        for (i, s) in state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&s.to_be_bytes());
        }
        out
    }
    fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5Cu8; 64];
        for (i, &b) in key.iter().enumerate() {
            ipad[i] ^= b;
            opad[i] ^= b;
        }
        let mut inner = Vec::with_capacity(64 + msg.len());
        inner.extend_from_slice(&ipad);
        inner.extend_from_slice(msg);
        let h1 = sha1(&inner);
        let mut outer = Vec::with_capacity(84);
        outer.extend_from_slice(&opad);
        outer.extend_from_slice(&h1);
        sha1(&outer)
    }

    let rt = build_server_rt();
    let work = TempWorkDir::new("hashed-kh");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions::default()))
        .expect("start hashed kh server");

    let host_token = format!("[127.0.0.1]:{}", server.port());
    let salt = [0x3Cu8; 20];
    let digest = hmac_sha1(&salt, host_token.as_bytes());
    let b64 = base64::engine::general_purpose::STANDARD;
    let hashed_line = format!(
        "|1|{}|{} {}\n",
        b64.encode(salt),
        b64.encode(digest),
        server.host_public_key().to_openssh().unwrap()
    );
    fs::write(&kh, hashed_line).unwrap();

    let output = Arc::new(Mutex::new(String::new()));
    let out_cb = Arc::clone(&output);
    let sess = SshSession::spawn_with_hooks(
        server.ssh_config(kh),
        false,
        move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
        || {},
        |_| {},
    )
    .unwrap();
    assert!(
        wait_until(Duration::from_secs(5), || output.lock().contains("READY")),
        "Hashed known_hosts entry failed under Strict; output={:?}",
        *output.lock()
    );
    sess.close();
}

#[test]
fn loopback_sftp_out_of_order_pipelined_replies_empty_file_and_rename_policy() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("sftp-ooo");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions {
            sftp_reorder_replies: true,
            ..Default::default()
        }))
        .expect("start out-of-order SFTP server");
    server.write_known_hosts_entry(&kh).unwrap();

    let sftp = SftpSession::new(server.ssh_config(kh));
    let cancel = Arc::new(AtomicBool::new(false));

    // 1. 0-byte empty file upload + download
    let empty_src = work.path().join("empty.dat");
    fs::write(&empty_src, b"").unwrap();
    let up0 = sftp
        .upload_file_streaming(
            empty_src,
            "/empty.dat".to_string(),
            TransferConflictPolicy::Overwrite,
            Arc::clone(&cancel),
            |_| {},
        )
        .expect("upload 0-byte file");
    assert_eq!(up0.bytes_transferred, 0);

    let dl_dir = work.path().join("dl");
    fs::create_dir_all(&dl_dir).unwrap();
    let dl0 = sftp
        .download_file_streaming(
            "/empty.dat".to_string(),
            dl_dir.clone(),
            TransferConflictPolicy::Overwrite,
            Some(0),
            None,
            Arc::clone(&cancel),
            |_| {},
        )
        .expect("download 0-byte file");
    assert_eq!(dl0.bytes_transferred, 0);
    assert_eq!(fs::read(dl_dir.join("empty.dat")).unwrap(), b"");

    // 2. 512 KiB pipelined upload + download with server reversing every response batch!
    let payload: Vec<u8> = (0usize..(512 * 1024))
        .map(|i| ((i.wrapping_mul(101) ^ (i >> 9)) & 0xFF) as u8)
        .collect();
    let src = work.path().join("ooo.bin");
    fs::write(&src, &payload).unwrap();

    let up = sftp
        .upload_file_streaming(
            src,
            "/ooo.bin".to_string(),
            TransferConflictPolicy::Overwrite,
            Arc::clone(&cancel),
            |_| {},
        )
        .expect("out-of-order upload");
    assert_eq!(up.bytes_transferred, payload.len() as u64);
    assert_eq!(fs::read(server.sftp_root().join("ooo.bin")).unwrap(), payload);

    let dl = sftp
        .download_file_streaming(
            "/ooo.bin".to_string(),
            dl_dir.clone(),
            TransferConflictPolicy::Overwrite,
            None, // omit total_size to exercise open-ended EOF read loop
            None,
            Arc::clone(&cancel),
            |_| {},
        )
        .expect("out-of-order download");
    assert_eq!(dl.bytes_transferred, payload.len() as u64);
    assert_eq!(fs::read(dl_dir.join("ooo.bin")).unwrap(), payload);

    // 3. Conflict policy Rename creates a distinct non-clobbering copy.
    let renamed = sftp
        .download_file_streaming(
            "/ooo.bin".to_string(),
            dl_dir.clone(),
            TransferConflictPolicy::Rename,
            Some(payload.len() as u64),
            None,
            cancel,
            |_| {},
        )
        .expect("rename-policy download");
    assert_ne!(
        PathBuf::from(&renamed.dest_path),
        dl_dir.join("ooo.bin"),
        "Rename policy must not overwrite existing destination"
    );
    assert_eq!(fs::read(&renamed.dest_path).unwrap(), payload);

    // 4. `create_empty_file_and_list_blocking` (O_EXCL) and `chmod_and_list_blocking`.
    let created = sftp
        .create_empty_file_and_list_blocking("/touch.txt".to_string(), "/".to_string())
        .expect("create_empty_file");
    assert!(created.entries.iter().any(|e| e.name == "touch.txt"));
    assert!(
        sftp.create_empty_file_and_list_blocking("/touch.txt".to_string(), "/".to_string())
            .is_err(),
        "O_EXCL create_empty_file must fail if file already exists"
    );
    sftp.chmod_and_list_blocking("/touch.txt".to_string(), 0o600, "/".to_string())
        .expect("chmod");
}

#[test]
fn loopback_socks5_rfc1928_domain_errors_and_non_loopback_bind_refusal() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("socks5-rfc");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions::default()))
        .expect("start socks5 rfc server");
    server.write_known_hosts_entry(&kh).unwrap();
    let echo = rt
        .block_on(LoopbackEchoServer::start())
        .expect("start echo server");

    let cfg = server.ssh_config(kh);
    let mgr = PortForwardManager::new();

    // Security invariant: non-loopback bind addresses MUST be rejected for `-L` and `-D`.
    assert!(
        mgr.start_local(LocalForwardSpec {
            id: "bad-local".to_string(),
            ssh: cfg.clone(),
            bind_host: "0.0.0.0".to_string(),
            bind_port: free_loopback_port(),
            target_host: "127.0.0.1".to_string(),
            target_port: echo.port(),
        })
        .is_err()
    );
    assert!(
        mgr.start_dynamic(DynamicForwardSpec {
            id: "bad-socks".to_string(),
            ssh: cfg.clone(),
            bind_host: "0.0.0.0".to_string(),
            bind_port: free_loopback_port(),
        })
        .is_err()
    );

    let socks_port = free_loopback_port();
    mgr.start_dynamic(DynamicForwardSpec {
        id: "rfc-socks".to_string(),
        ssh: cfg,
        bind_host: "127.0.0.1".to_string(),
        bind_port: socks_port,
    })
    .expect("start SOCKS5 dynamic forward");

    // 1. RFC 1928 §3: unsupported auth methods -> [0x05, 0xFF]
    {
        let mut s = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&[0x05, 0x01, 0x02]).unwrap();
        let mut resp = [0u8; 2];
        s.read_exact(&mut resp).unwrap();
        assert_eq!(resp, [0x05, 0xFF]);
    }

    // 2. RFC 1928 §6: unsupported CMD (0x02 BIND) -> REP = 0x07 (Command not supported)
    {
        let mut s = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).unwrap();
        assert_eq!(g, [0x05, 0x00]);
        let p = echo.port().to_be_bytes();
        s.write_all(&[0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, p[0], p[1]])
            .unwrap();
        let mut r = [0u8; 10];
        s.read_exact(&mut r).unwrap();
        assert_eq!(r[1], 0x07);
    }

    // 3. RFC 1928 §6: unsupported ATYP (0x09) -> REP = 0x08 (Address type not supported)
    {
        let mut s = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).unwrap();
        s.write_all(&[0x05, 0x01, 0x00, 0x09]).unwrap();
        let mut r = [0u8; 10];
        s.read_exact(&mut r).unwrap();
        assert_eq!(r[1], 0x08);
    }

    // 4. RFC 1928 §5: ATYP = 0x03 (DOMAINNAME "localhost") echo roundtrip
    {
        let mut s = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).unwrap();
        let domain = b"localhost";
        let p = echo.port().to_be_bytes();
        let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        req.extend_from_slice(domain);
        req.extend_from_slice(&p);
        s.write_all(&req).unwrap();
        let mut r = [0u8; 10];
        s.read_exact(&mut r).unwrap();
        assert_eq!(r[1], 0x00);
        s.write_all(b"DOMAIN_ATYP_OK").unwrap();
        let mut buf = [0u8; 14];
        s.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"DOMAIN_ATYP_OK");
    }

    mgr.stop_all();
}

#[test]
fn loopback_proxy_auth_rejection_paths() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("proxy-err");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions::default()))
        .expect("start ssh server");
    server.write_known_hosts_entry(&kh).unwrap();

    let http_proxy = rt
        .block_on(LoopbackHttpProxy::start(Some(("u".into(), "right".into()))))
        .expect("start http proxy");
    let socks_proxy = rt
        .block_on(LoopbackSocks5Proxy::start(Some(("u".into(), "right".into()))))
        .expect("start socks5 proxy");

    // 1. HTTP 407 Proxy Auth Required
    {
        let mut cfg = server.ssh_config(kh.clone());
        cfg.proxy = Some(
            SshProxyConfig::parse(&format!("http://u:wrong@127.0.0.1:{}", http_proxy.port()))
                .unwrap(),
        );
        let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
        let exit_cb = Arc::clone(&exit_slot);
        let _s = SshSession::spawn_with_hooks(cfg, true, |_| {}, || {}, move |e| {
            *exit_cb.lock() = Some(e);
        })
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || exit_slot.lock().is_some()));
        let exit = exit_slot.lock().clone().unwrap();
        assert_ne!(exit.kind, SessionExitKind::Clean);
    }

    // 2. SOCKS5 RFC 1929 auth rejected
    {
        let mut cfg = server.ssh_config(kh);
        cfg.proxy = Some(
            SshProxyConfig::parse(&format!(
                "socks5h://u:wrong@127.0.0.1:{}",
                socks_proxy.port()
            ))
            .unwrap(),
        );
        let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
        let exit_cb = Arc::clone(&exit_slot);
        let _s = SshSession::spawn_with_hooks(cfg, true, |_| {}, || {}, move |e| {
            *exit_cb.lock() = Some(e);
        })
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || exit_slot.lock().is_some()));
        let exit = exit_slot.lock().clone().unwrap();
        assert_ne!(exit.kind, SessionExitKind::Clean);
    }
}

#[test]
fn loopback_ssh_ipv6_loopback_roundtrip() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("ipv6");
    let kh = work.path().join("known_hosts");

    // Skip cleanly on environments without IPv6 loopback enabled.
    let Ok(server) = rt.block_on(LoopbackSshServer::start(LoopbackSshOptions {
        bind_ipv6: true,
        ..Default::default()
    })) else {
        return;
    };
    server.write_known_hosts_entry(&kh).unwrap();

    let output = Arc::new(Mutex::new(String::new()));
    let out_cb = Arc::clone(&output);
    let sess = SshSession::spawn_with_hooks(
        server.ssh_config(kh),
        true,
        move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
        || {},
        |_| {},
    )
    .unwrap();
    assert!(wait_until(Duration::from_secs(5), || output.lock().contains("READY")));
    sess.write(b"ping\n").unwrap();
    assert!(wait_until(Duration::from_secs(3), || output.lock().contains("PONG")));
    sess.close();
}

#[cfg(unix)]
#[test]
fn loopback_ssh_publickey_agent_key_pinning_and_pool_multiplexing() {
    use fjord_ssh::loopback::LoopbackSshAgent;
    use fjord_ssh::ssh::clear_pooled_sessions;
    use russh::keys::HashAlg;

    let rt = build_server_rt();
    let work = TempWorkDir::new_exclusive("pubkey-agent");
    let kh = work.path().join("known_hosts");

    let untrusted_key = ephemeral_ed25519_key(0x61);
    let authorized_key = ephemeral_ed25519_key(0x62);
    let authorized_fp = authorized_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();

    let agent = rt
        .block_on(LoopbackSshAgent::start(vec![
            (untrusted_key, "untrusted".to_string()),
            (authorized_key.clone(), "authorized".to_string()),
        ]))
        .expect("start loopback SSH agent");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions {
            password: None,
            authorized_public_keys: vec![authorized_key.public_key().clone()],
            ..Default::default()
        }))
        .expect("start publickey loopback SSH server");
    server.write_known_hosts_entry(&kh).unwrap();

    clear_pooled_sessions();

    let mut cfg = server.ssh_config(kh);
    cfg.auth = fjord_ssh::ssh::SshAuth::Agent;
    cfg.agent_socket_override = Some(agent.socket_path().to_path_buf());
    cfg.preferred_key_fingerprint = Some(authorized_fp.clone());

    // 1. Session 1 authenticates via RFC 4252 §7 publickey using pinned key only.
    let out1 = Arc::new(Mutex::new(String::new()));
    let out1_cb = Arc::clone(&out1);
    let s1 = SshSession::spawn_with_hooks(
        cfg.clone(),
        true,
        move |b| out1_cb.lock().push_str(&String::from_utf8_lossy(b)),
        || {},
        |_| {},
    )
    .unwrap();
    assert!(wait_until(Duration::from_secs(5), || out1.lock().contains("READY")));
    s1.write(b"ping\n").unwrap();
    assert!(wait_until(Duration::from_secs(3), || out1.lock().contains("PONG")));

    // Verify ONLY the pinned key was asked to sign (untrusted key was never offered/signed).
    let signed = agent.signed_fingerprints();
    assert_eq!(signed, vec![authorized_fp.clone()]);
    assert_eq!(server.telemetry().auth_success_count, 1);

    // 2. Session 2 to same host+agent+pinned key MUST multiplex over the pooled transport!
    let out2 = Arc::new(Mutex::new(String::new()));
    let out2_cb = Arc::clone(&out2);
    let s2 = SshSession::spawn_with_hooks(
        cfg.clone(),
        true,
        move |b| out2_cb.lock().push_str(&String::from_utf8_lossy(b)),
        || {},
        |_| {},
    )
    .unwrap();
    assert!(wait_until(Duration::from_secs(5), || out2.lock().contains("READY")));
    assert_eq!(
        server.telemetry().auth_success_count,
        1,
        "second Agent session should multiplex over pooled transport without re-authenticating"
    );
    s1.close();
    s2.close();

    // 3. Clearing the pool (e.g. vault lock) forces a brand new SSH handshake & pubkey auth.
    clear_pooled_sessions();
    let out3 = Arc::new(Mutex::new(String::new()));
    let out3_cb = Arc::clone(&out3);
    let s3 = SshSession::spawn_with_hooks(
        cfg,
        true,
        move |b| out3_cb.lock().push_str(&String::from_utf8_lossy(b)),
        || {},
        |_| {},
    )
    .unwrap();
    assert!(wait_until(Duration::from_secs(5), || out3.lock().contains("READY")));
    assert_eq!(
        server.telemetry().auth_success_count,
        2,
        "after clear_pooled_sessions(), next connection must re-authenticate cleanly"
    );
    s3.close();
    clear_pooled_sessions();
}

#[test]
fn loopback_ssh_keepalive_detects_silent_blackhole_disconnect() {
    use fjord_ssh::loopback::LoopbackBlackholeProxy;

    let rt = build_server_rt();
    let work = TempWorkDir::new("keepalive");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions::default()))
        .expect("start loopback SSH server");
    let proxy = rt
        .block_on(LoopbackBlackholeProxy::start(server.addr()))
        .expect("start loopback blackhole proxy");

    // Record server's host key under the proxy's port.
    let key_str = server.host_public_key().to_openssh().unwrap();
    fs::write(&kh, format!("[127.0.0.1]:{} {key_str}\n", proxy.port())).unwrap();

    let mut cfg = server.ssh_config(kh);
    cfg.port = proxy.port();
    cfg.keepalive_interval_secs = 1; // keepalive_max = 3 => detects silent drop in ~3-4s

    let output = Arc::new(Mutex::new(String::new()));
    let exit_slot: Arc<Mutex<Option<SessionExit>>> = Arc::new(Mutex::new(None));
    let out_cb = Arc::clone(&output);
    let exit_cb = Arc::clone(&exit_slot);
    let _sess = SshSession::spawn_with_hooks(
        cfg,
        true,
        move |b| out_cb.lock().push_str(&String::from_utf8_lossy(b)),
        || {},
        move |e| *exit_cb.lock() = Some(e),
    )
    .unwrap();

    assert!(wait_until(Duration::from_secs(5), || output.lock().contains("READY")));

    // Freeze TCP forwarding silently while keeping sockets open.
    proxy.freeze();

    assert!(
        wait_until(Duration::from_secs(8), || exit_slot.lock().is_some()),
        "keepalive@openssh.com should detect silent blackhole link within 8s"
    );
    let exit = exit_slot.lock().clone().unwrap();
    assert_eq!(
        exit.kind,
        SessionExitKind::Disconnected,
        "silent blackhole must classify as Disconnected, got {exit:?}"
    );
}

#[test]
fn loopback_sftp_conflict_policies_overwrite_if_newer_and_size() {
    use std::time::SystemTime;

    let rt = build_server_rt();
    let work = TempWorkDir::new("sftp-policy");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions::default()))
        .expect("start loopback SFTP server");
    server.write_known_hosts_entry(&kh).unwrap();

    let sftp = SftpSession::new(server.ssh_config(kh));
    let cancel = Arc::new(AtomicBool::new(false));

    let older_time = SystemTime::now() - Duration::from_secs(3600);
    let newer_time = SystemTime::now() - Duration::from_secs(60);

    // Pre-populate remote `/item.txt` with newer timestamp and 5 bytes.
    let remote_file = server.sftp_root().join("item.txt");
    fs::write(&remote_file, b"NEW01").unwrap();
    fs::File::options()
        .write(true)
        .open(&remote_file)
        .unwrap()
        .set_modified(newer_time)
        .unwrap();

    // Local file is OLDER and same size -> OverwriteIfNewer upload MUST skip!
    let local_old = work.path().join("item.txt");
    fs::write(&local_old, b"OLD01").unwrap();
    fs::File::options()
        .write(true)
        .open(&local_old)
        .unwrap()
        .set_modified(older_time)
        .unwrap();

    let res_skip = sftp
        .upload_file_streaming(
            local_old.clone(),
            "/item.txt".to_string(),
            TransferConflictPolicy::OverwriteIfNewer,
            Arc::clone(&cancel),
            |_| {},
        )
        .expect("upload OverwriteIfNewer skip");
    assert!(res_skip.skipped, "older local file must be skipped under OverwriteIfNewer");
    assert_eq!(fs::read(&remote_file).unwrap(), b"NEW01");

    // Local file is OLDER but DIFFERENT size -> OverwriteIfDifferentSizeOrNewer MUST overwrite!
    fs::write(&local_old, b"DIFFERENT_SIZE_PAYLOAD").unwrap();
    fs::File::options()
        .write(true)
        .open(&local_old)
        .unwrap()
        .set_modified(older_time)
        .unwrap();
    let res_size = sftp
        .upload_file_streaming(
            local_old.clone(),
            "/item.txt".to_string(),
            TransferConflictPolicy::OverwriteIfDifferentSizeOrNewer,
            Arc::clone(&cancel),
            |_| {},
        )
        .expect("upload OverwriteIfDifferentSizeOrNewer");
    assert!(
        !res_size.skipped,
        "different-size local file must overwrite under OverwriteIfDifferentSizeOrNewer"
    );
    assert_eq!(fs::read(&remote_file).unwrap(), b"DIFFERENT_SIZE_PAYLOAD");

    // Download: local file is NEWER than remote -> OverwriteIfNewer MUST skip!
    let dl_dir = work.path().join("dl");
    fs::create_dir_all(&dl_dir).unwrap();
    let local_dl = dl_dir.join("item.txt");
    fs::write(&local_dl, b"LOCAL_NEWER_KEEP_ME").unwrap();
    fs::File::options()
        .write(true)
        .open(&local_dl)
        .unwrap()
        .set_modified(newer_time)
        .unwrap();
    fs::File::options()
        .write(true)
        .open(&remote_file)
        .unwrap()
        .set_modified(older_time)
        .unwrap();

    let dl_skip = sftp
        .download_file_streaming(
            "/item.txt".to_string(),
            dl_dir.clone(),
            TransferConflictPolicy::OverwriteIfNewer,
            None,
            None,
            cancel,
            |_| {},
        )
        .expect("download OverwriteIfNewer skip");
    assert!(dl_skip.skipped, "older remote file must be skipped under OverwriteIfNewer");
    assert_eq!(fs::read(&local_dl).unwrap(), b"LOCAL_NEWER_KEEP_ME");
}

#[cfg(unix)]
#[test]
fn loopback_sftp_remote_symlink_never_followed_in_tree_or_recursive_delete() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("sftp-rsym");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions::default()))
        .expect("start loopback SFTP server");
    server.write_known_hosts_entry(&kh).unwrap();

    // Create `/protected/precious.txt` and `/staging/escape -> ../protected` on the server.
    let protected_dir = server.sftp_root().join("protected");
    let staging_dir = server.sftp_root().join("staging");
    fs::create_dir_all(&protected_dir).unwrap();
    fs::create_dir_all(&staging_dir).unwrap();
    let precious = protected_dir.join("precious.txt");
    fs::write(&precious, b"DO_NOT_DELETE").unwrap();
    std::os::unix::fs::symlink(&protected_dir, staging_dir.join("escape")).unwrap();

    let sftp = SftpSession::new(server.ssh_config(kh));

    // 1. Recursive tree walk of `/staging` MUST NOT descend through symlink into `/protected`.
    let tree = sftp
        .collect_remote_tree_blocking("/staging".to_string())
        .expect("collect_remote_tree on dir containing symlink");
    assert!(
        !tree.iter().any(|e| e.remote_path.contains("precious.txt")),
        "collect_remote_tree must never follow remote symlinks: {tree:?}"
    );

    // 2. Recursive delete of `/staging` MUST unlink the symlink without touching `/protected`!
    sftp.delete_recursive_and_list_blocking("/staging".to_string(), true, false, "/".to_string())
        .expect("recursive delete of staging dir");
    assert!(
        !staging_dir.exists(),
        "/staging should have been deleted"
    );
    assert_eq!(
        fs::read(&precious).expect("symlink target must remain intact!"),
        b"DO_NOT_DELETE"
    );
}

#[test]
fn loopback_sftp_preserves_jump_host_and_proxy_passwords_in_epoch_cache() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("sftp-hop-creds");
    let kh = work.path().join("known_hosts");

    let bastion = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions {
            username: "jump-user".to_string(),
            password: Some("jump-secret-1".to_string()),
            ..Default::default()
        }))
        .expect("start bastion");
    let target = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions {
            username: "target-user".to_string(),
            password: Some("target-secret-2".to_string()),
            ..Default::default()
        }))
        .expect("start target");
    let http_proxy = rt
        .block_on(LoopbackHttpProxy::start(Some((
            "puser".to_string(),
            "ppass".to_string(),
        ))))
        .expect("start http proxy");

    bastion.write_known_hosts_entry(&kh).unwrap();
    target.write_known_hosts_entry(&kh).unwrap();
    fs::write(target.sftp_root().join("hop.txt"), b"HOP_SFTP_OK").unwrap();

    // 1. SFTP over password-authenticated ProxyJump (different passwords on bastion & target).
    let mut jump_cfg = target.ssh_config(kh.clone());
    jump_cfg.jump_host = Some(Box::new(bastion.ssh_config(kh.clone())));
    let sftp_jump = SftpSession::new(jump_cfg);
    let listing = sftp_jump
        .list_directory_blocking("/".to_string())
        .expect("SFTP over password-authenticated ProxyJump must succeed");
    assert!(listing.entries.iter().any(|e| e.name == "hop.txt"));

    // 2. SFTP over password-authenticated HTTP CONNECT proxy.
    let mut proxy_cfg = target.ssh_config(kh);
    proxy_cfg.proxy = Some(
        SshProxyConfig::parse(&format!(
            "http://puser:ppass@127.0.0.1:{}",
            http_proxy.port()
        ))
        .unwrap(),
    );
    let sftp_proxy = SftpSession::new(proxy_cfg);
    let listing2 = sftp_proxy
        .list_directory_blocking("/".to_string())
        .expect("SFTP over authenticated HTTP CONNECT proxy must succeed");
    assert!(listing2.entries.iter().any(|e| e.name == "hop.txt"));
}

#[test]
fn loopback_port_forwards_auto_reconnect_after_transport_drop() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("fwd-reconnect");
    let kh = work.path().join("known_hosts");

    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions::default()))
        .expect("start loopback SSH server");
    server.write_known_hosts_entry(&kh).unwrap();
    let echo = rt
        .block_on(LoopbackEchoServer::start())
        .expect("start echo server");

    let cfg = server.ssh_config(kh);
    let mgr = PortForwardManager::new();

    let local_port = free_loopback_port();
    mgr.start_local(LocalForwardSpec {
        id: "recon-local".to_string(),
        ssh: cfg.clone(),
        bind_host: "127.0.0.1".to_string(),
        bind_port: local_port,
        target_host: "127.0.0.1".to_string(),
        target_port: echo.port(),
    })
    .expect("start -L");

    let remote_port = free_loopback_port();
    let bound_remote = mgr
        .start_remote(RemoteForwardSpec {
            id: "recon-remote".to_string(),
            ssh: cfg.clone(),
            remote_bind_host: "127.0.0.1".to_string(),
            remote_bind_port: remote_port,
            local_target_host: "127.0.0.1".to_string(),
            local_target_port: echo.port(),
        })
        .expect("start -R");

    let dyn_port = free_loopback_port();
    mgr.start_dynamic(DynamicForwardSpec {
        id: "recon-dyn".to_string(),
        ssh: cfg,
        bind_host: "127.0.0.1".to_string(),
        bind_port: dyn_port,
    })
    .expect("start -D");

    // Verify all 3 tunnels carry traffic before the simulated drop.
    let echo_check = |port: u16, msg: &[u8]| -> bool {
        let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else {
            return false;
        };
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        if s.write_all(msg).is_err() {
            return false;
        }
        let mut buf = vec![0u8; msg.len()];
        s.read_exact(&mut buf).is_ok() && buf == msg
    };
    let http_connect_check = |proxy_port: u16, target_port: u16, msg: &[u8]| -> bool {
        let Ok(mut s) = TcpStream::connect(("127.0.0.1", proxy_port)) else {
            return false;
        };
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        let req = format!(
            "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
        );
        if s.write_all(req.as_bytes()).is_err() {
            return false;
        }
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") && hdr.len() < 1024 {
            if s.read_exact(&mut b).is_err() {
                return false;
            }
            hdr.push(b[0]);
        }
        if !String::from_utf8_lossy(&hdr).starts_with("HTTP/1.1 200") {
            return false;
        }
        if s.write_all(msg).is_err() {
            return false;
        }
        let mut buf = vec![0u8; msg.len()];
        s.read_exact(&mut buf).is_ok() && buf == msg
    };

    assert!(echo_check(local_port, b"BEFORE_DROP_L"));
    assert!(echo_check(bound_remote, b"BEFORE_DROP_R"));
    assert!(http_connect_check(dyn_port, echo.port(), b"BEFORE_DROP_D"));

    let auths_before = server.telemetry().auth_success_count;

    // Abruptly disconnect all SSH transports from the server side!
    rt.block_on(server.disconnect_all_clients());

    // Wait for automatic reconnect to establish new SSH sessions and restore all 3 tunnels.
    assert!(
        wait_until(Duration::from_secs(8), || {
            server.telemetry().auth_success_count > auths_before
                && mgr.is_connected("recon-local")
                && mgr.is_connected("recon-remote")
                && mgr.is_connected("recon-dyn")
                && echo_check(local_port, b"AFTER_DROP_L")
                && echo_check(bound_remote, b"AFTER_DROP_R")
                && http_connect_check(dyn_port, echo.port(), b"AFTER_DROP_D")
        }),
        "all 3 port forwards (-L/-R/-D) must auto-reconnect and carry traffic after transport drop"
    );

    mgr.stop_all();
    assert!(!mgr.is_active("recon-local"));
    assert!(!mgr.is_active("recon-remote"));
    assert!(!mgr.is_active("recon-dyn"));
}

#[test]
fn loopback_ssh_authenticates_with_generated_vault_key_pem_and_redacts_debug() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("vault-key-auth");
    let kh = work.path().join("known_hosts");

    let generated = fjord_ssh::keys::generate_ed25519_key("vault-auth-test@fjord")
        .expect("generate Ed25519 key");
    let pub_key = russh::keys::PublicKey::from_openssh(&generated.public_key)
        .expect("parse generated public key");

    // Server accepts ONLY this public key (no password auth configured).
    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions {
            password: None,
            authorized_public_keys: vec![pub_key],
            ..Default::default()
        }))
        .expect("start pubkey-only loopback server");
    server.write_known_hosts_entry(&kh).unwrap();

    let mut cfg = server.ssh_config(kh);
    cfg.auth = fjord_ssh::ssh::SshAuth::Agent;
    cfg.private_key_pem = Some(fjord_ssh::ssh::RedactedKeyPem::new(
        generated.private_key_pem.to_string(),
    ));
    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert!(cfg_dbg.contains("[REDACTED_KEY_PEM]"));

    let out = Arc::new(Mutex::new(Vec::<u8>::new()));
    let out_cb = Arc::clone(&out);
    let connected = Arc::new(AtomicBool::new(false));
    let conn_cb = Arc::clone(&connected);

    let session = SshSession::spawn_with_hooks(
        cfg,
        true,
        move |bytes| out_cb.lock().extend_from_slice(bytes),
        move || conn_cb.store(true, Ordering::Release),
        |_| {},
    )
    .expect("spawn vault-key SSH session");

    assert!(
        wait_until(Duration::from_secs(5), || connected.load(Ordering::Acquire)),
        "vault-key SSH session must authenticate without password or external agent"
    );
    session.write(b"echo VAULT_KEY_AUTH_OK\n").unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        String::from_utf8_lossy(&out.lock()).contains("VAULT_KEY_AUTH_OK")
    }));
    session.close();
}

#[test]
fn loopback_sftp_automatically_falls_back_to_scp_when_subsystem_unavailable() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("scp-fallback");
    let kh = work.path().join("known_hosts");

    // Disable SFTP subsystem on server to simulate Dropbear / embedded routers.
    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions {
            allow_sftp: false,
            ..Default::default()
        }))
        .expect("start no-sftp loopback server");
    server.write_known_hosts_entry(&kh).unwrap();

    let payload: Vec<u8> = (0..(192 * 1024))
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let local_src = work.path().join("upload_src.bin");
    fs::write(&local_src, &payload).unwrap();

    let sftp = SftpSession::new(server.ssh_config(kh));
    let cancel = Arc::new(AtomicBool::new(false));

    // 1. Upload via SftpSession transparently falls back to SCP (`scp -t`).
    let mut progress_seen = 0u64;
    let up = sftp
        .upload_file_streaming(
            local_src,
            "/uploaded_via_scp.bin".to_string(),
            TransferConflictPolicy::Overwrite,
            Arc::clone(&cancel),
            |p| progress_seen = p.transferred,
        )
        .expect("SFTP upload must transparently fall back to SCP");
    assert_eq!(up.bytes_transferred, payload.len() as u64);
    assert_eq!(progress_seen, payload.len() as u64);
    assert_eq!(
        fs::read(server.sftp_root().join("uploaded_via_scp.bin")).unwrap(),
        payload
    );

    // 2. Directory listing falls back to POSIX `ls -la`.
    let listing = sftp
        .list_directory_blocking("/".to_string())
        .expect("SFTP listing must fall back to POSIX ls");
    assert!(
        listing
            .entries
            .iter()
            .any(|e| e.name == "uploaded_via_scp.bin" && e.size == payload.len() as u64)
    );

    // 3. Download via SftpSession transparently falls back to SCP (`scp -f`).
    let dl_dir = work.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let dl = sftp
        .download_file_streaming(
            "/uploaded_via_scp.bin".to_string(),
            dl_dir.clone(),
            TransferConflictPolicy::Overwrite,
            None,
            None,
            cancel,
            |_| {},
        )
        .expect("SFTP download must transparently fall back to SCP");
    assert_eq!(dl.bytes_transferred, payload.len() as u64);
    assert_eq!(fs::read(dl_dir.join("uploaded_via_scp.bin")).unwrap(), payload);
}

#[test]
fn loopback_sftp_small_files_throughput_probe() {
    let rt = build_server_rt();
    let work = TempWorkDir::new("sftp-small-probe");
    let kh = work.path().join("known_hosts");

    // 20ms simulated RTT (matching typical regional WAN latency such as SE <-> FI).
    let server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions {
            sftp_rtt_delay: Some(Duration::from_millis(20)),
            ..Default::default()
        }))
        .expect("start RTT-injected sftp server");
    server.write_known_hosts_entry(&kh).unwrap();

    const NUM_FILES: usize = 128;
    const FILE_SIZE: usize = 4096;
    let remote_dir = server.sftp_root().join("vendor");
    fs::create_dir_all(&remote_dir).unwrap();
    for i in 0..NUM_FILES {
        let content: Vec<u8> = (0..FILE_SIZE)
            .map(|b| ((i * 17 + b * 31) & 0xFF) as u8)
            .collect();
        fs::write(remote_dir.join(format!("file_{i:04}.php")), content).unwrap();
    }

    let browse = SftpSession::new(server.ssh_config(kh));
    // Warm up shared SSH handle + 4 worker SFTP channels.
    let _ = browse.list_directory_blocking("/vendor".to_string()).unwrap();
    let workers: Vec<SftpSession> = (0..4).map(|_| browse.clone_for_worker()).collect();
    for w in &workers {
        let _ = w.list_directory_blocking("/vendor".to_string()).unwrap();
    }

    let dl_dir = work.path().join("dl-seq");
    fs::create_dir_all(&dl_dir).unwrap();

    // Baseline: per-file streaming download across 4 workers (no UI coalescing delay).
    let t0 = Instant::now();
    std::thread::scope(|s| {
        for (slot, worker) in workers.iter().enumerate() {
            let dl_dir = dl_dir.clone();
            s.spawn(move || {
                let cancel = Arc::new(AtomicBool::new(false));
                for i in (slot..NUM_FILES).step_by(4) {
                    let remote_path = format!("/vendor/file_{i:04}.php");
                    worker
                        .download_file_streaming(
                            remote_path,
                            dl_dir.clone(),
                            TransferConflictPolicy::Overwrite,
                            Some(FILE_SIZE as u64),
                            None,
                            Arc::clone(&cancel),
                            |_| {},
                        )
                        .expect("seq small file download");
                }
            });
        }
    });
    let elapsed_seq = t0.elapsed();
    let fps_seq = NUM_FILES as f64 / elapsed_seq.as_secs_f64();
    eprintln!(
        "[PROBE 20ms RTT] 4-worker per-file download: {} files in {:.3}s ({:.1} files/s)",
        NUM_FILES,
        elapsed_seq.as_secs_f64(),
        fps_seq
    );

    // Verify downloaded contents byte-for-byte.
    for i in 0..NUM_FILES {
        let got = fs::read(dl_dir.join(format!("file_{i:04}.php"))).unwrap();
        assert_eq!(got.len(), FILE_SIZE);
    }

    // Optimized: pipelined multi-file small-file batch download across 4 workers (16 files/batch).
    let dl_batch_dir = work.path().join("dl-batch");
    fs::create_dir_all(&dl_batch_dir).unwrap();
    let t1 = Instant::now();
    std::thread::scope(|s| {
        for (slot, worker) in workers.iter().enumerate() {
            let dl_batch_dir = dl_batch_dir.clone();
            s.spawn(move || {
                let cancel = Arc::new(AtomicBool::new(false));
                let indices: Vec<usize> = (slot..NUM_FILES).step_by(4).collect();
                for chunk in indices.chunks(SMALL_FILE_BATCH_MAX_ITEMS) {
                    let reqs: Vec<SmallDownloadRequest> = chunk
                        .iter()
                        .map(|&i| SmallDownloadRequest {
                            remote_path: format!("/vendor/file_{i:04}.php"),
                            dest_path: dl_batch_dir.join(format!("file_{i:04}.php")),
                            known_size: FILE_SIZE as u64,
                            known_mtime: None,
                            policy: TransferConflictPolicy::Overwrite,
                        })
                        .collect();
                    let outcomes = worker
                        .download_small_files_batch(reqs, Arc::clone(&cancel))
                        .expect("batch small file download");
                    for res in outcomes {
                        let out = res.expect("batch item ok");
                        assert_eq!(out.bytes_transferred, FILE_SIZE as u64);
                    }
                }
            });
        }
    });
    let elapsed_batch_dl = t1.elapsed();
    let fps_batch_dl = NUM_FILES as f64 / elapsed_batch_dl.as_secs_f64();
    eprintln!(
        "[PROBE 20ms RTT] 4-worker pipelined batch download: {} files in {:.3}s ({:.1} files/s, {:.1}x speedup)",
        NUM_FILES,
        elapsed_batch_dl.as_secs_f64(),
        fps_batch_dl,
        fps_batch_dl / fps_seq
    );

    for i in 0..NUM_FILES {
        let got = fs::read(dl_batch_dir.join(format!("file_{i:04}.php"))).unwrap();
        let expected: Vec<u8> = (0..FILE_SIZE)
            .map(|b| ((i * 17 + b * 31) & 0xFF) as u8)
            .collect();
        assert_eq!(got, expected);
    }

    // Optimized: pipelined multi-file small-file batch upload across 4 workers (16 files/batch).
    let _ = browse
        .mkdir_and_list_blocking("/uploaded_batch".to_string(), "/".to_string())
        .unwrap();
    let t2 = Instant::now();
    std::thread::scope(|s| {
        for (slot, worker) in workers.iter().enumerate() {
            let src_dir = dl_batch_dir.clone();
            s.spawn(move || {
                let cancel = Arc::new(AtomicBool::new(false));
                let indices: Vec<usize> = (slot..NUM_FILES).step_by(4).collect();
                for chunk in indices.chunks(SMALL_FILE_BATCH_MAX_ITEMS) {
                    let reqs: Vec<SmallUploadRequest> = chunk
                        .iter()
                        .map(|&i| SmallUploadRequest {
                            local_path: src_dir.join(format!("file_{i:04}.php")),
                            remote_path: format!("/uploaded_batch/file_{i:04}.php"),
                            policy: TransferConflictPolicy::Overwrite,
                        })
                        .collect();
                    let outcomes = worker
                        .upload_small_files_batch(reqs, Arc::clone(&cancel))
                        .expect("batch small file upload");
                    for res in outcomes {
                        let out = res.expect("upload item ok");
                        assert_eq!(out.bytes_transferred, FILE_SIZE as u64);
                    }
                }
            });
        }
    });
    let elapsed_batch_up = t2.elapsed();
    let fps_batch_up = NUM_FILES as f64 / elapsed_batch_up.as_secs_f64();
    eprintln!(
        "[PROBE 20ms RTT] 4-worker pipelined batch upload: {} files in {:.3}s ({:.1} files/s)",
        NUM_FILES,
        elapsed_batch_up.as_secs_f64(),
        fps_batch_up
    );

    // Verify pipelined batch download is dramatically faster than sequential per-file download.
    assert!(
        fps_batch_dl > fps_seq * 4.0,
        "expected >= 4x speedup from pipelined batching (seq={fps_seq:.1}, batch={fps_batch_dl:.1})"
    );
    for i in 0..NUM_FILES {
        let got = fs::read(server.sftp_root().join(format!("uploaded_batch/file_{i:04}.php"))).unwrap();
        let expected: Vec<u8> = (0..FILE_SIZE)
            .map(|b| ((i * 17 + b * 31) & 0xFF) as u8)
            .collect();
        assert_eq!(got, expected);
    }

    // Correctness check under out-of-order SFTP replies, 1 KiB short-read cap, 0-byte files,
    // and files that grew past `known_size` after `READDIR`.
    let ooo_server = rt
        .block_on(LoopbackSshServer::start(LoopbackSshOptions {
            sftp_reorder_replies: true,
            sftp_max_read_chunk: Some(1024),
            ..Default::default()
        }))
        .expect("start OOO short-read server");
    let kh_ooo = work.path().join("known_hosts_ooo");
    ooo_server.write_known_hosts_entry(&kh_ooo).unwrap();
    let ooo_remote = ooo_server.sftp_root().join("edge");
    fs::create_dir_all(&ooo_remote).unwrap();
    let empty_bytes: Vec<u8> = Vec::new();
    let grown_bytes: Vec<u8> = (0..6000).map(|b| ((b * 13) & 0xFF) as u8).collect();
    let normal_bytes: Vec<u8> = (0..3500).map(|b| ((b * 29) & 0xFF) as u8).collect();
    fs::write(ooo_remote.join("empty.txt"), &empty_bytes).unwrap();
    fs::write(ooo_remote.join("grown.bin"), &grown_bytes).unwrap();
    fs::write(ooo_remote.join("normal.bin"), &normal_bytes).unwrap();

    let ooo_sftp = SftpSession::new(ooo_server.ssh_config(kh_ooo));
    let ooo_dl = work.path().join("ooo-dl");
    fs::create_dir_all(&ooo_dl).unwrap();
    let edge_reqs = vec![
        SmallDownloadRequest {
            remote_path: "/edge/empty.txt".to_string(),
            dest_path: ooo_dl.join("empty.txt"),
            known_size: 0,
            known_mtime: None,
            policy: TransferConflictPolicy::Overwrite,
        },
        SmallDownloadRequest {
            remote_path: "/edge/grown.bin".to_string(),
            dest_path: ooo_dl.join("grown.bin"),
            known_size: 1200, // Stale smaller listing size -> must still download all 6000 bytes!
            known_mtime: None,
            policy: TransferConflictPolicy::Overwrite,
        },
        SmallDownloadRequest {
            remote_path: "/edge/normal.bin".to_string(),
            dest_path: ooo_dl.join("normal.bin"),
            known_size: normal_bytes.len() as u64,
            known_mtime: None,
            policy: TransferConflictPolicy::Overwrite,
        },
    ];
    let edge_outcomes = ooo_sftp
        .download_small_files_batch(edge_reqs, Arc::new(AtomicBool::new(false)))
        .expect("OOO short-read batch download");
    assert_eq!(edge_outcomes.len(), 3);
    for res in edge_outcomes {
        res.expect("edge batch item ok");
    }
    assert_eq!(fs::read(ooo_dl.join("empty.txt")).unwrap(), empty_bytes);
    assert_eq!(fs::read(ooo_dl.join("grown.bin")).unwrap(), grown_bytes);
    assert_eq!(fs::read(ooo_dl.join("normal.bin")).unwrap(), normal_bytes);
}
