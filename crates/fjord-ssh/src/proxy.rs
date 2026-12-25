//! Outbound proxy transport for SSH connections (`HTTP CONNECT` RFC 9110 §9.3.6 and
//! `SOCKS5` RFC 1928 / RFC 1929).

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::ssh::{connect_tcp_happy_eyeballs, sanitize_terminal_text, validate_ssh_host};

const PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HTTP_CONNECT_HEADER_BYTES: usize = 16 * 1024;

/// Outbound proxy protocol used to tunnel an SSH TCP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SshProxyKind {
    /// HTTP `CONNECT` tunnel (RFC 9110 §9.3.6).
    HttpConnect,
    /// SOCKS5 proxy with remote DNS resolution (RFC 1928 + RFC 1929 username/password auth).
    Socks5,
}

impl SshProxyKind {
    pub fn scheme(self) -> &'static str {
        match self {
            Self::HttpConnect => "http",
            Self::Socks5 => "socks5",
        }
    }
}

/// Validated outbound proxy endpoint for an SSH connection.
#[derive(Clone, PartialEq, Eq)]
pub struct SshProxyConfig {
    pub kind: SshProxyKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
}

impl fmt::Debug for SshProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshProxyConfig")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl SshProxyConfig {
    /// Parse a proxy URL such as:
    /// - `http://proxy.corp.internal:8080`
    /// - `http://alice:secret@proxy.corp.internal:3128`
    /// - `socks5://127.0.0.1:1080`
    /// - `socks5h://user:pass@[::1]:1080`
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Proxy URL cannot be empty".to_string());
        }
        if trimmed.chars().any(|c| c.is_control() || c == '\0') {
            return Err("Proxy URL contains invalid control characters".to_string());
        }

        let (kind, rest, default_port) = if let Some(r) = trimmed
            .strip_prefix("http://")
            .or_else(|| strip_ascii_prefix_ignore_case(trimmed, "http://"))
        {
            (SshProxyKind::HttpConnect, r, 8080u16)
        } else if let Some(r) = trimmed
            .strip_prefix("socks5://")
            .or_else(|| strip_ascii_prefix_ignore_case(trimmed, "socks5://"))
        {
            (SshProxyKind::Socks5, r, 1080u16)
        } else if let Some(r) = trimmed
            .strip_prefix("socks5h://")
            .or_else(|| strip_ascii_prefix_ignore_case(trimmed, "socks5h://"))
        {
            (SshProxyKind::Socks5, r, 1080u16)
        } else {
            return Err(
                "Proxy URL must start with http://, socks5://, or socks5h://".to_string(),
            );
        };

        // Strip trailing slash only; reject path/query/fragment to avoid ambiguous URLs.
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.is_empty() || authority.contains(['/', '?', '#']) {
            return Err("Proxy URL must contain only host[:port] (no path or query)".to_string());
        }

        let (username, password, host_port) = match authority.rsplit_once('@') {
            Some((userinfo, hp)) => {
                let (u, p) = match userinfo.split_once(':') {
                    Some((u, p)) => (
                        percent_decode_component(u)?,
                        Some(Zeroizing::new(percent_decode_component(p)?)),
                    ),
                    None => (percent_decode_component(userinfo)?, None),
                };
                if u.is_empty() {
                    return Err("Proxy username cannot be empty when '@' is present".to_string());
                }
                (Some(u), p, hp)
            }
            None => (None, None, authority),
        };

        let (host, port) = parse_proxy_host_port(host_port, default_port)?;
        let cfg = Self {
            kind,
            host,
            port,
            username,
            password,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_ssh_host(&self.host).map_err(|e| format!("Invalid proxy host: {e}"))?;
        if self.port == 0 {
            return Err("Proxy port must be between 1 and 65535".to_string());
        }
        if let Some(ref u) = self.username {
            if u.chars().any(|c| c.is_control() || c == '\0') {
                return Err("Proxy username contains invalid control characters".to_string());
            }
            if u.contains(':') {
                return Err("Proxy username cannot contain ':'".to_string());
            }
            if self.kind == SshProxyKind::Socks5 && u.len() > 255 {
                return Err("SOCKS5 proxy username exceeds 255 bytes".to_string());
            }
        }
        if let Some(ref p) = self.password {
            if p.chars().any(|c| c.is_control() || c == '\0') {
                return Err("Proxy password contains invalid control characters".to_string());
            }
            if self.kind == SshProxyKind::Socks5 && p.len() > 255 {
                return Err("SOCKS5 proxy password exceeds 255 bytes".to_string());
            }
        }
        Ok(())
    }

    /// Return a copy with any plaintext proxy password stripped.
    pub fn without_password(&self) -> Self {
        Self {
            kind: self.kind,
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            password: None,
        }
    }

    /// Safe human-readable endpoint string with credentials omitted.
    pub fn display_redacted(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("{}://{}:{}", self.kind.scheme(), host, self.port)
    }

    pub(crate) fn pool_identity(&self) -> (SshProxyKind, String, u16, Option<String>) {
        (
            self.kind,
            self.host.to_ascii_lowercase(),
            self.port,
            self.username.clone(),
        )
    }
}

/// Dial `proxy` over TCP and establish a tunnel to `(target_host, target_port)`.
pub(crate) async fn connect_via_proxy(
    proxy: &SshProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, String> {
    proxy.validate()?;
    validate_ssh_host(target_host)?;
    if target_port == 0 {
        return Err("Target SSH port must be between 1 and 65535".to_string());
    }

    let mut stream = connect_tcp_happy_eyeballs(&proxy.host, proxy.port)
        .await
        .map_err(|err| format!("Proxy connection to {} failed: {err}", proxy.display_redacted()))?;

    let handshake_res = tokio::time::timeout(PROXY_HANDSHAKE_TIMEOUT, async {
        match proxy.kind {
            SshProxyKind::HttpConnect => {
                http_connect_handshake(&mut stream, proxy, target_host, target_port).await
            }
            SshProxyKind::Socks5 => {
                socks5_client_handshake(&mut stream, proxy, target_host, target_port).await
            }
        }
    })
    .await;

    match handshake_res {
        Ok(Ok(())) => Ok(stream),
        Ok(Err(err)) => Err(err),
        Err(_) => Err(format!(
            "Timed out completing {} proxy handshake with {}",
            proxy.kind.scheme().to_uppercase(),
            proxy.display_redacted()
        )),
    }
}

/// RFC 9110 §9.3.6 HTTP `CONNECT` tunnel handshake over an established stream.
async fn http_connect_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &SshProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), String> {
    let authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };

    let mut request = Zeroizing::new(format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    ));
    if let Some(ref user) = proxy.username {
        let pass = proxy.password.as_deref().map(String::as_str).unwrap_or("");
        let raw_creds = Zeroizing::new(format!("{user}:{pass}"));
        let encoded =
            Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(raw_creds.as_bytes()));
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&encoded);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");

    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("Failed sending HTTP CONNECT request: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("Failed flushing HTTP CONNECT request: {e}"))?;

    // Read response headers byte-by-byte up to `\r\n\r\n` so we never over-read the
    // server's SSH identification banner that immediately follows the HTTP response headers.
    let mut header_buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|e| format!("HTTP proxy closed connection during CONNECT: {e}"))?;
        if n == 0 {
            return Err("HTTP proxy closed connection before completing CONNECT".to_string());
        }
        header_buf.push(byte[0]);
        if header_buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if header_buf.len() >= MAX_HTTP_CONNECT_HEADER_BYTES {
            return Err("HTTP proxy response headers exceeded 16 KiB safety limit".to_string());
        }
    }

    let header_text = String::from_utf8_lossy(&header_buf);
    let status_line = header_text.lines().next().unwrap_or("").trim();
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status_code = parts.next().and_then(|s| s.parse::<u16>().ok());
    if !version.starts_with("HTTP/1.") {
        return Err(format!(
            "HTTP proxy returned invalid response: {}",
            sanitize_terminal_text(status_line)
        ));
    }
    match status_code {
        Some(200..=299) => Ok(()),
        Some(407) => Err("HTTP proxy requires authentication (407 Proxy Authentication Required)".to_string()),
        Some(code) => Err(format!(
            "HTTP proxy rejected CONNECT with status {code} ({})",
            sanitize_terminal_text(status_line)
        )),
        None => Err(format!(
            "HTTP proxy returned malformed status line: {}",
            sanitize_terminal_text(status_line)
        )),
    }
}

/// RFC 1928 + RFC 1929 SOCKS5 client handshake over an established stream.
async fn socks5_client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &SshProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), String> {
    let has_creds = proxy.username.is_some();
    if has_creds {
        // Offer NO AUTH (0x00) and USERNAME/PASSWORD (0x02).
        stream
            .write_all(&[0x05, 0x02, 0x00, 0x02])
            .await
            .map_err(|e| format!("Failed sending SOCKS5 greeting: {e}"))?;
    } else {
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| format!("Failed sending SOCKS5 greeting: {e}"))?;
    }
    stream
        .flush()
        .await
        .map_err(|e| format!("Failed flushing SOCKS5 greeting: {e}"))?;

    let mut method_reply = [0u8; 2];
    stream
        .read_exact(&mut method_reply)
        .await
        .map_err(|e| format!("SOCKS5 proxy closed connection during greeting: {e}"))?;
    if method_reply[0] != 0x05 {
        return Err(format!(
            "SOCKS5 proxy returned unsupported version {}",
            method_reply[0]
        ));
    }

    match method_reply[1] {
        0x00 => {}
        0x02 if has_creds => {
            let user = proxy.username.as_deref().unwrap_or("");
            let pass = proxy.password.as_deref().map(String::as_str).unwrap_or("");
            if user.len() > 255 || pass.len() > 255 {
                return Err("SOCKS5 credentials exceed RFC 1929 255-byte limit".to_string());
            }
            let mut auth_pkt = Zeroizing::new(Vec::with_capacity(3 + user.len() + pass.len()));
            auth_pkt.push(0x01); // RFC 1929 subnegotiation version 1
            auth_pkt.push(user.len() as u8);
            auth_pkt.extend_from_slice(user.as_bytes());
            auth_pkt.push(pass.len() as u8);
            auth_pkt.extend_from_slice(pass.as_bytes());
            stream
                .write_all(&auth_pkt)
                .await
                .map_err(|e| format!("Failed sending SOCKS5 credentials: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("Failed flushing SOCKS5 credentials: {e}"))?;

            let mut auth_reply = [0u8; 2];
            stream
                .read_exact(&mut auth_reply)
                .await
                .map_err(|e| format!("SOCKS5 proxy closed connection during auth: {e}"))?;
            if auth_reply[0] != 0x01 || auth_reply[1] != 0x00 {
                return Err("SOCKS5 proxy rejected username/password authentication".to_string());
            }
        }
        0x02 => {
            return Err("SOCKS5 proxy requires username/password authentication".to_string());
        }
        0xFF => {
            return Err("SOCKS5 proxy rejected all offered authentication methods".to_string());
        }
        other => {
            return Err(format!(
                "SOCKS5 proxy selected unsupported authentication method 0x{other:02x}"
            ));
        }
    }

    // Build RFC 1928 CONNECT request (preferring remote domain resolution ATYP 0x03 for hostnames).
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
    match target_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            if target_host.len() > 255 {
                return Err("Target hostname exceeds SOCKS5 255-byte domain limit".to_string());
            }
            req.push(0x03);
            req.push(target_host.len() as u8);
            req.extend_from_slice(target_host.as_bytes());
        }
    }
    req.extend_from_slice(&target_port.to_be_bytes());

    stream
        .write_all(&req)
        .await
        .map_err(|e| format!("Failed sending SOCKS5 CONNECT request: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("Failed flushing SOCKS5 CONNECT request: {e}"))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| format!("SOCKS5 proxy closed connection awaiting CONNECT reply: {e}"))?;
    if hdr[0] != 0x05 {
        return Err(format!(
            "SOCKS5 proxy returned invalid reply version {}",
            hdr[0]
        ));
    }

    // Drain BND.ADDR + BND.PORT before checking REP so stream framing stays clean.
    let addr_len = match hdr[3] {
        0x01 => 4usize,
        0x04 => 16usize,
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream
                .read_exact(&mut len_buf)
                .await
                .map_err(|e| format!("SOCKS5 proxy truncated domain bind address: {e}"))?;
            len_buf[0] as usize
        }
        other => {
            return Err(format!(
                "SOCKS5 proxy returned unsupported bind address type 0x{other:02x}"
            ));
        }
    };
    let mut discard = vec![0u8; addr_len + 2];
    stream
        .read_exact(&mut discard)
        .await
        .map_err(|e| format!("SOCKS5 proxy truncated CONNECT reply: {e}"))?;

    if hdr[1] != 0x00 {
        let reason = match hdr[1] {
            0x01 => "general SOCKS server failure",
            0x02 => "connection not allowed by ruleset",
            0x03 => "network unreachable",
            0x04 => "host unreachable",
            0x05 => "connection refused",
            0x06 => "TTL expired",
            0x07 => "command not supported",
            0x08 => "address type not supported",
            _ => "unknown SOCKS5 error",
        };
        return Err(format!(
            "SOCKS5 proxy rejected CONNECT ({reason}, code 0x{:02x})",
            hdr[1]
        ));
    }

    Ok(())
}

fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &s[prefix.len()..])
}

fn percent_decode_component(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("Malformed percent-escape in proxy credentials".to_string());
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| "Malformed percent-escape in proxy credentials".to_string())?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| "Malformed percent-escape in proxy credentials".to_string())?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "Proxy credentials are not valid UTF-8".to_string())
}

fn parse_proxy_host_port(input: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = input.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return Err("Unclosed IPv6 bracket in proxy host".to_string());
        };
        if after.is_empty() {
            return Ok((addr.to_string(), default_port));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            return Err("Invalid syntax after IPv6 proxy address".to_string());
        };
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid proxy port: {port_str}"))?;
        if port == 0 {
            return Err("Proxy port must be between 1 and 65535".to_string());
        }
        return Ok((addr.to_string(), port));
    }

    if input.matches(':').count() == 1
        && let Some((host, port_str)) = input.rsplit_once(':')
    {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid proxy port: {port_str}"))?;
        if port == 0 {
            return Err("Proxy port must be between 1 and 65535".to_string());
        }
        return Ok((host.to_string(), port));
    }

    Ok((input.to_string(), default_port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::runtime;

    #[test]
    fn parses_http_and_socks5_proxy_urls_and_redacts_secrets() {
        let http = SshProxyConfig::parse("http://alice:s3cr3t@proxy.corp.internal:3128").unwrap();
        assert_eq!(http.kind, SshProxyKind::HttpConnect);
        assert_eq!(http.host, "proxy.corp.internal");
        assert_eq!(http.port, 3128);
        assert_eq!(http.username.as_deref(), Some("alice"));
        assert_eq!(http.password.as_deref().map(String::as_str), Some("s3cr3t"));
        assert_eq!(http.display_redacted(), "http://proxy.corp.internal:3128");
        assert!(!format!("{http:?}").contains("s3cr3t"));

        let socks = SshProxyConfig::parse("socks5h://[::1]:1080").unwrap();
        assert_eq!(socks.kind, SshProxyKind::Socks5);
        assert_eq!(socks.host, "::1");
        assert_eq!(socks.port, 1080);
        assert_eq!(socks.display_redacted(), "socks5://[::1]:1080");

        // Reject invalid schemes, CRLF injection, paths, and port 0.
        assert!(SshProxyConfig::parse("ftp://proxy:21").is_err());
        assert!(SshProxyConfig::parse("http://proxy:0").is_err());
        assert!(SshProxyConfig::parse("http://proxy:8080/path").is_err());
        assert!(SshProxyConfig::parse("http://user:p%0d%0aInjected@proxy:8080").is_err());
    }

    #[test]
    fn http_connect_handshake_sends_auth_and_preserves_ssh_banner_bytes() {
        runtime().block_on(async {
            let proxy = SshProxyConfig::parse("http://ops:pw123@proxy.internal:8080").unwrap();
            let (mut client, mut server) = tokio::io::duplex(4096);

            let server_task = tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0u8; 1];
                while !req.ends_with(b"\r\n\r\n") {
                    server.read_exact(&mut buf).await.unwrap();
                    req.push(buf[0]);
                }
                let text = String::from_utf8(req).unwrap();
                assert!(text.starts_with("CONNECT [2001:db8::1]:2222 HTTP/1.1\r\n"));
                assert!(text.contains("Host: [2001:db8::1]:2222\r\n"));
                // Base64("ops:pw123") == "b3BzOnB3MTIz"
                assert!(text.contains("Proxy-Authorization: Basic b3BzOnB3MTIz\r\n"));

                // Immediately follow the 200 headers with the SSH server banner to verify no over-read.
                server
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nSSH-2.0-OpenSSH_9.9\r\n")
                    .await
                    .unwrap();
                server.flush().await.unwrap();
            });

            http_connect_handshake(&mut client, &proxy, "2001:db8::1", 2222)
                .await
                .unwrap();

            let mut banner = [0u8; 21];
            client.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"SSH-2.0-OpenSSH_9.9\r\n");
            server_task.await.unwrap();
        });
    }

    #[test]
    fn http_connect_handshake_reports_407_cleanly() {
        runtime().block_on(async {
            let proxy = SshProxyConfig::parse("http://proxy.internal:8080").unwrap();
            let (mut client, mut server) = tokio::io::duplex(4096);

            let server_task = tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0u8; 1];
                while !req.ends_with(b"\r\n\r\n") {
                    server.read_exact(&mut buf).await.unwrap();
                    req.push(buf[0]);
                }
                server
                    .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    .await
                    .unwrap();
            });

            let err = http_connect_handshake(&mut client, &proxy, "prod.example.com", 22)
                .await
                .unwrap_err();
            assert!(err.contains("407"));
            server_task.await.unwrap();
        });
    }

    #[test]
    fn socks5_client_handshake_authenticates_and_connects_domain() {
        runtime().block_on(async {
            let proxy = SshProxyConfig::parse("socks5://alice:topsecret@127.0.0.1:1080").unwrap();
            let (mut client, mut server) = tokio::io::duplex(4096);

            let server_task = tokio::spawn(async move {
                // 1. Greeting: VER=5, NMETHODS=2, [NOAUTH, USERPASS]
                let mut greeting = [0u8; 4];
                server.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [0x05, 0x02, 0x00, 0x02]);
                // Select USERPASS (0x02)
                server.write_all(&[0x05, 0x02]).await.unwrap();

                // 2. RFC 1929 auth
                let mut ver = [0u8; 2];
                server.read_exact(&mut ver).await.unwrap();
                assert_eq!(ver[0], 0x01);
                let mut user = vec![0u8; ver[1] as usize];
                server.read_exact(&mut user).await.unwrap();
                let plen = server.read_u8().await.unwrap() as usize;
                let mut pass = vec![0u8; plen];
                server.read_exact(&mut pass).await.unwrap();
                assert_eq!(user, b"alice");
                assert_eq!(pass, b"topsecret");
                server.write_all(&[0x01, 0x00]).await.unwrap();

                // 3. CONNECT domain request
                let mut req_hdr = [0u8; 5];
                server.read_exact(&mut req_hdr).await.unwrap();
                assert_eq!(&req_hdr[..4], &[0x05, 0x01, 0x00, 0x03]);
                let mut host = vec![0u8; req_hdr[4] as usize];
                server.read_exact(&mut host).await.unwrap();
                let port = server.read_u16().await.unwrap();
                assert_eq!(host, b"internal.prod.local");
                assert_eq!(port, 2222);

                // Success reply + SSH banner
                server
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                server.write_all(b"SSH-2.0-Test\r\n").await.unwrap();
                server.flush().await.unwrap();
            });

            socks5_client_handshake(&mut client, &proxy, "internal.prod.local", 2222)
                .await
                .unwrap();
            let mut banner = [0u8; 14];
            client.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"SSH-2.0-Test\r\n");
            server_task.await.unwrap();
        });
    }
}
