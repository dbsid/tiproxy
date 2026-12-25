// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Transaction-level locality routing for tidb-one.
//!
//! In tidb-one every SQL backend is a `TiDB` process that embeds a `TiKV` store.
//! A transaction whose keys are led by that store runs entirely in process
//! (local KV calls, and 1PC when the keys share one Region, as with table
//! affinity). This dataplane mode sends each transaction to the backend that
//! embeds the Region leader of the first table its first statement touches:
//!
//! 1. point `SELECT`/`UPDATE`/`DELETE`/`INSERT` on the integer primary key:
//!    the leader of the row's Region;
//! 2. otherwise, a table or hash partition whose Regions share one leader
//!    (table / partition affinity): that leader;
//! 3. otherwise the session stays where it is; new sessions are balanced
//!    round robin.
//!
//! Run it with `tiproxy-rs locality-router --listen ADDR --status ADDR
//! --tidb-status HOST:PORT[,..] --pd HOST:PORT[,..]`. The seeds can also be
//! HTTP(S) origins matching the cluster TLS settings.

pub mod classify;
pub mod keycodec;
pub mod kill;
pub mod router;
pub mod session;
mod tls;
pub mod wire;

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub use router::{DrainResult, Router, SessionOptions};
pub use tls::TlsConfig;

/// First and longest wait after a failed `accept()` (Go's `net/http` uses the
/// same backoff).
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(5);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

/// Command-line options of the locality router.
#[derive(Debug, Clone)]
pub struct Options {
    /// `MySQL` listen address.
    pub listen: String,
    /// HTTP status/metrics listen address.
    pub status: Option<String>,
    /// `TiDB` status addresses used to discover backends.
    pub tidb_status: Vec<String>,
    /// PD client addresses.
    pub pd: Vec<String>,
    /// Routing table refresh interval.
    pub refresh: Duration,
    /// Number of Tokio worker threads (`<= 1` uses `current_thread`).
    pub worker_threads: usize,
    /// Session behavior.
    pub session: SessionOptions,
}

// Convert each origin to the same host:port used for TCP, the HTTP Host
// header and TLS name verification. Never discard a conflicting scheme.
fn cluster_endpoint(value: &str, tls: bool) -> Result<String, &'static str> {
    let (authority, default_port) = match value.trim().split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => {
            if !tls {
                return Err("https:// requires --cluster-tls-ca");
            }
            (rest.strip_suffix('/').unwrap_or(rest), Some(443))
        }
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => {
            if tls {
                return Err("http:// conflicts with --cluster-tls-ca");
            }
            (rest.strip_suffix('/').unwrap_or(rest), Some(80))
        }
        Some(_) => return Err("expected http:// or https://"),
        None => (value.trim(), None),
    };
    if authority.contains(['@', '/', '?', '#']) {
        return Err("credentials, paths, queries and fragments are not supported");
    }
    let addr = authority
        .parse::<http::uri::Authority>()
        .map_err(|_| "expected host:port or an HTTP(S) origin")?;
    let host = addr.host();
    if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        ip.parse::<std::net::Ipv6Addr>()
            .map_err(|_| "invalid IPv6 address")?;
    } else if rustls::pki_types::ServerName::try_from(host).is_err() {
        return Err("invalid host name");
    }
    let port = if host == authority {
        default_port.ok_or("host:port requires a port")?
    } else {
        addr.port_u16().filter(|p| *p != 0).ok_or("invalid port")?
    };
    Ok(format!("{host}:{port}"))
}

fn cluster_endpoints(flag: &str, list: &str, tls: bool) -> Result<Vec<String>, String> {
    list.split(',')
        .enumerate()
        .map(|(i, endpoint)| {
            // A malformed URI might contain credentials. Report its position only.
            cluster_endpoint(endpoint, tls)
                .map_err(|reason| format!("{flag} endpoint {}: {reason}", i + 1))
        })
        .collect()
}

/// Parses `--flag value` pairs.
///
/// # Errors
///
/// An unknown flag, a missing or invalid value, or missing required flags.
pub fn parse_options<I: Iterator<Item = String>>(mut args: I) -> Result<Options, String> {
    let mut tls = tls::TlsArgs::default();
    let mut o = Options {
        listen: "0.0.0.0:6000".to_owned(),
        status: None,
        tidb_status: Vec::new(),
        pd: Vec::new(),
        refresh: Duration::from_secs(1),
        worker_threads: 1,
        session: SessionOptions::default(),
    };
    let mut tidb_status = String::new();
    let mut pd = String::new();
    while let Some(flag) = args.next() {
        let mut value = || {
            args.next()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag.as_str() {
            "--listen" => o.listen = value()?,
            "--status" => o.status = Some(value()?),
            "--tidb-status" => tidb_status = value()?,
            "--pd" => pd = value()?,
            "--refresh-ms" => {
                let ms: u64 = value()?.parse().map_err(|e| format!("--refresh-ms: {e}"))?;
                o.refresh = Duration::from_millis(ms.max(100));
            }
            "--worker-threads" => {
                let n: usize = value()?
                    .parse()
                    .map_err(|e| format!("--worker-threads: {e}"))?;
                if n == 0 {
                    return Err("--worker-threads must be at least 1".to_owned());
                }
                o.worker_threads = n;
            }
            "--frontend-tls-cert" => tls.frontend.certificate_path = value()?,
            "--frontend-tls-key" => tls.frontend.private_key_path = value()?,
            "--frontend-tls-ca" => tls.frontend.ca_path = value()?,
            "--require-secure-transport" => tls.require_secure_transport = true,
            "--backend-tls-mode" => tls.backend_mode = Some(value()?),
            "--backend-tls-ca" => tls.backend.ca_path = value()?,
            "--backend-tls-cert" => tls.backend.certificate_path = value()?,
            "--backend-tls-key" => tls.backend.private_key_path = value()?,
            "--cluster-tls-ca" => tls.cluster.ca_path = value()?,
            "--cluster-tls-cert" => tls.cluster.certificate_path = value()?,
            "--cluster-tls-key" => tls.cluster.private_key_path = value()?,
            "--no-session-track" => o.session.session_track = false,
            "--no-txn-handoff" => o.session.txn_handoff = false,
            // Legacy flag. Every BEGIN now waits for its backend response.
            "--no-pipeline-begin" => {}
            "--verify-session-states" => o.session.verify_session_states = true,
            "--keyspace-id" => {
                let id: u32 = value()?
                    .parse()
                    .map_err(|e| format!("--keyspace-id: {e}"))?;
                if id > keycodec::MAX_KEYSPACE_ID {
                    return Err(format!(
                        "--keyspace-id must be <= {}",
                        keycodec::MAX_KEYSPACE_ID
                    ));
                }
                o.session.keyspace_id = Some(id);
            }
            "--max-cached-tables" => {
                let n: usize = value()?
                    .parse()
                    .map_err(|e| format!("--max-cached-tables: {e}"))?;
                if n == 0 {
                    return Err("--max-cached-tables must be at least 1".to_owned());
                }
                o.session.max_cached_tables = n;
            }
            "--table-idle-ttl-secs" => {
                let secs: u64 = value()?
                    .parse()
                    .map_err(|e| format!("--table-idle-ttl-secs: {e}"))?;
                o.session.table_idle_ttl = Duration::from_secs(secs);
            }
            "--refresh-concurrency" => {
                let n: usize = value()?
                    .parse()
                    .map_err(|e| format!("--refresh-concurrency: {e}"))?;
                if n == 0 {
                    return Err("--refresh-concurrency must be at least 1".to_owned());
                }
                o.session.refresh_concurrency = n;
            }
            other => return Err(format!("unknown flag {other}")),
        }
    }
    if tidb_status.is_empty() || pd.is_empty() {
        return Err("--tidb-status and --pd are required".to_owned());
    }
    let secure = !tls.cluster.ca_path.is_empty();
    o.tidb_status = cluster_endpoints("--tidb-status", &tidb_status, secure)?;
    o.pd = cluster_endpoints("--pd", &pd, secure)?;
    o.session.tls = tls.build().map_err(|e| e.to_string())?;
    Ok(o)
}

/// Returns the next value of `accept`, retrying after errors. An accept error
/// (out of file descriptors, `ENOBUFS`, a connection aborted before it was
/// accepted) is temporary: the listener works again once connections close.
/// Returning it would end the router and every session with it, and
/// retrying at once would spin; wait 5 ms, doubling up to 1 s.
async fn accept_retry<T, F, Fut>(what: &str, errors: &AtomicU64, mut accept: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let mut delay = Duration::ZERO;
    loop {
        match accept().await {
            Ok(v) => return v,
            Err(e) => {
                errors.fetch_add(1, Ordering::Relaxed);
                delay = (delay * 2).clamp(ACCEPT_BACKOFF_MIN, ACCEPT_BACKOFF_MAX);
                eprintln!("locality-router: accept on {what}: {e}; retrying in {delay:?}");
                tokio::time::sleep(delay).await;
            }
        }
    }
}

/// Runs the router until the process exits.
///
/// # Errors
///
/// No usable PD Region API, or failing to bind a listen or status address.
pub async fn run(o: Options) -> io::Result<()> {
    let router = Router::with_options(o.tidb_status, o.pd, o.session);
    // SQL login needs only TiDB status. Require actual Region lookups to
    // work before advertising either SQL or management readiness.
    router.check_pd().await?;
    tokio::spawn(Arc::clone(&router).refresh_loop(o.refresh));
    if let Some(addr) = &o.status {
        let listener = TcpListener::bind(addr).await?;
        tokio::spawn(serve_status(listener, Arc::clone(&router)));
    }
    // Wait for the first backend list before accepting clients.
    for _ in 0..300 {
        if !router.backends().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let listener = TcpListener::bind(&o.listen).await?;
    eprintln!(
        "locality-router: listening on {}, backends {:?}",
        o.listen,
        router.backends()
    );
    loop {
        let (client, peer) = accept_retry(&o.listen, &router.counters.accept_errors, || {
            listener.accept()
        })
        .await;
        let router = Arc::clone(&router);
        tokio::spawn(async move {
            let Some(backend) = router.pick_default() else {
                eprintln!("locality-router: no backend for {peer}");
                return;
            };
            match session::Session::handshake(Arc::clone(&router), client, backend).await {
                Ok(Some(s)) => {
                    // A client that goes away between commands ends the session
                    // with Ok inside `run`; an error here is a connection that
                    // failed mid-command, often the backend closing it (for
                    // example TiDB after a commit with an undetermined result),
                    // which the client sees as a lost connection.
                    if let Err(e) = s.run().await {
                        router
                            .counters
                            .session_errors
                            .fetch_add(1, Ordering::Relaxed);
                        eprintln!("locality-router: session {peer}: {e} ({:?})", e.kind());
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    router
                        .counters
                        .handshake_failed
                        .fetch_add(1, Ordering::Relaxed);
                    eprintln!("locality-router: handshake {peer}: {e}");
                }
            }
        });
    }
}

const ADMIN_HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_ADMIN_REQ_BYTES: usize = 8192;

async fn write_status_http(
    s: &mut tokio::net::TcpStream,
    io_timeout: Duration,
    code: &str,
    ctype: &str,
    body: &str,
) {
    let resp = format!(
        "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tokio::time::timeout(io_timeout, async {
        s.write_all(resp.as_bytes()).await?;
        s.shutdown().await
    })
    .await;
}

async fn handle_status_conn(
    mut s: tokio::net::TcpStream,
    router: Arc<Router>,
    io_timeout: Duration,
) {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let read_res = tokio::time::timeout(io_timeout, async {
        loop {
            let room = MAX_ADMIN_REQ_BYTES.saturating_sub(buf.len());
            if room == 0 {
                return Err(("400 Bad Request", "HTTP request header too large\n"));
            }
            let prev_len = buf.len();
            let read_len = chunk.len().min(room);
            match s.read(&mut chunk[..read_len]).await {
                Ok(0) if buf.is_empty() => return Ok(None),
                Ok(0) => return Err(("400 Bad Request", "incomplete HTTP request\n")),
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    let scan_from = prev_len.saturating_sub(3);
                    if let Some(rel) = buf[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
                        return Ok(Some(scan_from + rel + 4));
                    }
                    if buf.len() >= MAX_ADMIN_REQ_BYTES {
                        return Err(("400 Bad Request", "HTTP request header too large\n"));
                    }
                }
                Err(_) => return Ok(None),
            }
        }
    })
    .await;

    let header_end = match read_res {
        Ok(Ok(None)) => return,
        Ok(Ok(Some(end))) => end,
        Ok(Err((code, msg))) => {
            write_status_http(&mut s, io_timeout, code, TEXT, msg).await;
            return;
        }
        Err(_) => {
            write_status_http(
                &mut s,
                io_timeout,
                "408 Request Timeout",
                TEXT,
                "request timeout\n",
            )
            .await;
            return;
        }
    };

    let line_end = buf[..header_end]
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(header_end);
    if std::str::from_utf8(&buf[..line_end]).is_err() {
        write_status_http(
            &mut s,
            io_timeout,
            "400 Bad Request",
            TEXT,
            "malformed HTTP request line\n",
        )
        .await;
        return;
    }

    let req = String::from_utf8_lossy(&buf[..header_end]);
    let (code, ctype, body) = status_response(&router, &req).await;
    write_status_http(&mut s, io_timeout, code, ctype, &body).await;
}

async fn serve_status(listener: TcpListener, router: Arc<Router>) {
    loop {
        let (s, _) = accept_retry("status port", &router.counters.accept_errors, || {
            listener.accept()
        })
        .await;
        let router = Arc::clone(&router);
        tokio::spawn(handle_status_conn(s, router, ADMIN_HTTP_TIMEOUT));
    }
}

const TEXT: &str = "text/plain; version=0.0.4";
const JSON: &str = "application/json";

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes RFC 3986 `%XX` percent-encoded octets into a UTF-8 string.
fn percent_decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.as_bytes().iter().copied();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hi = hex_val(bytes.next()?)?;
            let lo = hex_val(bytes.next()?)?;
            out.push((hi << 4) | lo);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).ok()
}

const MAX_ADMIN_ADDR_LEN: usize = 256;

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Validates and canonicalizes an admin `addr` parameter as `host:port` or
/// `[ipv6]:port`, bounded to `MAX_ADMIN_ADDR_LEN` bytes, with no whitespace or
/// control characters and a non-zero `u16` port, returning the canonical SQL
/// address matching `/info/all` (`[ipv6]:port`, `ipv4:port`, or lowercase
/// `dns:port`).
fn validate_admin_addr(addr: &str) -> Result<String, &'static str> {
    if addr.is_empty() {
        return Err("missing addr=HOST:PORT\n");
    }
    if addr.len() > MAX_ADMIN_ADDR_LEN {
        return Err("addr exceeds maximum length\n");
    }
    if has_ascii_control(addr) {
        return Err("invalid control character in addr\n");
    }
    if addr.chars().any(char::is_whitespace) {
        return Err("invalid whitespace in addr\n");
    }
    let (canonical_host, port_str) = if let Some(rest) = addr.strip_prefix('[') {
        let (ip, after) = rest
            .split_once("]:")
            .ok_or("addr must be host:port or [ipv6]:port\n")?;
        let ipv6 = ip
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| "invalid IPv6 address in addr\n")?;
        (format!("[{ipv6}]"), after)
    } else {
        let (host, port) = addr
            .rsplit_once(':')
            .ok_or("addr must be host:port or [ipv6]:port\n")?;
        if host.is_empty() || host.contains(':') || host.contains(['/', '?', '#', '@', '[', ']']) {
            return Err("invalid host in addr\n");
        }
        let canonical = if let Ok(ipv4) = host.parse::<std::net::Ipv4Addr>() {
            ipv4.to_string()
        } else if rustls::pki_types::ServerName::try_from(host).is_ok() {
            host.to_ascii_lowercase()
        } else {
            return Err("invalid host in addr\n");
        };
        (canonical, port)
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid port in addr\n");
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| "invalid port in addr\n")?;
    if port == 0 {
        return Err("invalid port in addr\n");
    }
    Ok(format!("{canonical_host}:{port}"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AdminEndpoint {
    Drain,
    Resume,
}

struct AdminQuery {
    addr: String,
    instance: Option<String>,
    startup_scope: Option<bool>,
    manual_scope: Option<bool>,
}

fn parse_bool_flag(raw: &str, name: &'static str) -> Result<bool, String> {
    let decoded =
        percent_decode(raw).ok_or_else(|| format!("invalid percent-encoding in {name}\n"))?;
    if has_ascii_control(&decoded) || decoded.trim() != decoded {
        return Err(format!("invalid {name} parameter\n"));
    }
    if decoded == "1" || decoded.eq_ignore_ascii_case("true") {
        Ok(true)
    } else if decoded == "0" || decoded.eq_ignore_ascii_case("false") {
        Ok(false)
    } else {
        Err(format!("invalid {name} parameter\n"))
    }
}

fn parse_resume_scope_param(raw: &str) -> Result<bool, &'static str> {
    let decoded = percent_decode(raw).ok_or("invalid percent-encoding in scope\n")?;
    if has_ascii_control(&decoded) || decoded.trim() != decoded {
        return Err("invalid scope parameter\n");
    }
    if decoded.eq_ignore_ascii_case("startup") {
        Ok(true)
    } else if decoded.eq_ignore_ascii_case("manual") {
        Ok(false)
    } else {
        Err("invalid scope parameter\n")
    }
}

fn parse_drain_scope_param(raw: &str) -> Result<bool, &'static str> {
    let decoded = percent_decode(raw).ok_or("invalid percent-encoding in scope\n")?;
    if has_ascii_control(&decoded) || decoded.trim() != decoded {
        return Err("invalid scope parameter\n");
    }
    if decoded.eq_ignore_ascii_case("manual") {
        Ok(true)
    } else {
        Err("invalid scope parameter\n")
    }
}

fn parse_drain_scope_header(headers: &str) -> Result<Option<bool>, &'static str> {
    let mut scope: Option<bool> = None;
    for raw_line in headers.split("\r\n") {
        if raw_line.is_empty() {
            break;
        }
        if raw_line.contains('\r') || raw_line.contains('\n') {
            return Err("malformed HTTP header\n");
        }
        let Some((name, raw_val)) = raw_line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("x-tidbone-drain-scope") {
            continue;
        }
        if name.trim() != name {
            return Err("invalid X-TiDBOne-Drain-Scope header\n");
        }
        let val = raw_val.trim();
        if has_ascii_control(val) {
            return Err("invalid X-TiDBOne-Drain-Scope header\n");
        }
        let parsed = if val.eq_ignore_ascii_case("manual") {
            true
        } else {
            return Err("invalid X-TiDBOne-Drain-Scope header\n");
        };
        if let Some(prev) = scope
            && prev != parsed
        {
            return Err("conflicting X-TiDBOne-Drain-Scope header\n");
        }
        scope = Some(parsed);
    }
    Ok(scope)
}

fn parse_resume_scope_header(headers: &str) -> Result<Option<bool>, &'static str> {
    let mut scope: Option<bool> = None;
    for raw_line in headers.split("\r\n") {
        if raw_line.is_empty() {
            break;
        }
        if raw_line.contains('\r') || raw_line.contains('\n') {
            return Err("malformed HTTP header\n");
        }
        let Some((name, raw_val)) = raw_line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("x-tidbone-resume-scope") {
            continue;
        }
        if name.trim() != name {
            return Err("invalid X-TiDBOne-Resume-Scope header\n");
        }
        let val = raw_val.trim();
        if has_ascii_control(val) {
            return Err("invalid X-TiDBOne-Resume-Scope header\n");
        }
        let parsed = if val.eq_ignore_ascii_case("startup") {
            true
        } else if val.eq_ignore_ascii_case("manual") {
            false
        } else {
            return Err("invalid X-TiDBOne-Resume-Scope header\n");
        };
        if let Some(prev) = scope
            && prev != parsed
        {
            return Err("conflicting X-TiDBOne-Resume-Scope header\n");
        }
        scope = Some(parsed);
    }
    Ok(scope)
}

fn parse_instance_param(raw: &str) -> Result<String, &'static str> {
    let decoded = percent_decode(raw).ok_or("invalid percent-encoding in instance\n")?;
    if decoded.trim().is_empty() {
        return Err("empty instance parameter\n");
    }
    if has_ascii_control(&decoded) {
        return Err("invalid control character in instance\n");
    }
    if decoded.trim() != decoded {
        return Err("invalid whitespace in instance\n");
    }
    Ok(decoded)
}

fn parse_admin_query(query: &str, endpoint: AdminEndpoint) -> Result<AdminQuery, String> {
    let mut addr: Option<String> = None;
    let mut instance: Option<String> = None;
    let mut startup_param: Option<bool> = None;
    let mut manual_param: Option<bool> = None;
    let mut scope_param: Option<bool> = None;
    if !query.is_empty() {
        for kv in query.split('&') {
            if kv.is_empty() {
                return Err("empty query parameter\n".to_owned());
            }
            if let Some(raw) = kv.strip_prefix("addr=") {
                if addr.is_some() {
                    return Err("duplicate addr parameter\n".to_owned());
                }
                let decoded = percent_decode(raw)
                    .ok_or_else(|| "invalid percent-encoding in addr\n".to_owned())?;
                addr = Some(validate_admin_addr(&decoded).map_err(str::to_owned)?);
            } else if kv == "addr" {
                return Err("missing addr=HOST:PORT\n".to_owned());
            } else if let Some(raw) = kv.strip_prefix("instance=") {
                if instance.is_some() {
                    return Err("duplicate instance parameter\n".to_owned());
                }
                instance = Some(parse_instance_param(raw).map_err(str::to_owned)?);
            } else if kv == "instance" {
                return Err("empty instance parameter\n".to_owned());
            } else if endpoint == AdminEndpoint::Resume
                && let Some(raw) = kv.strip_prefix("startup=")
            {
                if startup_param.is_some() {
                    return Err("duplicate startup parameter\n".to_owned());
                }
                startup_param = Some(parse_bool_flag(raw, "startup")?);
            } else if endpoint == AdminEndpoint::Resume && kv == "startup" {
                return Err("empty startup parameter\n".to_owned());
            } else if endpoint == AdminEndpoint::Drain
                && let Some(raw) = kv.strip_prefix("manual=")
            {
                if manual_param.is_some() {
                    return Err("duplicate manual parameter\n".to_owned());
                }
                manual_param = Some(parse_bool_flag(raw, "manual")?);
            } else if endpoint == AdminEndpoint::Drain && kv == "manual" {
                return Err("empty manual parameter\n".to_owned());
            } else if let Some(raw) = kv.strip_prefix("scope=") {
                if scope_param.is_some() {
                    return Err("duplicate scope parameter\n".to_owned());
                }
                scope_param = Some(match endpoint {
                    AdminEndpoint::Resume => {
                        parse_resume_scope_param(raw).map_err(str::to_owned)?
                    }
                    AdminEndpoint::Drain => parse_drain_scope_param(raw).map_err(str::to_owned)?,
                });
            } else if kv == "scope" {
                return Err("empty scope parameter\n".to_owned());
            } else {
                return Err("unknown query parameter\n".to_owned());
            }
        }
    }
    let Some(addr) = addr else {
        return Err("missing addr=HOST:PORT\n".to_owned());
    };
    let (startup_scope, manual_scope) = match endpoint {
        AdminEndpoint::Resume => {
            let scope = match (startup_param, scope_param) {
                (Some(a), Some(b)) if a != b => {
                    return Err("conflicting startup and scope parameters\n".to_owned());
                }
                (Some(a), _) => Some(a),
                (None, b) => b,
            };
            (scope, None)
        }
        AdminEndpoint::Drain => {
            let scope = match (manual_param, scope_param) {
                (Some(a), Some(b)) if a != b => {
                    return Err("conflicting manual and scope parameters\n".to_owned());
                }
                (Some(a), _) => Some(a),
                (None, b) => b,
            };
            (None, scope)
        }
    };
    Ok(AdminQuery {
        addr,
        instance,
        startup_scope,
        manual_scope,
    })
}

fn stale_instance_conflict(
    router: &Router,
    addr: &str,
    instance: Option<&str>,
) -> (&'static str, &'static str, String) {
    let body = serde_json::json!({
        "error": "stale instance",
        "addr": addr,
        "instance": instance,
        "observed_instance": router.observed_instance(addr),
    });
    ("409 Conflict", JSON, body.to_string())
}

async fn handle_drain_request(
    router: &Router,
    query: &str,
    headers: &str,
) -> (&'static str, &'static str, String) {
    let AdminQuery {
        addr,
        instance,
        manual_scope: query_manual,
        ..
    } = match parse_admin_query(query, AdminEndpoint::Drain) {
        Ok(parsed) => parsed,
        Err(msg) => return ("400 Bad Request", TEXT, msg),
    };
    let header_manual = match parse_drain_scope_header(headers) {
        Ok(scope) => scope,
        Err(msg) => return ("400 Bad Request", TEXT, msg.to_owned()),
    };
    let manual_only = match (query_manual, header_manual) {
        (Some(q), Some(h)) if q != h => {
            return (
                "400 Bad Request",
                TEXT,
                "conflicting drain scope header and query parameter\n".to_owned(),
            );
        }
        (Some(m), _) | (None, Some(m)) => m,
        (None, None) => false,
    };
    if manual_only && instance.is_some() {
        return (
            "400 Bad Request",
            TEXT,
            "manual drain scope cannot be combined with instance\n".to_owned(),
        );
    }
    let outcome = if let Some(want) = instance.as_deref() {
        match router.plan_instance_drain(&addr, want) {
            router::InstanceDrainPlan::Done(res) => res,
            router::InstanceDrainPlan::VerifyRebind(guard) => {
                router
                    .verify_and_rebind_instance_drain(&addr, want, guard)
                    .await
            }
            router::InstanceDrainPlan::VerifyOpenConflict => {
                router.verify_and_drain_open_conflict(&addr, want).await
            }
            router::InstanceDrainPlan::BestEffortVerifyOpenUnknown => {
                router
                    .best_effort_verify_and_drain_open_unknown(&addr, want)
                    .await
            }
        }
    } else {
        router.drain_if_instance_with_manual(&addr, None, manual_only)
    };
    match outcome {
        DrainResult::Drained => ("200 OK", JSON, router.backends_json().to_string()),
        DrainResult::CapacityExceeded => (
            "429 Too Many Requests",
            TEXT,
            "too many unregistered draining backends\n".to_owned(),
        ),
        DrainResult::Conflict => stale_instance_conflict(router, &addr, instance.as_deref()),
    }
}

async fn handle_resume_request(
    router: &Router,
    query: &str,
    headers: &str,
) -> (&'static str, &'static str, String) {
    let AdminQuery {
        addr,
        instance,
        startup_scope: query_scope,
        ..
    } = match parse_admin_query(query, AdminEndpoint::Resume) {
        Ok(parsed) => parsed,
        Err(msg) => return ("400 Bad Request", TEXT, msg),
    };
    let header_scope = match parse_resume_scope_header(headers) {
        Ok(scope) => scope,
        Err(msg) => return ("400 Bad Request", TEXT, msg.to_owned()),
    };
    let startup_only = match (query_scope, header_scope) {
        (Some(q), Some(h)) if q != h => {
            return (
                "400 Bad Request",
                TEXT,
                "conflicting resume scope header and query parameter\n".to_owned(),
            );
        }
        (Some(s), _) | (None, Some(s)) => s,
        (None, None) => false,
    };
    if startup_only {
        let Some(want) = instance.as_deref() else {
            return stale_instance_conflict(router, &addr, None);
        };
        let applied = match router.inspect_startup_resume_target(&addr, want) {
            router::StartupResumePlan::AlreadyOpen => true,
            router::StartupResumePlan::Conflict => false,
            router::StartupResumePlan::VerifyOpenInstance => {
                router.refresh_observed_instance(&addr).await;
                matches!(
                    router.inspect_startup_resume_target(&addr, want),
                    router::StartupResumePlan::AlreadyOpen
                )
            }
            router::StartupResumePlan::VerifyCrossInstanceClear { bound, drain_gen } => {
                router
                    .verify_and_clear_prior_boot_drain(&addr, want, &bound, drain_gen)
                    .await
            }
        };
        if !applied {
            return stale_instance_conflict(router, &addr, Some(want));
        }
        return ("200 OK", JSON, router.backends_json().to_string());
    }
    let mut applied = router.resume_if_instance_for_startup(&addr, instance.as_deref(), false);
    if !applied && let Some(want) = instance.as_deref() {
        if router.observed_instance(&addr).as_deref() != Some(want) {
            router.refresh_observed_instance(&addr).await;
        }
        applied = router.resume_if_instance_for_startup(&addr, Some(want), false);
    }
    if !applied {
        return stale_instance_conflict(router, &addr, instance.as_deref());
    }
    ("200 OK", JSON, router.backends_json().to_string())
}

/// Answers one request on the status port.
///
/// * `GET /metrics`: Prometheus metrics.
/// * `GET /api/backends`: backends with drain state and open connections.
///   Each entry carries `draining` (any reason), `drain_requested` (an
///   operator drain is in force), `drain_instance` (the boot identity that
///   drain is bound to, when known), `healthy` and `instance_id` (the latest
///   observed boot identity, `ddl_id@start_timestamp`).
/// * `POST /api/backends/drain?addr=HOST:PORT[&instance=ID][&manual=1|true|&scope=manual]`:
///   stop sending new sessions and transactions to the `TiDB` SQL address and
///   move sessions off it. Manual-hold scope (`X-TiDBOne-Drain-Scope: manual`,
///   `manual=1|true`, or `scope=manual`) cannot be combined with `instance=`
///   and binds the drain to `ManualOnly` without latching a cached boot
///   identity, surviving subsequent probes and startup resumes until an
///   explicit manual `resume`. When a manual hold supersedes an active
///   instance-bound drain, it is pinned and rejects subsequent instance-scoped
///   drain retries with `409 Conflict` until an explicit `resume`. Rebinding
///   any unpinned `ManualOnly` or cross-target drain via `instance=`
///   unconditionally verifies live direct `/info` and re-checks the captured
///   target and drain generation under lock before updating.
/// * `POST /api/backends/resume?addr=HOST:PORT[&instance=ID][&startup=1|true|&scope=startup]`:
///   undo a drain.
///
/// With `instance=`, drain and resume apply only to that boot: when the
/// address is known to run another boot, or its drain is bound to another
/// boot, the request changes nothing and gets `409 Conflict`. Startup-scoped
/// resume (indicated by `X-TiDBOne-Resume-Scope: startup`, `startup=1|true`,
/// or `scope=startup`) requires `instance=` and clears an active operator
/// drain only after directly verifying live `/info` reports `instance` and
/// re-checking the captured prior-boot drain generation under lock, returning
/// `409 Conflict` if the same boot is already drained, the drain is
/// unscoped/`ManualOnly`, live `/info` disagrees or is unavailable, or a new
/// drain arrived concurrently. Malformed parameters get `400 Bad Request`.
/// Success returns the backend list.
///
/// The port has no authentication, like the `TiDB` status port; bind it to a
/// management network.
async fn status_response(router: &Router, req: &str) -> (&'static str, &'static str, String) {
    let Some((line, headers)) = req.split_once("\r\n") else {
        return (
            "400 Bad Request",
            TEXT,
            "malformed HTTP request line\n".to_owned(),
        );
    };
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return (
            "400 Bad Request",
            TEXT,
            "malformed HTTP request line\n".to_owned(),
        );
    };
    if method.is_empty()
        || !target.starts_with('/')
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || has_ascii_control(line)
    {
        return (
            "400 Bad Request",
            TEXT,
            "malformed HTTP request line\n".to_owned(),
        );
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match (method, path) {
        ("GET", "/metrics") => ("200 OK", TEXT, router.render_metrics()),
        ("GET", "/api/backends") => ("200 OK", JSON, router.backends_json().to_string()),
        ("POST" | "PUT", "/api/backends/drain") => {
            handle_drain_request(router, query, headers).await
        }
        ("POST" | "PUT", "/api/backends/resume") => {
            handle_resume_request(router, query, headers).await
        }
        (_, "/api/backends/drain" | "/api/backends/resume") => {
            ("405 Method Not Allowed", TEXT, "use POST\n".to_owned())
        }
        ("GET", "/" | "/status" | "/healthz") => ("200 OK", TEXT, "ok\n".to_owned()),
        _ => ("404 Not Found", TEXT, "not found\n".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn status_api() {
        let r = Router::new(vec![], vec![]);
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/drain?addr=10.0.0.1%3A4000 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK");
        assert!(body.contains("\"addr\":\"10.0.0.1:4000\""), "{body}");
        assert!(r.is_draining("10.0.0.1:4000"));
        let (code, _, _) =
            status_response(&r, "GET /api/backends/drain?addr=x:1 HTTP/1.1\r\n").await;
        assert_eq!(code, "405 Method Not Allowed");
        let (code, _, _) = status_response(&r, "POST /api/backends/drain HTTP/1.1\r\n").await;
        assert_eq!(code, "400 Bad Request");
        status_response(
            &r,
            "POST /api/backends/resume?addr=10.0.0.1:4000 HTTP/1.1\r\n",
        )
        .await;
        assert!(!r.any_draining());

        assert_eq!(
            percent_decode("%5Bfd00%3A%3A1%5D%3A4000").as_deref(),
            Some("[fd00::1]:4000")
        );
        assert_eq!(
            percent_decode("uuid%4012345").as_deref(),
            Some("uuid@12345")
        );
        assert_eq!(percent_decode("%ZZ"), None);
        assert_eq!(percent_decode("%5"), None);

        r.record_observed_instance("[::1]:4000", "uuid@12345");
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/drain?addr=%5B::1%5D%3A4000&instance=stale%4099999 HTTP/1.1\r\n\r\n",
        ).await;
        assert_eq!(code, "409 Conflict", "{body}");
        assert!(
            body.contains(r#""observed_instance":"uuid@12345""#),
            "{body}"
        );
        assert!(
            !r.is_draining("[::1]:4000"),
            "mismatched %40-decoded instance must not drain [::1]:4000"
        );
        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/drain?addr=%5B::1%5D%3A4000&instance=%ZZ HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "400 Bad Request");
        assert!(!r.is_draining("[::1]:4000"));
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/drain?addr=%5B::1%5D%3A4000&instance=uuid%4012345 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK");
        assert!(body.contains(r#""addr":"[::1]:4000""#), "{body}");
        assert!(r.is_draining("[::1]:4000"));
        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/resume?addr=%5B%3A%3A1%5D%3A4000 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK");
        assert!(!r.is_draining("[::1]:4000"));

        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/drain?addr=%5Bfd00%3A%3A1%5D%3A4000 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK");
        assert!(r.is_draining("[fd00::1]:4000"));
        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/resume?addr=%5Bfd00%3A%3A1%5D%3A4000 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK");
        assert!(!r.any_draining());
        let (_, ctype, _) = status_response(&r, "GET /metrics HTTP/1.1\r\n").await;
        assert_eq!(ctype, TEXT);
        let (code, _, body) = status_response(&r, "GET /status HTTP/1.1\r\n").await;
        assert_eq!(code, "200 OK");
        assert_eq!(body, "ok\n");
        let (code, _, _) = status_response(&r, "GET /healthz HTTP/1.1\r\n").await;
        assert_eq!(code, "200 OK");
        let (code, _, _) = status_response(&r, "GET /regions/1 HTTP/1.1\r\n").await;
        assert_eq!(code, "404 Not Found");
    }

    #[tokio::test]
    async fn accept_errors_are_retried() {
        // EMFILE three times, then a connection: the loop must survive the
        // errors (it used to return the first one and end the router).
        let errors = AtomicU64::new(0);
        let mut left = 3;
        let start = std::time::Instant::now();
        let got = accept_retry("test", &errors, || {
            let r = if left > 0 {
                left -= 1;
                Err(io::Error::from_raw_os_error(24))
            } else {
                Ok(7)
            };
            async move { r }
        })
        .await;
        assert_eq!(got, 7);
        assert_eq!(errors.load(Ordering::Relaxed), 3);
        // Backed off 5 + 10 + 20 ms instead of spinning.
        assert!(start.elapsed() >= Duration::from_millis(35));
    }

    #[tokio::test]
    async fn accept_errors_do_not_end_the_listener() -> io::Result<()> {
        // A real listener keeps accepting through accept_retry.
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let errors = AtomicU64::new(0);
        let client = tokio::spawn(tokio::net::TcpStream::connect(addr));
        let (_s, peer) = accept_retry("test", &errors, || listener.accept()).await;
        let c = client.await.map_err(io::Error::other)??;
        assert_eq!(peer, c.local_addr()?);
        assert_eq!(errors.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[test]
    fn cluster_origins_preserve_ports_and_tls_policy() {
        assert_eq!(
            cluster_endpoints(
                "--pd",
                "https://pd-0:2379/, pd-1:2381,HTTPS://[::1]:2379,https://pd-2",
                true
            ),
            Ok(vec![
                "pd-0:2379".to_owned(),
                "pd-1:2381".to_owned(),
                "[::1]:2379".to_owned(),
                "pd-2:443".to_owned()
            ])
        );
        assert_eq!(
            cluster_endpoint("http://pd/", false),
            Ok("pd:80".to_owned())
        );
        assert_eq!(
            cluster_endpoint("127.0.0.1:2379", false),
            Ok("127.0.0.1:2379".to_owned())
        );
        assert!(cluster_endpoint("http://pd:2379", true).is_err());
        assert!(cluster_endpoint("https://pd:2379", false).is_err());
        for bad in [
            "",
            "pd",
            ":2379",
            "pd:0",
            "pd:65536",
            "[bad]:123",
            "a b:1",
            "ftp://pd:2379",
            "http://",
            "http://pd:foo",
            "http://pd:",
            "http://u@pd:2379",
            "http://pd:2379/api",
            "http://pd?query",
            "http://pd/#fragment",
        ] {
            assert!(cluster_endpoint(bad, false).is_err(), "{bad}");
        }
    }

    #[test]
    fn invalid_pd_origin_identifies_flag_and_position_without_echoing_userinfo() {
        let args = [
            "--tidb-status",
            "t:2",
            "--pd",
            "p:1,http://name:private@p:2",
        ];
        let err = parse_options(args.into_iter().map(str::to_owned))
            .err()
            .unwrap_or_default();
        assert!(
            err.contains("--pd endpoint 2") && !err.contains("private"),
            "{err}"
        );
    }

    #[test]
    fn no_txn_handoff_option() {
        let parse = |extra: &[&str]| {
            let mut args = vec!["--tidb-status", "t:2", "--pd", "p:1"];
            args.extend_from_slice(extra);
            parse_options(args.into_iter().map(str::to_owned))
        };
        assert!(parse(&[]).is_ok_and(|o| o.session.txn_handoff));
        assert!(parse(&["--no-txn-handoff"]).is_ok_and(|o| !o.session.txn_handoff));
    }

    #[test]
    fn accepts_legacy_no_pipeline_begin() {
        let args = ["--no-pipeline-begin", "--tidb-status", "t:2", "--pd", "p:1"];
        assert!(parse_options(args.into_iter().map(str::to_owned)).is_ok());
    }

    #[test]
    fn parse_worker_threads_option() {
        let base = |extra: &[&str]| {
            let mut args = vec!["--tidb-status", "127.0.0.1:10080", "--pd", "127.0.0.1:2379"];
            args.extend_from_slice(extra);
            parse_options(args.into_iter().map(str::to_owned))
        };
        assert_eq!(base(&[]).map(|o| o.worker_threads), Ok(1));
        assert_eq!(
            base(&["--worker-threads", "4"]).map(|o| o.worker_threads),
            Ok(4)
        );
        assert!(base(&["--worker-threads", "0"]).is_err());
    }

    #[tokio::test]
    async fn status_api_strict_admin_query_validation() {
        let r = Router::new(vec![], vec![]);
        r.record_observed_instance("10.0.0.1:4000", "uuid@12345");

        // Empty / whitespace / bare / duplicate / control / malformed `instance=`
        // or `addr=` MUST return 400 Bad Request and NEVER silently downgrade to drain!
        for bad_req in [
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance= HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance=%20 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance=%20%20 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance=a&instance=b HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&addr=10.0.0.2:4000 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance=uuid%00123 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance=uuid%0A123 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance=uuid%0D123 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance=uuid%7F123 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1%0A:4000 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=%20 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=%ZZ HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance=%FF HTTP/1.1\r\n\r\n",
        ] {
            let (code, _, _) = status_response(&r, bad_req).await;
            assert_eq!(code, "400 Bad Request", "req={bad_req:?}");
            assert!(
                !r.is_draining("10.0.0.1:4000"),
                "bad request drained backend: {bad_req:?}"
            );
        }

        // Valid guarded drain succeeds; malformed/empty/duplicate/control `instance=` on
        // `resume` is also rejected cleanly without resuming.
        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance=uuid%4012345 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK");
        assert!(r.is_draining("10.0.0.1:4000"));

        for bad_resume in [
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance= HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=%20 HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=a&instance=b HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=a%0Ab HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=%ZZ HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&addr=10.0.0.2:4000 HTTP/1.1\r\n\r\n",
        ] {
            let (code, _, _) = status_response(&r, bad_resume).await;
            assert_eq!(code, "400 Bad Request", "req={bad_resume:?}");
            assert!(
                r.is_draining("10.0.0.1:4000"),
                "bad resume cleared drain: {bad_resume:?}"
            );
        }

        // Standard postStart `/api/backends/resume?addr=...` (no `instance=`) succeeds.
        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/resume?addr=10.0.0.1:4000 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK");
        assert!(!r.is_draining("10.0.0.1:4000"));
    }

    #[tokio::test]
    async fn status_api_instance_scoped_resume_and_stale_conflicts() {
        let r = Router::new(vec![], vec![]);
        r.record_observed_instance("10.0.0.1:4000", "boot2@200");
        let req = |op: &str, inst: &str| {
            format!("POST /api/backends/{op}?addr=10.0.0.1:4000&instance={inst} HTTP/1.1\r\n\r\n")
        };
        let (code, _, body) = status_response(&r, &req("drain", "boot2%40200")).await;
        assert_eq!(code, "200 OK", "{body}");
        assert!(body.contains(r#""drain_requested":true"#), "{body}");
        assert!(body.contains(r#""drain_instance":"boot2@200""#), "{body}");
        // A resume or drain for an older boot is a conflict and changes nothing.
        let (code, _, body) = status_response(&r, &req("resume", "boot1%40100")).await;
        assert_eq!(code, "409 Conflict", "{body}");
        assert!(
            body.contains(r#""observed_instance":"boot2@200""#),
            "{body}"
        );
        assert!(r.is_draining("10.0.0.1:4000"));
        let (code, _, _) = status_response(&r, &req("drain", "boot1%40100")).await;
        assert_eq!(code, "409 Conflict");
        // The current boot's resume applies.
        let (code, _, _) = status_response(&r, &req("resume", "boot2%40200")).await;
        assert_eq!(code, "200 OK");
        assert!(!r.is_draining("10.0.0.1:4000"));

        // No observed boot: the drain's own binding decides.
        let r = Router::new(vec![], vec![]);
        let req = |op: &str, inst: &str| {
            format!("POST /api/backends/{op}?addr=c:1&instance={inst} HTTP/1.1\r\n\r\n")
        };
        assert_eq!(
            status_response(&r, &req("drain", "x%401")).await.0,
            "200 OK"
        );
        assert_eq!(
            status_response(&r, &req("resume", "y%402")).await.0,
            "409 Conflict"
        );
        assert_eq!(
            status_response(&r, &req("drain", "y%402")).await.0,
            "409 Conflict"
        );
        assert!(r.is_draining("c:1"));
        let (code, _, _) =
            status_response(&r, "POST /api/backends/resume?addr=c:1 HTTP/1.1\r\n\r\n").await;
        assert_eq!(code, "200 OK");
        assert!(!r.any_draining());
    }

    #[tokio::test]
    async fn status_api_rejects_unknown_empty_whitespace_and_invalid_addr_params() {
        let r = Router::new(vec![], vec![]);
        r.record_observed_instance("10.0.0.1:4000", "boot1@100");
        let long_host = format!("{}:4000", "a".repeat(252));
        let long_req = format!("POST /api/backends/drain?addr={long_host} HTTP/1.1\r\n\r\n");

        for bad in [
            // P2-6: unknown / misspelled parameters & empty segments
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance_id=boot1%40100 HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&foo=bar HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000& HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?&addr=10.0.0.1:4000 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&&instance=boot1%40100 HTTP/1.1\r\n\r\n",
            // P2-6: whitespace in addr or leading/trailing whitespace in instance
            "POST /api/backends/drain?addr=%2010.0.0.1:4000 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000%20 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:%204000 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance=%20boot1%40100 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance=boot1%40100%20 HTTP/1.1\r\n\r\n",
            // P1-4: invalid host:port / [ipv6]:port / port 0 / overflow / overlong addr
            "POST /api/backends/drain?addr=10.0.0.1 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:0 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:70000 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:+4000 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=::1:4000 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=%5Bnot-ipv6%5D:4000 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=http://10.0.0.1:4000 HTTP/1.1\r\n\r\n",
            long_req.as_str(),
        ] {
            let (code, _, _) = status_response(&r, bad).await;
            assert_eq!(code, "400 Bad Request", "req={bad:?}");
            assert!(!r.any_draining(), "bad request drained a backend: {bad:?}");
        }

        // P1-4: 429 Too Many Requests when unregistered drain cap is reached.
        let r2 = Router::new(vec![], vec![]);
        for i in 0..256usize {
            let req = format!(
                "POST /api/backends/drain?addr=10.88.{}.{}:4000 HTTP/1.1\r\n\r\n",
                i / 250,
                (i % 250) + 1
            );
            assert_eq!(status_response(&r2, &req).await.0, "200 OK", "i={i}");
        }
        let (code, _, _) = status_response(
            &r2,
            "POST /api/backends/drain?addr=10.89.0.1:4000 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "429 Too Many Requests");
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn status_api_refreshes_live_info_on_discovery_lag_conflict_without_ssrf()
    -> io::Result<()> {
        let current_boot = Arc::new(std::sync::Mutex::new(("boot1".to_owned(), 100u64)));
        let info_hits = Arc::new(AtomicU64::new(0));
        let boot_srv = Arc::clone(&current_boot);
        let hits_srv = Arc::clone(&info_hits);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let status_addr = listener.local_addr()?.to_string();
        let _srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                let boot = Arc::clone(&boot_srv);
                let hits = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    hits.fetch_add(1, Ordering::Relaxed);
                    let Some((ddl_id, ts)) = boot.lock().ok().map(|g| g.clone()) else {
                        return;
                    };
                    let body = format!(r#"{{"ddl_id":"{ddl_id}","start_timestamp":{ts}}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let r = Router::new(vec![], vec![]);
        r.set_backends(vec![router::Backend {
            sql_addr: "10.0.0.1:4000".to_owned(),
            status_addr: status_addr.clone(),
            store_id: 1,
        }]);
        r.record_observed_instance("10.0.0.1:4000", "boot1@100");

        // Drain boot1@100.
        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance=boot1%40100 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK");
        assert!(r.is_draining("10.0.0.1:4000"));
        assert_eq!(info_hits.load(Ordering::Relaxed), 0);

        // Backend restarts as boot2@200 before background probes observe it.
        // Guarded `resume?instance=boot2@200` probes live `/info` once and succeeds!
        if let Ok(mut g) = current_boot.lock() {
            *g = ("boot2".to_owned(), 200);
        }
        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot2%40200 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK");
        assert!(!r.is_draining("10.0.0.1:4000"));
        assert_eq!(
            r.observed_instance("10.0.0.1:4000").as_deref(),
            Some("boot2@200")
        );
        assert_eq!(info_hits.load(Ordering::Relaxed), 1);

        // Backend restarts again as boot3@300 before background probes observe it.
        // Guarded `drain?instance=boot3@300` probes live `/info` once and succeeds!
        if let Ok(mut g) = current_boot.lock() {
            *g = ("boot3".to_owned(), 300);
        }
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance=boot3%40300 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK", "{body}");
        assert!(r.is_draining("10.0.0.1:4000"));
        assert!(body.contains(r#""drain_instance":"boot3@300""#), "{body}");
        assert_eq!(info_hits.load(Ordering::Relaxed), 2);

        // Stale resume/drain for old boot2@200 still gets 409 Conflict with observed boot3@300.
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot2%40200 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "409 Conflict", "{body}");
        assert!(
            body.contains(r#""observed_instance":"boot3@300""#),
            "{body}"
        );
        assert!(r.is_draining("10.0.0.1:4000"));

        // Zero SSRF: an unregistered caller-supplied address pointing at a local
        // listener must NEVER be probed when resolving a 409 conflict.
        let ssrf_hits = Arc::new(AtomicU64::new(0));
        let ssrf_hits_srv = Arc::clone(&ssrf_hits);
        let ssrf_listener = TcpListener::bind("127.0.0.1:0").await?;
        let ssrf_addr = ssrf_listener.local_addr()?.to_string();
        let _ssrf_srv = tokio::spawn(async move {
            while let Ok((_s, _)) = ssrf_listener.accept().await {
                ssrf_hits_srv.fetch_add(1, Ordering::Relaxed);
            }
        });
        r.record_observed_instance(&ssrf_addr, "other@1");
        let (code, _, _) = status_response(
            &r,
            &format!(
                "POST /api/backends/drain?addr={ssrf_addr}&instance=want%402 HTTP/1.1\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(code, "409 Conflict");
        assert_eq!(
            ssrf_hits.load(Ordering::Relaxed),
            0,
            "unregistered caller addr must never be probed"
        );
        Ok(())
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn serve_status_reassembles_segmented_requests_and_rejects_partial_overlong_and_slow_headers()
    -> io::Result<()> {
        let r = Router::new(vec![], vec![]);
        r.record_observed_instance("10.0.0.1:4000", "boot2@200");
        assert!(r.drain_if_instance("10.0.0.1:4000", Some("boot2@200")));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let status_addr = listener.local_addr()?;
        let _srv = tokio::spawn(serve_status(listener, Arc::clone(&r)));

        let read_raw = |mut s: tokio::net::TcpStream| async move {
            let mut out = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                match s.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset && !out.is_empty() => {
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok::<String, io::Error>(String::from_utf8_lossy(&out).into_owned())
        };

        // 0. Clean empty probe disconnect is ignored quietly.
        {
            let probe = tokio::net::TcpStream::connect(status_addr).await?;
            drop(probe);
        }

        // 1. POC_1A: Segmented TCP `resume` carrying `&instance=stale@100` in the
        //    second write MUST reassemble until `\r\n\r\n` and return 409 Conflict!
        {
            let mut s = tokio::net::TcpStream::connect(status_addr).await?;
            s.set_nodelay(true)?;
            s.write_all(b"POST /api/backends/resume?addr=10.0.0.1:4000")
                .await?;
            tokio::time::sleep(Duration::from_millis(25)).await;
            s.write_all(b"&instance=stale%40100 HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await?;
            let resp = read_raw(s).await?;
            assert!(
                resp.starts_with("HTTP/1.1 409 Conflict\r\n"),
                "segmented stale resume did not conflict: {resp:?}"
            );
            assert!(
                r.is_draining("10.0.0.1:4000"),
                "segmented stale resume falsely cleared drain!"
            );
        }

        // 2. Partial EOF before `\r\n\r\n` MUST return 400 Bad Request and never execute!
        {
            let mut s = tokio::net::TcpStream::connect(status_addr).await?;
            s.write_all(b"POST /api/backends/resume?addr=10.0.0.1:4000")
                .await?;
            s.shutdown().await?;
            let resp = read_raw(s).await?;
            assert!(
                resp.starts_with("HTTP/1.1 400 Bad Request\r\n")
                    && resp.ends_with("incomplete HTTP request\n"),
                "partial EOF response: {resp:?}"
            );
            assert!(r.is_draining("10.0.0.1:4000"));
        }

        // 3. Oversized request header (>= 8192 bytes without `\r\n\r\n`) -> 400 Bad Request.
        {
            let mut s = tokio::net::TcpStream::connect(status_addr).await?;
            let mut big = b"GET /status HTTP/1.1\r\nX-Pad: ".to_vec();
            big.resize(MAX_ADMIN_REQ_BYTES + 128, b'a');
            let _ = s.write_all(&big).await;
            let resp = read_raw(s).await?;
            assert!(
                resp.starts_with("HTTP/1.1 400 Bad Request\r\n")
                    && resp.ends_with("HTTP request header too large\n"),
                "oversized header response: {resp:?}"
            );
        }

        // 4. Stalled header past timeout -> 408 Request Timeout.
        {
            let slow_listener = TcpListener::bind("127.0.0.1:0").await?;
            let slow_addr = slow_listener.local_addr()?;
            let r_slow = Arc::clone(&r);
            let slow_srv = tokio::spawn(async move {
                if let Ok((sock, _)) = slow_listener.accept().await {
                    handle_status_conn(sock, r_slow, Duration::from_millis(60)).await;
                }
            });
            let mut s = tokio::net::TcpStream::connect(slow_addr).await?;
            s.write_all(b"POST /api/backends/resume?addr=10.0.0.1:4000")
                .await?;
            let resp = read_raw(s).await?;
            slow_srv.await.map_err(io::Error::other)?;
            assert!(
                resp.starts_with("HTTP/1.1 408 Request Timeout\r\n")
                    && resp.ends_with("request timeout\n"),
                "slow header response: {resp:?}"
            );
            assert!(r.is_draining("10.0.0.1:4000"));
        }

        // 5. Malformed request lines (missing HTTP version, unsupported HTTP/2.0, extra spaces).
        for bad_line in [
            "POST /api/backends/resume?addr=10.0.0.1:4000",
            "POST /api/backends/resume?addr=10.0.0.1:4000\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000 HTTP/2.0\r\n\r\n",
            "POST  /api/backends/resume?addr=10.0.0.1:4000 HTTP/1.1\r\n\r\n",
        ] {
            let (code, _, _) = status_response(&r, bad_line).await;
            assert_eq!(code, "400 Bad Request", "bad_line={bad_line:?}");
            assert!(r.is_draining("10.0.0.1:4000"));
        }

        // 6. Multi-segment valid `resume` with matching `boot2@200` succeeds across 3 segments.
        {
            let mut s = tokio::net::TcpStream::connect(status_addr).await?;
            s.set_nodelay(true)?;
            for part in [
                &b"POST /api/backends/resume?addr=10.0.0.1:4000"[..],
                &b"&instance=boot2%40200 HTTP/1.1\r\n"[..],
                &b"Host: localhost\r\n\r\n"[..],
            ] {
                s.write_all(part).await?;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let resp = read_raw(s).await?;
            assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp:?}");
            assert!(!r.is_draining("10.0.0.1:4000"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn status_api_canonicalizes_ipv6_dns_and_port_across_drain_resume_and_conflicts() {
        let r = Router::new(vec![], vec![]);
        let ipv6_sql = format!("{}:4000", router::join_host("FD00:0:0:0:0:0:0:1"));
        let dns_sql = format!("{}:4000", router::join_host("TiDB-0.Peer.SVC"));
        assert_eq!(ipv6_sql, "[fd00::1]:4000");
        assert_eq!(dns_sql, "tidb-0.peer.svc:4000");

        r.set_backends(vec![
            router::Backend {
                sql_addr: ipv6_sql.clone(),
                status_addr: String::new(),
                store_id: 1,
            },
            router::Backend {
                sql_addr: dns_sql.clone(),
                status_addr: String::new(),
                store_id: 2,
            },
        ]);
        r.record_observed_instance(&ipv6_sql, "boot1@100");
        r.record_observed_instance(&dns_sql, "boot1@100");

        // POC_1B (IPv6): non-canonical uppercase + leading-zero port + uncompressed IPv6
        // MUST hit the exact canonical entry `[fd00::1]:4000` for conflict & drain/resume!
        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/drain?addr=%5BFD00:0:0:0:0:0:0:1%5D:04000&instance=stale%4099 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "409 Conflict");
        assert!(!r.is_draining("[fd00::1]:4000"));

        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/drain?addr=%5BFD00::0001%5D:04000&instance=boot1%40100 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK");
        assert!(r.is_draining("[fd00::1]:4000"));

        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/resume?addr=%5Bfd00:0:0:0:0:0:0:1%5D:4000&instance=stale%4099 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "409 Conflict");
        assert!(r.is_draining("[fd00::1]:4000"));

        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/resume?addr=%5BFD00:0::1%5D:004000&instance=boot1%40100 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK");
        assert!(!r.is_draining("[fd00::1]:4000"));

        // POC_1B (DNS + port): mixed-case hostname + leading-zero port canonicalizes to `tidb-0.peer.svc:4000`.
        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/drain?addr=TiDB-0.PEER.svc:04000&instance=stale%4099 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "409 Conflict");
        assert!(!r.is_draining("tidb-0.peer.svc:4000"));

        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/drain?addr=TIDB-0.peer.SVC:04000&instance=boot1%40100 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK");
        assert!(r.is_draining("tidb-0.peer.svc:4000"));

        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/resume?addr=TiDB-0.Peer.SVC:4000&instance=boot1%40100 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK");
        assert!(!r.is_draining("tidb-0.peer.svc:4000"));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn status_api_startup_scoped_resume_ordering_and_backwards_compatibility()
    -> io::Result<()> {
        let r = Router::new(vec![], vec![]);
        r.set_backends(vec![router::Backend {
            sql_addr: "10.0.0.1:4000".to_owned(),
            status_addr: String::new(),
            store_id: 1,
        }]);
        r.record_observed_instance("10.0.0.1:4000", "boot@42");

        // 1. Same-instance `preStop` drain (`boot@42`) + delayed `postStart` startup resume
        //    via header (`X-TiDBOne-Resume-Scope: startup`, any casing/whitespace) -> 409 Conflict.
        let (code, _, _) = status_response(
            &r,
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance=boot%4042 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK");
        for delayed_req in [
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042 HTTP/1.1\r\nHost: localhost\r\nX-TiDBOne-Resume-Scope: startup\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042 HTTP/1.1\r\nx-tidbone-resume-scope:  STARTUP \r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042&startup=1 HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042&startup=TRUE HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042&scope=startup HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042&scope=STARTUP HTTP/1.1\r\n\r\n",
        ] {
            let (code, ctype, body) = status_response(&r, delayed_req).await;
            assert_eq!(code, "409 Conflict", "req={delayed_req:?} body={body}");
            assert_eq!(ctype, JSON);
            assert!(
                body.contains(r#""observed_instance":"boot@42""#),
                "req={delayed_req:?} body={body}"
            );
            let entry = &r.backends_json()[0];
            assert_eq!(entry["draining"], true);
            assert_eq!(entry["drain_requested"], true);
            assert_eq!(entry["drain_instance"], "boot@42");
        }

        // 2. Startup resume without `instance=` fails closed with 409 Conflict.
        for missing_inst in [
            "POST /api/backends/resume?addr=10.0.0.1:4000 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: startup\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&startup=1 HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&scope=startup HTTP/1.1\r\n\r\n",
        ] {
            let (code, _, body) = status_response(&r, missing_inst).await;
            assert_eq!(code, "409 Conflict", "req={missing_inst:?} body={body}");
            assert!(r.is_draining("10.0.0.1:4000"));
        }

        // 3. Malformed/conflicting scope header or query parameters get 400 Bad Request
        //    and NEVER clear an active drain; `/drain` rejects `startup`/`scope`.
        for bad_req in [
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042&startup=yes HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042&startup= HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042&startup HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042&scope=other HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042&scope= HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042&startup=0&scope=startup HTTP/1.1\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042&startup=0 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: startup\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: bogus\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: \r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: startup\r\nX-TiDBOne-Resume-Scope: manual\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042 HTTP/1.1\r\nX-TiDBOne-Resume-Scope : startup\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&startup=1 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&scope=startup HTTP/1.1\r\n\r\n",
        ] {
            let (code, _, _) = status_response(&r, bad_req).await;
            assert_eq!(code, "400 Bad Request", "req={bad_req:?}");
            assert!(r.is_draining("10.0.0.1:4000"), "bad_req={bad_req:?}");
        }

        // 4. Manual operator resume (`instance=boot@42`, NO startup header/param) STILL clears
        //    the drain with 200 OK (100% backwards-compatible).
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK", "{body}");
        assert!(!r.is_draining("10.0.0.1:4000"));

        // 5. Unscoped `PendingCurrent` drain + startup resume -> 409 Conflict, stays draining.
        let r_unscoped = Router::new(vec![], vec![]);
        r_unscoped.set_backends(vec![router::Backend {
            sql_addr: "10.0.0.2:4000".to_owned(),
            status_addr: String::new(),
            store_id: 2,
        }]);
        assert_eq!(
            status_response(
                &r_unscoped,
                "POST /api/backends/drain?addr=10.0.0.2:4000 HTTP/1.1\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        r_unscoped.record_observed_instance("10.0.0.2:4000", "boot@42");
        let (code, _, _) = status_response(
            &r_unscoped,
            "POST /api/backends/resume?addr=10.0.0.2:4000&instance=boot%4042 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: startup\r\n\r\n",
        )
        .await;
        assert_eq!(code, "409 Conflict");
        assert!(r_unscoped.is_draining("10.0.0.2:4000"));

        // 6. Prior-boot drain (`boot@11`) + replacement boot (`boot@42`) observed ->
        //    startup resume (`instance=boot@42`, `X-TiDBOne-Resume-Scope: startup`) clears
        //    the drain with 200 OK, even across discovery lag via live `/info` refresh, while
        //    same-boot conflict skips unnecessary `/info` probing.
        let current_boot = Arc::new(std::sync::Mutex::new(("boot".to_owned(), 11u64)));
        let info_hits = Arc::new(AtomicU64::new(0));
        let boot_srv = Arc::clone(&current_boot);
        let hits_srv = Arc::clone(&info_hits);
        let info_listener = TcpListener::bind("127.0.0.1:0").await?;
        let info_addr = info_listener.local_addr()?.to_string();
        let _info_srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = info_listener.accept().await else {
                    return;
                };
                let boot = Arc::clone(&boot_srv);
                let hits = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    hits.fetch_add(1, Ordering::Relaxed);
                    let Some((ddl_id, ts)) = boot.lock().ok().map(|g| g.clone()) else {
                        return;
                    };
                    let body = format!(r#"{{"ddl_id":"{ddl_id}","start_timestamp":{ts}}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let r_lag = Router::new(vec![], vec![]);
        r_lag.set_backends(vec![router::Backend {
            sql_addr: "10.0.0.3:4000".to_owned(),
            status_addr: info_addr,
            store_id: 3,
        }]);
        r_lag.record_observed_instance("10.0.0.3:4000", "boot@11");
        assert_eq!(
            status_response(
                &r_lag,
                "POST /api/backends/drain?addr=10.0.0.3:4000&instance=boot%4011 HTTP/1.1\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        // Replacement `boot@42` starts before background probes see it.
        if let Ok(mut g) = current_boot.lock() {
            *g = ("boot".to_owned(), 42);
        }
        let (code, _, body) = status_response(
            &r_lag,
            "POST /api/backends/resume?addr=10.0.0.3:4000&instance=boot%4042 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: startup\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK", "{body}");
        assert_eq!(info_hits.load(Ordering::Relaxed), 1);
        assert!(!r_lag.is_draining("10.0.0.3:4000"));
        assert_eq!(r_lag.backends_json()[0]["draining"], false);
        assert_eq!(r_lag.backends_json()[0]["drain_requested"], false);

        // Now `boot@42` drains itself; delayed `postStart` for `boot@42` gets 409 over real TCP
        // `serve_status` (segmented headers) without probing `/info`.
        assert_eq!(
            status_response(
                &r_lag,
                "POST /api/backends/drain?addr=10.0.0.3:4000&instance=boot%4042 HTTP/1.1\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        let status_listener = TcpListener::bind("127.0.0.1:0").await?;
        let status_addr = status_listener.local_addr()?;
        let _status_srv = tokio::spawn(serve_status(status_listener, Arc::clone(&r_lag)));
        let mut s = tokio::net::TcpStream::connect(status_addr).await?;
        s.set_nodelay(true)?;
        for part in [
            &b"POST /api/backends/resume?addr=10.0.0.3:4000&instance=boot%4042 HTTP/1.1\r\n"[..],
            &b"Host: localhost\r\nX-TiDBOne-Resume-Scope: startup\r\n\r\n"[..],
        ] {
            s.write_all(part).await?;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp).await;
        let resp = String::from_utf8_lossy(&resp);
        assert!(resp.starts_with("HTTP/1.1 409 Conflict\r\n"), "{resp:?}");
        assert_eq!(
            info_hits.load(Ordering::Relaxed),
            1,
            "same-instance startup conflict must not unnecessarily probe /info"
        );
        assert!(r_lag.is_draining("10.0.0.3:4000"));
        Ok(())
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn status_api_manual_drain_scope_survives_probes_and_startup_resume_and_validates_inputs()
    -> io::Result<()> {
        let info_boot = Arc::new(std::sync::Mutex::new(None::<(String, u64)>));
        let boot_srv = Arc::clone(&info_boot);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let status_addr = listener.local_addr()?.to_string();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let boot = Arc::clone(&boot_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (code, body) = match path {
                        "/status" => ("200 OK", "{}".to_owned()),
                        "/info" => {
                            let cur = boot.lock().ok().and_then(|g| g.clone());
                            match cur {
                                Some((ddl_id, ts)) => (
                                    "200 OK",
                                    format!(r#"{{"ddl_id":"{ddl_id}","start_timestamp":{ts}}}"#),
                                ),
                                None => ("503 Service Unavailable", "unavailable".to_owned()),
                            }
                        }
                        _ => ("404 Not Found", "{}".to_owned()),
                    };
                    let resp = format!(
                        "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let r = Router::new(vec![], vec![]);
        r.set_backends(vec![router::Backend {
            sql_addr: "10.0.0.1:4000".to_owned(),
            status_addr,
            store_id: 1,
        }]);
        r.record_observed_instance("10.0.0.1:4000", "boot@11");

        // 1. All malformed / conflicting manual-drain inputs get 400 Bad Request and do not drain.
        for bad_req in [
            "POST /api/backends/drain?addr=10.0.0.1:4000&manual=1&instance=boot%4011 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&manual=true&instance=boot%4011 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&scope=manual&instance=boot%4011 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&instance=boot%4011 HTTP/1.1\r\nX-TiDBOne-Drain-Scope: manual\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&manual=0&scope=manual HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&manual=0 HTTP/1.1\r\nX-TiDBOne-Drain-Scope: manual\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&manual=yes HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&manual= HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&manual HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&manual=1&manual=1 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&scope=startup HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&scope=other HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&scope= HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&scope HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&scope=manual&scope=manual HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000 HTTP/1.1\r\nX-TiDBOne-Drain-Scope: bogus\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000 HTTP/1.1\r\nX-TiDBOne-Drain-Scope: startup\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000 HTTP/1.1\r\nX-TiDBOne-Drain-Scope: \r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000 HTTP/1.1\r\nX-TiDBOne-Drain-Scope : manual\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000 HTTP/1.1\r\nX-TiDBOne-Drain-Scope: manual\r\nX-TiDBOne-Drain-Scope: other\r\n\r\n",
            "POST /api/backends/resume?addr=10.0.0.1:4000&manual=1 HTTP/1.1\r\n\r\n",
        ] {
            let (code, _, body) = status_response(&r, bad_req).await;
            assert_eq!(code, "400 Bad Request", "req={bad_req:?} body={body}");
            assert!(!r.is_draining("10.0.0.1:4000"), "bad_req={bad_req:?}");
        }

        // 2. Each supported manual-drain trigger binds `ManualOnly` (NOT cached `boot@11`),
        //    survives 5 consecutive healthy probes after `/info` recovers to `boot@42`,
        //    rejects startup-scoped resume with 409, and clears ONLY on manual resume.
        for manual_req in [
            "POST /api/backends/drain?addr=10.0.0.1:4000 HTTP/1.1\r\nHost: localhost\r\nX-TiDBOne-Drain-Scope: manual\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000 HTTP/1.1\r\nx-tidbone-drain-scope:  MANUAL \r\nX-TiDBOne-Drain-Scope: manual\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&manual=1 HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&manual=TRUE HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&scope=manual HTTP/1.1\r\n\r\n",
            "POST /api/backends/drain?addr=10.0.0.1:4000&scope=MANUAL&manual=1 HTTP/1.1\r\nX-TiDBOne-Drain-Scope: manual\r\n\r\n",
        ] {
            if let Ok(mut g) = info_boot.lock() {
                *g = None;
            }
            r.record_observed_instance("10.0.0.1:4000", "boot@11");
            let (code, _, body) = status_response(&r, manual_req).await;
            assert_eq!(code, "200 OK", "req={manual_req:?} body={body}");
            let entry = &r.backends_json()[0];
            assert_eq!(entry["draining"], true, "req={manual_req:?}");
            assert_eq!(entry["drain_requested"], true, "req={manual_req:?}");
            assert!(
                entry["drain_instance"].is_null(),
                "manual drain must not latch stale boot@11: {entry}"
            );

            // Recover `/info` to `boot@42` and run 5 consecutive healthy probe rounds.
            if let Ok(mut g) = info_boot.lock() {
                *g = Some(("boot".to_owned(), 42));
            }
            for round in 1..=5 {
                r.probe_backends().await;
                let snap = &r.backends_json()[0];
                assert_eq!(snap["healthy"], true, "req={manual_req:?} round={round}");
                assert_eq!(snap["draining"], true, "req={manual_req:?} round={round}");
                assert_eq!(
                    snap["drain_requested"], true,
                    "req={manual_req:?} round={round}"
                );
                assert!(snap["drain_instance"].is_null());
                assert_eq!(snap["instance_id"], "boot@42");
            }

            // Startup-scoped resume MUST return 409 Conflict against ManualOnly.
            let (code, _, body) = status_response(
                &r,
                "POST /api/backends/resume?addr=10.0.0.1:4000&instance=boot%4042 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: startup\r\n\r\n",
            )
            .await;
            assert_eq!(code, "409 Conflict", "req={manual_req:?} body={body}");
            assert!(r.is_draining("10.0.0.1:4000"));

            // Explicit manual resume clears it with 200 OK.
            let (code, _, body) = status_response(
                &r,
                "POST /api/backends/resume?addr=10.0.0.1:4000 HTTP/1.1\r\n\r\n",
            )
            .await;
            assert_eq!(code, "200 OK", "req={manual_req:?} body={body}");
            assert!(!r.is_draining("10.0.0.1:4000"));
        }

        // 3. Real TCP `serve_status` with segmented `X-TiDBOne-Drain-Scope: manual` header.
        r.record_observed_instance("10.0.0.1:4000", "boot@11");
        let status_listener = TcpListener::bind("127.0.0.1:0").await?;
        let status_tcp = status_listener.local_addr()?;
        let status_srv = tokio::spawn(serve_status(status_listener, Arc::clone(&r)));
        let mut s = tokio::net::TcpStream::connect(status_tcp).await?;
        s.set_nodelay(true)?;
        for part in [
            &b"POST /api/backends/drain?addr=10.0.0.1:4000 HTTP/1.1\r\n"[..],
            &b"Host: localhost\r\nX-TiDBOne-Drain-Scope: manual\r\n\r\n"[..],
        ] {
            s.write_all(part).await?;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw).await;
        let resp = String::from_utf8_lossy(&raw);
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp:?}");
        assert!(r.backends_json()[0]["drain_instance"].is_null());
        assert_eq!(r.backends_json()[0]["drain_requested"], true);

        status_srv.abort();
        srv.abort();
        Ok(())
    }

    /// Spawns `inflight` (expected to pause at `entered_probe` inside a mock
    /// `/info` handler), waits boundedly for either the probe barrier or an
    /// unexpected early task completion (preventing hangs when a request
    /// exits before probing), runs `while_paused` once paused, releases
    /// `release_probe`, and joins the task with a hard timeout.
    async fn run_across_probe_barrier<T, F, G, FutG>(
        label: &str,
        entered_probe: &tokio::sync::Notify,
        release_probe: &tokio::sync::Notify,
        inflight: F,
        while_paused: G,
    ) -> io::Result<T>
    where
        T: std::fmt::Debug + Send + 'static,
        F: Future<Output = T> + Send + 'static,
        G: FnOnce() -> FutG,
        FutG: Future<Output = io::Result<()>>,
    {
        struct BarrierGuard<'a, T> {
            release: &'a tokio::sync::Notify,
            handle: Option<tokio::task::JoinHandle<T>>,
        }
        impl<T> Drop for BarrierGuard<'_, T> {
            fn drop(&mut self) {
                self.release.notify_waiters();
                if let Some(h) = self.handle.take() {
                    h.abort();
                }
            }
        }

        const PHASE_TIMEOUT: Duration = Duration::from_secs(3);

        let entered_wait = entered_probe.notified();
        tokio::pin!(entered_wait);
        entered_wait.as_mut().enable();

        let mut guard = BarrierGuard {
            release: release_probe,
            handle: Some(tokio::spawn(inflight)),
        };

        let entered = tokio::time::timeout(PHASE_TIMEOUT, async {
            let Some(handle) = guard.handle.as_mut() else {
                unreachable!("handle always initialized");
            };
            tokio::select! {
                biased;
                res = handle => Err(res),
                () = &mut entered_wait => Ok(()),
            }
        })
        .await;

        match entered {
            Ok(Ok(())) => {}
            Ok(Err(early)) => {
                // Task already finished before reaching the barrier.
                guard.handle = None;
                release_probe.notify_waiters();
                let val = early.map_err(io::Error::other)?;
                return Err(io::Error::other(format!(
                    "{label}: task finished early before reaching probe barrier with {val:?}"
                )));
            }
            Err(_) => {
                release_probe.notify_waiters();
                if let Some(h) = guard.handle.take() {
                    h.abort();
                    let _ = h.await;
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{label}: timed out waiting for probe barrier"),
                ));
            }
        }

        let mid_res = tokio::time::timeout(PHASE_TIMEOUT, while_paused()).await;
        release_probe.notify_waiters();

        match mid_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if let Some(h) = guard.handle.take() {
                    h.abort();
                    let _ = h.await;
                }
                return Err(e);
            }
            Err(_) => {
                if let Some(h) = guard.handle.take() {
                    h.abort();
                    let _ = h.await;
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{label}: timed out running concurrent action at probe barrier"),
                ));
            }
        }

        let Some(mut handle) = guard.handle.take() else {
            unreachable!("handle still present");
        };
        match tokio::time::timeout(PHASE_TIMEOUT, &mut handle).await {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(join_err)) => Err(io::Error::other(format!(
                "{label}: task panicked or cancelled: {join_err}"
            ))),
            Err(_) => {
                release_probe.notify_waiters();
                handle.abort();
                let _ = handle.await;
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{label}: timed out waiting for task completion after barrier release"),
                ))
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn status_api_h2_lag_regression_direct_info_verification_and_concurrent_drain_gen_guard()
    -> io::Result<()> {
        let info_boot = Arc::new(std::sync::Mutex::new(None::<(String, u64)>));
        let info_hits = Arc::new(AtomicU64::new(0));
        let pause_info = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let entered_probe = Arc::new(tokio::sync::Notify::new());
        let release_probe = Arc::new(tokio::sync::Notify::new());

        let boot_srv = Arc::clone(&info_boot);
        let hits_srv = Arc::clone(&info_hits);
        let pause_srv = Arc::clone(&pause_info);
        let entered_srv = Arc::clone(&entered_probe);
        let release_srv = Arc::clone(&release_probe);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let status_addr = listener.local_addr()?.to_string();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let boot = Arc::clone(&boot_srv);
                let hits = Arc::clone(&hits_srv);
                let pause = Arc::clone(&pause_srv);
                let entered = Arc::clone(&entered_srv);
                let release = Arc::clone(&release_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    hits.fetch_add(1, Ordering::SeqCst);
                    if pause.load(Ordering::SeqCst) {
                        let released = release.notified();
                        tokio::pin!(released);
                        released.as_mut().enable();
                        entered.notify_one();
                        released.await;
                    }
                    let cur = boot.lock().ok().and_then(|g| g.clone());
                    let (code, body) = match cur {
                        Some((ddl_id, ts)) => (
                            "200 OK",
                            format!(r#"{{"ddl_id":"{ddl_id}","start_timestamp":{ts}}}"#),
                        ),
                        None => ("503 Service Unavailable", "unavailable".to_owned()),
                    };
                    let resp = format!(
                        "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let addr = "10.0.0.9:4000";
        let r = Router::new(vec![], vec![]);
        r.set_backends(vec![router::Backend {
            sql_addr: addr.to_owned(),
            status_addr: status_addr.clone(),
            store_id: 9,
        }]);

        // 1. H2: `boot@42` is drained; live `/info` is `boot@42`; delayed `boot@11`
        //    startup resume MUST probe live `/info`, see `boot@42`, and return 409.
        r.record_observed_instance(addr, "boot@42");
        assert_eq!(
            status_response(
                &r,
                "POST /api/backends/drain?addr=10.0.0.9:4000&instance=boot%4042 HTTP/1.1\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        if let Ok(mut g) = info_boot.lock() {
            *g = Some(("boot".to_owned(), 42));
        }
        let hits_before = info_hits.load(Ordering::SeqCst);
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/resume?addr=10.0.0.9:4000&instance=boot%4011 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: startup\r\n\r\n",
        )
        .await;
        assert_eq!(code, "409 Conflict", "{body}");
        assert!(body.contains(r#""observed_instance":"boot@42""#), "{body}");
        assert_eq!(info_hits.load(Ordering::SeqCst), hits_before + 1);
        assert!(r.is_draining(addr));

        // 2. Even if cached `observed_instance` ALREADY equals `want_id` (e.g. `boot@99`),
        //    cross-instance startup resume MUST NOT skip live direct `/info` verification!
        r.record_observed_instance(addr, "boot@99");
        let hits_before = info_hits.load(Ordering::SeqCst);
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/resume?addr=10.0.0.9:4000&instance=boot%4099 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: startup\r\n\r\n",
        )
        .await;
        assert_eq!(code, "409 Conflict", "{body}");
        assert!(body.contains(r#""observed_instance":"boot@42""#), "{body}");
        assert_eq!(
            info_hits.load(Ordering::SeqCst),
            hits_before + 1,
            "cross-instance startup resume skipped direct /info probe when cache matched want_id"
        );
        assert!(r.is_draining(addr));

        // 3. Direct `/info` unavailable (503) during cross-instance startup resume MUST
        //    fail closed with 409 Conflict and keep the drain active.
        if let Ok(mut g) = info_boot.lock() {
            *g = None;
        }
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/resume?addr=10.0.0.9:4000&instance=boot%4099 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: startup\r\n\r\n",
        )
        .await;
        assert_eq!(code, "409 Conflict", "{body}");
        assert!(r.is_draining(addr));

        // Backend without known `status_addr` also fails closed on cross-instance startup resume.
        let r_no_status = Router::new(vec![], vec![]);
        r_no_status.set_backends(vec![router::Backend {
            sql_addr: "10.0.0.10:4000".to_owned(),
            status_addr: String::new(),
            store_id: 10,
        }]);
        assert!(r_no_status.drain_if_instance("10.0.0.10:4000", Some("boot@11")));
        r_no_status.record_observed_instance("10.0.0.10:4000", "boot@42");
        let (code, _, _) = status_response(
            &r_no_status,
            "POST /api/backends/resume?addr=10.0.0.10:4000&instance=boot%4042 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: startup\r\n\r\n",
        )
        .await;
        assert_eq!(code, "409 Conflict");
        assert!(r_no_status.is_draining("10.0.0.10:4000"));

        // 4a. Concurrent `ManualOnly` drain arriving DURING in-flight direct `/info` probe
        //     (`drain_gen` changes!) MUST cause startup resume to return 409 and keep the new drain.
        assert_eq!(
            status_response(
                &r,
                "POST /api/backends/resume?addr=10.0.0.9:4000 HTTP/1.1\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        r.record_observed_instance(addr, "boot@11");
        assert_eq!(
            status_response(
                &r,
                "POST /api/backends/drain?addr=10.0.0.9:4000&instance=boot%4011 HTTP/1.1\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        if let Ok(mut g) = info_boot.lock() {
            *g = Some(("boot".to_owned(), 42));
        }
        pause_info.store(true, Ordering::SeqCst);
        let r_task = Arc::clone(&r);
        let (code, _, body) = run_across_probe_barrier(
            "phase 4a concurrent ManualOnly drain",
            &entered_probe,
            &release_probe,
            async move {
                status_response(
                    &r_task,
                    "POST /api/backends/resume?addr=10.0.0.9:4000&instance=boot%4042 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: startup\r\n\r\n",
                )
                .await
            },
            || async {
                assert_eq!(
                    status_response(
                        &r,
                        "POST /api/backends/drain?addr=10.0.0.9:4000 HTTP/1.1\r\nX-TiDBOne-Drain-Scope: manual\r\n\r\n",
                    )
                    .await
                    .0,
                    "200 OK"
                );
                Ok(())
            },
        )
        .await?;
        assert_eq!(
            code, "409 Conflict",
            "concurrent manual drain cleared: {body}"
        );
        assert!(r.is_draining(addr));
        assert!(r.backends_json()[0]["drain_instance"].is_null());

        // 4b. Concurrent ABA (manual resume removes entry + brand-new `boot@11` drain recreated
        //     during in-flight `/info` probe) MUST still be caught by monotonic `drain_gen`!
        assert_eq!(
            status_response(
                &r,
                "POST /api/backends/resume?addr=10.0.0.9:4000 HTTP/1.1\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        r.record_observed_instance(addr, "boot@11");
        assert_eq!(
            status_response(
                &r,
                "POST /api/backends/drain?addr=10.0.0.9:4000&instance=boot%4011 HTTP/1.1\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        let r_task = Arc::clone(&r);
        let (code, _, body) = run_across_probe_barrier(
            "phase 4b concurrent ABA drain",
            &entered_probe,
            &release_probe,
            async move {
                status_response(
                    &r_task,
                    "POST /api/backends/resume?addr=10.0.0.9:4000&instance=boot%4042 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: startup\r\n\r\n",
                )
                .await
            },
            || async {
                assert_eq!(
                    status_response(
                        &r,
                        "POST /api/backends/resume?addr=10.0.0.9:4000 HTTP/1.1\r\n\r\n",
                    )
                    .await
                    .0,
                    "200 OK"
                );
                assert_eq!(
                    status_response(
                        &r,
                        "POST /api/backends/drain?addr=10.0.0.9:4000&instance=boot%4011 HTTP/1.1\r\n\r\n",
                    )
                    .await
                    .0,
                    "200 OK"
                );
                Ok(())
            },
        )
        .await?;
        assert_eq!(code, "409 Conflict", "ABA drain cleared: {body}");
        assert!(r.is_draining(addr));
        assert_eq!(r.backends_json()[0]["drain_instance"], "boot@11");

        // 4c. Concurrent clean resume while `/info` probe is in flight (no new drain created):
        //     once `/info` confirms `boot@42`, returns idempotent 200 OK.
        let r_task = Arc::clone(&r);
        let (code, _, body) = run_across_probe_barrier(
            "phase 4c concurrent clean resume",
            &entered_probe,
            &release_probe,
            async move {
                status_response(
                    &r_task,
                    "POST /api/backends/resume?addr=10.0.0.9:4000&instance=boot%4042 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: startup\r\n\r\n",
                )
                .await
            },
            || async {
                assert_eq!(
                    status_response(
                        &r,
                        "POST /api/backends/resume?addr=10.0.0.9:4000 HTTP/1.1\r\n\r\n",
                    )
                    .await
                    .0,
                    "200 OK"
                );
                Ok(())
            },
        )
        .await?;
        assert_eq!(code, "200 OK", "{body}");
        assert!(!r.is_draining(addr));

        // 4d. Uncontested live `/info` verification of replacement `boot@42` (and even a
        //     genuine negative-skew replacement `podB@999` replacing `podA@1000`) clears
        //     the prior-boot drain with 200 OK.
        pause_info.store(false, Ordering::SeqCst);
        r.record_observed_instance(addr, "podA@1000");
        assert_eq!(
            status_response(
                &r,
                "POST /api/backends/drain?addr=10.0.0.9:4000&instance=podA%401000 HTTP/1.1\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        if let Ok(mut g) = info_boot.lock() {
            *g = Some(("podB".to_owned(), 999));
        }
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/resume?addr=10.0.0.9:4000&instance=podB%40999 HTTP/1.1\r\nX-TiDBOne-Resume-Scope: startup\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK", "{body}");
        assert!(!r.is_draining(addr));
        assert_eq!(r.observed_instance(addr).as_deref(), Some("podB@999"));

        srv.abort();
        Ok(())
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn status_api_i2_manual_rebind_direct_info_verification_and_i3_manual_override_priority()
    -> io::Result<()> {
        let info_boot = Arc::new(std::sync::Mutex::new(None::<(String, u64)>));
        let info_hits = Arc::new(AtomicU64::new(0));
        let pause_info = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let entered_probe = Arc::new(tokio::sync::Notify::new());
        let release_probe = Arc::new(tokio::sync::Notify::new());

        let boot_srv = Arc::clone(&info_boot);
        let hits_srv = Arc::clone(&info_hits);
        let pause_srv = Arc::clone(&pause_info);
        let entered_srv = Arc::clone(&entered_probe);
        let release_srv = Arc::clone(&release_probe);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let status_addr = listener.local_addr()?.to_string();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let boot = Arc::clone(&boot_srv);
                let hits = Arc::clone(&hits_srv);
                let pause = Arc::clone(&pause_srv);
                let entered = Arc::clone(&entered_srv);
                let release = Arc::clone(&release_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (code, body) = if path == "/status" {
                        ("200 OK", "{}".to_owned())
                    } else {
                        hits.fetch_add(1, Ordering::SeqCst);
                        if pause.load(Ordering::SeqCst) {
                            let released = release.notified();
                            tokio::pin!(released);
                            released.as_mut().enable();
                            entered.notify_one();
                            released.await;
                        }
                        let cur = boot.lock().ok().and_then(|g| g.clone());
                        match cur {
                            Some((ddl_id, ts)) => (
                                "200 OK",
                                format!(r#"{{"ddl_id":"{ddl_id}","start_timestamp":{ts}}}"#),
                            ),
                            None => ("503 Service Unavailable", "unavailable".to_owned()),
                        }
                    };
                    let resp = format!(
                        "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let addr = "10.0.0.21:4000";
        let r = Router::new(vec![], vec![]);
        r.set_backends(vec![router::Backend {
            sql_addr: addr.to_owned(),
            status_addr: status_addr.clone(),
            store_id: 21,
        }]);

        // 1a. I2 (`delayed`): Cached `boot@11`, active unpinned `ManualOnly`, live `/info` = 503.
        //     Delayed `drain?instance=boot@11` MUST probe live `/info` (hits >= 1), return 409,
        //     and keep `ManualOnly` intact!
        r.record_observed_instance(addr, "boot@11");
        assert_eq!(
            status_response(
                &r,
                "POST /api/backends/drain?addr=10.0.0.21:4000 HTTP/1.1\r\nX-TiDBOne-Drain-Scope: manual\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        let hits_before = info_hits.load(Ordering::SeqCst);
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/drain?addr=10.0.0.21:4000&instance=boot%4011 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "409 Conflict", "{body}");
        assert_eq!(
            info_hits.load(Ordering::SeqCst),
            hits_before + 1,
            "rebind from ManualOnly skipped live direct /info probe when cache matched boot@11"
        );
        assert!(r.is_draining(addr));
        assert!(r.backends_json()[0]["drain_instance"].is_null());

        // 1b. I2 (`recovered`): Cached STILL `boot@11`, live `/info` recovered to `boot@42`.
        //     Delayed `drain?instance=boot@11` MUST probe live `/info`, see `boot@42 != boot@11`,
        //     return 409, update `observed_instance` to `boot@42`, and keep `ManualOnly` across probes!
        if let Ok(mut g) = info_boot.lock() {
            *g = Some(("boot".to_owned(), 42));
        }
        let hits_before = info_hits.load(Ordering::SeqCst);
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/drain?addr=10.0.0.21:4000&instance=boot%4011 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "409 Conflict", "{body}");
        assert_eq!(info_hits.load(Ordering::SeqCst), hits_before + 1);
        assert!(body.contains(r#""observed_instance":"boot@42""#), "{body}");
        r.probe_backends().await;
        assert!(r.is_draining(addr));
        assert!(r.backends_json()[0]["drain_instance"].is_null());

        // 1c. Unscoped `POST /api/backends/drain?addr=...` (no `instance=`, no `manual=`)
        //     MUST NEVER downgrade active `ManualOnly` to `Instance(boot@42)`.
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/drain?addr=10.0.0.21:4000 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK", "{body}");
        assert!(r.backends_json()[0]["drain_instance"].is_null());
        assert_eq!(r.backends_json()[0]["drain_requested"], true);

        // 2. Concurrent `ManualOnly` / re-drain bumping `d.generation` while `drain?instance=boot@42`
        //    is probing `/info` to rebind unpinned `ManualOnly -> Instance("boot@42")` MUST return 409
        //    and preserve `ManualOnly`!
        pause_info.store(true, Ordering::SeqCst);
        let r_task = Arc::clone(&r);
        let (code, _, body) = run_across_probe_barrier(
            "I2 concurrent ManualOnly during rebind",
            &entered_probe,
            &release_probe,
            async move {
                status_response(
                    &r_task,
                    "POST /api/backends/drain?addr=10.0.0.21:4000&instance=boot%4042 HTTP/1.1\r\n\r\n",
                )
                .await
            },
            || async {
                assert_eq!(
                    status_response(
                        &r,
                        "POST /api/backends/drain?addr=10.0.0.21:4000 HTTP/1.1\r\nX-TiDBOne-Drain-Scope: manual\r\n\r\n",
                    )
                    .await
                    .0,
                    "200 OK"
                );
                Ok(())
            },
        )
        .await?;
        assert_eq!(
            code, "409 Conflict",
            "concurrent manual re-drain during rebind was overwritten: {body}"
        );
        assert!(r.is_draining(addr));
        assert!(r.backends_json()[0]["drain_instance"].is_null());

        // 3. Uncontested rebind of unpinned `ManualOnly` (from undrained preStop fallback) with
        //    verified live `/info == boot@42` succeeds (`200 OK`) and binds `Instance("boot@42")`.
        pause_info.store(false, Ordering::SeqCst);
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/drain?addr=10.0.0.21:4000&instance=boot%4042 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK", "{body}");
        assert_eq!(r.backends_json()[0]["drain_instance"], "boot@42");

        // 4. I3 Manual Override Priority: operator sends `manual` OVER active `Instance("boot@42")`
        //    -> pins `ManualOnly`! Subsequent `drain?instance=boot@42` (even when live `/info == boot@42`!)
        //    MUST be rejected immediately with `409 Conflict` (0 `/info` probes) and stay pinned
        //    even after another `manual` drain until an explicit `resume`.
        assert_eq!(
            status_response(
                &r,
                "POST /api/backends/drain?addr=10.0.0.21:4000 HTTP/1.1\r\nX-TiDBOne-Drain-Scope: manual\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        assert!(r.backends_json()[0]["drain_instance"].is_null());
        // A second `manual` drain preserves `manual_pinned = true`.
        assert_eq!(
            status_response(
                &r,
                "POST /api/backends/drain?addr=10.0.0.21:4000&manual=1 HTTP/1.1\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        let hits_before = info_hits.load(Ordering::SeqCst);
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/drain?addr=10.0.0.21:4000&instance=boot%4042 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(
            code, "409 Conflict",
            "preStop retry overwrote pinned ManualOnly: {body}"
        );
        assert_eq!(
            info_hits.load(Ordering::SeqCst),
            hits_before,
            "pinned ManualOnly should fail closed immediately without probing /info"
        );
        assert!(r.backends_json()[0]["drain_instance"].is_null());
        assert!(r.is_draining(addr));

        // Explicit manual `resume` clears the pin; afterwards an unpinned `manual` drain on the
        // undrained backend can once again upgrade to `Instance("boot@42")` upon live verification.
        assert_eq!(
            status_response(
                &r,
                "POST /api/backends/resume?addr=10.0.0.21:4000 HTTP/1.1\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        assert!(!r.is_draining(addr));
        assert_eq!(
            status_response(
                &r,
                "POST /api/backends/drain?addr=10.0.0.21:4000&manual=1 HTTP/1.1\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        assert_eq!(
            status_response(
                &r,
                "POST /api/backends/drain?addr=10.0.0.21:4000&instance=boot%4042 HTTP/1.1\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        assert_eq!(r.backends_json()[0]["drain_instance"], "boot@42");

        // 5. Undrained (`!d.api`) conflict probe (`VerifyOpenConflict`) and unknown-instance
        //    best-effort probe (`BestEffortVerifyOpenUnknown`): concurrent `ManualOnly` arriving
        //    while probing MUST cause 409 Conflict and keep `ManualOnly` intact!
        assert_eq!(
            status_response(
                &r,
                "POST /api/backends/resume?addr=10.0.0.21:4000 HTTP/1.1\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        r.record_observed_instance(addr, "boot@11");
        pause_info.store(true, Ordering::SeqCst);
        let r_task = Arc::clone(&r);
        let (code, _, body) = run_across_probe_barrier(
            "I2 concurrent ManualOnly during VerifyOpenConflict",
            &entered_probe,
            &release_probe,
            async move {
                status_response(
                    &r_task,
                    "POST /api/backends/drain?addr=10.0.0.21:4000&instance=boot%4042 HTTP/1.1\r\n\r\n",
                )
                .await
            },
            || async {
                assert_eq!(
                    status_response(
                        &r,
                        "POST /api/backends/drain?addr=10.0.0.21:4000&manual=1 HTTP/1.1\r\n\r\n",
                    )
                    .await
                    .0,
                    "200 OK"
                );
                Ok(())
            },
        )
        .await?;
        assert_eq!(code, "409 Conflict", "{body}");
        assert!(r.is_draining(addr));
        assert!(r.backends_json()[0]["drain_instance"].is_null());

        // 6. Best-effort `/info` refresh on undrained registered backend with `ds.instances == None`:
        //    (a) live `/info` = `boot@42` rejects `boot@11` with 409,
        //    (b) live `/info` = `boot@42` records `boot@42` and drains with 200,
        //    (c) concurrent `ManualOnly` during best-effort probe causes 409 preserving `ManualOnly`,
        //    (d) live `/info` = 503 still succeeds best-effort with 200.
        pause_info.store(false, Ordering::SeqCst);
        let r_unknown = Router::new(vec![], vec![]);
        r_unknown.set_backends(vec![router::Backend {
            sql_addr: addr.to_owned(),
            status_addr: status_addr.clone(),
            store_id: 21,
        }]);
        let (code, _, body) = status_response(
            &r_unknown,
            "POST /api/backends/drain?addr=10.0.0.21:4000&instance=boot%4011 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "409 Conflict", "{body}");
        assert!(!r_unknown.is_draining(addr));
        assert_eq!(
            r_unknown.observed_instance(addr).as_deref(),
            Some("boot@42")
        );

        let r_unknown2 = Router::new(vec![], vec![]);
        r_unknown2.set_backends(vec![router::Backend {
            sql_addr: addr.to_owned(),
            status_addr: status_addr.clone(),
            store_id: 21,
        }]);
        let (code, _, body) = status_response(
            &r_unknown2,
            "POST /api/backends/drain?addr=10.0.0.21:4000&instance=boot%4042 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK", "{body}");
        assert_eq!(
            r_unknown2.observed_instance(addr).as_deref(),
            Some("boot@42")
        );
        assert_eq!(r_unknown2.backends_json()[0]["drain_instance"], "boot@42");

        let r_unknown3 = Router::new(vec![], vec![]);
        r_unknown3.set_backends(vec![router::Backend {
            sql_addr: addr.to_owned(),
            status_addr: status_addr.clone(),
            store_id: 21,
        }]);
        pause_info.store(true, Ordering::SeqCst);
        let r_task = Arc::clone(&r_unknown3);
        let (code, _, body) = run_across_probe_barrier(
            "I2 concurrent ManualOnly during BestEffortVerifyOpenUnknown",
            &entered_probe,
            &release_probe,
            async move {
                status_response(
                    &r_task,
                    "POST /api/backends/drain?addr=10.0.0.21:4000&instance=boot%4042 HTTP/1.1\r\n\r\n",
                )
                .await
            },
            || async {
                assert_eq!(
                    status_response(
                        &r_unknown3,
                        "POST /api/backends/drain?addr=10.0.0.21:4000&manual=1 HTTP/1.1\r\n\r\n",
                    )
                    .await
                    .0,
                    "200 OK"
                );
                Ok(())
            },
        )
        .await?;
        assert_eq!(code, "409 Conflict", "{body}");
        assert!(r_unknown3.backends_json()[0]["drain_instance"].is_null());

        pause_info.store(false, Ordering::SeqCst);
        if let Ok(mut g) = info_boot.lock() {
            *g = None;
        }
        let r_unknown4 = Router::new(vec![], vec![]);
        r_unknown4.set_backends(vec![router::Backend {
            sql_addr: addr.to_owned(),
            status_addr,
            store_id: 21,
        }]);
        let (code, _, body) = status_response(
            &r_unknown4,
            "POST /api/backends/drain?addr=10.0.0.21:4000&instance=boot%4042 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "200 OK", "{body}");
        assert_eq!(r_unknown4.backends_json()[0]["drain_instance"], "boot@42");

        // 7. Rebind on backend with NO known `status_addr` fails closed with 409 preserving `ManualOnly`.
        let r_no_status = Router::new(vec![], vec![]);
        r_no_status.set_backends(vec![router::Backend {
            sql_addr: "10.0.0.22:4000".to_owned(),
            status_addr: String::new(),
            store_id: 22,
        }]);
        r_no_status.record_observed_instance("10.0.0.22:4000", "boot@11");
        assert_eq!(
            status_response(
                &r_no_status,
                "POST /api/backends/drain?addr=10.0.0.22:4000&manual=1 HTTP/1.1\r\n\r\n",
            )
            .await
            .0,
            "200 OK"
        );
        let (code, _, body) = status_response(
            &r_no_status,
            "POST /api/backends/drain?addr=10.0.0.22:4000&instance=boot%4011 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(code, "409 Conflict", "{body}");
        assert!(r_no_status.backends_json()[0]["drain_instance"].is_null());

        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn probe_barrier_helper_fails_fast_on_early_task_completion() -> io::Result<()> {
        // S1a: Verify `run_across_probe_barrier` reports an early task exit immediately
        // instead of hanging on `entered_probe.notified()`.
        let entered = tokio::sync::Notify::new();
        let release = tokio::sync::Notify::new();
        let started = std::time::Instant::now();
        let Err(err) = run_across_probe_barrier(
            "early-finish check",
            &entered,
            &release,
            async {
                (
                    "409 Conflict",
                    JSON,
                    r#"{"error":"stale instance"}"#.to_owned(),
                )
            },
            || async { Ok(()) },
        )
        .await
        else {
            return Err(io::Error::other("expected early-finish error"));
        };
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "helper hung instead of failing fast: {:?}",
            started.elapsed()
        );
        let msg = err.to_string();
        assert!(
            msg.contains("finished early") && msg.contains("409 Conflict"),
            "unexpected error message: {msg}"
        );
        Ok(())
    }
}
