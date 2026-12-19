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

pub use router::{Router, SessionOptions};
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

async fn serve_status(listener: TcpListener, router: Arc<Router>) {
    loop {
        let (mut s, _) = accept_retry("status port", &router.counters.accept_errors, || {
            listener.accept()
        })
        .await;
        let router = Arc::clone(&router);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let (code, ctype, body) = status_response(&router, &req);
            let resp = format!(
                "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        });
    }
}

const TEXT: &str = "text/plain; version=0.0.4";
const JSON: &str = "application/json";

/// Answers one request on the status port.
///
/// * `GET /metrics`: Prometheus metrics.
/// * `GET /api/backends`: backends with drain state and open connections.
/// * `POST /api/backends/drain?addr=HOST:PORT`: stop sending new sessions and
///   transactions to the `TiDB` SQL address and move sessions off it.
/// * `POST /api/backends/resume?addr=HOST:PORT`: undo a drain.
///
/// The port has no authentication, like the `TiDB` status port; bind it to a
/// management network.
fn status_response(router: &Router, req: &str) -> (&'static str, &'static str, String) {
    let line = req.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let addr = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("addr="))
        .map(|a| a.replace("%3A", ":").replace("%3a", ":"))
        .filter(|a| !a.is_empty());
    match (method, path) {
        ("GET", "/metrics") => ("200 OK", TEXT, router.render_metrics()),
        ("GET", "/api/backends") => ("200 OK", JSON, router.backends_json().to_string()),
        ("POST" | "PUT", "/api/backends/drain" | "/api/backends/resume") => {
            let Some(addr) = addr else {
                return (
                    "400 Bad Request",
                    TEXT,
                    "missing addr=HOST:PORT\n".to_owned(),
                );
            };
            if path.ends_with("drain") {
                router.drain(&addr);
            } else {
                router.resume(&addr);
            }
            ("200 OK", JSON, router.backends_json().to_string())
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

    #[test]
    fn status_api() {
        let r = Router::new(vec![], vec![]);
        let (code, _, body) = status_response(
            &r,
            "POST /api/backends/drain?addr=10.0.0.1%3A4000 HTTP/1.1\r\n\r\n",
        );
        assert_eq!(code, "200 OK");
        assert!(body.contains("\"addr\":\"10.0.0.1:4000\""), "{body}");
        assert!(r.is_draining("10.0.0.1:4000"));
        let (code, _, _) = status_response(&r, "GET /api/backends/drain?addr=x:1 HTTP/1.1\r\n");
        assert_eq!(code, "405 Method Not Allowed");
        let (code, _, _) = status_response(&r, "POST /api/backends/drain HTTP/1.1\r\n");
        assert_eq!(code, "400 Bad Request");
        status_response(
            &r,
            "POST /api/backends/resume?addr=10.0.0.1:4000 HTTP/1.1\r\n",
        );
        assert!(!r.any_draining());
        let (_, ctype, _) = status_response(&r, "GET /metrics HTTP/1.1\r\n");
        assert_eq!(ctype, TEXT);
        let (code, _, body) = status_response(&r, "GET /status HTTP/1.1\r\n");
        assert_eq!(code, "200 OK");
        assert_eq!(body, "ok\n");
        let (code, _, _) = status_response(&r, "GET /healthz HTTP/1.1\r\n");
        assert_eq!(code, "200 OK");
        let (code, _, _) = status_response(&r, "GET /regions/1 HTTP/1.1\r\n");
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
}
