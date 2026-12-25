// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

//! One client session with transaction-level backend routing.
//!
//! The client authenticates against one backend. TLS is negotiated independently
//! on each hop. At a transaction boundary the router can choose a backend near
//! the first table's Region leader when the command already identifies that
//! table. A standalone `BEGIN` runs immediately on the current backend, so
//! the client gets its own result and `TiDB` takes the snapshot when `BEGIN`
//! runs.
//!
//! # Transaction handoff
//!
//! An explicit transaction is routed by its first statement. With
//! `tidb_one_txn_handoff = ON`, `TiDB` reports the start TS of the transaction
//! in the OK packet of `BEGIN`. When the first statement belongs on another
//! backend, the router moves the empty transaction there: it first confirms
//! `SET SESSION tidb_one_txn_start_ts = <start TS>` and `BEGIN` on the target
//! before sending the first business statement, so the transaction keeps its
//! snapshot and an unconfirmed target never receives business SQL. When setup
//! or `BEGIN` confirmation fails before any business bytes are sent, the
//! statement runs where the transaction began (starting it there again at the
//! same TS if it was already rolled back); once sending the business statement
//! to the confirmed target begins, ambiguous outcomes end the session without
//! replaying onto the source.
//! round trip when it is warm; otherwise the empty transaction is rolled back
//! first, because `SHOW SESSION_STATES` refuses an open transaction.
//!
//! # Session state
//!
//! The session keeps one connection per backend it has used. State is kept
//! consistent between them by category, after `OBProxy`'s per-category
//! versions:
//!
//! * **Durable state** (everything `SHOW SESSION_STATES` carries: variables,
//!   current database, prepared statements, sequences, ...)
//!   has a version. With tidb-one session tracking
//!   (`tidb_one_session_track = ON`) `TiDB` reports in the server status of each
//!   response whether the statement may have changed it; otherwise the
//!   router's SQL classifier decides. A connection behind the current version
//!   is re-synchronized with `SHOW SESSION_STATES` on the current connection,
//!   then `COM_RESET_CONNECTION` + `SET SESSION_STATES` on the target (two
//!   round trips, no new TCP connection).
//! * **`LAST_INSERT_ID()`** is reported by tracking in the OK packet; a
//!   connection that is behind confirms `DO LAST_INSERT_ID(n)` before the next
//!   business command is sent (zero extra round trips when values already match).
//! * **`FOUND_ROWS()`** survives DML, errors and transaction boundaries. A
//!   connection that holds another value confirms
//!   `SET SESSION tidb_one_found_rows = n` before the next
//!   command that may read it or whose effect on it the router cannot track
//!   (see `may_read_found_rows`). `TiDB` passes `ROW_COUNT()` and the warnings
//!   of the statement before such a SET to the next statement, so the client
//!   cannot see it. A result set read there first makes the connection
//!   current again; an error leaves the value, as `TiDB` does. A server without
//!   that variable gets the value with `SHOW SESSION_STATES` and a
//!   metadata-only `SET SESSION_STATES` before the switch.
//! * **Binary-protocol prepared statements** have router-assigned client IDs.
//!   The router installs the session without handles, then prepares original
//!   SQL bytes in their saved parser contexts and maps the new backend IDs.
//!   The next execute supplies parameter types if needed.
//! * **Unmigratable state** (temporary tables, advisory locks, `LOCK TABLES`,
//!   a pending `SET TRANSACTION`, which any catch-up statement would consume)
//!   is reported by tracking and pins the session to its connection.
//! * Other values that describe the previous statement (`ROW_COUNT()`,
//!   warnings) are not migrated; a statement that reads them does not switch
//!   backends.
//!
//! `KILL` with any connection ID of a routed session is rewritten to the
//! connection that runs the session now (see `kill.rs`).
//!
//! When a backend drains (see `router.rs`), the session closes its idle
//! connections to it and moves off it at the next transaction boundary, also
//! while the client is idle. A session that cannot move (open transaction,
//! unmigratable state) stays until it can, or until the backend goes away.

mod prepare;

use prepare::PrepareContext;
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value as Json;
use tokio::net::TcpStream;
use tokio::sync::watch;
#[cfg(test)]
use tokio::time::timeout;
use tokio::time::{Instant as TokioInstant, timeout_at};

use crate::classify::{self, Classified, Kill, Kind, Value};
use crate::kill::{self, SessionHandle};
use crate::router::{Reason, RouteTarget, RouteVal, Router, SwitchSkipReason};
use crate::wire::{self, HandshakeResponse, PacketConn, PacketKind, cap, cmd, status};

/// Timeout of one backend dial. Linux sends a SYN at 0, 1 and 3 s
/// (`tcp_syn_retries`); a 3 s timeout expired exactly when the third SYN went
/// out, so two lost SYNs failed the dial. 5 s lets the third SYN complete.
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum wait for one internal setup or catch-up command exchange before
/// isolating the unresponsive backend connection.
const INTERNAL_CMD_TIMEOUT: Duration = DIAL_TIMEOUT;
/// Maximum `0xfe` auth-switch rounds permitted during session-token dial.
const MAX_TOKEN_AUTH_SWITCHES: usize = 2;
/// Upper bound on columns returned by `SHOW SESSION_STATES` (`TiDB` returns 2).
const MAX_SESSION_STATES_COLS: u64 = 8;

#[cfg(test)]
static MOCK_ADDR_INTERNAL_TIMEOUT_MS: std::sync::Mutex<Vec<(String, u64)>> =
    std::sync::Mutex::new(Vec::new());

fn internal_cmd_timeout_for(addr: &str) -> Duration {
    #[cfg(not(test))]
    let _ = addr;
    #[cfg(test)]
    if let Ok(list) = MOCK_ADDR_INTERNAL_TIMEOUT_MS.lock()
        && let Some((_, ms)) = list.iter().rev().find(|(a, _)| a == addr)
        && *ms > 0
    {
        return Duration::from_millis(*ms);
    }
    INTERNAL_CMD_TIMEOUT
}
const CLASSIFY_CACHE_LIMIT: usize = 512;
const MAX_PIPELINE_PACKETS: usize = 32;
const MAX_PIPELINE_BYTES: usize = 32 * 1024;
/// First and longest wait before a session tries again to switch to a backend
/// where the switch failed (for example `SET SESSION_STATES` refused the
/// states because a prepared statement's table was dropped).
const SWITCH_BACKOFF_MIN: Duration = Duration::from_secs(1);
const SWITCH_BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Most missing prepared statements a switch prepares on a warm target
/// instead of migrating the session.
const MAX_LAZY_PREPARE: usize = 16;
/// Maximum `COM_STMT_PREPARE` packets pipelined per flush during full statement
/// restoration so sessions with hundreds of open statements never risk filling
/// both directions of TCP socket buffers before reading prepare responses.
const PREPARE_BATCH_LIMIT: usize = 64;
/// `BackendConn::synced` of a connection that holds none of the session
/// state (`durable_version` starts at 0 and only grows).
const NEVER_SYNCED: u64 = u64::MAX;

/// Whether the server has `tidb_one_found_rows`, without changing
/// `FOUND_ROWS()`; pipelined with other setup commands.
const FOUND_ROWS_PROBE: &[u8] = b"SET SESSION tidb_one_found_rows = @@tidb_one_found_rows";

/// `ER_UNKNOWN_STMT_HANDLER`.
const ER_UNKNOWN_STMT_HANDLER: u16 = 1243;
/// `ER_SP_CURSOR_NOT_OPEN`.
#[cfg(test)]
const ER_SP_CURSOR_NOT_OPEN: u16 = 1326;
const ENABLE_TRACKING: &[u8] = b"\x03SET SESSION tidb_one_session_track = ON";

/// Returns whether `e` is a peer disconnect error expected when a backend
/// socket is torn down by `KILL CONNECTION`.
fn is_disconnect_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
    )
}

/// Switch kinds, index into `Counters::switch_seconds`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SwitchKind {
    Warm = 0,
    Delta = 1,
    Migrate = 2,
    Dial = 3,
}

struct BackendConn {
    addr: String,
    conn: PacketConn,
    /// Server status of the last response (tracking bits removed).
    status: u16,
    /// `TiDB` connection ID from the greeting.
    conn_id: u32,
    /// tidb-one session tracking is on for this connection.
    tracking: bool,
    /// tidb-one transaction handoff (`tidb_one_txn_handoff`) is on for this
    /// connection.
    handoff: bool,
    /// `Session::durable_version` this connection is in sync with.
    synced: u64,
    /// Effective parser inputs read on this connection at `synced`.
    parse_context: Option<Arc<PrepareContext>>,
    /// `LAST_INSERT_ID()` of this connection, if known.
    lii: Option<u64>,
    /// `FOUND_ROWS()` (`LastFoundRows`) of this connection, if known.
    found_rows: Option<u64>,
    /// The server has `tidb_one_found_rows`, so a catch-up sets `FOUND_ROWS()`.
    found_rows_var: bool,
    /// `Session::option_version` this connection has applied.
    option_synced: u64,
    /// Client statement ID → statement ID on this connection.
    stmt_ids: HashMap<u32, u32>,
    /// Client statement IDs whose parameter types this connection has received.
    typed: HashSet<u32>,
    /// Open connections to `addr` across sessions (`Router::conn_counter`).
    count: Arc<AtomicI64>,
    router: Arc<Router>,
    handle: Arc<SessionHandle>,
}

impl Drop for BackendConn {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::Relaxed);
        self.router
            .counters
            .backend_conns
            .fetch_sub(1, Ordering::Relaxed);
        self.handle.unregister(self.conn_id);
    }
}

impl BackendConn {
    fn new(
        addr: &str,
        conn: PacketConn,
        conn_id: u32,
        status: u16,
        router: Arc<Router>,
        handle: Arc<SessionHandle>,
    ) -> Self {
        let count = router.conn_counter(addr);
        count.fetch_add(1, Ordering::Relaxed);
        router
            .counters
            .backend_conns
            .fetch_add(1, Ordering::Relaxed);
        handle.register(conn_id);
        Self {
            addr: addr.to_owned(),
            conn,
            status,
            conn_id,
            tracking: false,
            handoff: false,
            synced: 0,
            parse_context: None,
            lii: Some(0),
            found_rows: Some(0),
            found_rows_var: false,
            option_synced: 0,
            stmt_ids: HashMap::new(),
            typed: HashSet::new(),
            count,
            router,
            handle,
        }
    }

    fn in_trans(&self) -> bool {
        self.status & status::IN_TRANS != 0
    }
}

/// A binary-protocol prepared statement, owned by the router.
struct Stmt {
    /// The server's effective parser inputs at PREPARE. A missing snapshot
    /// pins this handle to its existing connection.
    context: Option<Arc<PrepareContext>>,
    /// Routing hint only. Never use this in place of the actual database.
    db: Option<String>,
    /// The prepared SQL.
    sql: Vec<u8>,
    /// Only statements of this version can take the lazy path, after
    /// comparing the target parser context (see `Session::warm_target`).
    version: u64,
    /// Classification of the prepared SQL.
    entry: Arc<Classified>,
    num_params: usize,
    num_columns: usize,
    /// Parameter types from the last `COM_STMT_EXECUTE` that sent them.
    types: Option<Vec<u8>>,
}

/// What tidb-one session tracking reported for one statement.
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // Independent flags read from server status bits.
struct Observed {
    /// A status-bearing packet was seen.
    status_seen: bool,
    changed: bool,
    blocked: bool,
    /// `LAST_INSERT_ID()` reported in an OK packet.
    lii: Option<u64>,
    /// `LAST_INSERT_ID()` changed in a packet without the value.
    lii_unknown: bool,
    /// Last-insert-id field of the last OK packet (for untracked backends).
    header_lii: u64,
    /// Start TS of the transaction a `BEGIN` started (transaction handoff).
    start_ts: Option<u64>,
    /// Sticky across every result of one command, even if its last packet
    /// is an OK advertising another start TS.
    multiple_or_non_ok: bool,
    /// Sticky `SERVER_MORE_RESULTS_EXISTS` across intermediate frames.
    more_results: bool,
    /// Row count of a single completed result set (`PacketKind::Data` -> `Eof`).
    found_rows: Option<u64>,
    /// Set when `LastFoundRows` cannot be proven from wire packets alone
    /// (cursors, `LOCAL INFILE`). Errors leave it alone.
    found_rows_uncertain: bool,
    err: bool,
}

/// An empty explicit transaction that may move to the backend of its first
/// statement (see the module documentation).
#[derive(Debug, Clone, Copy)]
struct Handoff {
    start_ts: u64,
    /// Starts the same kind of transaction (`Classified::handoff_begin`).
    begin: &'static str,
}

/// Whether command `c` (`None`: not classified) may read `FOUND_ROWS()`, show
/// it (`SHOW SESSION_STATES`), or change it in a way the router cannot track,
/// so a connection that owes the value must get it first. Errs towards true:
/// any mention of `found_rows` or `tidb_one_found_rows`, SQL the classifier
/// could not scan, multi-statement commands, `PREPARE` / `SESSION_STATES`
/// text and every kind it does not classify (`SHOW`, `SET`, `LOAD DATA`,
/// SQL-level `EXECUTE`, ...). Cursor executes are added by the caller.
fn may_read_found_rows(c: Option<&Classified>) -> bool {
    c.is_none_or(|c| c.prev_dependent || c.may_prepare || c.multi || c.kind == Kind::Other)
}

/// What a catch-up command brings up to date (see `Session::build_catch_up`).
/// Connection state advances only after `Session::confirm_catch_up` validates
/// that specific item's complete response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CatchUp {
    LastInsertId(u64),
    FoundRows(u64),
    SetOption(u64),
}

impl CatchUp {
    const fn label(self) -> &'static str {
        match self {
            Self::LastInsertId(_) => "LAST_INSERT_ID()",
            Self::FoundRows(_) => "FOUND_ROWS()",
            Self::SetOption(_) => "COM_SET_OPTION",
        }
    }
}

/// Actual node placement of a boundary or first-in-transaction statement,
/// recorded into `Counters` only after execution on that backend completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundaryRouteOutcome {
    /// Confirmed switch or handoff placed execution on the routed target.
    Switched,
    /// `cur` was already the routed target; no switch was needed.
    AlreadyLocal,
    /// A remote target was selected, but switch/handoff was skipped or failed.
    Fallback,
    /// Statement had no locality target (`None`).
    Unrouted,
}

/// Only a target failure permits falling back to the current connection.
/// An incomplete probe or failed restore on the source ends the session.
enum SwitchError {
    Source(io::Error),
    Target(io::Error),
}

/// Outcome of `COM_RESET_CONNECTION` + `SET SESSION_STATES` on an open connection.
enum Apply {
    Applied(bool),
    /// The reset failed: the connection must be replaced.
    ResetRefused,
    /// The server refused the session states; a new connection would too.
    Rejected(String),
}

/// A routed client session.
pub struct Session {
    router: Arc<Router>,
    client: PacketConn,
    /// Fixed for this session, including every session-token redial.
    backend_tls: Option<Arc<rustls::ClientConfig>>,
    hs: HandshakeResponse,
    caps: u32,
    db: Option<String>,
    backends: Vec<BackendConn>,
    cur: usize,
    /// Version of the durable session state (what `SHOW SESSION_STATES` carries).
    durable_version: u64,
    /// `LAST_INSERT_ID()` of the session, when tracking reports it.
    lii: Option<u64>,
    /// `FOUND_ROWS()` (`LastFoundRows`) of the logical session, when provable.
    found_rows: Option<u64>,
    /// The session holds unmigratable state (reported by tracking, or inferred
    /// locally for one-shot transaction settings when tracking is disabled).
    blocked: bool,
    stmts: HashMap<u32, Stmt>,
    /// SQL PREPARE handles do not appear in `stmts`. Clear only from an
    /// authoritative snapshot or after a successful reset.
    maybe_named: bool,
    next_stmt_id: u32,
    /// Compare session states with this connection before the next statement.
    verify_from: Option<usize>,
    /// Client statement IDs with accumulated `COM_STMT_SEND_LONG_DATA` on `cur`.
    long_data: HashSet<u32>,
    /// Client statement IDs with an open server-side cursor on `cur`.
    open_cursors: HashSet<u32>,
    /// Last accepted `COM_SET_OPTION` (connection-level, not in session states).
    set_option: Option<Vec<u8>>,
    option_version: u64,
    observed: Observed,
    cache: HashMap<Vec<u8>, Arc<Classified>>,
    handle: Arc<SessionHandle>,
    /// Connection ID the client saw in the handshake.
    client_conn_id: u32,
    /// Changes when backends start or stop draining.
    drain_rx: watch::Receiver<u64>,
    /// Reusable packet buffer for relaying backend responses without per-packet allocation.
    relay_buf: Vec<u8>,
    /// The `BEGIN` just run on `cur` started an empty transaction that may
    /// move with its first statement.
    pending_handoff: Option<Handoff>,
    /// Backends a switch to failed: retry after, and the last wait.
    backoff: HashMap<String, (Instant, Duration)>,
    /// `durable_version` at which `cur` returned `ErrorKind::Unsupported` for
    /// `SHOW SESSION_STATES` during idle drain, preventing repeated probes across
    /// all targets while idle until the next client command executes.
    drain_unsupported_at_version: Option<u64>,
}

fn other(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

fn timed_out(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, msg.into())
}

pub(super) fn internal_deadline(addr: &str) -> TokioInstant {
    TokioInstant::now() + internal_cmd_timeout_for(addr)
}

pub(super) async fn read_internal_at(
    conn: &mut PacketConn,
    addr: &str,
    what: &str,
    deadline: TokioInstant,
) -> io::Result<Vec<u8>> {
    timeout_at(deadline, conn.read())
        .await
        .map_err(|_| timed_out(format!("timed out waiting for {what} on {addr}")))?
}

async fn write_internal_at(
    conn: &mut PacketConn,
    addr: &str,
    what: &str,
    payload: &[u8],
    deadline: TokioInstant,
) -> io::Result<()> {
    timeout_at(deadline, conn.write(payload))
        .await
        .map_err(|_| timed_out(format!("timed out writing {what} on {addr}")))?
}

async fn flush_internal_at(
    conn: &mut PacketConn,
    addr: &str,
    what: &str,
    deadline: TokioInstant,
) -> io::Result<()> {
    timeout_at(deadline, conn.flush())
        .await
        .map_err(|_| timed_out(format!("timed out flushing {what} on {addr}")))?
}

pub(super) async fn send_internal_at(
    conn: &mut PacketConn,
    addr: &str,
    what: &str,
    payload: &[u8],
    deadline: TokioInstant,
) -> io::Result<()> {
    timeout_at(deadline, conn.send(payload))
        .await
        .map_err(|_| timed_out(format!("timed out sending {what} on {addr}")))?
}

async fn read_internal(conn: &mut PacketConn, addr: &str, what: &str) -> io::Result<Vec<u8>> {
    read_internal_at(conn, addr, what, internal_deadline(addr)).await
}

async fn send_internal(
    conn: &mut PacketConn,
    addr: &str,
    what: &str,
    payload: &[u8],
) -> io::Result<()> {
    send_internal_at(conn, addr, what, payload, internal_deadline(addr)).await
}

async fn dial_at(addr: &str, deadline: TokioInstant) -> io::Result<PacketConn> {
    let s = timeout_at(deadline, TcpStream::connect(addr))
        .await
        .map_err(|_| timed_out(format!("dial {addr} timed out")))??;
    Ok(PacketConn::new(s))
}

async fn dial(addr: &str) -> io::Result<PacketConn> {
    dial_at(addr, TokioInstant::now() + DIAL_TIMEOUT).await
}

/// Dials `first` for a new session and reads its greeting. Nothing has been
/// sent to the client yet, so a backend that cannot be reached is replaced by
/// another one (an open one first) until every backend was tried. Returns the
/// backend address, the connection and the greeting.
async fn dial_for_session(
    router: &Router,
    first: String,
) -> io::Result<(String, PacketConn, Vec<u8>)> {
    let mut tried: Vec<String> = Vec::new();
    let mut addr = first;
    loop {
        let res = async {
            let mut conn = dial(&addr).await?;
            let greeting = read_internal(&mut conn, &addr, "backend greeting").await?;
            Ok::<_, io::Error>((conn, greeting))
        }
        .await;
        let e = match res {
            Ok((conn, greeting)) => return Ok((addr, conn, greeting)),
            Err(e) => e,
        };
        router
            .counters
            .handshake_backend_failed
            .fetch_add(1, Ordering::Relaxed);
        tried.push(addr);
        let next = router
            .backends()
            .into_iter()
            .map(|b| b.sql_addr)
            .filter(|a| !tried.contains(a))
            .min_by_key(|a| router.dial_priority(a));
        let Some(next) = next else {
            return Err(other(format!(
                "no backend reachable (tried {}): {e}",
                tried.join(", ")
            )));
        };
        eprintln!(
            "locality-router: new session: backend {}: {e}; trying {next}",
            tried.last().map_or("", String::as_str)
        );
        addr = next;
    }
}

fn query_packet(sql: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(sql.len() + 1);
    p.push(cmd::QUERY);
    p.extend_from_slice(sql);
    p
}

fn stmt_id(pkt: &[u8]) -> Option<u32> {
    pkt.get(1..5)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// A `COM_STMT_CLOSE` / `COM_STMT_RESET` style packet for statement `id`.
fn stmt_packet_for(command: u8, id: u32) -> Vec<u8> {
    let mut p = vec![command];
    p.extend_from_slice(&id.to_le_bytes());
    p
}

fn set_stmt_id(pkt: &mut [u8], id: u32) {
    if pkt.len() >= 5 {
        pkt[1..5].copy_from_slice(&id.to_le_bytes());
    }
}

/// Complete the optional `MySQL` `SSLRequest` upgrade before reading credentials.
async fn read_login(
    mut client: PacketConn,
    tls: &crate::TlsConfig,
) -> io::Result<(PacketConn, Vec<u8>)> {
    let mut response = client.read().await?;
    if response.len() == 32
        && HandshakeResponse::flags(&response).is_some_and(|caps| caps & cap::SSL != 0)
    {
        let config = tls
            .frontend
            .as_ref()
            .ok_or_else(|| other("frontend TLS is disabled"))?;
        client = client.accept_tls(config).await?;
        response = client.read().await?;
    } else if tls.require_secure_transport {
        let err = wire::err_packet(
            3159,
            b"HY000",
            "Connections using insecure transport are prohibited",
        );
        client.send(&err).await?;
        return Err(other("frontend TLS is required"));
    }
    Ok((client, response))
}

/// Send credentials only after establishing the configured transport. This
/// path is shared by initial login and every session-token migration.
async fn send_login(
    backend: PacketConn,
    addr: &str,
    server_caps: u32,
    response: Vec<u8>,
    backend_tls: Option<&Arc<rustls::ClientConfig>>,
) -> io::Result<PacketConn> {
    send_login_at(
        backend,
        addr,
        server_caps,
        response,
        backend_tls,
        internal_deadline(addr),
    )
    .await
}

async fn send_login_at(
    mut backend: PacketConn,
    addr: &str,
    server_caps: u32,
    mut response: Vec<u8>,
    backend_tls: Option<&Arc<rustls::ClientConfig>>,
    deadline: TokioInstant,
) -> io::Result<PacketConn> {
    let header = response
        .get_mut(..32)
        .ok_or_else(|| other("short handshake response"))?;
    let caps =
        HandshakeResponse::flags(header).ok_or_else(|| other("missing capabilities"))? & !cap::SSL;
    backend.seq = 1;
    if let Some(config) = backend_tls {
        if server_caps & cap::SSL == 0 {
            return Err(other(format!("TLS required but not offered by {addr}")));
        }
        header[..4].copy_from_slice(&(caps | cap::SSL).to_le_bytes());
        send_internal_at(&mut backend, addr, "TLS upgrade header", header, deadline).await?;
        backend = timeout_at(deadline, backend.connect_tls(addr, config))
            .await
            .map_err(|_| timed_out(format!("timed out negotiating TLS on {addr}")))??;
    } else {
        header[..4].copy_from_slice(&caps.to_le_bytes());
    }
    send_internal_at(
        &mut backend,
        addr,
        "handshake response",
        &response,
        deadline,
    )
    .await?;
    Ok(backend)
}

impl Session {
    /// Authenticates `client` through `backend_addr` and returns the session,
    /// or `None` if the backend rejected the login.
    ///
    /// # Errors
    ///
    /// Network and protocol errors on either connection.
    pub async fn handshake(
        router: Arc<Router>,
        client: TcpStream,
        backend_addr: String,
    ) -> io::Result<Option<Self>> {
        let mut client = PacketConn::new(client);
        let (backend_addr, backend, mut greeting) = dial_for_session(&router, backend_addr).await?;
        let g = wire::Greeting::parse(&greeting).ok_or_else(|| other("bad backend greeting"))?;
        let tls = &router.options.tls;
        let mut server_caps =
            g.capabilities & !(cap::SSL | cap::COMPRESS | cap::ZSTD | cap::QUERY_ATTRIBUTES);
        if tls.frontend.is_some() {
            server_caps |= cap::SSL;
        }
        g.set_capabilities(&mut greeting, server_caps);
        client.seq = 0;
        client.send(&greeting).await?;
        let (mut client, resp) = read_login(client, tls).await?;
        let hs = HandshakeResponse::parse(&resp)
            .ok_or_else(|| other("unsupported handshake response"))?;
        let backend_tls = tls.backend_for(client.is_tls());
        let mut backend = send_login(
            backend,
            &backend_addr,
            g.capabilities,
            resp,
            backend_tls.as_ref(),
        )
        .await?;
        // Each side tracks its own sequence: only one side may have sent
        // an SSLRequest. This remains true across auth switch and fast auth.
        let st = loop {
            let p = read_internal(&mut backend, &backend_addr, "backend handshake").await?;
            client.send(&p).await?;
            match p.first() {
                Some(0x00) => break wire::ok_status(&p).unwrap_or(status::AUTOCOMMIT),
                Some(0xff) => return Ok(None),
                Some(0x01) if p.get(1) == Some(&0x03) => {} // fast auth OK, server continues
                _ => {
                    let reply = client.read().await?;
                    send_internal(&mut backend, &backend_addr, "handshake auth reply", &reply)
                        .await?;
                }
            }
        };
        let caps = hs.capabilities & server_caps;
        let db = hs
            .db
            .as_ref()
            .map(|d| String::from_utf8_lossy(d).to_lowercase());
        router.counters.connections.fetch_add(1, Ordering::Relaxed);
        let handle = SessionHandle::new(&backend_addr, g.conn_id);
        let drain_rx = router.subscribe_drain();
        let first_conn = BackendConn::new(
            &backend_addr,
            backend,
            g.conn_id,
            st,
            Arc::clone(&router),
            Arc::clone(&handle),
        );
        let mut s = Self {
            router,
            client,
            backend_tls,
            hs,
            caps,
            db,
            backends: vec![first_conn],
            cur: 0,
            durable_version: 0,
            lii: Some(0),
            found_rows: Some(0),
            blocked: false,
            stmts: HashMap::new(),
            maybe_named: false,
            next_stmt_id: 1,
            verify_from: None,
            long_data: HashSet::new(),
            open_cursors: HashSet::new(),
            set_option: None,
            option_version: 0,
            observed: Observed::default(),
            cache: HashMap::new(),
            handle,
            client_conn_id: g.conn_id,
            drain_rx,
            relay_buf: Vec::with_capacity(4096),
            pending_handoff: None,
            backoff: HashMap::new(),
            drain_unsupported_at_version: None,
        };
        s.enable_tracking(0).await?;
        Ok(Some(s))
    }

    /// Turns on tidb-one session tracking for backend `i` and puts the
    /// connection in the session group of the client's connection ID, so that
    /// `CONNECTION_ID()` and `KILL` from any router see one session. A server
    /// without tracking (upstream `TiDB`) answers with an error and the session
    /// falls back to the SQL classifier; one without session groups (an older
    /// tidb-one) gets tracking alone. Connections opened later inherit both
    /// through the session states.
    async fn enable_tracking(&mut self, i: usize) -> io::Result<()> {
        if !self.router.options.session_track {
            return Ok(());
        }
        let group = format!(
            "SET SESSION tidb_one_session_track = ON, tidb_one_session_group = {}",
            self.client_conn_id
        );
        let mut attempts = Vec::with_capacity(3);
        if self.router.options.txn_handoff {
            attempts.push((
                query_packet(format!("{group}, tidb_one_txn_handoff = ON").as_bytes()),
                true,
            ));
        }
        attempts.push((query_packet(group.as_bytes()), false));
        attempts.push((ENABLE_TRACKING.to_vec(), false));
        let b = &mut self.backends[i];
        let deadline = internal_deadline(&b.addr);
        b.tracking = false;
        b.handoff = false;
        b.found_rows_var = false;
        let mut probe = true;
        for (pkt, handoff) in attempts {
            b.conn.reset_seq();
            if probe {
                write_internal_at(
                    &mut b.conn,
                    &b.addr,
                    "session tracking setup",
                    &pkt,
                    deadline,
                )
                .await?;
                b.conn.reset_seq();
                send_internal_at(
                    &mut b.conn,
                    &b.addr,
                    "tidb_one_found_rows probe",
                    &query_packet(FOUND_ROWS_PROBE),
                    deadline,
                )
                .await?;
            } else {
                send_internal_at(
                    &mut b.conn,
                    &b.addr,
                    "session tracking setup",
                    &pkt,
                    deadline,
                )
                .await?;
            }
            let p =
                read_internal_at(&mut b.conn, &b.addr, "session tracking setup", deadline).await?;
            if probe {
                probe = false;
                let fp =
                    read_internal_at(&mut b.conn, &b.addr, "tidb_one_found_rows probe", deadline)
                        .await?;
                b.found_rows_var =
                    probe_ok_status(&fp, &b.addr, "tidb_one_found_rows probe")?.is_some();
            }
            if let Some(st) = probe_ok_status(&p, &b.addr, "session tracking setup")? {
                b.tracking = true;
                b.handoff = handoff;
                b.status = st;
                break;
            }
        }
        Ok(())
    }

    fn deprecate_eof(&self) -> bool {
        self.caps & cap::DEPRECATE_EOF != 0
    }

    fn is_sticky(&self) -> bool {
        !self.long_data.is_empty() || !self.open_cursors.is_empty()
    }

    fn at_boundary(&self) -> bool {
        !self.is_sticky() && !self.backends[self.cur].in_trans()
    }

    /// The durable session state changed on `cur`.
    fn bump_durable(&mut self) {
        self.backends[self.cur].parse_context = None;
        self.durable_version += 1;
        self.backends[self.cur].synced = self.durable_version;
    }

    /// When an idle session remains parked on a draining backend because open
    /// targets are temporarily in `self.backoff`, returns the wait until the
    /// earliest open target's backoff expires.
    fn drain_retry_delay(&self) -> Option<Duration> {
        let cur_addr = &self.backends[self.cur].addr;
        if !self.at_boundary()
            || self.blocked
            || !self.router.is_draining(cur_addr)
            || self.drain_unsupported_at_version == Some(self.durable_version)
            || !self.can_restore_prepared()
            || self.stmts.values().any(|st| st.context.is_none())
        {
            return None;
        }
        let now = Instant::now();
        let mut min_wait: Option<Duration> = None;
        let mut saw_open = false;
        for b in self.router.backends() {
            if b.sql_addr == *cur_addr || self.router.is_draining(&b.sql_addr) {
                continue;
            }
            saw_open = true;
            match self.backoff.get(&b.sql_addr) {
                Some((until, _)) if *until > now => {
                    let wait = until
                        .saturating_duration_since(now)
                        .max(Duration::from_millis(5));
                    min_wait = Some(min_wait.map_or(wait, |m| m.min(wait)));
                }
                _ => return None,
            }
        }
        saw_open.then_some(min_wait).flatten()
    }

    /// Serves commands until the client quits, the session is killed, or a
    /// connection fails.
    ///
    /// # Errors
    ///
    /// The error that ended the session.
    pub async fn run(mut self) -> io::Result<()> {
        let handle = Arc::clone(&self.handle);
        let mut pkt = Vec::with_capacity(256);
        let result = loop {
            if handle.is_killed() {
                break Ok(());
            }
            if (self.router.any_draining()
                || self.router.is_draining(&self.backends[self.cur].addr))
                && let Err(e) = self.leave_draining().await
            {
                if handle.is_killed_or_killing() && is_disconnect_error(&e) {
                    break Ok(());
                }
                break Err(e);
            }
            let retry_delay = self.drain_retry_delay();
            // Wait for the next command without consuming it, so a drain
            // (or backoff expiry while `cur` is draining) can move an idle session.
            let ready = tokio::select! {
                r = self.client.wait_data() => r,
                () = handle.killed.notified() => break Ok(()),
                r = self.drain_rx.changed() => {
                    if r.is_err() {
                        break Ok(());
                    }
                    continue;
                }
                () = async {
                    if let Some(d) = retry_delay {
                        tokio::time::sleep(d).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if retry_delay.is_some() => {
                    continue;
                }
            };
            if handle.is_killed() {
                break Ok(());
            }
            match ready {
                Ok(true) => {}
                Ok(false) => break Ok(()),
                Err(e) => break Err(e),
            }
            self.client.reset_seq();
            match self.client.read_into(&mut pkt).await {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break Ok(()),
                Err(e) => break Err(e),
            }
            let Some(&command) = pkt.first() else {
                continue;
            };
            self.drain_unsupported_at_version = None;
            let r = match command {
                cmd::QUIT => break Ok(()),
                cmd::QUERY => self.on_query(&pkt).await,
                cmd::STMT_EXECUTE => self.on_execute(&mut pkt).await,
                cmd::STMT_PREPARE => self.on_prepare(&pkt).await,
                cmd::STMT_CLOSE => self.on_close(&pkt).await,
                cmd::STMT_RESET => self.on_stmt_reset(&mut pkt).await,
                cmd::STMT_SEND_LONG_DATA => self.on_long_data(&mut pkt).await,
                cmd::STMT_FETCH => self.on_fetch(&mut pkt).await,
                cmd::CHANGE_USER => self.on_change_user(&pkt).await,
                cmd::PROCESS_KILL => self.on_process_kill(&pkt).await,
                _ => self.on_other(&pkt, command).await,
            };
            if let Err(e) = r {
                if handle.is_killed_or_killing() && is_disconnect_error(&e) {
                    break Ok(());
                }
                break Err(e);
            }
            if pkt.capacity() > 64 * 1024 {
                pkt = Vec::with_capacity(256);
            }
        };
        for b in &mut self.backends {
            if b.conn.is_idle_open() {
                b.conn.reset_seq();
                let _ = send_internal(&mut b.conn, &b.addr, "COM_QUIT", &[cmd::QUIT]).await;
            }
        }
        result
    }

    async fn on_other(&mut self, pkt: &[u8], command: u8) -> io::Result<()> {
        match command {
            // Client is directly replacing the connection option, or pinging.
            cmd::SET_OPTION | cmd::PING => self.forward(pkt).await?,
            // Resetting drops session variables/LII/FOUND_ROWS, while keeping
            // connection capabilities (`COM_SET_OPTION`).
            cmd::RESET_CONNECTION => {
                let items = self.build_catch_up(self.cur, false, false, true);
                if !items.is_empty() {
                    self.confirm_catch_up(self.cur, &items).await?;
                }
                self.forward(pkt).await?;
            }
            cmd::INIT_DB | cmd::STATISTICS => self.send_with_catch_up(pkt, false).await?,
            _ => self.send_with_catch_up(pkt, true).await?,
        }
        let ok = match command {
            cmd::FIELD_LIST => {
                self.found_rows = None;
                self.backends[self.cur].found_rows = None;
                self.relay_until_eof().await?
            }
            _ => self.relay_one().await?,
        };
        if !ok {
            return Ok(());
        }
        match command {
            cmd::INIT_DB => {
                self.db = Some(String::from_utf8_lossy(&pkt[1..]).to_lowercase());
                self.bump_durable();
            }
            cmd::SET_OPTION => {
                self.set_option = Some(pkt.to_vec());
                self.option_version += 1;
                self.backends[self.cur].option_synced = self.option_version;
            }
            cmd::RESET_CONNECTION => {
                // The server dropped the session: variables, prepared
                // statements, cursors and LAST_INSERT_ID(). Connection
                // capabilities (`COM_SET_OPTION`) and the current database
                // persist across `COM_RESET_CONNECTION` in TiDB.
                self.verify_from = None;
                self.reset_router_state();
                self.enable_tracking(self.cur).await?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Forgets router-owned session state after the backend accepted a reset or
    /// user change. Connection capabilities (`set_option`) belong to the TCP
    /// connection in `TiDB` and are preserved.
    fn reset_router_state(&mut self) {
        self.stmts.clear();
        self.maybe_named = false;
        for b in &mut self.backends {
            b.parse_context = None;
            b.stmt_ids.clear();
            b.typed.clear();
        }
        self.long_data.clear();
        self.open_cursors.clear();
        self.lii = Some(0);
        self.found_rows = Some(0);
        self.backends[self.cur].lii = Some(0);
        self.backends[self.cur].found_rows = Some(0);
        self.blocked = false;
        self.pending_handoff = None;
        self.drain_unsupported_at_version = None;
        self.bump_durable();
    }

    // ---- classification and routing -------------------------------------

    fn classify_cached(&mut self, sql: &[u8]) -> Arc<Classified> {
        const MAX_CLASSIFY_CACHE_SQL_LEN: usize = 4096;
        if sql.len() <= MAX_CLASSIFY_CACHE_SQL_LEN
            && let Some(c) = self.cache.get(sql)
        {
            return Arc::clone(c);
        }
        let entry = Arc::new(classify::classify(sql));
        if sql.len() <= MAX_CLASSIFY_CACHE_SQL_LEN {
            if self.cache.len() >= CLASSIFY_CACHE_LIMIT {
                self.cache.clear();
            }
            self.cache.insert(sql.to_vec(), Arc::clone(&entry));
        }
        entry
    }

    fn route(
        &self,
        c: &Classified,
        db: Option<&str>,
        exec: Option<&[Option<RouteVal<'_>>]>,
    ) -> (RouteTarget, Reason) {
        let Some((tdb, table)) = &c.table else {
            return (RouteTarget::None, Reason::Default);
        };
        if tdb.is_none() && db.is_none() && c.join_tables.iter().all(|(d, _)| d.is_none()) {
            return (RouteTarget::None, Reason::Default);
        }
        let utf8_client = is_utf8_collation(self.hs.collation);
        let mut named =
            InlineBuf::<_, INLINE_ROUTE_PARAMS>::new(("", RouteVal::Int(0)), c.points.len());
        for p in &c.points {
            if let Some(v) = route_value(&p.value, exec, utf8_client) {
                named.push((p.column.as_str(), v));
            }
        }
        let mut positional = InlineBuf::<_, INLINE_ROUTE_PARAMS>::new(
            (0usize, RouteVal::Int(0)),
            c.positional_points.len(),
        );
        for (idx, v) in &c.positional_points {
            if let Some(rv) = route_value(v, exec, utf8_client) {
                positional.push((*idx, rv));
            }
        }
        let mut joins = InlineBuf::<_, INLINE_ROUTE_PARAMS>::new((None, ""), c.join_tables.len());
        for (jdb, jt) in &c.join_tables {
            joins.push((jdb.as_deref(), jt.as_str()));
        }
        self.router.route_statement_target(
            db,
            (tdb.as_deref(), table.as_str()),
            joins.as_slice(),
            named.as_slice(),
            positional.as_slice(),
        )
    }

    /// Closes idle connections to draining backends and, at a transaction
    /// boundary, moves the session off a draining current backend after
    /// restoring complete previous-statement result metadata on the target.
    async fn leave_draining(&mut self) -> io::Result<()> {
        let mut i = 0;
        while i < self.backends.len() {
            if i != self.cur && self.router.is_draining(&self.backends[i].addr) {
                self.retire_backend(i, true).await;
            } else {
                i += 1;
            }
        }
        let cur_addr = self.backends[self.cur].addr.clone();
        if !self.router.is_draining(&cur_addr) || !self.at_boundary() {
            return Ok(());
        }
        if self.blocked || self.is_sticky() {
            self.router
                .counters
                .record_switch_skip(SwitchSkipReason::Unmigratable);
            return Ok(());
        }
        if self.drain_unsupported_at_version == Some(self.durable_version) {
            return Ok(());
        }
        let max_attempts = self.router.backends().len().max(1);
        for attempt in 0..max_attempts {
            if !self.router.is_draining(&cur_addr) || self.backends[self.cur].addr != cur_addr {
                return Ok(());
            }
            let Some(first) = self.router.pick_open() else {
                return Ok(());
            };
            let first_is_other = first != cur_addr;
            let target = if first_is_other && !self.backing_off(&first) {
                Some(first)
            } else {
                self.router
                    .backends()
                    .into_iter()
                    .map(|b| b.sql_addr)
                    .find(|a| *a != cur_addr && !self.router.is_draining(a) && !self.backing_off(a))
            };
            let Some(target) = target else {
                if attempt == 0 && first_is_other {
                    self.router
                        .counters
                        .record_switch_skip(SwitchSkipReason::Backoff);
                }
                return Ok(());
            };
            if self.stmts.values().any(|st| st.context.is_none()) {
                self.skip_prepare_move();
                return Ok(());
            }
            self.drain_to(&target).await?;
            if self.backends[self.cur].addr != cur_addr || !self.backing_off(&target) {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Moves an idle session off a draining source to `addr`, preserving both
    /// durable session state and previous-statement result metadata
    /// (`ROW_COUNT()`, `FOUND_ROWS()`, `LAST_INSERT_ID()`, warnings/errors,
    /// plan-cache/binding flags) before releasing the source connection.
    #[allow(clippy::too_many_lines)]
    async fn drain_to(&mut self, addr: &str) -> io::Result<()> {
        let start = Instant::now();
        let tracking = self.backends[self.cur].tracking;
        let handoff = self.backends[self.cur].handoff;
        let owed_found_rows = self.found_rows.filter(|_| self.found_rows_owed(self.cur));
        let owed_lii = self
            .lii
            .filter(|&v| tracking && self.backends[self.cur].lii != Some(v));

        let (raw_states, token) = match self.show_session_states(self.cur).await {
            Ok(pair) => pair,
            Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                eprintln!(
                    "locality-router: drain from {} skipped: {e}",
                    self.backends[self.cur].addr
                );
                self.router
                    .counters
                    .switch_failed
                    .fetch_add(1, Ordering::Relaxed);
                self.drain_unsupported_at_version = Some(self.durable_version);
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let mut cur_probe: Json = serde_json::from_str(&raw_states)
            .map_err(|e| other(format!("bad session states during drain: {e}")))?;
        let mut states = match live_states(&raw_states, &self.backends[self.cur].stmt_ids) {
            Ok(s) => s,
            Err(e) => {
                self.restore_probe_results_on(self.cur, &mut cur_probe)
                    .await?;
                eprintln!("locality-router: drain to {addr} failed: {e}");
                self.router
                    .counters
                    .switch_failed
                    .fetch_add(1, Ordering::Relaxed);
                self.back_off(addr);
                return Ok(());
            }
        };
        self.maybe_named = prepare::has_named(&states);
        self.db = states
            .get("current-db")
            .and_then(Json::as_str)
            .map(str::to_lowercase);
        let current = PrepareContext::read(&states).map(Arc::new);
        self.backends[self.cur].parse_context.clone_from(&current);
        if !self.can_restore_prepared() || (!self.stmts.is_empty() && current.is_none()) {
            self.restore_probe_results_on(self.cur, &mut cur_probe)
                .await?;
            if !self.stmts.is_empty() && current.is_none() {
                self.drain_unsupported_at_version = Some(self.durable_version);
            }
            self.skip_prepare_move();
            return Ok(());
        }

        let mut effective_meta = cur_probe.clone();
        if let Some(v) = owed_found_rows {
            for doc in [&mut states, &mut effective_meta] {
                if let Some(obj) = doc.as_object_mut() {
                    if v == 0 {
                        obj.remove("found-rows");
                    } else {
                        obj.insert("found-rows".to_owned(), Json::from(v));
                    }
                }
            }
        }
        let effective_fr = effective_meta
            .get("found-rows")
            .and_then(Json::as_u64)
            .unwrap_or(0);
        self.found_rows = Some(effective_fr);

        let snapshot_lii = effective_meta
            .get("last-insert-id")
            .and_then(Json::as_u64)
            .unwrap_or(0);
        let effective_lii = owed_lii
            .or_else(|| self.lii.filter(|_| tracking))
            .unwrap_or(snapshot_lii);
        for doc in [&mut states, &mut effective_meta] {
            if let Some(obj) = doc.as_object_mut() {
                if effective_lii == 0 {
                    obj.remove("last-insert-id");
                } else {
                    obj.insert("last-insert-id".to_owned(), Json::from(effective_lii));
                }
            }
        }
        if tracking {
            self.lii = Some(effective_lii);
            if owed_lii.is_none() {
                self.backends[self.cur].lii = Some(effective_lii);
            }
        }

        let mut ready_with_meta: Option<(usize, SwitchKind, Vec<u8>)> = None;

        if let Some(to) = self.warm_candidate(addr, false).await {
            let mut kind = SwitchKind::Warm;
            let mut items = Vec::with_capacity(2);
            if self.backends[to].tracking && self.backends[to].lii != Some(effective_lii) {
                let sql = format!("DO LAST_INSERT_ID({effective_lii})");
                items.push((
                    CatchUp::LastInsertId(effective_lii),
                    query_packet(sql.as_bytes()),
                ));
            }
            if let Some(opt) = &self.set_option
                && self.backends[to].option_synced < self.option_version
            {
                items.push((CatchUp::SetOption(self.option_version), opt.clone()));
            }
            if !items.is_empty()
                || has_nondefault_result_meta(&effective_meta)
                || self.backends[to].found_rows != Some(effective_fr)
            {
                kind = SwitchKind::Delta;
            }
            let warm_res: io::Result<Vec<u8>> = async {
                if !items.is_empty() {
                    self.confirm_catch_up(to, &items).await?;
                }
                self.apply_drain_result_metadata(to, &effective_meta, effective_fr, effective_lii)
                    .await
            }
            .await;
            match warm_res {
                Ok(meta_pkt) => {
                    ready_with_meta = Some((to, kind, meta_pkt));
                }
                Err(e) if is_disconnect_error(&e) => {
                    eprintln!(
                        "locality-router: warm drain connection to {addr} closed ({e}), redialing"
                    );
                    self.retire_stale(to).await;
                }
                Err(e) => {
                    self.retire_backend(to, false).await;
                    self.restore_probe_results_on(self.cur, &mut cur_probe)
                        .await?;
                    eprintln!(
                        "locality-router: warm drain to {addr} failed, keeping {}: {e}",
                        self.backends[self.cur].addr
                    );
                    self.router
                        .counters
                        .switch_failed
                        .fetch_add(1, Ordering::Relaxed);
                    self.back_off(addr);
                    return Ok(());
                }
            }
        }

        let (to, kind, meta_pkt) = if let Some(ready) = ready_with_meta {
            ready
        } else {
            if let Some(obj) = states.as_object_mut() {
                obj.remove("prepared-stmts");
            }
            let states_handoff = states
                .get("sys-vars")
                .and_then(|sv| sv.get("tidb_one_txn_handoff"))
                .or_else(|| states.get("handoff"))
                .and_then(Json::as_str)
                .is_some_and(|v| v.eq_ignore_ascii_case("on"));
            let want_handoff = handoff && states_handoff;
            let states_str = states.to_string();
            let existing = self.backends.iter().position(|b| b.addr == addr);
            let applied = if let Some(i) = existing {
                match self.reset_and_apply(i, &states_str, want_handoff).await {
                    Ok(Apply::Applied(h_ok)) => Ok((i, SwitchKind::Migrate, h_ok)),
                    Ok(Apply::Rejected(msg)) => {
                        let b = &mut self.backends[i];
                        b.synced = NEVER_SYNCED;
                        b.lii = None;
                        b.found_rows = Some(0);
                        b.stmt_ids.clear();
                        b.typed.clear();
                        Err(other(format!("SET SESSION_STATES on {addr}: {msg}")))
                    }
                    Ok(Apply::ResetRefused) | Err(_) => {
                        self.retire_backend(i, false).await;
                        self.dial_and_apply(addr, token.as_deref(), &states_str, want_handoff)
                            .await
                            .map(|(idx, h_ok)| (idx, SwitchKind::Dial, h_ok))
                    }
                }
            } else {
                self.dial_and_apply(addr, token.as_deref(), &states_str, want_handoff)
                    .await
                    .map(|(idx, h_ok)| (idx, SwitchKind::Dial, h_ok))
            };
            let (to, kind, target_handoff) = match applied {
                Ok(triple) => triple,
                Err(e) => {
                    self.restore_probe_results_on(self.cur, &mut cur_probe)
                        .await?;
                    eprintln!(
                        "locality-router: drain to {addr} failed, keeping {}: {e}",
                        self.backends[self.cur].addr
                    );
                    self.router
                        .counters
                        .switch_failed
                        .fetch_add(1, Ordering::Relaxed);
                    self.back_off(addr);
                    return Ok(());
                }
            };
            {
                let b = &mut self.backends[to];
                b.synced = self.durable_version;
                b.lii = Some(effective_lii);
                b.found_rows = Some(effective_fr);
                b.tracking = tracking;
                b.handoff = target_handoff;
                b.parse_context.clone_from(&current);
                b.stmt_ids.clear();
                b.typed.clear();
            }
            if !self.stmts.is_empty()
                && let Some(ctx) = &current
            {
                if let Err(e) = self.restore_prepared(to, ctx).await {
                    self.router
                        .counters
                        .prepare_restore_failed
                        .fetch_add(1, Ordering::Relaxed);
                    self.retire_backend(to, false).await;
                    self.restore_probe_results_on(self.cur, &mut cur_probe)
                        .await?;
                    eprintln!("locality-router: drain prepare restore on {addr} failed: {e}");
                    self.router
                        .counters
                        .switch_failed
                        .fetch_add(1, Ordering::Relaxed);
                    self.back_off(addr);
                    return Ok(());
                }
                self.router
                    .counters
                    .prepare_restore_ok
                    .fetch_add(1, Ordering::Relaxed);
            }
            if let Some(opt) = &self.set_option
                && self.backends[to].option_synced < self.option_version
            {
                let items = [(CatchUp::SetOption(self.option_version), opt.clone())];
                if let Err(e) = self.confirm_catch_up(to, &items).await {
                    self.retire_backend(to, false).await;
                    self.restore_probe_results_on(self.cur, &mut cur_probe)
                        .await?;
                    eprintln!("locality-router: drain COM_SET_OPTION sync on {addr} failed: {e}");
                    self.router
                        .counters
                        .switch_failed
                        .fetch_add(1, Ordering::Relaxed);
                    self.back_off(addr);
                    return Ok(());
                }
            }
            let meta_pkt = match self
                .apply_drain_result_metadata(to, &effective_meta, effective_fr, effective_lii)
                .await
            {
                Ok(pkt) => pkt,
                Err(e) => {
                    self.retire_backend(to, false).await;
                    self.restore_probe_results_on(self.cur, &mut cur_probe)
                        .await?;
                    eprintln!(
                        "locality-router: drain result metadata restore on {addr} failed, keeping {}: {e}",
                        self.backends[self.cur].addr
                    );
                    self.router
                        .counters
                        .switch_failed
                        .fetch_add(1, Ordering::Relaxed);
                    self.back_off(addr);
                    return Ok(());
                }
            };
            (to, kind, meta_pkt)
        };

        if self.router.options.verify_session_states
            && let Err(e) = self
                .verify_drain_target(
                    to,
                    &raw_states,
                    &effective_meta,
                    &meta_pkt,
                    effective_fr,
                    effective_lii,
                )
                .await
        {
            self.retire_backend(to, false).await;
            self.restore_probe_results_on(self.cur, &mut cur_probe)
                .await?;
            return Err(e);
        }

        self.backoff.remove(addr);
        let old = self.cur;
        self.enter(to, kind, start);
        self.retire_backend(old, true).await;
        self.router
            .counters
            .drain_moved
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Removes noncurrent backend connection `i`, adjusting indices (`cur`,
    /// `verify_from`) and sending `COM_QUIT` when `graceful` is true and the
    /// socket is still open. `BackendConn::drop` updates connection counters
    /// and retires `conn_id` from the `KILL` registry.
    async fn retire_backend(&mut self, i: usize, graceful: bool) {
        debug_assert_ne!(i, self.cur);
        let mut b = self.backends.remove(i);
        if self.cur > i {
            self.cur -= 1;
        }
        self.verify_from = match self.verify_from {
            Some(v) if v == i => None,
            Some(v) if v > i => Some(v - 1),
            v => v,
        };
        if graceful && b.conn.is_idle_open() {
            b.conn.reset_seq();
            let _ = send_internal(&mut b.conn, &b.addr, "COM_QUIT", &[cmd::QUIT]).await;
        }
    }

    /// Moves the session to `addr` if it is not already there and may move,
    /// confirming any catch-up required for the upcoming command before
    /// committing the switch and returning the confirmed placement outcome.
    /// Evaluates a resolved target for the first statement of an explicit
    /// transaction: returns `Ok(addr)` to hand off, or `Err(outcome)` when
    /// staying on `cur` (recording `txn_candidate` and any skip reason).
    fn plan_handoff(
        &self,
        target: RouteTarget,
        c: &Classified,
        cursor: bool,
    ) -> Result<String, BoundaryRouteOutcome> {
        match target {
            RouteTarget::Open(addr) => {
                self.router
                    .counters
                    .txn_candidate
                    .fetch_add(1, Ordering::Relaxed);
                if addr == self.backends[self.cur].addr {
                    Err(BoundaryRouteOutcome::AlreadyLocal)
                } else if !cursor && self.may_hand_off(c) && self.may_hand_off_to(&addr) {
                    Ok(addr)
                } else {
                    let reason = self.classify_handoff_skip(&addr, c);
                    self.router.counters.record_switch_skip(reason);
                    Err(BoundaryRouteOutcome::Fallback)
                }
            }
            RouteTarget::Draining(addr) => {
                self.router
                    .counters
                    .txn_candidate
                    .fetch_add(1, Ordering::Relaxed);
                if addr == self.backends[self.cur].addr {
                    Err(BoundaryRouteOutcome::AlreadyLocal)
                } else {
                    self.router
                        .counters
                        .record_switch_skip(SwitchSkipReason::Draining);
                    Err(BoundaryRouteOutcome::Fallback)
                }
            }
            RouteTarget::None => Err(BoundaryRouteOutcome::Unrouted),
        }
    }

    async fn route_boundary_target(
        &mut self,
        target: RouteTarget,
        prev_dependent: bool,
        reads_fr: bool,
    ) -> io::Result<BoundaryRouteOutcome> {
        match target {
            RouteTarget::Open(addr) => {
                self.router
                    .counters
                    .txn_candidate
                    .fetch_add(1, Ordering::Relaxed);
                self.switch_to(Some(addr), prev_dependent, reads_fr).await
            }
            RouteTarget::Draining(addr) => {
                self.router
                    .counters
                    .txn_candidate
                    .fetch_add(1, Ordering::Relaxed);
                if addr == self.backends[self.cur].addr {
                    Ok(BoundaryRouteOutcome::AlreadyLocal)
                } else {
                    self.router
                        .counters
                        .record_switch_skip(SwitchSkipReason::Draining);
                    Ok(BoundaryRouteOutcome::Fallback)
                }
            }
            RouteTarget::None => Ok(BoundaryRouteOutcome::Unrouted),
        }
    }

    async fn switch_to(
        &mut self,
        addr: Option<String>,
        prev_dependent: bool,
        reads_found_rows: bool,
    ) -> io::Result<BoundaryRouteOutcome> {
        self.switch_to_inner(addr, prev_dependent, false, Some(reads_found_rows))
            .await
    }

    fn record_boundary_execution(&self, outcome: Option<BoundaryRouteOutcome>) {
        let Some(outcome) = outcome else { return };
        let c = &self.router.counters;
        match outcome {
            BoundaryRouteOutcome::Switched => {
                c.txn_routed.fetch_add(1, Ordering::Relaxed);
                c.txn_exec_switched.fetch_add(1, Ordering::Relaxed);
            }
            BoundaryRouteOutcome::AlreadyLocal => {
                c.txn_routed.fetch_add(1, Ordering::Relaxed);
                c.txn_exec_local.fetch_add(1, Ordering::Relaxed);
            }
            BoundaryRouteOutcome::Fallback => {
                c.txn_exec_fallback.fetch_add(1, Ordering::Relaxed);
            }
            BoundaryRouteOutcome::Unrouted => {
                c.txn_exec_unrouted.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Why an explicit transaction's first statement stayed on `cur` although
    /// it had a remote candidate. Cursors, multi-statement and non-DML first
    /// statements and targets without handoff support are `HandoffIneligible`.
    fn classify_handoff_skip(&self, addr: &str, c: &Classified) -> SwitchSkipReason {
        if self.blocked || self.is_sticky() {
            SwitchSkipReason::Unmigratable
        } else if c.prev_dependent {
            SwitchSkipReason::PrevDependent
        } else if self.backing_off(addr) {
            SwitchSkipReason::Backoff
        } else if self.router.is_draining(addr) {
            SwitchSkipReason::Draining
        } else {
            SwitchSkipReason::HandoffIneligible
        }
    }

    async fn switch_to_inner(
        &mut self,
        addr: Option<String>,
        prev_dependent: bool,
        refresh_warm: bool,
        confirm_reads_found_rows: Option<bool>,
    ) -> io::Result<BoundaryRouteOutcome> {
        let Some(addr) = addr else {
            return Ok(BoundaryRouteOutcome::Unrouted);
        };
        if self.backends[self.cur].addr == addr {
            return Ok(BoundaryRouteOutcome::AlreadyLocal);
        }
        let counters = &self.router.counters;
        if self.blocked || self.is_sticky() {
            counters.record_switch_skip(SwitchSkipReason::Unmigratable);
            return Ok(BoundaryRouteOutcome::Fallback);
        }
        if prev_dependent {
            counters.record_switch_skip(SwitchSkipReason::PrevDependent);
            return Ok(BoundaryRouteOutcome::Fallback);
        }
        if self.backing_off(&addr) {
            counters.record_switch_skip(SwitchSkipReason::Backoff);
            return Ok(BoundaryRouteOutcome::Fallback);
        }
        if self.router.is_draining(&addr) {
            counters.record_switch_skip(SwitchSkipReason::Draining);
            return Ok(BoundaryRouteOutcome::Fallback);
        }
        let start = Instant::now();
        match self.sync_to(&addr, refresh_warm).await {
            Ok(None) => {
                self.skip_prepare_move();
                Ok(BoundaryRouteOutcome::Fallback)
            }
            Ok(Some((i, kind, source_probe))) => {
                if let Some(reads_fr) = confirm_reads_found_rows {
                    let items = self.pending_catch_up(i, reads_fr);
                    if !items.is_empty()
                        && let Err(e) = self.confirm_catch_up(i, &items).await
                    {
                        self.retire_backend(i, false).await;
                        if let Some(mut cur_probe) = source_probe {
                            self.restore_probe_results_on(self.cur, &mut cur_probe)
                                .await?;
                        }
                        eprintln!(
                            "locality-router: switch to {addr} failed during catch-up, staying on {}: {e}",
                            self.backends[self.cur].addr
                        );
                        self.router
                            .counters
                            .switch_failed
                            .fetch_add(1, Ordering::Relaxed);
                        self.back_off(&addr);
                        return Ok(BoundaryRouteOutcome::Fallback);
                    }
                }
                self.backoff.remove(&addr);
                // Read `self.cur` after `sync_to` in case retiring a dead slot
                // before `self.cur` shifted its index.
                let from = self.cur;
                // A connection the session left before anything was sent to
                // it (an idle drain move, then a switch) still owes its
                // catch-up; comparing its states would report that.
                let from_behind = self.catch_up_needed(from);
                self.enter(i, kind, start);
                if self.router.options.verify_session_states && !from_behind {
                    self.verify_from = Some(from);
                }
                Ok(BoundaryRouteOutcome::Switched)
            }
            Err(SwitchError::Source(e)) => Err(e),
            Err(SwitchError::Target(e)) => {
                eprintln!(
                    "locality-router: switch to {addr} failed, staying on {}: {e}",
                    self.backends[self.cur].addr
                );
                self.router
                    .counters
                    .switch_failed
                    .fetch_add(1, Ordering::Relaxed);
                self.back_off(&addr);
                Ok(BoundaryRouteOutcome::Fallback)
            }
        }
    }

    /// Makes connection `i` current after a switch of `kind` that began at
    /// `start`.
    fn enter(&mut self, i: usize, kind: SwitchKind, start: Instant) {
        self.cur = i;
        self.drain_unsupported_at_version = None;
        let b = &self.backends[i];
        self.handle.set_current(&b.addr, b.conn_id);
        let counters = &self.router.counters;
        let (counter, trips) = match kind {
            SwitchKind::Warm => (&counters.switch_warm, 0),
            SwitchKind::Delta => (&counters.switch_delta, 0),
            SwitchKind::Migrate => (&counters.switch_migrate, 2),
            SwitchKind::Dial => (&counters.switch_dial, 4),
        };
        counter.fetch_add(1, Ordering::Relaxed);
        counters
            .switch_round_trips
            .fetch_add(trips, Ordering::Relaxed);
        counters.switch_seconds[kind as usize].observe(start.elapsed());
    }

    /// Whether a switch to `addr` failed recently enough to skip it.
    fn backing_off(&self, addr: &str) -> bool {
        self.backoff
            .get(addr)
            .is_some_and(|(until, _)| Instant::now() < *until)
    }

    /// Records a failed switch to `addr`: the session does not try again for
    /// `SWITCH_BACKOFF_MIN`, doubling up to `SWITCH_BACKOFF_MAX` while it
    /// keeps failing. Without it every statement for `addr` would repeat the
    /// failed switch (a `SHOW SESSION_STATES`, a reset and a redial).
    fn back_off(&mut self, addr: &str) {
        let wait = self.backoff.get(addr).map_or(SWITCH_BACKOFF_MIN, |(_, w)| {
            (*w * 2).min(SWITCH_BACKOFF_MAX)
        });
        self.backoff
            .insert(addr.to_owned(), (Instant::now() + wait, wait));
    }

    /// Brings the connection to `addr` in sync with the session, opening or
    /// replacing it if needed. Lightweight catch-up (`LAST_INSERT_ID()`,
    /// `COM_SET_OPTION`) is computed at send time (`take_catch_up`) rather
    /// than queued here so it stays bound to the connection that actually runs
    /// the next command. With `refresh_warm`, an already-synced idle target is
    /// pinged first to confirm liveness and reset its server-side idle timeout.
    async fn sync_to(
        &mut self,
        addr: &str,
        refresh_warm: bool,
    ) -> Result<Option<(usize, SwitchKind, Option<Json>)>, SwitchError> {
        if self.stmts.values().any(|st| st.context.is_none()) {
            return Ok(None);
        }
        if let Some((i, kind)) = self
            .warm_target(addr, refresh_warm)
            .await
            .map_err(SwitchError::Target)?
        {
            return Ok(Some((i, kind, None)));
        }
        self.migrate_to(addr)
            .await
            .map(|opt| opt.map(|(i, kind, probe)| (i, kind, Some(probe))))
    }

    /// A server with `tidb_one_found_rows` gets the count with the next
    /// command that may read it (`take_catch_up`). An older server gets it
    /// here, before any statement can be sent.
    async fn warm_target(
        &mut self,
        addr: &str,
        refresh_warm: bool,
    ) -> io::Result<Option<(usize, SwitchKind)>> {
        let Some(i) = self.warm_candidate(addr, refresh_warm).await else {
            return Ok(None);
        };
        let mut delta = self.catch_up_needed(i);
        if let Some(want) = self.needs_found_rows_sync(i) {
            if let Err(e) = self.sync_backend_found_rows(i, want).await {
                self.retire_backend(i, false).await;
                return Err(e);
            }
            delta = true;
        }
        Ok(Some((
            i,
            if delta {
                SwitchKind::Delta
            } else {
                SwitchKind::Warm
            },
        )))
    }

    /// The connection to `addr`, if it can take the session without
    /// resetting: it is in sync with the durable state and has
    /// every live prepared statement, or misses only statements prepared at
    /// the current durable version, which it prepares by their SQL (it then
    /// has the current database they were prepared in). A connection the
    /// server closed while it sat idle (`wait_timeout`, which the session
    /// states carry to every connection, or a restart) must not get the
    /// statement: the write would succeed, the read fail, and the client lose
    /// its session. It is retired here, and the caller opens a new one.
    async fn warm_candidate(&mut self, addr: &str, refresh_warm: bool) -> Option<usize> {
        let i = self.backends.iter().position(|b| b.addr == addr)?;
        if !self.backends[i].conn.is_idle_open() {
            self.retire_stale(i).await;
            return None;
        }
        let tracking = self.backends[self.cur].tracking;
        let b = &self.backends[i];
        if b.synced != self.durable_version
            || b.in_trans()
            || (self.lii.is_none() && tracking)
            || self.found_rows.is_none()
        {
            return None;
        }
        // PREPARE adds to cur only, CLOSE removes from every backend and
        // RESET clears all maps. Each idle map is a subset of the live IDs,
        // so a size check suffices on the hot path.
        let missing: Vec<u32> = if b.stmt_ids.len() == self.stmts.len() {
            Vec::new()
        } else {
            self.stmts
                .keys()
                .filter(|id| !b.stmt_ids.contains_key(id))
                .copied()
                .collect()
        };
        if missing.len() > MAX_LAZY_PREPARE
            || missing
                .iter()
                .any(|id| self.stmts[id].version != self.durable_version)
        {
            return None;
        }
        let mut probed = false;
        if !missing.is_empty() {
            probed = true;
            let ctx = match self.prepare_context(i).await {
                Ok(Some(ctx)) => ctx,
                Ok(None) => return None,
                Err(_) => {
                    self.retire_stale(i).await;
                    return None;
                }
            };
            if missing
                .iter()
                .any(|id| self.stmts[id].context.as_ref() != Some(&ctx))
            {
                return None;
            }
            match self.prepare_on(i, &missing).await {
                Ok(true) => {
                    self.router
                        .counters
                        .lazy_prepare
                        .fetch_add(missing.len() as u64, Ordering::Relaxed);
                }
                Ok(false) => return None,
                Err(_) => {
                    self.retire_stale(i).await;
                    return None;
                }
            }
        }
        if !probed
            && refresh_warm
            && self.needs_found_rows_sync(i).is_none()
            && !self.ping_backend(i).await
        {
            self.retire_stale(i).await;
            return None;
        }
        Some(i)
    }

    async fn retire_stale(&mut self, i: usize) {
        self.router
            .counters
            .stale_conns
            .fetch_add(1, Ordering::Relaxed);
        self.retire_backend(i, false).await;
    }

    /// Prepares the client statements `ids` on connection `i` in bounded
    /// pipelined batches and adds them to its statement map. Returns false if
    /// one failed or got a different parameter or result count; successful
    /// ones stay mapped.
    async fn prepare_on(&mut self, i: usize, ids: &[u32]) -> io::Result<bool> {
        let deprecate_eof = self.deprecate_eof();
        let stmts = &self.stmts;
        let b = &mut self.backends[i];
        let deadline = internal_deadline(&b.addr);
        let mut all = true;
        for chunk in ids.chunks(PREPARE_BATCH_LIMIT) {
            for id in chunk {
                let mut pkt = Vec::with_capacity(1 + stmts[id].sql.len());
                pkt.push(cmd::STMT_PREPARE);
                pkt.extend_from_slice(&stmts[id].sql);
                b.conn.reset_seq();
                write_internal_at(&mut b.conn, &b.addr, "COM_STMT_PREPARE", &pkt, deadline).await?;
            }
            flush_internal_at(&mut b.conn, &b.addr, "COM_STMT_PREPARE batch", deadline).await?;
            for id in chunk {
                let first =
                    read_internal_at(&mut b.conn, &b.addr, "COM_STMT_PREPARE reply", deadline)
                        .await?;
                if wire::kind(&first) != PacketKind::Ok || first.len() < 9 {
                    eprintln!(
                        "locality-router: prepare on {} failed: {}",
                        b.addr,
                        err_text(&first)
                    );
                    all = false;
                    continue;
                }
                let backend_id = stmt_id(&first).unwrap_or(0);
                let ncols = usize::from(u16::from_le_bytes([first[5], first[6]]));
                let nparams = usize::from(u16::from_le_bytes([first[7], first[8]]));
                for n in [nparams, ncols] {
                    for _ in 0..n {
                        read_internal_at(
                            &mut b.conn,
                            &b.addr,
                            "COM_STMT_PREPARE metadata",
                            deadline,
                        )
                        .await?;
                    }
                    if n > 0 && !deprecate_eof {
                        read_internal_at(&mut b.conn, &b.addr, "COM_STMT_PREPARE EOF", deadline)
                            .await?;
                    }
                }
                if nparams != stmts[id].num_params || ncols != stmts[id].num_columns {
                    b.conn.reset_seq();
                    send_internal_at(
                        &mut b.conn,
                        &b.addr,
                        "COM_STMT_CLOSE",
                        &stmt_packet_for(cmd::STMT_CLOSE, backend_id),
                        deadline,
                    )
                    .await?;
                    all = false;
                    continue;
                }
                b.stmt_ids.insert(*id, backend_id);
                b.typed.remove(id);
            }
        }
        Ok(all)
    }

    /// Copies the session to `addr` with `SHOW SESSION_STATES` on `cur`, then
    /// `COM_RESET_CONNECTION` + `SET SESSION_STATES` on an open connection or
    /// a new authenticated one.
    #[allow(clippy::too_many_lines)]
    async fn migrate_to(
        &mut self,
        addr: &str,
    ) -> Result<Option<(usize, SwitchKind, Json)>, SwitchError> {
        let existing = self.backends.iter().position(|b| b.addr == addr);
        let tracking = self.backends[self.cur].tracking;
        let handoff = self.backends[self.cur].handoff;
        // `FOUND_ROWS()` that `cur` has not received yet (`take_catch_up`).
        let owed_found_rows = self.found_rows.filter(|_| self.found_rows_owed(self.cur));
        let (raw_states, token) = self.show_session_states(self.cur).await.map_err(|e| {
            if e.kind() == io::ErrorKind::Unsupported {
                SwitchError::Target(e)
            } else {
                SwitchError::Source(e)
            }
        })?;
        let mut cur_probe: Json = serde_json::from_str(&raw_states)
            .map_err(|e| SwitchError::Source(other(format!("bad session states: {e}"))))?;
        let mut states = match live_states(&raw_states, &self.backends[self.cur].stmt_ids) {
            Ok(s) => s,
            Err(e) => {
                self.restore_probe_results_on(self.cur, &mut cur_probe)
                    .await
                    .map_err(SwitchError::Source)?;
                return Err(SwitchError::Target(e));
            }
        };
        self.maybe_named = prepare::has_named(&states);
        self.db = states
            .get("current-db")
            .and_then(Json::as_str)
            .map(str::to_lowercase);
        if let (Some(v), Some(obj)) = (owed_found_rows, states.as_object_mut()) {
            if v == 0 {
                obj.remove("found-rows");
            } else {
                obj.insert("found-rows".to_owned(), Json::from(v));
            }
        }
        let states_found_rows = states.get("found-rows").and_then(Json::as_u64).unwrap_or(0);
        self.found_rows = Some(states_found_rows);
        let current = PrepareContext::read(&states).map(Arc::new);
        self.backends[self.cur].parse_context.clone_from(&current);
        if !self.can_restore_prepared() || (!self.stmts.is_empty() && current.is_none()) {
            self.restore_probe_results_on(self.cur, &mut cur_probe)
                .await
                .map_err(SwitchError::Source)?;
            return Ok(None);
        }
        // TiDB decodes prepared statements *before* its session variables.
        // Never send it live handles to parse in the reset session.
        if let Some(obj) = states.as_object_mut() {
            obj.remove("prepared-stmts");
        }
        let states_lii = states
            .get("last-insert-id")
            .and_then(Json::as_u64)
            .unwrap_or(0);
        let states_handoff = states
            .get("sys-vars")
            .and_then(|sv| sv.get("tidb_one_txn_handoff"))
            .or_else(|| states.get("handoff"))
            .and_then(Json::as_str)
            .is_some_and(|v| v.eq_ignore_ascii_case("on"));
        let want_handoff = handoff && states_handoff;
        let states = states.to_string();
        if tracking && self.lii.is_none() {
            // Only `cur` knew it; the session states carry it.
            self.lii = Some(states_lii);
            self.backends[self.cur].lii = Some(states_lii);
        }
        let applied = if let Some(i) = existing {
            match self.reset_and_apply(i, &states, want_handoff).await {
                Ok(Apply::Applied(h_ok)) => Ok((i, SwitchKind::Migrate, h_ok)),
                Ok(Apply::Rejected(msg)) => {
                    // The server refused these states (for example a
                    // prepared statement whose table was dropped). A new
                    // connection would refuse them too, so do not redial.
                    // The reset left this one with a fresh session: keep it
                    // for a later switch, which resets it again.
                    let b = &mut self.backends[i];
                    b.synced = NEVER_SYNCED;
                    b.lii = None;
                    b.found_rows = Some(0);
                    b.stmt_ids.clear();
                    b.typed.clear();
                    Err(other(format!("SET SESSION_STATES on {addr}: {msg}")))
                }
                Ok(Apply::ResetRefused) | Err(_) => {
                    // The reset was refused or the connection broke: retire
                    // the dead slot before redialing so a failed redial never
                    // leaves a known-dead connection in `self.backends`.
                    self.retire_backend(i, false).await;
                    self.dial_and_apply(addr, token.as_deref(), &states, want_handoff)
                        .await
                        .map(|(idx, h_ok)| (idx, SwitchKind::Dial, h_ok))
                }
            }
        } else {
            self.dial_and_apply(addr, token.as_deref(), &states, want_handoff)
                .await
                .map(|(idx, h_ok)| (idx, SwitchKind::Dial, h_ok))
        };
        let (i, kind, target_handoff) = match applied {
            Ok(v) => v,
            Err(e) => {
                self.restore_probe_results_on(self.cur, &mut cur_probe)
                    .await
                    .map_err(SwitchError::Source)?;
                return Err(SwitchError::Target(e));
            }
        };
        let b = &mut self.backends[i];
        b.synced = self.durable_version;
        b.lii = Some(states_lii);
        b.found_rows = Some(states_found_rows);
        b.tracking = tracking;
        b.handoff = target_handoff;
        b.parse_context.clone_from(&current);
        b.stmt_ids.clear();
        b.typed.clear();
        if !self.stmts.is_empty()
            && let Some(ctx) = current
        {
            if let Err(e) = self.restore_prepared(i, &ctx).await {
                self.router
                    .counters
                    .prepare_restore_failed
                    .fetch_add(1, Ordering::Relaxed);
                self.retire_backend(i, false).await;
                self.restore_probe_results_on(self.cur, &mut cur_probe)
                    .await
                    .map_err(SwitchError::Source)?;
                return Err(SwitchError::Target(e));
            }
            self.router
                .counters
                .prepare_restore_ok
                .fetch_add(1, Ordering::Relaxed);
        }
        Ok(Some((i, kind, cur_probe)))
    }

    /// Sends `COM_PING` to idle connection `i` and checks for an `OK` reply,
    /// resetting its server-side `wait_timeout` and confirming it can serve.
    async fn ping_backend(&mut self, i: usize) -> bool {
        let b = &mut self.backends[i];
        let deadline = internal_deadline(&b.addr);
        b.conn.reset_seq();
        if send_internal_at(&mut b.conn, &b.addr, "COM_PING", &[cmd::PING], deadline)
            .await
            .is_err()
        {
            return false;
        }
        let Ok(p) = read_internal_at(&mut b.conn, &b.addr, "COM_PING reply", deadline).await else {
            return false;
        };
        let Some(s) = idle_ok_status(&p) else {
            return false;
        };
        self.backends[i].status = s;
        true
    }

    /// Whether backend `i` is behind on values the session states do not
    /// carry: `LAST_INSERT_ID()` (when tracking reports it) or the last
    /// `COM_SET_OPTION`. `FOUND_ROWS()` is caught up only before a command
    /// that may read it (`found_rows_owed`).
    fn catch_up_needed(&self, i: usize) -> bool {
        let b = &self.backends[i];
        let tracked = self.backends[self.cur].tracking && b.tracking;
        (tracked && self.lii.is_some() && b.lii != self.lii)
            || (self.set_option.is_some() && b.option_synced < self.option_version)
    }

    /// Whether backend `i` has `tidb_one_found_rows` and holds another
    /// `FOUND_ROWS()` than the session.
    fn found_rows_owed(&self, i: usize) -> bool {
        let b = &self.backends[i];
        b.found_rows_var && self.found_rows.is_some() && b.found_rows != self.found_rows
    }

    /// The count backend `i`, a server without `tidb_one_found_rows`, must
    /// get before it takes the session.
    fn needs_found_rows_sync(&self, i: usize) -> Option<u64> {
        let b = &self.backends[i];
        self.found_rows
            .filter(|&want| !b.found_rows_var && b.found_rows != Some(want))
    }

    /// Builds pending catch-up commands for connection `i` without mutating
    /// `BackendConn`: `lii`, `found_rows`, and `option_synced` advance only
    /// after `confirm_catch_up` reads and validates each item's full reply.
    fn build_catch_up(
        &self,
        i: usize,
        reads_found_rows: bool,
        include_session_vals: bool,
        include_set_option: bool,
    ) -> Vec<(CatchUp, Vec<u8>)> {
        let b = &self.backends[i];
        let mut items = Vec::new();
        if include_session_vals {
            if b.tracking
                && let Some(v) = self.lii
                && b.lii != Some(v)
            {
                let sql = format!("DO LAST_INSERT_ID({v})");
                items.push((CatchUp::LastInsertId(v), query_packet(sql.as_bytes())));
            }
            if reads_found_rows
                && self.found_rows_owed(i)
                && let Some(v) = self.found_rows
            {
                let sql = format!("SET SESSION tidb_one_found_rows = {v}");
                items.push((CatchUp::FoundRows(v), query_packet(sql.as_bytes())));
            }
        }
        if include_set_option
            && let Some(opt) = &self.set_option
            && b.option_synced < self.option_version
        {
            items.push((CatchUp::SetOption(self.option_version), opt.clone()));
        }
        items
    }

    fn pending_catch_up(&self, i: usize, reads_found_rows: bool) -> Vec<(CatchUp, Vec<u8>)> {
        self.build_catch_up(i, reads_found_rows, true, true)
    }

    /// Re-synchronizes the open connection `i`: `COM_RESET_CONNECTION`,
    /// `SET SESSION_STATES`, and (when `want_handoff`) a pipelined probe for
    /// `tidb_one_txn_handoff` in one write.
    async fn reset_and_apply(
        &mut self,
        i: usize,
        states: &str,
        want_handoff: bool,
    ) -> io::Result<Apply> {
        let probe_fr = self.backends[self.cur].tracking;
        let b = &mut self.backends[i];
        let deadline = internal_deadline(&b.addr);
        b.conn.reset_seq();
        write_internal_at(
            &mut b.conn,
            &b.addr,
            "COM_RESET_CONNECTION",
            &[cmd::RESET_CONNECTION],
            deadline,
        )
        .await?;
        write_states_and_handoff_probe_at(
            &mut b.conn,
            &b.addr,
            states,
            want_handoff,
            probe_fr,
            deadline,
        )
        .await?;
        let reset =
            read_internal_at(&mut b.conn, &b.addr, "COM_RESET_CONNECTION reply", deadline).await?;
        let (applied, handoff_ok, fr_ok) = read_states_and_handoff_probe_at(
            &mut b.conn,
            &b.addr,
            want_handoff,
            probe_fr,
            deadline,
        )
        .await?;
        b.found_rows_var = fr_ok;
        if idle_ok_status(&reset).is_none() {
            return Ok(Apply::ResetRefused);
        }
        if wire::kind(&applied) == PacketKind::Err {
            return Ok(Apply::Rejected(err_text(&applied)));
        }
        b.status =
            idle_ok_status(&applied).ok_or_else(|| other("invalid SET SESSION_STATES reply"))?;
        Ok(Apply::Applied(handoff_ok))
    }

    /// Opens a connection to `addr`, logs in with the session token and
    /// applies `states`, probing `tidb_one_txn_handoff` in the same write
    /// when `want_handoff` is set.
    async fn dial_and_apply(
        &mut self,
        addr: &str,
        token: Option<&[u8]>,
        states: &str,
        want_handoff: bool,
    ) -> io::Result<(usize, bool)> {
        let token = token.ok_or_else(|| other("no session token for a new connection"))?;
        let deadline = internal_deadline(addr);
        let mut conn = dial_at(addr, deadline).await?;
        let greeting = read_internal_at(&mut conn, addr, "backend greeting", deadline).await?;
        let g = wire::Greeting::parse(&greeting).ok_or_else(|| other("bad greeting"))?;
        let caps = self.caps & g.capabilities;
        let db = self.db.as_ref().map(|d| d.as_bytes().to_vec());
        let resp = self
            .hs
            .encode(caps, "tidb_session_token", token, db.as_deref());
        let mut conn = send_login_at(
            conn,
            addr,
            g.capabilities,
            resp,
            self.backend_tls.as_ref(),
            deadline,
        )
        .await?;
        let mut auth_switches = 0usize;
        loop {
            let p = read_internal_at(&mut conn, addr, "session token auth reply", deadline).await?;
            match p.first() {
                Some(0x00) => break,
                Some(0xfe) => {
                    auth_switches += 1;
                    if auth_switches > MAX_TOKEN_AUTH_SWITCHES {
                        return Err(other(format!(
                            "too many session token auth switches from {addr}"
                        )));
                    }
                    // Auth switch: answer with the token again.
                    send_internal_at(
                        &mut conn,
                        addr,
                        "session token auth switch reply",
                        token,
                        deadline,
                    )
                    .await?;
                }
                _ => {
                    return Err(other(format!(
                        "session token rejected by {addr}: {}",
                        err_text(&p)
                    )));
                }
            }
        }
        let probe_fr = self.backends[self.cur].tracking;
        write_states_and_handoff_probe_at(
            &mut conn,
            addr,
            states,
            want_handoff,
            probe_fr,
            deadline,
        )
        .await?;
        let (p, handoff_ok, fr_ok) =
            read_states_and_handoff_probe_at(&mut conn, addr, want_handoff, probe_fr, deadline)
                .await?;
        if wire::kind(&p) != PacketKind::Ok {
            return Err(other(format!(
                "SET SESSION_STATES on {addr}: {}",
                err_text(&p)
            )));
        }
        let st = idle_ok_status(&p).ok_or_else(|| other("invalid SET SESSION_STATES reply"))?;
        let mut fresh = BackendConn::new(
            addr,
            conn,
            g.conn_id,
            st,
            Arc::clone(&self.router),
            Arc::clone(&self.handle),
        );
        fresh.found_rows_var = fr_ok;
        self.backends.push(fresh);
        Ok((self.backends.len() - 1, handoff_ok))
    }

    /// The second column is NULL on servers without session signing certificates.
    async fn show_session_states(&mut self, i: usize) -> io::Result<(String, Option<Vec<u8>>)> {
        let deprecate_eof = self.deprecate_eof();
        let b = &mut self.backends[i];
        let deadline = internal_deadline(&b.addr);
        b.conn.reset_seq();
        send_internal_at(
            &mut b.conn,
            &b.addr,
            "SHOW SESSION_STATES",
            b"\x03SHOW SESSION_STATES",
            deadline,
        )
        .await?;
        let first =
            read_internal_at(&mut b.conn, &b.addr, "SHOW SESSION_STATES header", deadline).await?;
        if wire::kind(&first) == PacketKind::Err {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("SHOW SESSION_STATES: {}", err_text(&first)),
            ));
        }
        let mut pos = 0;
        let ncols = wire::lenenc_int(&first, &mut pos).unwrap_or(0);
        if ncols == 0 || ncols > MAX_SESSION_STATES_COLS {
            return Err(other(format!(
                "invalid SHOW SESSION_STATES column count {ncols} on {}",
                b.addr
            )));
        }
        for _ in 0..ncols {
            read_internal_at(&mut b.conn, &b.addr, "SHOW SESSION_STATES column", deadline).await?;
        }
        if !deprecate_eof {
            read_internal_at(
                &mut b.conn,
                &b.addr,
                "SHOW SESSION_STATES column EOF",
                deadline,
            )
            .await?;
        }
        let mut row = None;
        loop {
            let p =
                read_internal_at(&mut b.conn, &b.addr, "SHOW SESSION_STATES row", deadline).await?;
            match wire::kind(&p) {
                PacketKind::Eof => break,
                PacketKind::Err => {
                    return Err(other(format!("SHOW SESSION_STATES: {}", err_text(&p))));
                }
                _ if row.is_some() => return Err(other("unexpected extra session state row")),
                _ => row = Some(p),
            }
        }
        let row = row.ok_or_else(|| other("no session state row"))?;
        // `SHOW SESSION_STATES` returns one row, setting server-side `LastFoundRows` to 1.
        self.backends[i].found_rows = Some(1);
        decode_session_row(&row)
    }

    // ---- statements -----------------------------------------------------

    async fn on_query(&mut self, pkt: &[u8]) -> io::Result<()> {
        let pending = self.pending_handoff.take();
        let c = self.classify_cached(&pkt[1..]);
        if let Some(k) = c.kill {
            return self.on_kill(k).await;
        }
        let mut boundary_outcome = None;
        if let Some(h) = pending {
            if !matches!(c.kind, Kind::Begin | Kind::Commit | Kind::Rollback) {
                let target = self.route(&c, self.db.as_deref(), None).0;
                match self.plan_handoff(target, &c, false) {
                    Ok(addr) => return self.hand_off(addr, h, pkt, &c, None).await,
                    Err(outcome) => boundary_outcome = Some(outcome),
                }
            }
        } else if self.at_boundary()
            && !matches!(c.kind, Kind::Begin | Kind::Commit | Kind::Rollback)
        {
            let reads_fr = may_read_found_rows(Some(&c));
            let target = self.route(&c, self.db.as_deref(), None).0;
            boundary_outcome = Some(
                self.route_boundary_target(target, c.prev_dependent, reads_fr)
                    .await?,
            );
        }
        let reads_fr = may_read_found_rows(Some(&c));
        self.send_with_catch_up(pkt, reads_fr).await?;
        self.relay_statement(false, &c, false).await?;
        self.record_boundary_execution(boundary_outcome);
        Ok(())
    }

    /// `KILL [TIDB] [CONNECTION | QUERY] id`: if `id` belongs to a session of
    /// this router, target the connection that runs that session now.
    async fn on_kill(&mut self, k: Kill) -> io::Result<()> {
        let target = kill::lookup(k.id);
        let id = match &target {
            Some(h) => {
                self.router
                    .counters
                    .kill_rewritten
                    .fetch_add(1, Ordering::Relaxed);
                u64::from(h.current().1)
            }
            None => k.id,
        };
        let pending = (!k.query)
            .then(|| target.as_ref().map(SessionHandle::begin_kill))
            .flatten();
        let res = async {
            self.forward(&query_packet(k.sql(id).as_bytes())).await?;
            self.relay_one().await
        }
        .await;
        match res {
            Ok(ok) => {
                if ok && let Some(g) = pending {
                    g.confirm();
                }
                Ok(())
            }
            Err(e) => {
                // Self-kill (`KILL CONNECTION CONNECTION_ID()`) closes this
                // session's own backend socket before TiDB sends an OK reply.
                if let Some(g) = pending
                    && target
                        .as_ref()
                        .is_some_and(|h| Arc::ptr_eq(h, &self.handle))
                    && is_disconnect_error(&e)
                {
                    g.confirm();
                }
                Err(e)
            }
        }
    }

    async fn on_process_kill(&mut self, pkt: &[u8]) -> io::Result<()> {
        let id = pkt
            .get(1..5)
            .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        self.on_kill(Kill {
            query: false,
            tidb: false,
            id: u64::from(id),
        })
        .await
    }

    /// Confirms any pending catch-up commands before writing `pkt`. When no
    /// catch-up is owed, `pkt` is sent directly in a single write (0 extra RTT).
    async fn send_with_catch_up(&mut self, pkt: &[u8], reads_found_rows: bool) -> io::Result<()> {
        let items = self.pending_catch_up(self.cur, reads_found_rows);
        if !items.is_empty() {
            self.confirm_catch_up(self.cur, &items).await?;
        }
        if let Some(from) = self.verify_from.take() {
            self.verify(from).await?;
        }
        self.forward(pkt).await
    }

    /// Coalesces `items` into one TCP flush on connection `i`, then reads and
    /// strictly validates every catch-up reply before advancing `BackendConn`
    /// state or allowing any business packet onto `i`.
    async fn confirm_catch_up(&mut self, i: usize, items: &[(CatchUp, Vec<u8>)]) -> io::Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let was_in_trans = self.backends[i].in_trans();
        let deprecate_eof = self.deprecate_eof();
        let deadline = internal_deadline(&self.backends[i].addr);
        {
            let b = &mut self.backends[i];
            for (what, item) in items {
                b.conn.reset_seq();
                write_internal_at(&mut b.conn, &b.addr, what.label(), item, deadline).await?;
            }
            flush_internal_at(&mut b.conn, &b.addr, "catch-up commands", deadline).await?;
        }
        self.router
            .counters
            .switch_round_trips
            .fetch_add(1, Ordering::Relaxed);
        for (what, _) in items {
            let p = timeout_at(deadline, self.backends[i].conn.read())
                .await
                .map_err(|_| {
                    timed_out(format!(
                        "{} catch-up timed out on {}",
                        what.label(),
                        self.backends[i].addr
                    ))
                })?
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "{} catch-up failed on {}: {e}",
                            what.label(),
                            self.backends[i].addr
                        ),
                    )
                })?;
            let raw_status = match (*what, wire::kind(&p)) {
                (CatchUp::LastInsertId(_) | CatchUp::FoundRows(_), PacketKind::Ok) => {
                    wire::ok_status_strict(&p)
                }
                (CatchUp::SetOption(_), PacketKind::Ok) if deprecate_eof => {
                    wire::ok_status_strict(&p)
                }
                (CatchUp::SetOption(_), PacketKind::Eof) => {
                    if deprecate_eof {
                        wire::ok_status_strict(&p)
                    } else {
                        (p.len() >= 5 && p.len() < 9)
                            .then(|| wire::eof_status(&p, false))
                            .flatten()
                    }
                }
                _ => None,
            };
            let Some(raw_s) = raw_status else {
                return Err(other(format!(
                    "{} catch-up failed on {}: {}",
                    what.label(),
                    self.backends[i].addr,
                    err_text(&p)
                )));
            };
            let clean_s = raw_s & !status::TIDB_ONE_MASK;
            if (clean_s & status::IN_TRANS != 0) != was_in_trans
                || clean_s & status::MORE_RESULTS != 0
            {
                return Err(other(format!(
                    "{} catch-up failed on {}: unexpected server status 0x{clean_s:04x}",
                    what.label(),
                    self.backends[i].addr
                )));
            }
            let b = &mut self.backends[i];
            b.status = clean_s;
            match *what {
                CatchUp::LastInsertId(v) => b.lii = Some(v),
                CatchUp::FoundRows(v) => b.found_rows = Some(v),
                CatchUp::SetOption(ver) => b.option_synced = ver,
            }
        }
        Ok(())
    }

    // ---- transaction handoff --------------------------------------------

    /// Whether the empty transaction on `cur` may move for its first
    /// statement `c` (see the module documentation).
    fn may_hand_off(&self, c: &Classified) -> bool {
        let b = &self.backends[self.cur];
        b.handoff
            && b.in_trans()
            && !self.blocked
            && !self.is_sticky()
            && !c.multi
            && !c.prev_dependent
            && matches!(
                c.kind,
                Kind::Select | Kind::Insert | Kind::Update | Kind::Delete
            )
    }

    /// Whether the transaction may move to `addr`. An open connection there
    /// must have handoff on: the `SET` that arms the start TS must not fail,
    /// or nothing would keep the statement from running outside the
    /// transaction if `BEGIN` failed too. A connection opened for the move
    /// gets the session states of `cur`, which turn handoff on.
    fn may_hand_off_to(&self, addr: &str) -> bool {
        addr != self.backends[self.cur].addr
            && !self.backing_off(addr)
            && !self.router.is_draining(addr)
            && self
                .backends
                .iter()
                .find(|b| b.addr == addr)
                .is_none_or(|b| b.handoff)
    }

    /// Moves the empty transaction `h` that `BEGIN` started on `cur` to
    /// `addr`, where its first statement `pkt` belongs, and runs the statement
    /// there; `exec` is the client statement ID and parameter layout of a
    /// `COM_STMT_EXECUTE`. See the module documentation.
    async fn ready_handoff_target(
        &mut self,
        addr: &str,
        reads_found_rows: bool,
    ) -> io::Result<Result<(Option<(usize, SwitchKind)>, bool), ()>> {
        match self.warm_target(addr, false).await {
            Ok(Some((to, kind))) => {
                let items = self.pending_catch_up(to, reads_found_rows);
                if !items.is_empty()
                    && let Err(e) = self.confirm_catch_up(to, &items).await
                {
                    eprintln!("locality-router: warm handoff catch-up on {addr} failed: {e}");
                    self.retire_backend(to, false).await;
                    self.router
                        .counters
                        .switch_failed
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(Ok((None, false)));
                }
                return Ok(Ok((Some((to, kind)), false)));
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("locality-router: warm handoff to {addr} failed: {e}");
                self.router
                    .counters
                    .switch_failed
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(Ok((None, false)));
            }
        }
        if !self.can_restore_prepared() {
            self.skip_prepare_move();
            return Ok(Err(()));
        }
        if self.found_rows.is_none() {
            self.router
                .counters
                .record_switch_skip(SwitchSkipReason::PrevDependent);
            return Ok(Err(()));
        }
        self.end_txn(self.cur).await?;
        let ready = match self.migrate_to(addr).await {
            Ok(Some((to, kind, mut cur_probe))) => {
                let items = self.pending_catch_up(to, reads_found_rows);
                if !items.is_empty()
                    && let Err(e) = self.confirm_catch_up(to, &items).await
                {
                    eprintln!("locality-router: migrated handoff catch-up on {addr} failed: {e}");
                    self.retire_backend(to, false).await;
                    self.restore_probe_results_on(self.cur, &mut cur_probe)
                        .await?;
                    self.router
                        .counters
                        .switch_failed
                        .fetch_add(1, Ordering::Relaxed);
                    None
                } else {
                    Some((to, kind))
                }
            }
            Ok(None) => None,
            Err(SwitchError::Source(e)) => return Err(e),
            Err(SwitchError::Target(e)) => {
                eprintln!(
                    "locality-router: transaction handoff to {addr} failed, staying on {}: {e}",
                    self.backends[self.cur].addr
                );
                self.router
                    .counters
                    .switch_failed
                    .fetch_add(1, Ordering::Relaxed);
                None
            }
        };
        Ok(Ok((ready, true)))
    }

    #[allow(clippy::too_many_lines)]
    async fn hand_off(
        &mut self,
        addr: String,
        h: Handoff,
        pkt: &[u8],
        c: &Arc<Classified>,
        exec: Option<(u32, Option<(usize, usize)>)>,
    ) -> io::Result<()> {
        let start = Instant::now();
        // `verify` runs `SHOW SESSION_STATES`, which an open transaction refuses.
        self.verify_from = None;
        // Ready the target. One that needs the session states gets them only
        // after the empty transaction on `cur` is rolled back.
        let reads_fr = may_read_found_rows(Some(c));
        let Ok((ready, ended)) = self.ready_handoff_target(&addr, reads_fr).await? else {
            return self.run_in_place(h, pkt, c, exec, false).await;
        };
        let Some((to, kind)) = ready else {
            self.back_off(&addr);
            self.router
                .counters
                .txn_handoff_failed
                .fetch_add(1, Ordering::Relaxed);
            return self.run_in_place(h, pkt, c, exec, ended).await;
        };
        if !self.backends[to].handoff {
            // Target backend does not support transaction handoff (e.g. an
            // un-upgraded server during a rolling upgrade); keep it warm for
            // normal autocommit routing and resume this transaction on `cur`
            // without sending un-armed `BEGIN` + DML to `to`.
            self.router
                .counters
                .record_switch_skip(SwitchSkipReason::HandoffIneligible);
            self.router
                .counters
                .txn_handoff_failed
                .fetch_add(1, Ordering::Relaxed);
            return self.run_in_place(h, pkt, c, exec, ended).await;
        }
        let from = self.cur;
        self.cur = to;
        let began = self.prepare_begin_at(h, reads_fr).await;
        if !matches!(began, Ok(true)) {
            // Zero business packets were sent to `to`; safe to fall back to `from`.
            self.cur = from;
            if let Err(e) = began {
                eprintln!("locality-router: transaction handoff to {addr} failed: {e}");
                self.retire_backend(to, false).await;
            }
            self.back_off(&addr);
            self.router
                .counters
                .txn_handoff_failed
                .fetch_add(1, Ordering::Relaxed);
            return self.run_in_place(h, pkt, c, exec, ended).await;
        }
        let mut moved = pkt.to_vec();
        if let Some((id, layout)) = exec {
            self.map_stmt_id(&mut moved);
            self.ensure_execute_types(id, layout, &mut moved);
        }
        self.enter(to, kind, start);
        self.backoff.remove(&addr);
        // Roll back the empty transaction left on `from` while the statement
        // runs on `to`; read the reply after relaying the statement's result.
        let rollback = if ended {
            None
        } else {
            let b = &mut self.backends[from];
            b.conn.reset_seq();
            Some(send_internal(&mut b.conn, &b.addr, "ROLLBACK", &query_packet(b"ROLLBACK")).await)
        };
        // Point of no replay: once writing `moved` to `to` begins, any write,
        // flush, disconnect, or truncated-response error is ambiguous and MUST
        // terminate the session without ever replaying `pkt` onto `from`.
        let biz_result = async {
            self.forward(&moved).await?;
            self.relay_statement(false, c, exec.is_some()).await?;
            Ok::<(), io::Error>(())
        }
        .await;
        if let Err(e) = biz_result {
            if let Some(sent) = rollback
                && (sent.is_err() || self.finish_rollback(from).await.is_err())
            {
                self.retire_backend(from, false).await;
            }
            if let Some(other_idx) = (0..self.backends.len()).find(|&idx| idx != self.cur) {
                let dead_to = self.cur;
                self.cur = other_idx;
                self.retire_backend(dead_to, false).await;
            }
            return Err(e);
        }
        self.router
            .counters
            .txn_handoff
            .fetch_add(1, Ordering::Relaxed);
        self.record_boundary_execution(Some(BoundaryRouteOutcome::Switched));
        if let Some((id, _)) = exec {
            self.long_data.remove(&id);
            self.open_cursors.remove(&id);
        }
        if let Some(sent) = rollback {
            let result = match sent {
                Ok(()) => self.finish_rollback(from).await,
                Err(e) => Err(e),
            };
            if let Err(e) = result {
                eprintln!(
                    "locality-router: retiring source {} after failed rollback: {e}",
                    self.backends[from].addr
                );
                self.retire_backend(from, false).await;
            }
        }
        Ok(())
    }

    /// Rolls back the empty transaction on connection `i`.
    async fn end_txn(&mut self, i: usize) -> io::Result<()> {
        let deadline = internal_deadline(&self.backends[i].addr);
        let b = &mut self.backends[i];
        b.conn.reset_seq();
        send_internal_at(
            &mut b.conn,
            &b.addr,
            "ROLLBACK",
            &query_packet(b"ROLLBACK"),
            deadline,
        )
        .await?;
        self.finish_rollback_at(i, deadline).await
    }

    /// Before reusing either handoff connection, confirm that `ROLLBACK`
    /// left neither a transaction nor unread results on it.
    async fn finish_rollback(&mut self, i: usize) -> io::Result<()> {
        let deadline = internal_deadline(&self.backends[i].addr);
        self.finish_rollback_at(i, deadline).await
    }

    async fn finish_rollback_at(&mut self, i: usize, deadline: TokioInstant) -> io::Result<()> {
        let b = &mut self.backends[i];
        let p = read_internal_at(&mut b.conn, &b.addr, "ROLLBACK reply", deadline).await?;
        b.status = idle_ok_status(&p).ok_or_else(|| {
            other(format!(
                "invalid ROLLBACK reply on {}: {}",
                b.addr,
                err_text(&p)
            ))
        })?;
        Ok(())
    }

    /// Arms `h.start_ts` and starts `h.begin` on `cur` in one flush WITHOUT
    /// sending any business statement, confirming both replies first. Returns
    /// `Ok(true)` only when `cur` is confirmed inside a transaction at
    /// `h.start_ts`; on `Ok(false)`, `cur` has been cleanly rolled back or
    /// disarmed with zero business statements executed.
    #[allow(clippy::too_many_lines)]
    async fn prepare_begin_at(&mut self, h: Handoff, reads_found_rows: bool) -> io::Result<bool> {
        let cur = self.cur;
        let items = self.pending_catch_up(cur, reads_found_rows);
        if !items.is_empty() {
            self.confirm_catch_up(cur, &items).await?;
        }
        let deadline = internal_deadline(&self.backends[cur].addr);
        let arm =
            query_packet(format!("SET SESSION tidb_one_txn_start_ts = {}", h.start_ts).as_bytes());
        let begin_pkt = query_packet(h.begin.as_bytes());
        {
            let b = &mut self.backends[cur];
            for item in [&arm, &begin_pkt] {
                b.conn.reset_seq();
                write_internal_at(
                    &mut b.conn,
                    &b.addr,
                    "transaction handoff setup",
                    item,
                    deadline,
                )
                .await?;
            }
            flush_internal_at(&mut b.conn, &b.addr, "transaction handoff setup", deadline).await?;
        }
        self.router
            .counters
            .switch_round_trips
            .fetch_add(1, Ordering::Relaxed);
        let b = &mut self.backends[cur];
        let armed = read_internal_at(
            &mut b.conn,
            &b.addr,
            "tidb_one_txn_start_ts reply",
            deadline,
        )
        .await?;
        let began = read_internal_at(&mut b.conn, &b.addr, "BEGIN reply", deadline).await?;
        if !matches!(wire::kind(&armed), PacketKind::Ok | PacketKind::Err)
            || !matches!(wire::kind(&began), PacketKind::Ok | PacketKind::Err)
        {
            return Err(other(format!(
                "unexpected packet while arming transaction handoff on {}",
                self.backends[cur].addr
            )));
        }
        let armed_ok = if wire::kind(&armed) == PacketKind::Ok {
            let Some(arm_s) = wire::ok_status_strict(&armed) else {
                return Err(other(format!(
                    "malformed arm OK packet during transaction handoff on {}",
                    self.backends[cur].addr
                )));
            };
            let arm_clean = arm_s & !status::TIDB_ONE_MASK;
            if arm_clean & (status::IN_TRANS | status::MORE_RESULTS) != 0 {
                return Err(other(format!(
                    "unexpected arm status 0x{arm_clean:04x} during transaction handoff on {}",
                    self.backends[cur].addr
                )));
            }
            true
        } else {
            false
        };
        let began_ok = wire::kind(&began) == PacketKind::Ok;
        let mut started = armed_ok;
        if began_ok {
            let Some(s) = wire::ok_status_strict(&began) else {
                return Err(other(format!(
                    "malformed BEGIN OK packet during transaction handoff on {}",
                    self.backends[cur].addr
                )));
            };
            let clean_s = s & !status::TIDB_ONE_MASK;
            if clean_s & status::MORE_RESULTS != 0 {
                return Err(other(format!(
                    "unexpected MORE_RESULTS on BEGIN during transaction handoff on {}",
                    self.backends[cur].addr
                )));
            }
            self.backends[cur].status = clean_s;
            started &= s & status::TIDB_ONE_TXN_START_TS != 0
                && s & status::IN_TRANS != 0
                && wire::ok_last_insert_id(&began) == Some(h.start_ts);
        } else {
            started = false;
        }
        if started {
            return Ok(true);
        }
        if armed_ok && began_ok {
            return Err(other(format!(
                "transaction handoff BEGIN did not confirm start TS {} on {}",
                h.start_ts, self.backends[cur].addr
            )));
        }
        eprintln!(
            "locality-router: transaction handoff on {} failed: {} / {}",
            self.backends[cur].addr,
            if armed_ok {
                "armed".to_owned()
            } else {
                err_text(&armed)
            },
            if wire::kind(&began) == PacketKind::Ok {
                "started at another TS".to_owned()
            } else {
                err_text(&began)
            },
        );
        if !armed_ok {
            // The connection cannot take a start TS; do not try it again.
            self.backends[cur].handoff = false;
        }
        if self.backends[cur].in_trans() {
            self.end_txn(cur).await?;
        } else if armed_ok {
            // A failed `BEGIN` leaves `tidb_one_txn_start_ts` armed on `cur`
            // because no third packet was sent. Disarm it explicitly and retire
            // `cur` on any refusal, timeout, malformed packet, or bad status.
            let b = &mut self.backends[cur];
            let disarm_deadline = internal_deadline(&b.addr);
            b.conn.reset_seq();
            send_internal_at(
                &mut b.conn,
                &b.addr,
                "tidb_one_txn_start_ts disarm",
                &query_packet(b"SET SESSION tidb_one_txn_start_ts = 0"),
                disarm_deadline,
            )
            .await?;
            let p = read_internal_at(
                &mut b.conn,
                &b.addr,
                "tidb_one_txn_start_ts disarm reply",
                disarm_deadline,
            )
            .await?;
            if wire::kind(&p) != PacketKind::Ok {
                return Err(other(format!(
                    "failed to disarm tidb_one_txn_start_ts on {}: {}",
                    b.addr,
                    err_text(&p)
                )));
            }
            let Some(s) = wire::ok_status_strict(&p) else {
                return Err(other(format!(
                    "failed to disarm tidb_one_txn_start_ts on {}: malformed OK packet",
                    b.addr
                )));
            };
            let clean_status = s & !status::TIDB_ONE_MASK;
            if clean_status & (status::IN_TRANS | status::MORE_RESULTS) != 0 {
                return Err(other(format!(
                    "failed to disarm tidb_one_txn_start_ts on {}: unexpected status 0x{clean_status:04x}",
                    b.addr
                )));
            }
            b.status = clean_status;
        }
        Ok(false)
    }

    /// Runs the first statement `pkt` (as the client sent it) of a
    /// transaction that did not move, on `cur`, where it began. If its empty
    /// transaction there was already rolled back (`ended`), it starts again
    /// at the same TS and confirms `BEGIN` before sending `pkt`; if that
    /// fails the session ends without running `pkt` outside the transaction.
    async fn run_in_place(
        &mut self,
        h: Handoff,
        pkt: &[u8],
        c: &Arc<Classified>,
        exec: Option<(u32, Option<(usize, usize)>)>,
        ended: bool,
    ) -> io::Result<()> {
        let reads_fr = may_read_found_rows(Some(c));
        if ended {
            // A successful cold migration leaves SHOW's one row on the
            // source. If the target cannot start the transaction, restore
            // that count before re-arming, even on a pre-variable server.
            if let Some(want) = self.found_rows
                && self.backends[self.cur].found_rows != Some(want)
            {
                self.sync_backend_found_rows(self.cur, want).await?;
            }
            if !self.prepare_begin_at(h, reads_fr).await? {
                return Err(other(
                    "a transaction could not be moved or started again at its start TS",
                ));
            }
        }
        let mut pkt = pkt.to_vec();
        if let Some((id, layout)) = exec {
            self.map_stmt_id(&mut pkt);
            self.ensure_execute_types(id, layout, &mut pkt);
        }
        if ended {
            self.forward(&pkt).await?;
        } else {
            self.send_with_catch_up(&pkt, reads_fr).await?;
        }
        self.relay_statement(false, c, exec.is_some()).await?;
        self.record_boundary_execution(Some(BoundaryRouteOutcome::Fallback));
        if let Some((id, _)) = exec {
            self.long_data.remove(&id);
            self.open_cursors.remove(&id);
        }
        Ok(())
    }

    // ---- relaying ------------------------------------------------------

    async fn forward(&mut self, pkt: &[u8]) -> io::Result<()> {
        let b = &mut self.backends[self.cur].conn;
        b.reset_seq();
        b.send(pkt).await
    }

    /// Reads the server status of a status-bearing packet, records what
    /// tidb-one tracking reports (with `record`), and removes the tracking
    /// bits from the packet.
    fn take_status(&mut self, p: &mut Vec<u8>, ok_form: bool, record: bool) -> Option<u16> {
        let s = if ok_form {
            wire::ok_status(p)
        } else {
            wire::eof_status(p, false)
        }?;
        if !self.backends[self.cur].tracking {
            if record && ok_form {
                self.observed.header_lii = wire::ok_last_insert_id(p).unwrap_or(0);
            }
            if record {
                self.observed.more_results |= s & status::MORE_RESULTS != 0;
            }
            return Some(s);
        }
        if record {
            let o = &mut self.observed;
            o.status_seen = true;
            o.multiple_or_non_ok |= s & status::MORE_RESULTS != 0;
            o.more_results |= s & status::MORE_RESULTS != 0;
            o.changed |= s & status::SESSION_STATE_CHANGED != 0;
            o.blocked = s & status::TIDB_ONE_UNMIGRATABLE != 0;
            if s & status::TIDB_ONE_LAST_INSERT_ID != 0 {
                o.lii = wire::ok_last_insert_id(p).filter(|_| ok_form);
                o.lii_unknown = o.lii.is_none();
            } else if s & status::SESSION_STATE_CHANGED != 0 {
                // A later LAST_INSERT_ID(0) only advertises a state change.
                // Let the session snapshot win over any earlier nonzero ID.
                o.lii = None;
            }
            if s & status::TIDB_ONE_TXN_START_TS != 0 && ok_form {
                o.start_ts = wire::ok_last_insert_id(p);
            }
        }
        if s & status::TIDB_ONE_TXN_START_TS != 0 && ok_form {
            // The start TS is for the router; the client sees no insert ID.
            wire::clear_ok_last_insert_id(p);
        }
        let stripped = s & !status::TIDB_ONE_MASK;
        if stripped != s {
            wire::set_terminator_status(p, ok_form, stripped);
        }
        Some(stripped)
    }

    /// Applies what the last statement reported to the session state.
    fn after_statement(&mut self, c: &Classified, was_in_trans: bool, is_stmt_execute: bool) {
        let o = std::mem::take(&mut self.observed);
        let cur = self.cur;
        // Conservative hint only. The session snapshot decides whether
        // there are live named statements before a full restore.
        self.maybe_named |= c.may_prepare;
        if o.multiple_or_non_ok && o.start_ts.is_some() {
            self.router
                .counters
                .handoff_multi_result
                .fetch_add(1, Ordering::Relaxed);
        }
        // A start TS only describes the BEGIN that emitted it. A later
        // result in the same COM_QUERY may already have written data, even
        // when the classifier saw only BEGIN. Never roll back that source.
        self.pending_handoff = match (c.handoff_begin, o.start_ts) {
            (Some(begin), Some(start_ts))
                if !c.multi
                    && !o.multiple_or_non_ok
                    && !o.err
                    && !o.blocked
                    && start_ts != 0
                    && self.backends[cur].handoff
                    && self.backends[cur].in_trans() =>
            {
                Some(Handoff { start_ts, begin })
            }
            _ => None,
        };
        // `LastFoundRows` tracking: single non-cursor result sets count exact
        // row packets; OK statements and errors leave `LastFoundRows`
        // untouched, as TiDB sets it only when a result set completes;
        // multi-statement/multi-result commands, cursors, `LOCAL INFILE`, or
        // direct `SESSION_STATES`/`PREPARE` commands mark it unknown until the
        // next result set or `SHOW SESSION_STATES` snapshot. A client SET can
        // also assign tidb_one_found_rows directly. `may_read_found_rows`
        // covers each command that marks it unknown, so a connection that
        // owed the value got it first.
        if o.found_rows_uncertain
            || o.more_results
            || c.multi
            || c.may_prepare
            || (c.kind == Kind::Other && c.prev_dependent && o.found_rows.is_none())
        {
            self.found_rows = None;
            self.backends[cur].found_rows = None;
        } else if o.err {
            // TiDB keeps LastFoundRows when a statement fails, even after
            // some rows were sent.
        } else if let Some(rows) = o.found_rows {
            self.found_rows = Some(rows);
            self.backends[cur].found_rows = Some(rows);
        }
        if self.backends[cur].tracking {
            if o.changed {
                self.router
                    .counters
                    .state_changed
                    .fetch_add(1, Ordering::Relaxed);
            }
            // ERR has no status. A SET/USE/DROP/ALTER/EXECUTE/uncertain statement
            // can also disable tracking or mutate parser inputs without setting
            // the flag, whereas pure SELECT/DML/txn batches never disable
            // tracking or alter parser-affecting session variables.
            if o.changed || (c.dirty && (o.err || c.may_change_parse_context)) {
                self.bump_durable();
            }
            if let Some(v) = o.lii {
                self.lii = Some(v);
                self.backends[cur].lii = Some(v);
            } else if o.lii_unknown || o.changed {
                // `LAST_INSERT_ID(0)` reports `SESSION_STATE_CHANGED` without
                // setting `TIDB_ONE_LAST_INSERT_ID`; clear the cached value so
                // `SHOW SESSION_STATES` refreshes it before the next switch.
                self.lii = None;
                self.backends[cur].lii = None;
                if !o.changed {
                    self.bump_durable();
                }
            }
            if o.status_seen {
                self.blocked = o.blocked;
            }
        } else {
            if c.dirty || (c.kind == Kind::Insert && o.header_lii != 0) {
                // Without tracking, an auto-increment insert may change
                // LAST_INSERT_ID(); the session states carry it.
                self.bump_durable();
            }
            if !o.err {
                // In TiDB, binary-protocol `COM_STMT_EXECUTE` runs through
                // `ExecutePreparedStmt` -> `OnExecutePreparedStmt`, which consumes
                // `tx_read_ts` on any successful read-only execution (even `SELECT 1`),
                // whereas a bare `COMMIT` / `ROLLBACK` only consumes when ending an
                // active transaction (`was_in_trans`).
                let consumes = c.consumes_one_shot
                    || (is_stmt_execute && !matches!(c.kind, Kind::Commit | Kind::Rollback));
                if c.one_shot_txn {
                    self.blocked = true;
                } else if !self.backends[cur].in_trans() && (was_in_trans || consumes) {
                    self.blocked = false;
                }
            }
        }
    }

    /// Relays one response packet (OK or ERR) of a non-statement command.
    /// Returns whether it was not an error.
    async fn relay_one(&mut self) -> io::Result<bool> {
        let deprecate_eof = self.deprecate_eof();
        let mut p = self.backends[self.cur].conn.read().await?;
        let k = wire::kind(&p);
        if matches!(k, PacketKind::Ok | PacketKind::Eof)
            && let Some(s) = self.take_status(&mut p, k == PacketKind::Ok || deprecate_eof, false)
        {
            self.backends[self.cur].status = s;
        }
        self.client.send(&p).await?;
        Ok(k != PacketKind::Err)
    }

    async fn relay_until_eof(&mut self) -> io::Result<bool> {
        let deprecate_eof = self.deprecate_eof();
        let ok = loop {
            let mut p = self.backends[self.cur].conn.read().await?;
            match wire::kind(&p) {
                PacketKind::Eof => {
                    if let Some(s) = self.take_status(&mut p, deprecate_eof, false) {
                        self.backends[self.cur].status = s;
                    }
                    self.client.write(&p).await?;
                    break true;
                }
                PacketKind::Err => {
                    self.client.write(&p).await?;
                    break false;
                }
                _ => self.client.write(&p).await?,
            }
        };
        self.client.flush().await?;
        Ok(ok)
    }

    /// Relays the response of a statement and applies what it reported.
    /// Returns whether the response ended without an error.
    async fn relay_statement(
        &mut self,
        cursor: bool,
        c: &Classified,
        is_stmt_execute: bool,
    ) -> io::Result<bool> {
        let was_in_trans = self.backends[self.cur].in_trans();
        self.observed = Observed::default();
        let ok = self.relay_result(cursor, true).await?;
        self.after_statement(c, was_in_trans, is_stmt_execute);
        if ok {
            if let Some(db) = &c.use_db {
                self.db = Some(db.clone());
            } else if let Some(dropped) = &c.drop_db
                && self
                    .db
                    .as_deref()
                    .is_some_and(|cur| cur.eq_ignore_ascii_case(dropped))
            {
                self.db = None;
            }
        }
        Ok(ok)
    }

    /// Relays a full command response (OK, ERR, result sets, LOAD DATA).
    /// Returns whether it ended without an error. A batch may defer the flush.
    async fn relay_result(&mut self, cursor: bool, flush: bool) -> io::Result<bool> {
        let mut p = std::mem::take(&mut self.relay_buf);
        let res = self.relay_result_into(cursor, flush, &mut p).await;
        if p.capacity() > 64 * 1024 {
            p = Vec::with_capacity(4096);
        }
        self.relay_buf = p;
        res
    }

    #[allow(clippy::too_many_lines)]
    async fn relay_result_into(
        &mut self,
        cursor: bool,
        flush: bool,
        p: &mut Vec<u8>,
    ) -> io::Result<bool> {
        let deprecate_eof = self.deprecate_eof();
        let mut ok = true;
        'results: loop {
            self.backends[self.cur].conn.read_into(p).await?;
            let kind = wire::kind(p);
            // A result set terminator may itself have OK format.
            self.observed.multiple_or_non_ok |= kind != PacketKind::Ok;
            match kind {
                PacketKind::Ok | PacketKind::Eof => {
                    let ok_form = kind == PacketKind::Ok || deprecate_eof;
                    let s = self
                        .take_status(p, ok_form, true)
                        .unwrap_or(status::AUTOCOMMIT);
                    self.backends[self.cur].status = s;
                    self.client.write(p).await?;
                    if s & status::MORE_RESULTS != 0 {
                        continue;
                    }
                    break;
                }
                PacketKind::Err => {
                    self.observed.err = true;
                    ok = false;
                    self.client.write(p).await?;
                    break;
                }
                PacketKind::LocalInfile => {
                    self.observed.found_rows_uncertain = true;
                    self.client.write(p).await?;
                    self.client.flush().await?;
                    loop {
                        let data = self.client.read().await?;
                        let b = &mut self.backends[self.cur].conn;
                        b.seq = self.client.seq.wrapping_sub(1);
                        b.write(&data).await?;
                        if data.is_empty() {
                            b.flush().await?;
                            break;
                        }
                    }
                    self.client.seq = self.backends[self.cur].conn.seq;
                }
                PacketKind::Data => {
                    self.client.write(p).await?;
                    let mut pos = 0;
                    let ncols = wire::lenenc_int(p, &mut pos).unwrap_or(0);
                    self.backends[self.cur]
                        .conn
                        .relay_packets_raw(ncols, &mut self.client, p)
                        .await?;
                    if cursor {
                        self.observed.found_rows_uncertain = true;
                    }
                    if !deprecate_eof || cursor {
                        self.backends[self.cur].conn.read_into(p).await?;
                        // Under `DEPRECATE_EOF`, TiDB terminates cursor column
                        // metadata with an OK-formatted `0xfe` packet (`>= 7`
                        // bytes, whose `last-insert-id` field can exceed 1 byte),
                        // whereas classic EOF is always 5 bytes.
                        let ok_form = deprecate_eof && p.len() >= 7;
                        let s = self.take_status(p, ok_form, true);
                        self.client.write(p).await?;
                        if let Some(s) = s {
                            self.backends[self.cur].status = s;
                            if cursor && s & status::CURSOR_EXISTS != 0 {
                                break 'results;
                            }
                        }
                    }
                    let mut rows = 0u64;
                    loop {
                        rows += self.backends[self.cur]
                            .conn
                            .relay_buffered_rows_raw(&mut self.client)
                            .await?;
                        self.backends[self.cur].conn.read_into(p).await?;
                        match wire::kind(p) {
                            PacketKind::Eof => {
                                let s = self
                                    .take_status(p, deprecate_eof, true)
                                    .unwrap_or(status::AUTOCOMMIT);
                                self.backends[self.cur].status = s;
                                if !cursor {
                                    self.observed.found_rows = Some(rows);
                                }
                                self.client.write(p).await?;
                                if s & status::MORE_RESULTS != 0 {
                                    continue 'results;
                                }
                                break 'results;
                            }
                            PacketKind::Err => {
                                self.observed.err = true;
                                ok = false;
                                self.client.write(p).await?;
                                break 'results;
                            }
                            _ => {
                                rows += 1;
                                self.client.write(p).await?;
                            }
                        }
                    }
                }
            }
        }
        if flush {
            self.client.flush().await?;
        }
        Ok(ok)
    }

    // ---- prepared statements ---------------------------------------------

    async fn on_prepare(&mut self, pkt: &[u8]) -> io::Result<()> {
        let entry = self.classify_cached(&pkt[1..]);
        let context = match self.prepare_context(self.cur).await {
            Ok(ctx) => ctx,
            Err(e) if e.kind() == io::ErrorKind::Unsupported => None,
            Err(e) => return Err(e),
        };
        self.forward(pkt).await?;
        let mut first = self.backends[self.cur].conn.read().await?;
        if wire::kind(&first) != PacketKind::Ok || first.len() < 9 {
            return self.client.send(&first).await;
        }
        let backend_id = stmt_id(&first).unwrap_or(0);
        let ncols = usize::from(u16::from_le_bytes([first[5], first[6]]));
        let nparams = usize::from(u16::from_le_bytes([first[7], first[8]]));
        let client_id = self.alloc_client_stmt_id();
        set_stmt_id(&mut first, client_id);
        self.client.write(&first).await?;
        self.relay_prepare_defs(nparams, ncols).await?;
        self.client.flush().await?;
        self.backends[self.cur]
            .stmt_ids
            .insert(client_id, backend_id);
        self.stmts.insert(
            client_id,
            Stmt {
                db: context
                    .as_ref()
                    .map(|ctx| ctx.db.to_lowercase())
                    .or_else(|| self.db.clone()),
                context,
                sql: pkt[1..].to_vec(),
                version: self.durable_version,
                entry,
                num_params: nparams,
                num_columns: ncols,
                types: None,
            },
        );
        Ok(())
    }

    fn alloc_client_stmt_id(&mut self) -> u32 {
        next_client_stmt_id(&mut self.next_stmt_id, &self.stmts)
    }

    /// Relays parameter and column definitions of a prepare response.
    async fn relay_prepare_defs(&mut self, nparams: usize, ncols: usize) -> io::Result<()> {
        let deprecate_eof = self.deprecate_eof();
        for n in [nparams, ncols] {
            for _ in 0..n {
                let p = self.backends[self.cur].conn.read().await?;
                self.client.write(&p).await?;
            }
            if n > 0 && !deprecate_eof {
                let mut p = self.backends[self.cur].conn.read().await?;
                self.take_status(&mut p, false, false);
                self.client.write(&p).await?;
            }
        }
        Ok(())
    }

    /// Rewrites the client statement ID in `pkt` to the current backend's.
    fn map_stmt_id(&self, pkt: &mut [u8]) {
        if let Some(id) = stmt_id(pkt)
            && let Some(&backend_id) = self.backends[self.cur].stmt_ids.get(&id)
        {
            set_stmt_id(pkt, backend_id);
        }
    }

    fn ensure_execute_types(&mut self, id: u32, layout: Option<(usize, usize)>, pkt: &mut Vec<u8>) {
        // A connection that has not seen this statement's parameter types
        // needs them even when the client omitted them.
        let Some((at, n)) = layout else {
            return;
        };
        let cur = &mut self.backends[self.cur];
        if pkt.get(at) == Some(&1) {
            // Only mark typed when the full type block is present; truncated
            // packets are rejected by TiDB before storing parameter types.
            if pkt.get(at + 1..at + 1 + 2 * n).is_some() && !cur.typed.contains(&id) {
                cur.typed.insert(id);
            }
        } else if pkt.get(at) == Some(&0)
            && !cur.typed.contains(&id)
            && let Some(types) = self.stmts.get(&id).and_then(|st| st.types.as_deref())
            && types.len() == 2 * n
        {
            pkt[at] = 1;
            pkt.splice((at + 1)..=at, types.iter().copied());
            cur.typed.insert(id);
        }
    }

    fn can_pipeline_execute(&self, cursor: bool, entry: Option<&Classified>) -> bool {
        // A pipelined batch carries no catch-up, and any command in it after
        // the first may read FOUND_ROWS().
        !cursor
            && !self.is_sticky()
            && self.backends[self.cur].in_trans()
            && !self.catch_up_needed(self.cur)
            && !self.found_rows_owed(self.cur)
            && self.verify_from.is_none()
            && matches!(
                entry.map(|c| c.kind),
                Some(Kind::Select | Kind::Insert | Kind::Update | Kind::Delete)
            )
            && self
                .client
                .peek_buffered_packet()
                .is_some_and(|p| matches!(p.first(), Some(&cmd::STMT_EXECUTE | &cmd::QUERY)))
    }

    /// The backend for executing client statement `id` (classified as `c`)
    /// with the parameters in `pkt`.
    fn route_execute(
        &self,
        id: u32,
        pkt: &[u8],
        layout: Option<(usize, usize)>,
        c: &Classified,
    ) -> RouteTarget {
        let stmt = &self.stmts[&id];
        let types = stmt.types.as_deref();
        let utf8_client = is_utf8_collation(self.hs.collation);
        let values = layout
            .and_then(|(at, n)| route_params_fast(pkt, at, n, types, c.max_param, utf8_client));
        let (target, _) = self.route(
            c,
            stmt.db.as_deref(),
            values.as_ref().map(InlineBuf::as_slice),
        );
        target
    }

    async fn on_execute(&mut self, pkt: &mut Vec<u8>) -> io::Result<()> {
        let pending = self.pending_handoff.take();
        if pkt.len() < 10 {
            self.forward(pkt).await?;
            self.relay_result(false, true).await?;
            return Ok(());
        }
        let id = stmt_id(pkt).unwrap_or(0);
        if !self.stmts.contains_key(&id) {
            return self.reply_unknown_stmt(id, "stmt_execute").await;
        }
        let cursor = pkt[5] != 0;
        let mut layout = None; // (bound_flag_at, num_params)
        let mut types_changed = false;
        if let Some(st) = self.stmts.get_mut(&id)
            && st.num_params > 0
        {
            let at = 10 + st.num_params.div_ceil(8);
            if pkt.get(at) == Some(&1)
                && let Some(t) = pkt.get(at + 1..at + 1 + 2 * st.num_params)
                && st.types.as_deref() != Some(t)
            {
                st.types = Some(t.to_vec());
                types_changed = true;
            }
            layout = Some((at, st.num_params));
        }
        if types_changed {
            // Other warm backends still hold the previous parameter types; clear
            // them so a subsequent `bound == 0` execute re-injects the new types.
            for b in &mut self.backends {
                b.typed.remove(&id);
            }
        }
        let entry = self.stmts.get(&id).map(|st| Arc::clone(&st.entry));
        let reads_fr = cursor || may_read_found_rows(entry.as_deref());
        let mut boundary_outcome = None;
        if let (Some(h), Some(c)) = (pending, &entry) {
            if !matches!(c.kind, Kind::Begin | Kind::Commit | Kind::Rollback) {
                let target = self.route_execute(id, pkt, layout, c);
                match self.plan_handoff(target, c, cursor) {
                    Ok(addr) => {
                        let c = Arc::clone(c);
                        return self.hand_off(addr, h, pkt, &c, Some((id, layout))).await;
                    }
                    Err(outcome) => boundary_outcome = Some(outcome),
                }
            }
        } else if self.at_boundary()
            && let Some(c) = &entry
            && !matches!(c.kind, Kind::Begin | Kind::Commit | Kind::Rollback)
        {
            let target = self.route_execute(id, pkt, layout, c);
            boundary_outcome = Some(
                self.route_boundary_target(target, c.prev_dependent, reads_fr)
                    .await?,
            );
        }
        self.map_stmt_id(pkt);
        self.ensure_execute_types(id, layout, pkt);
        let items = self.pending_catch_up(self.cur, reads_fr);
        if !items.is_empty() {
            self.confirm_catch_up(self.cur, &items).await?;
        }
        if self.can_pipeline_execute(cursor, entry.as_deref()) {
            return self
                .execute_pipelined_batch(pkt, entry, boundary_outcome)
                .await;
        }
        if let Some(from) = self.verify_from.take() {
            self.verify(from).await?;
        }
        self.forward(pkt).await?;
        self.long_data.remove(&id);
        let ok = match entry {
            Some(c) => self.relay_statement(cursor, &c, true).await?,
            None => self.relay_result(cursor, true).await?,
        };
        self.record_boundary_execution(boundary_outcome);
        if cursor && ok && self.backends[self.cur].status & status::CURSOR_EXISTS != 0 {
            self.open_cursors.insert(id);
        } else {
            self.open_cursors.remove(&id);
        }
        Ok(())
    }

    /// Consumes and writes the next eligible buffered packet to `cur` as part
    /// of a pipelined in-transaction batch. Returns
    /// `Ok(Some((resp_seq, class, is_stmt_execute, stop)))` when a packet was
    /// staged, or `Ok(None)` when the batch must end before it.
    async fn try_stage_pipelined(
        &mut self,
        pkt: &mut Vec<u8>,
        total_bytes: &mut usize,
    ) -> io::Result<Option<(u8, Option<Arc<Classified>>, bool, bool)>> {
        let Some(peek) = self.client.peek_buffered_packet() else {
            return Ok(None);
        };
        if *total_bytes + peek.len() + 4 > MAX_PIPELINE_BYTES {
            return Ok(None);
        }
        match peek.first() {
            Some(&cmd::STMT_EXECUTE) => {
                if peek.len() < 10 || peek[5] != 0 {
                    return Ok(None);
                }
                let next_id = stmt_id(peek).unwrap_or(0);
                let Some(&backend_id) = self.backends[self.cur].stmt_ids.get(&next_id) else {
                    return Ok(None);
                };
                let Some(st) = self.stmts.get(&next_id) else {
                    return Ok(None);
                };
                // Only batch pure DML (continuing) or explicit COMMIT/ROLLBACK (stopping);
                // never batch prepared DDL/SET/BEGIN/USE/KILL/Other that could implicitly
                // commit or alter transaction boundaries.
                let stop = match st.entry.kind {
                    Kind::Select | Kind::Insert | Kind::Update | Kind::Delete => false,
                    Kind::Commit | Kind::Rollback => true,
                    _ => return Ok(None),
                };
                let num_params = st.num_params;
                let next_entry = Arc::clone(&st.entry);
                let at = 10 + num_params.div_ceil(8);
                if num_params > 0 {
                    match peek.get(at) {
                        Some(&1) if peek.len() >= at + 1 + 2 * num_params => {}
                        Some(&0) if self.backends[self.cur].typed.contains(&next_id) => {}
                        _ => return Ok(None),
                    }
                }
                self.client.reset_seq();
                self.client.read_into(pkt).await?;
                let resp_seq = self.client.seq;
                if num_params > 0 && pkt.get(at) == Some(&1) {
                    let mut types_changed = false;
                    if let Some(st) = self.stmts.get_mut(&next_id)
                        && let Some(t) = pkt.get(at + 1..at + 1 + 2 * num_params)
                        && st.types.as_deref() != Some(t)
                    {
                        st.types = Some(t.to_vec());
                        types_changed = true;
                    }
                    if types_changed {
                        for b in &mut self.backends {
                            b.typed.remove(&next_id);
                        }
                    }
                    self.backends[self.cur].typed.insert(next_id);
                }
                set_stmt_id(pkt, backend_id);
                let b = &mut self.backends[self.cur].conn;
                b.reset_seq();
                b.write(pkt).await?;
                *total_bytes += pkt.len() + 4;
                Ok(Some((resp_seq, Some(next_entry), true, stop)))
            }
            Some(&cmd::QUERY) => {
                let mut sql_buf = [0u8; 64];
                let sql_len = peek.len().saturating_sub(1);
                if sql_len == 0 || sql_len > sql_buf.len() {
                    return Ok(None);
                }
                sql_buf[..sql_len].copy_from_slice(&peek[1..]);
                let c = self.classify_cached(&sql_buf[..sql_len]);
                if !matches!(c.kind, Kind::Commit | Kind::Rollback)
                    || c.dirty
                    || c.kill.is_some()
                    || c.use_db.is_some()
                {
                    return Ok(None);
                }
                self.client.reset_seq();
                self.client.read_into(pkt).await?;
                let resp_seq = self.client.seq;
                let b = &mut self.backends[self.cur].conn;
                b.reset_seq();
                b.write(pkt).await?;
                *total_bytes += pkt.len() + 4;
                Ok(Some((resp_seq, Some(c), false, true)))
            }
            _ => Ok(None),
        }
    }

    /// Forwards an already-prepared in-transaction `COM_STMT_EXECUTE` together
    /// with any complete, eligible packets already buffered from a pipelined
    /// client (`COM_STMT_EXECUTE` and trailing `COMMIT`/`ROLLBACK`) in one
    /// backend write/flush, coalescing already-buffered backend responses while
    /// flushing promptly whenever the backend has not yet sent the next reply.
    async fn execute_pipelined_batch(
        &mut self,
        pkt: &mut Vec<u8>,
        first_entry: Option<Arc<Classified>>,
        boundary_outcome: Option<BoundaryRouteOutcome>,
    ) -> io::Result<()> {
        let mut items: Vec<(u8, Option<Arc<Classified>>, bool)> = Vec::with_capacity(16);
        let mut total_bytes = pkt.len() + 4;
        {
            let b = &mut self.backends[self.cur].conn;
            b.reset_seq();
            b.write(pkt).await?;
        }
        items.push((self.client.seq, first_entry, true));

        while items.len() < MAX_PIPELINE_PACKETS {
            let Some((resp_seq, entry, is_exec, stop)) =
                self.try_stage_pipelined(pkt, &mut total_bytes).await?
            else {
                break;
            };
            items.push((resp_seq, entry, is_exec));
            if stop {
                break;
            }
        }

        self.backends[self.cur].conn.flush().await?;
        let count = items.len();
        for (idx, (resp_seq, classified, is_exec)) in items.into_iter().enumerate() {
            self.client.seq = resp_seq;
            let was_in_trans = self.backends[self.cur].in_trans();
            self.observed = Observed::default();
            if let Err(e) = self.relay_result(false, false).await {
                if idx > 0 {
                    let _ = self.client.flush().await;
                }
                return Err(e);
            }
            if idx == 0 {
                self.record_boundary_execution(boundary_outcome);
            }
            if let Some(c) = classified {
                self.after_statement(&c, was_in_trans, is_exec);
            }
            if idx + 1 < count && !self.backends[self.cur].conn.has_buffered_data() {
                self.client.flush().await?;
            }
        }
        self.client.flush().await
    }

    async fn on_close(&mut self, pkt: &[u8]) -> io::Result<()> {
        let Some(id) = stmt_id(pkt) else {
            return Ok(());
        };
        self.stmts.remove(&id);
        self.long_data.remove(&id);
        self.open_cursors.remove(&id);
        // Close it on every connection that prepared it; no response. A
        // noncurrent connection that closed while idle (`wait_timeout`,
        // restart) is retired so it cannot disconnect the active client.
        let mut i = 0;
        while i < self.backends.len() {
            let Some(backend_id) = self.backends[i].stmt_ids.remove(&id) else {
                i += 1;
                continue;
            };
            self.backends[i].typed.remove(&id);
            if i != self.cur && !self.backends[i].conn.is_idle_open() {
                self.router
                    .counters
                    .stale_conns
                    .fetch_add(1, Ordering::Relaxed);
                self.retire_backend(i, false).await;
                continue;
            }
            let mut p = pkt.to_vec();
            set_stmt_id(&mut p, backend_id);
            let b = &mut self.backends[i];
            b.conn.reset_seq();
            let send_res = if i == self.cur {
                b.conn.send(&p).await
            } else {
                send_internal(&mut b.conn, &b.addr, "COM_STMT_CLOSE", &p).await
            };
            if let Err(e) = send_res {
                if i == self.cur {
                    return Err(e);
                }
                self.router
                    .counters
                    .stale_conns
                    .fetch_add(1, Ordering::Relaxed);
                self.retire_backend(i, false).await;
                continue;
            }
            i += 1;
        }
        Ok(())
    }

    async fn on_stmt_reset(&mut self, pkt: &mut [u8]) -> io::Result<()> {
        if let Some(id) = stmt_id(pkt)
            && !self.stmts.contains_key(&id)
        {
            return self.reply_unknown_stmt(id, "stmt_reset").await;
        }
        let id = stmt_id(pkt).unwrap_or(0);
        self.map_stmt_id(pkt);
        self.forward(pkt).await?;
        if self.relay_one().await? {
            self.long_data.remove(&id);
            self.open_cursors.remove(&id);
        }
        Ok(())
    }

    async fn on_long_data(&mut self, pkt: &mut [u8]) -> io::Result<()> {
        // `COM_STMT_SEND_LONG_DATA` has no response; for a malformed packet or
        // a statement the client does not have, drop it (`TiDB` would answer
        // with an error packet nobody reads, shifting every later response by
        // one).
        if pkt.len() < 7 {
            return Ok(());
        }
        let Some(id) = stmt_id(pkt).filter(|id| self.stmts.contains_key(id)) else {
            return Ok(());
        };
        // Long data lives on one connection until the statement executes,
        // resets, or closes.
        self.long_data.insert(id);
        self.map_stmt_id(pkt);
        self.forward(pkt).await
    }

    async fn on_fetch(&mut self, pkt: &mut [u8]) -> io::Result<()> {
        let id = stmt_id(pkt);
        if let Some(id) = id
            && !self.stmts.contains_key(&id)
        {
            return self.reply_unknown_stmt(id, "stmt_fetch").await;
        }
        self.map_stmt_id(pkt);
        self.forward(pkt).await?;
        self.found_rows = None;
        self.backends[self.cur].found_rows = None;
        let ok = self.relay_until_eof().await?;
        if let Some(id) = id
            && (!ok || self.backends[self.cur].status & status::CURSOR_EXISTS == 0)
        {
            self.open_cursors.remove(&id);
        }
        Ok(())
    }

    /// Answers a command for a statement ID the client never got or already
    /// closed with `TiDB`'s error, without forwarding it. Statement IDs are
    /// the router's own: on a backend the same number may name another
    /// statement, which would then run with the client's parameters.
    async fn reply_unknown_stmt(&mut self, id: u32, command: &str) -> io::Result<()> {
        let msg = format!("Unknown prepared statement handler ({id}) given to {command}");
        self.client
            .send(&wire::err_packet(ER_UNKNOWN_STMT_HANDLER, b"HY000", &msg))
            .await
    }

    async fn on_change_user(&mut self, pkt: &[u8]) -> io::Result<()> {
        let parsed = parse_change_user(pkt, self.caps & cap::SECURE_CONNECTION != 0);
        let cur = self.cur;
        self.forward(pkt).await?;
        let accepted = loop {
            let p = self.backends[cur].conn.read().await?;
            self.client.seq = self.backends[cur].conn.seq.wrapping_sub(1);
            self.client.send(&p).await?;
            match p.first() {
                Some(0x00) => {
                    self.backends[cur].status =
                        wire::ok_status(&p).unwrap_or(status::AUTOCOMMIT) & !status::TIDB_ONE_MASK;
                    break true;
                }
                Some(0xff) => break false,
                Some(0x01) if p.get(1) == Some(&0x03) => {}
                _ => {
                    let reply = self.client.read().await?;
                    self.backends[cur].conn.seq = self.client.seq.wrapping_sub(1);
                    self.backends[cur].conn.send(&reply).await?;
                }
            }
        };
        if !accepted {
            // TiDB restores the previous session context on authentication
            // failure; keep all router mappings, catch-up state and warm
            // connections intact.
            return Ok(());
        }
        if let Some((user, db)) = parsed {
            self.hs.user = user;
            self.db = db;
        }
        // Keep only the current connection; the user changed under it.
        let keep = self.backends.swap_remove(cur);
        for mut b in self.backends.drain(..) {
            if b.conn.is_idle_open() {
                b.conn.reset_seq();
                let _ = send_internal(&mut b.conn, &b.addr, "COM_QUIT", &[cmd::QUIT]).await;
            }
        }
        self.backends.push(keep);
        self.cur = 0;
        self.verify_from = None;
        self.reset_router_state();
        self.enable_tracking(0).await
    }

    // ---- verification ----------------------------------------------------

    async fn probe_and_restore(&mut self, i: usize) -> io::Result<String> {
        let (raw, _) = self.show_session_states(i).await?;
        let mut states = serde_json::from_str(&raw)
            .map_err(|e| other(format!("bad verification session states: {e}")))?;
        self.restore_probe_results_on(i, &mut states).await?;
        Ok(raw)
    }

    /// Compares the session states of backend `from` and the current one
    /// (`--verify-session-states`, for tests), restoring statement result
    /// metadata (`FOUND_ROWS()`, `ROW_COUNT()`, warnings) on both connections
    /// so verification probes never alter user-observable session semantics.
    async fn verify(&mut self, from: usize) -> io::Result<()> {
        let a = match self.probe_and_restore(from).await {
            Ok(raw) => raw,
            Err(e) => {
                eprintln!("locality-router: discarding failed verification source: {e}");
                self.retire_backend(from, false).await;
                self.router
                    .counters
                    .verify_mismatch
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
        };
        let tracked = self.backends[self.cur].found_rows;
        let b = self.probe_and_restore(self.cur).await?;
        // The probe reports what the target really holds.
        let held = self.backends[self.cur].found_rows;
        let counters = &self.router.counters;
        let compare = |states: &str, i: usize| {
            let ids = &self.backends[i].stmt_ids;
            live_states(states, ids)
                .map(|v| by_client_id(v, ids))
                .map(normalize_states)
        };
        let (a, b) = match (compare(&a, from), compare(&b, self.cur)) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
                counters.verify_mismatch.fetch_add(1, Ordering::Relaxed);
                eprintln!("locality-router: invalid session states: {e}");
                return Ok(());
            }
        };
        // The target holds what the router tracked for it, and either the
        // session's count or, on a server with tidb_one_found_rows, another
        // count the next reader gets first. A cold switch has already probed
        // the source, so the session's count dates from before that SHOW.
        let owed = self.backends[self.cur].found_rows_var && self.found_rows.is_some();
        if tracked.is_some_and(|t| Some(t) != held) || (held != self.found_rows && !owed) {
            counters.verify_mismatch.fetch_add(1, Ordering::Relaxed);
            return Err(other("FOUND_ROWS differs after switch"));
        }
        if a == b {
            counters.verify_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            counters.verify_mismatch.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "locality-router: session states differ after switch {} -> {}: {}",
                self.backends[from].addr,
                self.backends[self.cur].addr,
                states_diff(&a, &b)
            );
        }
        Ok(())
    }

    async fn verify_drain_target(
        &mut self,
        to: usize,
        from_raw: &str,
        expected_meta: &Json,
        meta_pkt: &[u8],
        effective_fr: u64,
        effective_lii: u64,
    ) -> io::Result<()> {
        let (to_raw, _) = self.show_session_states(to).await?;
        let to_json: Json = serde_json::from_str(&to_raw)
            .map_err(|e| other(format!("bad drain verification session states: {e}")))?;
        self.reapply_drain_metadata_packet(to, meta_pkt, effective_fr, effective_lii)
            .await?;

        let counters = &self.router.counters;
        let from_ids = &self.backends[self.cur].stmt_ids;
        let to_ids = &self.backends[to].stmt_ids;
        let a = live_states(from_raw, from_ids)
            .map(|v| by_client_id(v, from_ids))
            .map(normalize_states);
        let b = live_states(&to_raw, to_ids)
            .map(|v| by_client_id(v, to_ids))
            .map(normalize_states);
        let (Ok(a), Ok(b)) = (a, b) else {
            counters.verify_mismatch.fetch_add(1, Ordering::Relaxed);
            return Err(other("invalid session states during drain verification"));
        };
        if result_metadata_view(expected_meta) != result_metadata_view(&to_json) {
            counters.verify_mismatch.fetch_add(1, Ordering::Relaxed);
            return Err(other(format!(
                "drain result metadata differs: expected {:?}, got {:?}",
                result_metadata_view(expected_meta),
                result_metadata_view(&to_json)
            )));
        }
        if a == b {
            counters.verify_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            counters.verify_mismatch.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "locality-router: session states differ after drain {} -> {}: {}",
                self.backends[self.cur].addr,
                self.backends[to].addr,
                states_diff(&a, &b)
            );
        }
        Ok(())
    }
}

fn has_nondefault_result_meta(states: &Json) -> bool {
    states
        .get("affected-rows")
        .and_then(Json::as_i64)
        .unwrap_or(0)
        != 0
        || states
            .get("warnings")
            .and_then(Json::as_array)
            .is_some_and(|w| !w.is_empty())
        || states
            .get("in-plan-cache")
            .and_then(Json::as_bool)
            .unwrap_or(false)
        || states
            .get("in-binding")
            .and_then(Json::as_bool)
            .unwrap_or(false)
}

fn result_metadata_view(states: &Json) -> Json {
    serde_json::json!({
        "affected-rows": states.get("affected-rows").and_then(Json::as_i64).unwrap_or(0),
        "found-rows": states.get("found-rows").and_then(Json::as_u64).unwrap_or(0),
        "last-insert-id": states.get("last-insert-id").and_then(Json::as_u64).unwrap_or(0),
        "warnings": states.get("warnings").and_then(Json::as_array).cloned().unwrap_or_default(),
        "in-plan-cache": states.get("in-plan-cache").and_then(Json::as_bool).unwrap_or(false),
        "in-binding": states.get("in-binding").and_then(Json::as_bool).unwrap_or(false),
    })
}

fn next_client_stmt_id<V>(next: &mut u32, live: &HashMap<u32, V>) -> u32 {
    loop {
        let id = *next;
        *next = next.wrapping_add(1).max(1);
        if !live.contains_key(&id) {
            return id;
        }
    }
}

/// A connection is reusable only after a complete, idle acknowledgement.
fn idle_ok_status(p: &[u8]) -> Option<u16> {
    if wire::kind(p) != PacketKind::Ok {
        return None;
    }
    let s = wire::ok_status_strict(p)? & !status::TIDB_ONE_MASK;
    (s & (status::IN_TRANS | status::MORE_RESULTS) == 0).then_some(s)
}

/// Validates a probe reply: complete idle `OK` yields `Ok(Some(status))`,
/// explicit `ERR` (unsupported variable) yields `Ok(None)`, and any truncated
/// `OK`, non-idle status, or unexpected packet returns `Err`.
fn probe_ok_status(p: &[u8], addr: &str, what: &str) -> io::Result<Option<u16>> {
    match wire::kind(p) {
        PacketKind::Ok => idle_ok_status(p)
            .map(Some)
            .ok_or_else(|| other(format!("invalid {what} OK reply on {addr}"))),
        PacketKind::Err => Ok(None),
        _ => Err(other(format!(
            "unexpected {what} reply on {addr}: {}",
            err_text(p)
        ))),
    }
}

fn err_text(p: &[u8]) -> String {
    if p.first() == Some(&0xff) && p.len() > 9 {
        String::from_utf8_lossy(&p[9..]).into_owned()
    } else {
        format!(
            "unexpected packet 0x{:02x}",
            p.first().copied().unwrap_or(0)
        )
    }
}

/// Extracts `(user, db)` from a `COM_CHANGE_USER` packet (`pkt[0] == 0x11`).
fn parse_change_user(pkt: &[u8], secure_conn: bool) -> Option<(Vec<u8>, Option<String>)> {
    let mut pos = 1;
    let user = wire::nul_str(pkt, &mut pos)?.to_vec();
    if secure_conn {
        let n = usize::from(*pkt.get(pos)?);
        pos += 1;
        if pos + n > pkt.len() {
            return None;
        }
        pos += n;
    } else {
        wire::nul_str(pkt, &mut pos)?;
    }
    let db = wire::nul_str(pkt, &mut pos).map(|d| {
        if d.is_empty() {
            None
        } else {
            Some(String::from_utf8_lossy(d).to_lowercase())
        }
    })?;
    Some((user, db))
}

fn decode_session_row(row: &[u8]) -> io::Result<(String, Option<Vec<u8>>)> {
    let mut pos = 0;
    let states = wire::lenenc_bytes(row, &mut pos)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "bad session state row"))?;
    let token = wire::lenenc_bytes(row, &mut pos)
        .filter(|t| !t.is_empty())
        .map(<[u8]>::to_vec);
    Ok((states.to_owned(), token))
}

/// `SET SESSION_STATES '<states>'` as a `COM_QUERY` packet.
fn set_states_packet(states: &str) -> Vec<u8> {
    let mut sql = b"\x03SET SESSION_STATES '".to_vec();
    for &c in states.as_bytes() {
        match c {
            b'\\' => sql.extend_from_slice(b"\\\\"),
            b'\'' => sql.extend_from_slice(b"\\'"),
            0 => sql.extend_from_slice(b"\\0"),
            _ => sql.push(c),
        }
    }
    sql.push(b'\'');
    sql
}

/// Writes `SET SESSION_STATES` and, pipelined in the same TCP flush, a
/// `SET SESSION tidb_one_txn_handoff = ON` probe (when `want_handoff`) and the
/// `tidb_one_found_rows` probe (when `probe_found_rows`).
async fn write_states_and_handoff_probe_at(
    conn: &mut PacketConn,
    addr: &str,
    states: &str,
    want_handoff: bool,
    probe_found_rows: bool,
    deadline: TokioInstant,
) -> io::Result<()> {
    conn.reset_seq();
    write_internal_at(
        conn,
        addr,
        "SET SESSION_STATES",
        &set_states_packet(states),
        deadline,
    )
    .await?;
    if want_handoff {
        conn.reset_seq();
        write_internal_at(
            conn,
            addr,
            "tidb_one_txn_handoff probe",
            &query_packet(b"SET SESSION tidb_one_txn_handoff = ON"),
            deadline,
        )
        .await?;
    }
    if probe_found_rows {
        conn.reset_seq();
        write_internal_at(
            conn,
            addr,
            "tidb_one_found_rows probe",
            &query_packet(FOUND_ROWS_PROBE),
            deadline,
        )
        .await?;
    }
    flush_internal_at(conn, addr, "SET SESSION_STATES batch", deadline).await
}

/// Reads the replies `write_states_and_handoff_probe_at` asked for within a
/// single whole-command deadline, returning `(applied, handoff_ok, found_rows_ok)`.
async fn read_states_and_handoff_probe_at(
    conn: &mut PacketConn,
    addr: &str,
    want_handoff: bool,
    probe_found_rows: bool,
    deadline: TokioInstant,
) -> io::Result<(Vec<u8>, bool, bool)> {
    let applied = read_internal_at(conn, addr, "SET SESSION_STATES reply", deadline).await?;
    let handoff_ok = if want_handoff {
        let p = read_internal_at(conn, addr, "tidb_one_txn_handoff probe", deadline).await?;
        probe_ok_status(&p, addr, "tidb_one_txn_handoff probe")?.is_some()
    } else {
        false
    };
    let found_rows_ok = if probe_found_rows {
        let p = read_internal_at(conn, addr, "tidb_one_found_rows probe", deadline).await?;
        probe_ok_status(&p, addr, "tidb_one_found_rows probe")?.is_some()
    } else {
        false
    };
    Ok((applied, handoff_ok, found_rows_ok))
}

/// Keep named statements and every live binary statement with its original
/// ID, database and parameter types. `TiDB` can retain closed statements for
/// transaction retry. Migrating those would resurrect them on the target.
/// If a live ID is missing, abort the switch and keep the source connection.
fn live_states(states: &str, stmt_ids: &HashMap<u32, u32>) -> io::Result<Json> {
    let mut v: Json =
        serde_json::from_str(states).map_err(|e| other(format!("bad session states: {e}")))?;
    let mut missing: HashSet<_> = stmt_ids.values().copied().collect();
    if let Some(ps) = v.get_mut("prepared-stmts").and_then(Json::as_object_mut) {
        ps.retain(|id, stmt| {
            stmt["name"].as_str().is_some_and(|n| !n.is_empty())
                || (stmt["text"].is_string()
                    && id.parse::<u32>().is_ok_and(|id| missing.remove(&id)))
        });
        if ps.is_empty()
            && let Some(obj) = v.as_object_mut()
        {
            obj.remove("prepared-stmts");
        }
    }
    if let Some(id) = missing.iter().next() {
        return Err(other(format!(
            "missing binary statement {id} in session states"
        )));
    }
    Ok(v)
}

/// Keys binary statements by client statement ID: a statement a warm
/// connection prepared by its SQL (`Session::prepare_on`) has another server
/// ID there than on the connection it was first prepared on.
fn by_client_id(mut v: Json, stmt_ids: &HashMap<u32, u32>) -> Json {
    let client: HashMap<u32, u32> = stmt_ids.iter().map(|(c, s)| (*s, *c)).collect();
    if let Some(ps) = v.get_mut("prepared-stmts").and_then(Json::as_object_mut) {
        for (id, stmt) in std::mem::take(ps) {
            let binary = stmt["name"].as_str().is_none_or(str::is_empty);
            let key = match id.parse::<u32>().ok().and_then(|s| client.get(&s)) {
                Some(c) if binary => format!("client {c}"),
                _ => id,
            };
            ps.insert(key, stmt);
        }
    }
    v
}

/// Parameter types are cached per connection and refreshed before execution.
/// Verify the statement IDs, SQL and original database even on warm switches.
fn normalize_states(mut v: Json) -> Json {
    if let Some(ps) = v.get_mut("prepared-stmts").and_then(Json::as_object_mut) {
        for stmt in ps.values_mut().filter_map(Json::as_object_mut) {
            stmt.remove("types");
        }
    }
    if let Some(obj) = v.as_object_mut() {
        for k in [
            "prepared-stmt-id",
            "txn-info",
            "query-info",
            "ddl-info",
            "found-rows",
            "affected-rows",
            "warnings",
            "in-plan-cache",
            "in-binding",
        ] {
            obj.remove(k);
        }
        // Only the transaction-related status bits are session state.
        if let Some(s) = obj.get("status").and_then(Json::as_u64) {
            let s = s & u64::from(status::IN_TRANS | status::AUTOCOMMIT);
            obj.insert("status".to_owned(), Json::from(s));
        }
    }
    v
}

/// Names the parts of two normalized states that differ.
fn states_diff(a: &Json, b: &Json) -> String {
    let empty = serde_json::Map::new();
    let (ao, bo) = (
        a.as_object().unwrap_or(&empty),
        b.as_object().unwrap_or(&empty),
    );
    let mut keys: Vec<&String> = ao.keys().chain(bo.keys()).collect();
    keys.sort();
    keys.dedup();
    let mut out = Vec::new();
    for k in keys {
        let (x, y) = (ao.get(k), bo.get(k));
        if x == y {
            continue;
        }
        match (x.and_then(Json::as_object), y.and_then(Json::as_object)) {
            (Some(xm), Some(ym)) => {
                let mut sub: Vec<&String> = xm
                    .keys()
                    .chain(ym.keys())
                    .filter(|s| xm.get(*s) != ym.get(*s))
                    .collect();
                sub.sort();
                sub.dedup();
                out.push(format!("{k}{sub:?}"));
            }
            _ => out.push(format!("{k}: {x:?} vs {y:?}")),
        }
    }
    out.join(", ")
}

/// Whether a `MySQL` handshake collation ID uses `utf8`/`utf8mb3`/`utf8mb4`
/// (including `0`, which defaults to `utf8mb4` in `TiDB`).
const fn is_utf8_collation(collation: u8) -> bool {
    matches!(collation, 0 | 33 | 45 | 46 | 83 | 192..=247 | 255)
}

fn route_value<'a>(
    value: &'a Value,
    params: Option<&[Option<RouteVal<'a>>]>,
    utf8_client: bool,
) -> Option<RouteVal<'a>> {
    match value {
        Value::Literal(n) => Some(RouteVal::Int(*n)),
        Value::Uint(u) => Some(RouteVal::Uint(*u)),
        Value::Bytes(s) => (utf8_client || s.is_ascii()).then_some(RouteVal::Bytes(s)),
        Value::Param(i) => params?.get(*i).copied().flatten(),
    }
}

const INLINE_ROUTE_PARAMS: usize = 8;

enum InlineBuf<T: Copy, const N: usize> {
    Inline([T; N], usize),
    Heap(Vec<T>),
}

impl<T: Copy, const N: usize> InlineBuf<T, N> {
    fn new(fill: T, cap: usize) -> Self {
        if cap <= N {
            Self::Inline([fill; N], 0)
        } else {
            Self::Heap(Vec::with_capacity(cap))
        }
    }

    #[inline]
    fn push(&mut self, v: T) {
        match self {
            Self::Inline(arr, len) if *len < N => {
                arr[*len] = v;
                *len += 1;
            }
            Self::Inline(arr, len) => {
                let mut vec = Vec::with_capacity(*len + 1);
                vec.extend_from_slice(&arr[..*len]);
                vec.push(v);
                *self = Self::Heap(vec);
            }
            Self::Heap(vec) => vec.push(v),
        }
    }

    #[inline]
    fn as_slice(&self) -> &[T] {
        match self {
            Self::Inline(arr, len) => &arr[..*len],
            Self::Heap(vec) => vec.as_slice(),
        }
    }
}

type RouteParams<'a> = InlineBuf<Option<RouteVal<'a>>, INLINE_ROUTE_PARAMS>;

/// Decodes routing values of `COM_STMT_EXECUTE` without copying string data,
/// using a stack buffer for up to 8 parameters and stopping once `max_param`
/// has been decoded.
fn route_params_fast<'a>(
    pkt: &'a [u8],
    bound_at: usize,
    n: usize,
    cached_types: Option<&[u8]>,
    max_param: Option<usize>,
    utf8_client: bool,
) -> Option<RouteParams<'a>> {
    let limit = max_param?.checked_add(1)?.min(n);
    let bitmap = pkt.get(10..10 + n.div_ceil(8))?;
    let bound = *pkt.get(bound_at)?;
    let (types, mut pos) = if bound == 1 {
        (
            pkt.get(bound_at + 1..bound_at + 1 + 2 * n)?,
            bound_at + 1 + 2 * n,
        )
    } else {
        (cached_types?.get(..2 * n)?, bound_at + 1)
    };
    let mut out = RouteParams::new(None, limit);
    for i in 0..limit {
        if bitmap[i / 8] & (1 << (i % 8)) != 0 {
            out.push(None);
            continue;
        }
        let tp = types[2 * i];
        let unsigned = types[2 * i + 1] & 0x80 != 0;
        let (v, width): (Option<RouteVal<'a>>, usize) = match tp {
            0x01 => {
                let b = *pkt.get(pos)?;
                (
                    Some(RouteVal::Int(if unsigned {
                        i64::from(b)
                    } else {
                        i64::from(b.cast_signed())
                    })),
                    1,
                )
            }
            0x02 | 0x0d => {
                let b = pkt.get(pos..pos + 2)?;
                let raw = u16::from_le_bytes([b[0], b[1]]);
                (
                    Some(RouteVal::Int(if unsigned {
                        i64::from(raw)
                    } else {
                        i64::from(raw.cast_signed())
                    })),
                    2,
                )
            }
            0x03 | 0x09 => {
                let b = pkt.get(pos..pos + 4)?;
                let raw = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                (
                    Some(RouteVal::Int(if unsigned {
                        i64::from(raw)
                    } else {
                        i64::from(raw.cast_signed())
                    })),
                    4,
                )
            }
            0x08 => {
                let b = pkt.get(pos..pos + 8)?;
                let raw = u64::from_le_bytes(b.try_into().ok()?);
                let rv = if unsigned {
                    i64::try_from(raw)
                        .map(RouteVal::Int)
                        .unwrap_or(RouteVal::Uint(raw))
                } else {
                    RouteVal::Int(raw.cast_signed())
                };
                (Some(rv), 8)
            }
            0x04 => (None, 4),
            0x05 => (None, 8),
            0x06 => (None, 0),
            0x07 | 0x0a | 0x0b | 0x0c => (None, 1 + usize::from(*pkt.get(pos)?)),
            _ => {
                // Length-encoded (strings, blobs, decimals, JSON).
                let mut p2 = pos;
                let len = usize::try_from(wire::lenenc_int(pkt, &mut p2)?).ok()?;
                let end = p2.checked_add(len)?;
                let bytes = pkt.get(p2..end)?;
                let accept = match tp {
                    // BLOB/VARBINARY types bypass character_set_client transcoding.
                    0xf9..=0xfc => true,
                    // String types are transcoded from character_set_client to UTF-8.
                    0x0f | 0xfd | 0xfe => utf8_client || bytes.is_ascii(),
                    _ => false,
                };
                out.push(accept.then_some(RouteVal::Bytes(bytes)));
                pos = end;
                continue;
            }
        };
        out.push(v);
        pos += width;
        if pos > pkt.len() {
            return None;
        }
    }
    Some(out)
}

#[cfg(test)]
fn route_params<'a>(
    pkt: &'a [u8],
    bound_at: usize,
    n: usize,
    cached_types: Option<&[u8]>,
) -> Option<Vec<Option<RouteVal<'a>>>> {
    let max_param = n.checked_sub(1);
    route_params_fast(pkt, bound_at, n, cached_types, max_param, true)
        .map(|p| p.as_slice().to_vec())
}

#[cfg(test)]
#[allow(clippy::too_many_lines, clippy::if_not_else)]
mod tests {
    use super::*;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::router::SessionOptions;

    #[tokio::test]
    async fn new_session_skips_unreachable_backend() -> io::Result<()> {
        // An address with no listener.
        let dead = std::net::TcpListener::bind("127.0.0.1:0")?
            .local_addr()?
            .to_string();
        // A backend that sends one packet (length 1, sequence 0) as its greeting.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let live = listener.local_addr()?.to_string();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all(&[1, 0, 0, 0, 0x0a]).await;
                let mut buf = [0u8; 1];
                let _ = s.read(&mut buf).await;
            }
        });
        let r = Router::new(vec![], vec![]);
        r.set_backends_for_test(&[&dead, &live]);
        let (addr, _conn, greeting) = dial_for_session(&r, dead.clone()).await?;
        assert_eq!(addr, live);
        assert_eq!(greeting, vec![0x0a]);
        assert_eq!(
            r.counters.handshake_backend_failed.load(Ordering::Relaxed),
            1
        );

        // With no reachable backend the error names the ones tried.
        let r = Router::new(vec![], vec![]);
        r.set_backends_for_test(&[&dead]);
        let res = dial_for_session(&r, dead.clone()).await;
        assert!(
            matches!(&res, Err(e) if e.to_string().contains("no backend reachable")),
            "{:?}",
            res.map(|(a, _, _)| a)
        );
        Ok(())
    }

    #[tokio::test]
    async fn dial_for_session_prefers_open_then_health_draining_before_operator_drained()
    -> io::Result<()> {
        let dead = std::net::TcpListener::bind("127.0.0.1:0")?
            .local_addr()?
            .to_string();
        let spawn_greet = |tag: u8| async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = l.local_addr()?.to_string();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    let _ = s.write_all(&[1, 0, 0, 0, tag]).await;
                    let mut buf = [0u8; 1];
                    let _ = s.read(&mut buf).await;
                }
            });
            Ok::<_, io::Error>(addr)
        };
        let op_drained = spawn_greet(0x21).await?;
        let health_draining = spawn_greet(0x22).await?;
        let open_backend = spawn_greet(0x23).await?;
        let bad_http = std::net::TcpListener::bind("127.0.0.1:0")?
            .local_addr()?
            .to_string();

        // 1. All live backends draining: health-draining (priority 1) beats
        //    operator-drained (priority 2), even when operator-drained appears first.
        let r = Router::new(vec![], vec![]);
        r.set_backends(vec![
            crate::router::Backend {
                sql_addr: dead.clone(),
                status_addr: String::new(),
                store_id: 1,
            },
            crate::router::Backend {
                sql_addr: op_drained.clone(),
                status_addr: String::new(),
                store_id: 2,
            },
            crate::router::Backend {
                sql_addr: health_draining.clone(),
                status_addr: bad_http.clone(),
                store_id: 3,
            },
        ]);
        r.drain(&op_drained);
        r.probe_backends().await;
        r.probe_backends().await;
        assert_eq!(r.dial_priority(&health_draining), 1);
        assert_eq!(r.dial_priority(&op_drained), 2);

        let (chosen, _conn, greeting) = dial_for_session(&r, dead.clone()).await?;
        assert_eq!(
            chosen, health_draining,
            "dial_for_session must prefer health-draining over operator-drained"
        );
        assert_eq!(greeting, vec![0x22]);

        // 2. When an open backend exists, it (priority 0) beats both draining ones.
        r.set_backends(vec![
            crate::router::Backend {
                sql_addr: dead.clone(),
                status_addr: String::new(),
                store_id: 1,
            },
            crate::router::Backend {
                sql_addr: op_drained.clone(),
                status_addr: String::new(),
                store_id: 2,
            },
            crate::router::Backend {
                sql_addr: health_draining.clone(),
                status_addr: bad_http,
                store_id: 3,
            },
            crate::router::Backend {
                sql_addr: open_backend.clone(),
                status_addr: String::new(),
                store_id: 4,
            },
        ]);
        assert_eq!(r.dial_priority(&open_backend), 0);
        let (chosen2, _conn2, greeting2) = dial_for_session(&r, dead).await?;
        assert_eq!(chosen2, open_backend);
        assert_eq!(greeting2, vec![0x23]);
        Ok(())
    }

    #[test]
    fn decodes_execute_params() {
        // COM_STMT_EXECUTE id=1, flags=0, iter=1, 2 params, no nulls, bound,
        // types LONG, VAR_STRING, values 42, "ab".
        let mut p = vec![0x17, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0x00, 1, 0x03, 0, 0xfd, 0];
        p.extend_from_slice(&42i32.to_le_bytes());
        p.extend_from_slice(&[2, b'a', b'b']);
        let at = 10 + 1;
        assert_eq!(
            route_params(&p, at, 2, None),
            Some(vec![Some(RouteVal::Int(42)), Some(RouteVal::Bytes(b"ab"))])
        );
        assert_eq!(route_params(&p[..p.len() - 1], at, 2, None), None);
        let types = p[at + 1..at + 5].to_vec();
        p.drain(at + 1..at + 5);
        p[at] = 0;
        p[10] = 1; // First parameter is NULL; no value bytes for it.
        p.drain(at + 1..at + 5);
        assert_eq!(
            route_params(&p, at, 2, Some(&types)),
            Some(vec![None, Some(RouteVal::Bytes(b"ab"))])
        );
        assert_eq!(route_params(&p, at, 2, Some(&types[..2])), None);

        // Exercise inline capacity boundary (n = 8) and heap spillover (n = 9).
        for n in [8usize, 9usize] {
            let bmlen = n.div_ceil(8);
            let mut pkt = vec![0x17, 1, 0, 0, 0, 0, 1, 0, 0, 0];
            pkt.resize(10 + bmlen, 0);
            pkt.push(1); // new_params_bound_flag
            for _ in 0..n {
                pkt.extend_from_slice(&[0x03, 0x00]); // LONG signed
            }
            for i in 0..n {
                let v = i32::try_from(i).unwrap_or(0) + 100;
                pkt.extend_from_slice(&v.to_le_bytes());
            }
            let got = route_params(&pkt, 10 + bmlen, n, None);
            let want: Vec<_> = (0..n)
                .map(|i| Some(RouteVal::Int(i64::try_from(i).unwrap_or(0) + 100)))
                .collect();
            assert_eq!(got, Some(want));
        }

        // BLOB (0xfc), STRING (0xfe), unsigned u64 > i64::MAX, and early-stop at max_param=0 on 510 params.
        let mut wide = vec![0x17, 8, 0, 0, 0, 0, 1, 0, 0, 0];
        let n = 510usize;
        let bmlen = n.div_ceil(8);
        wide.resize(10 + bmlen, 0);
        wide.push(1);
        wide.extend_from_slice(&[0xfc, 0x00]); // param 0: BLOB
        wide.extend_from_slice(&[0x08, 0x80]); // param 1: UNSIGNED LONGLONG
        for _ in 2..n {
            wide.extend_from_slice(&[0xfe, 0x00]); // STRING
        }
        wide.push(11);
        wide.extend_from_slice(b"u-123456789");
        wide.extend_from_slice(&u64::MAX.to_le_bytes());
        // Intentionally omit remaining 508 parameter values: early stop must succeed without reading them!
        let early = route_params_fast(&wide, 10 + bmlen, n, None, Some(1), true);
        assert_eq!(
            early.as_ref().map(InlineBuf::as_slice),
            Some(
                [
                    Some(RouteVal::Bytes(b"u-123456789")),
                    Some(RouteVal::Uint(u64::MAX))
                ]
                .as_slice()
            )
        );
        assert!(route_params_fast(&wide, 10 + bmlen, n, None, None, true).is_none());

        // Non-UTF8 client charset declines non-ASCII STRING (0xfe) but still accepts BLOB (0xfc).
        let utf8_bytes = "ユーザ".as_bytes();
        let mut non_utf8 = vec![0x17, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0xfe, 0, 0xfc, 0];
        non_utf8.push(u8::try_from(utf8_bytes.len()).unwrap_or(0));
        non_utf8.extend_from_slice(utf8_bytes);
        non_utf8.push(u8::try_from(utf8_bytes.len()).unwrap_or(0));
        non_utf8.extend_from_slice(utf8_bytes);
        let decoded_latin1 = route_params_fast(&non_utf8, 11, 2, None, Some(1), false);
        assert_eq!(
            decoded_latin1.as_ref().map(InlineBuf::as_slice),
            Some([None, Some(RouteVal::Bytes(utf8_bytes))].as_slice())
        );
    }

    #[test]
    fn routes_applibot_gasha_odku_execute_packet() {
        // Exact first prepared statement from applibot-gasha-repro Scenario 2.
        let sql = b"INSERT INTO user_gasha_entry (user_id,gasha_id,gasha_entry_id,draw_count,total_draw_count,last_reset_time,last_executed_time,created_time,updated_time,lock_version) VALUES (?,1001,100101,1,1,?,?,?,?,0) ON DUPLICATE KEY UPDATE draw_count=draw_count+1,total_draw_count=total_draw_count+1,last_executed_time=VALUES(last_executed_time),updated_time=VALUES(updated_time),lock_version=lock_version+1";
        let c = classify::classify(sql);
        assert_eq!(c.kind, Kind::Insert);
        assert_eq!(c.table, Some((None, "user_gasha_entry".into())));
        assert_eq!(c.max_param, Some(4));

        // Exact COM_STMT_EXECUTE payload layout sent by dw_linux_amd64 (5 MYSQL_TYPE_STRING params).
        let user = b"u-436829758";
        let ts = b"2026-12-09 10:00:00";
        let mut pkt = vec![0x17, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0x00, 1];
        for _ in 0..5 {
            pkt.extend_from_slice(&[0xfe, 0x00]); // MYSQL_TYPE_STRING
        }
        pkt.push(u8::try_from(user.len()).unwrap_or(0));
        pkt.extend_from_slice(user);
        for _ in 0..4 {
            pkt.push(u8::try_from(ts.len()).unwrap_or(0));
            pkt.extend_from_slice(ts);
        }
        let values = route_params_fast(&pkt, 11, 5, None, c.max_param, true);
        assert_eq!(
            values
                .as_ref()
                .and_then(|v| v.as_slice().first())
                .copied()
                .flatten(),
            Some(RouteVal::Bytes(user))
        );
    }

    type ExecTypeLog = Arc<std::sync::Mutex<Vec<(u8, Vec<u8>)>>>;

    #[derive(serde::Serialize, serde::Deserialize)]
    struct MockStmt {
        text: String,
        db: String,
        #[serde(skip)]
        types: Option<Vec<u8>>,
    }

    #[derive(Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    struct MockWarning {
        level: String,
        message: String,
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    const fn is_zero_i64(v: &i64) -> bool {
        *v == 0
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    const fn is_false(b: &bool) -> bool {
        !*b
    }

    #[derive(Default, serde::Serialize, serde::Deserialize)]
    #[serde(default, rename_all = "kebab-case")]
    struct MockSessionStates {
        current_db: String,
        prepared_stmt_id: u32,
        prepared_stmts: HashMap<u32, MockStmt>,
        last_insert_id: u64,
        #[serde(skip_serializing_if = "is_zero_i64")]
        affected_rows: i64,
        found_rows: u64,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        warnings: Vec<MockWarning>,
        #[serde(skip_serializing_if = "is_false")]
        in_plan_cache: bool,
        #[serde(skip_serializing_if = "is_false")]
        in_binding: bool,
        #[serde(skip)]
        sql_mode: String,
        track: Option<String>,
        handoff: Option<String>,
        tx_read_ts: Option<String>,
    }

    /// The mock `TiDB`'s TSO, shared by every mock backend.
    static MOCK_TSO: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(460_000_000_000_000_000);
    /// Mock connections with IDs in `[n, n + 100)` for each `n` listed fail a
    /// `BEGIN` that has a start TS armed.
    static MOCK_REFUSE_ARMED_BEGIN: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
    /// Mock connections with IDs in `[n, n + 100)` for each `n` listed refuse
    /// `SET SESSION_STATES`.
    static MOCK_REFUSE_STATES: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
    /// Mock connections with IDs in `[n, n + 100)` for each `n` listed
    /// simulate an older `tidb-one` server without `tidb_one_txn_handoff`.
    static MOCK_NO_TXN_HANDOFF: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
    /// Mock connections with IDs in `[n, n + 100)` for each `n` listed
    /// simulate a `tidb-one` server without `tidb_one_found_rows`.
    static MOCK_NO_FOUND_ROWS_VAR: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
    /// Exact mock connection ID -> failure mode (`"err"`, `"malformed"`,
    /// `"bad_status"`) for `SET SESSION tidb_one_txn_start_ts = 0`.
    static MOCK_CATCH_UP_FAULTS: std::sync::Mutex<Vec<(u32, &'static str)>> =
        std::sync::Mutex::new(Vec::new());
    static MOCK_HANDOFF_FAULTS: std::sync::Mutex<Vec<(u32, &'static str)>> =
        std::sync::Mutex::new(Vec::new());
    static MOCK_META_RESTORE_FAULTS: std::sync::Mutex<Vec<(u32, &'static str)>> =
        std::sync::Mutex::new(Vec::new());
    static MOCK_DISARM_FAIL: std::sync::Mutex<Vec<(u32, &'static str)>> =
        std::sync::Mutex::new(Vec::new());
    /// Overrides for the reply to `ROLLBACK`, keyed by exact connection ID.
    static MOCK_ROLLBACK_REPLIES: std::sync::Mutex<Vec<(u32, Vec<u8>)>> =
        std::sync::Mutex::new(Vec::new());
    /// `(connection ID, start TS)` of every transaction a mock `BEGIN` started.
    static MOCK_STARTED: std::sync::Mutex<Vec<(u32, u64)>> = std::sync::Mutex::new(Vec::new());

    fn mock_knob(knob: &std::sync::Mutex<Vec<u32>>, id: u32) -> bool {
        knob.lock()
            .is_ok_and(|k| k.iter().any(|n| (*n..*n + 100).contains(&id)))
    }

    fn set_mock_knob(knob: &std::sync::Mutex<Vec<u32>>, first_conn_id: u32) {
        if let Ok(mut k) = knob.lock() {
            k.push(first_conn_id);
        }
    }

    /// Start TS of the transactions mock connection `id` started.
    fn mock_started(id: u32) -> Vec<u64> {
        MOCK_STARTED.lock().map_or_else(
            |_| Vec::new(),
            |v| {
                v.iter()
                    .filter(|(c, _)| *c == id)
                    .map(|(_, ts)| *ts)
                    .collect()
            },
        )
    }

    /// Start TS of the last transaction a mock connection with an ID in
    /// `[first, first + 100)` started.
    fn last_started(first: u32) -> u64 {
        MOCK_STARTED.lock().map_or(0, |v| {
            v.iter()
                .rev()
                .find(|(c, _)| (first..first + 100).contains(c))
                .map_or(0, |(_, ts)| *ts)
        })
    }

    /// Whether `log` has lines containing each of `wanted`, in that order.
    fn logged_in_order(log: &CmdLog, wanted: &[&str]) -> bool {
        let lines = logged(log);
        let mut it = lines.iter();
        wanted.iter().all(|w| it.any(|l| l.contains(w)))
    }

    /// An OK packet with `status` and last-insert-id `lii`.
    fn ok_with(lii: u64, status: u16) -> Vec<u8> {
        let mut p = vec![0x00, 0x00];
        wire::put_lenenc_int(&mut p, lii);
        p.extend_from_slice(&status.to_le_bytes());
        p.extend_from_slice(&[0, 0]);
        p
    }

    impl MockSessionStates {
        fn snapshot(&self) -> String {
            let mut states = serde_json::json!(self);
            if self.found_rows == 0
                && let Some(obj) = states.as_object_mut()
            {
                obj.remove("found-rows");
            }
            states["sys-vars"] = serde_json::json!({
                "sql_mode": self.sql_mode, "character_set_client": "utf8mb4",
                "character_set_connection": "utf8mb4", "collation_connection": "utf8mb4_bin",
                "tidb_enable_window_function":"ON", "tidb_enable_strict_double_type_check":"OFF",
                "character_set_database":"utf8mb4", "collation_database":"utf8mb4_bin"
            });
            states.to_string()
        }

        fn prepare(&mut self, text: String, db: &str) -> u32 {
            self.prepared_stmt_id += 1;
            let id = self.prepared_stmt_id;
            let old = self.prepared_stmts.insert(
                id,
                MockStmt {
                    text,
                    db: db.to_owned(),
                    types: None,
                },
            );
            assert!(old.is_none(), "reused live backend statement {id}");
            id
        }

        fn apply(&mut self, sql: &str) -> io::Result<()> {
            let raw = sql
                .strip_prefix("SET SESSION_STATES '")
                .and_then(|s| s.strip_suffix('\''))
                .ok_or_else(|| other("invalid SET SESSION_STATES"))?
                .replace("\\'", "'")
                .replace("\\\\", "\\");
            let json: Json = serde_json::from_str(&raw).map_err(io::Error::other)?;
            let mut parsed: Self =
                serde_json::from_value(json.clone()).map_err(io::Error::other)?;
            if let Some(mode) = json
                .get("sys-vars")
                .and_then(|v| v.get("sql_mode"))
                .and_then(Json::as_str)
            {
                mode.clone_into(&mut parsed.sql_mode);
            }
            let metadata_only = json.get("prepared-stmt-id").is_some()
                && json.get("sys-vars").is_none()
                && json.get("track").is_none()
                && json.get("handoff").is_none()
                && json.get("prepared-stmts").is_none();
            if metadata_only {
                self.current_db = parsed.current_db;
                self.prepared_stmt_id = parsed.prepared_stmt_id;
                self.last_insert_id = parsed.last_insert_id;
                self.affected_rows = parsed.affected_rows;
                self.found_rows = parsed.found_rows;
                self.warnings = parsed.warnings;
                self.in_plan_cache = parsed.in_plan_cache;
                self.in_binding = parsed.in_binding;
            } else {
                *self = parsed;
            }
            Ok(())
        }
    }

    /// Mock `MySQL` backend for end-to-end pipelined routing and type-rebind tests.
    #[allow(clippy::too_many_lines)]
    async fn spawn_mock_backend(
        conn_id: u32,
        exec_log: Arc<std::sync::Mutex<Vec<u8>>>,
        type_log: Option<ExecTypeLog>,
    ) -> io::Result<String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?.to_string();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let log = Arc::clone(&exec_log);
                let tlog = type_log.clone();
                tokio::spawn(async move {
                    let mut conn = PacketConn::new(stream);
                    conn.seq = 0;
                    if conn.send(&mock_greeting(conn_id)).await.is_err() {
                        return;
                    }
                    if conn.read().await.is_err() {
                        return;
                    }
                    // Auth OK.
                    if conn
                        .send(&wire::ok_packet(status::AUTOCOMMIT))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let mut in_trans = false;
                    let mut states = MockSessionStates::default();
                    loop {
                        conn.reset_seq();
                        let Ok(pkt) = conn.read().await else {
                            break;
                        };
                        let Some(&c) = pkt.first() else { break };
                        let st = status::AUTOCOMMIT | if in_trans { status::IN_TRANS } else { 0 };
                        match c {
                            cmd::QUIT => break,
                            cmd::RESET_CONNECTION => {
                                states = MockSessionStates::default();
                                in_trans = false;
                                let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                            }
                            cmd::STMT_CLOSE => {
                                states.prepared_stmts.remove(&stmt_id(&pkt).unwrap_or(0));
                            }
                            cmd::QUERY => {
                                let raw = String::from_utf8_lossy(&pkt[1..]);
                                let sql = raw.to_uppercase();
                                if sql.starts_with("SET SESSION TIDB_ONE_SESSION_TRACK") {
                                    states.track = Some("on".to_owned());
                                    let _ = conn.send(&wire::ok_packet(st)).await;
                                } else if sql.starts_with("SET SESSION_STATES") {
                                    if states.apply(&raw).is_err() {
                                        return;
                                    }
                                    let _ = conn.send(&wire::ok_packet(st)).await;
                                } else if sql == "SHOW SESSION_STATES" {
                                    "gasha".clone_into(&mut states.current_db);
                                    let json = states.snapshot();
                                    let _ = send_row(&mut conn, &[&json, "tok"]).await;
                                } else if sql.starts_with("BEGIN; INSERT INTO USER_GASHA_ENTRY") {
                                    if let Ok(mut guard) = log.lock() {
                                        guard.push(b'M');
                                    }
                                    let more = st | status::IN_TRANS | status::MORE_RESULTS;
                                    let _ = conn.write(&wire::ok_packet(more)).await;
                                    let _ = conn.write(&wire::ok_packet(more)).await;
                                    let _ = conn.send(&wire::ok_packet(st)).await;
                                } else if sql == "BEGIN" {
                                    in_trans = true;
                                    if let Ok(mut guard) = log.lock() {
                                        guard.push(b'B');
                                    }
                                    let _ = conn
                                        .send(&wire::ok_packet(
                                            status::AUTOCOMMIT | status::IN_TRANS,
                                        ))
                                        .await;
                                } else if sql == "COMMIT" {
                                    in_trans = false;
                                    if let Ok(mut guard) = log.lock() {
                                        guard.push(b'C');
                                    }
                                    let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                                } else {
                                    let _ = conn.send(&wire::ok_packet(st)).await;
                                }
                            }
                            cmd::STMT_PREPARE => {
                                let sql = &pkt[1..];
                                let mut nparams = 0u16;
                                for &b in sql {
                                    if b == b'?' {
                                        nparams = nparams.saturating_add(1);
                                    }
                                }
                                let id = states
                                    .prepare(String::from_utf8_lossy(sql).into_owned(), "gasha");
                                let mut ok = vec![0x00];
                                ok.extend_from_slice(&id.to_le_bytes());
                                ok.extend_from_slice(&0u16.to_le_bytes()); // ncols
                                ok.extend_from_slice(&nparams.to_le_bytes());
                                ok.push(0);
                                ok.extend_from_slice(&0u16.to_le_bytes());
                                let _ = conn.write(&ok).await;
                                for _ in 0..nparams {
                                    let _ = conn
                                        .write(
                                            b"\x03def\0\0\0\x01?\0\x0c\x21\0\0\0\0\0\xfd\0\0\0\0\0",
                                        )
                                        .await;
                                }
                                let _ = conn.flush().await;
                            }
                            cmd::STMT_EXECUTE => {
                                let id = stmt_id(&pkt).unwrap_or(0);
                                let Some(stmt) = states.prepared_stmts.get_mut(&id) else {
                                    let _ = conn
                                        .send(&wire::err_packet(
                                            ER_UNKNOWN_STMT_HANDLER,
                                            b"HY000",
                                            "unknown statement",
                                        ))
                                        .await;
                                    continue;
                                };
                                let mut err = false;
                                let nparams = stmt.text.matches('?').count();
                                if nparams > 0 {
                                    let at = 10 + nparams.div_ceil(8);
                                    match pkt.get(at).copied() {
                                        Some(1) => {
                                            if let Some(t) = pkt.get(at + 1..at + 1 + 2 * nparams) {
                                                stmt.types = Some(t.to_vec());
                                                if let Some(tl) = &tlog
                                                    && let Ok(mut g) = tl.lock()
                                                {
                                                    g.push((1, t.to_vec()));
                                                }
                                            } else {
                                                err = true;
                                            }
                                        }
                                        Some(0) => {
                                            if let Some(cur_t) = stmt.types.clone() {
                                                if let Some(tl) = &tlog
                                                    && let Ok(mut g) = tl.lock()
                                                {
                                                    g.push((0, cur_t));
                                                }
                                            } else {
                                                err = true;
                                            }
                                        }
                                        _ => err = true,
                                    }
                                }
                                if err {
                                    let _ = conn.send(b"\xff\x04\x04#HY000malformed execute").await;
                                } else {
                                    if let Ok(mut guard) = log.lock() {
                                        guard.push(b'E');
                                    }
                                    let _ = conn.send(&wire::ok_packet(st)).await;
                                }
                            }
                            _ => {
                                let _ = conn.send(&wire::ok_packet(st)).await;
                            }
                        }
                    }
                });
            }
        });
        Ok(addr)
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn insert_odku_routes_at_boundaries_and_pins_pipelined_transactions() -> io::Result<()> {
        let log1 = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log2 = Arc::new(std::sync::Mutex::new(Vec::new()));
        let addr1 = spawn_mock_backend(101, Arc::clone(&log1), None).await?;
        let addr2 = spawn_mock_backend(102, Arc::clone(&log2), None).await?;

        // Configure a 2-partition utf8mb4_0900_bin KEY(user_id) table across store 1 and store 2.
        let r = Router::new(vec![], vec![]);
        let meta = serde_json::json!({
            "id": 700,
            "cols": [
                {"name":{"L":"user_id"},"offset":0,"type":{"Tp":15,"Charset":"utf8mb4","Collate":"utf8mb4_0900_bin","Flen":255}},
                {"name":{"L":"v"},"offset":1,"type":{"Tp":8,"Flag":1}}
            ],
            "partition": {
                "type": 4,
                "num": 2,
                "columns": [{"L":"user_id"}],
                "definitions": [{"id":701},{"id":702}]
            }
        });
        r.seed_table_for_test(
            &[(&addr1, 1), (&addr2, 2)],
            "gasha",
            "user_gasha_entry",
            &meta,
            &[1, 2],
        )?;

        // Pick two user IDs hashing to partition 1 (store 2) and partition 0 (store 1).
        let u_for_s2 = (0u32..100)
            .map(|i| format!("u-{i:09}"))
            .find(|u| crc32fast::hash(u.as_bytes()) as usize % 2 == 1)
            .unwrap_or_default();
        let u_for_s1 = (0u32..100)
            .map(|i| format!("u-{i:09}"))
            .find(|u| crc32fast::hash(u.as_bytes()) as usize % 2 == 0)
            .unwrap_or_default();

        // Start proxy session listening on a local port, initially connected to addr1.
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = proxy_listener.local_addr()?;
        let r2 = Arc::clone(&r);
        let init_addr = addr1.clone();
        let proxy_task = tokio::spawn(async move {
            if let Ok((client_stream, _)) = proxy_listener.accept().await
                && let Ok(Some(sess)) = Session::handshake(r2, client_stream, init_addr).await
            {
                let _ = sess.run().await;
            }
        });

        let mut cli = PacketConn::new(TcpStream::connect(proxy_addr).await?);
        let greeting = cli.read().await?;
        assert_eq!(greeting.first(), Some(&10));
        // Minimal handshake response selecting db "gasha".
        let caps: u32 = cap::PROTOCOL_41
            | cap::SECURE_CONNECTION
            | cap::PLUGIN_AUTH
            | cap::CONNECT_WITH_DB
            | cap::DEPRECATE_EOF
            | 0x0001_0000; // CLIENT_MULTI_STATEMENTS
        let mut hs = Vec::new();
        hs.extend_from_slice(&caps.to_le_bytes());
        hs.extend_from_slice(&(16u32 << 20).to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"root\0");
        hs.push(0); // empty auth
        hs.extend_from_slice(b"gasha\0");
        hs.extend_from_slice(b"mysql_native_password\0");
        cli.seq = 1;
        cli.send(&hs).await?;
        let auth_ok = cli.read().await?;
        assert_eq!(wire::kind(&auth_ok), PacketKind::Ok);

        // Prepare stmt 1 (INSERT ODKU) and stmt 2 (SELECT ROW_COUNT()).
        let mut prep1 = vec![cmd::STMT_PREPARE];
        prep1.extend_from_slice(
            b"INSERT INTO user_gasha_entry (user_id, v) VALUES (?, 1) ON DUPLICATE KEY UPDATE v=v+1",
        );
        cli.reset_seq();
        cli.send(&prep1).await?;
        let p1_ok = cli.read().await?;
        assert_eq!(wire::kind(&p1_ok), PacketKind::Ok);
        let _param_def = cli.read().await?;

        let mut prep2 = vec![cmd::STMT_PREPARE];
        prep2.extend_from_slice(b"SELECT ROW_COUNT()");
        cli.reset_seq();
        cli.send(&prep2).await?;
        let p2_ok = cli.read().await?;
        assert_eq!(wire::kind(&p2_ok), PacketKind::Ok);

        let make_exec1 = |user: &str| {
            let mut p = vec![cmd::STMT_EXECUTE, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0xfe, 0];
            p.push(u8::try_from(user.len()).unwrap_or(0));
            p.extend_from_slice(user.as_bytes());
            p
        };
        let exec2 = vec![cmd::STMT_EXECUTE, 2, 0, 0, 0, 0, 1, 0, 0, 0];

        // Route an autocommit execute by partition, then send a full transaction
        // in one TCP flush. Its first execute targets the opposite partition.
        // Once BEGIN succeeds, the entire batch must stay on the current backend.
        for (home, away) in [
            (&u_for_s2, &u_for_s1),
            (&u_for_s1, &u_for_s2),
            (&u_for_s2, &u_for_s1),
        ] {
            let resp = command(&mut cli, &make_exec1(home)).await?;
            assert_eq!(wire::ok_status(&resp), Some(status::AUTOCOMMIT));
            for pkt in [
                query_packet(b"BEGIN"),
                make_exec1(away),
                exec2.clone(),
                make_exec1(home),
                query_packet(b"COMMIT"),
            ] {
                cli.reset_seq();
                cli.write(&pkt).await?;
            }
            cli.flush().await?;
            for i in 0..5 {
                let resp = cli.read().await?;
                let txn = if i < 4 { status::IN_TRANS } else { 0 };
                assert_eq!(wire::ok_status(&resp), Some(status::AUTOCOMMIT | txn));
            }
        }

        // A single COM_QUERY already supplies the partition key before BEGIN.
        // Route it as one command to store 1 and relay all three results.
        let sql = format!(
            "BEGIN; INSERT INTO user_gasha_entry (user_id, v) VALUES ('{u_for_s1}', 1) ON DUPLICATE KEY UPDATE v=v+1; COMMIT"
        );
        let first = command(&mut cli, &query_packet(sql.as_bytes())).await?;
        let more = status::AUTOCOMMIT | status::IN_TRANS | status::MORE_RESULTS;
        assert_eq!(wire::ok_status(&first), Some(more));
        assert_eq!(wire::ok_status(&cli.read().await?), Some(more));
        assert_eq!(
            wire::ok_status(&cli.read().await?),
            Some(status::AUTOCOMMIT)
        );
        cli.reset_seq();
        cli.send(&[cmd::QUIT]).await?;
        let _ = proxy_task.await;

        assert_eq!(r.counters.route_partition.load(Ordering::Relaxed), 4);
        assert_eq!(r.counters.txn_routed.load(Ordering::Relaxed), 4);
        let l2 = log2.lock().map(|g| g.clone()).unwrap_or_default();
        assert_eq!(l2, b"EBEEECEBEEEC");
        let l1 = log1.lock().map(|g| g.clone()).unwrap_or_default();
        assert_eq!(l1, b"EBEEECM");
        assert_eq!(r.counters.switch_dial.load(Ordering::Relaxed), 1);
        // The count SHOW left on the dial target is owed, not sent: no
        // statement here reads FOUND_ROWS().
        assert_eq!(r.counters.switch_delta.load(Ordering::Relaxed), 0);
        assert_eq!(r.counters.switch_warm.load(Ordering::Relaxed), 3);
        Ok(())
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn rebind_types_invalidates_other_backends_and_truncated_bound_rejected() -> io::Result<()>
    {
        let log1 = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log2 = Arc::new(std::sync::Mutex::new(Vec::new()));
        let types1: ExecTypeLog = Arc::new(std::sync::Mutex::new(Vec::new()));
        let types2: ExecTypeLog = Arc::new(std::sync::Mutex::new(Vec::new()));
        let addr1 = spawn_mock_backend(201, Arc::clone(&log1), Some(Arc::clone(&types1))).await?;
        let addr2 = spawn_mock_backend(202, Arc::clone(&log2), Some(Arc::clone(&types2))).await?;

        let r = Router::new(vec![], vec![]);
        let meta = serde_json::json!({
            "id": 750,
            "cols": [
                {"name":{"L":"user_id"},"offset":0,"type":{"Tp":15,"Charset":"utf8mb4","Collate":"utf8mb4_0900_bin","Flen":255}},
                {"name":{"L":"v"},"offset":1,"type":{"Tp":8,"Flag":1}}
            ],
            "partition": {
                "enable": true,
                "type": 4,
                "num": 2,
                "columns": [{"L":"user_id"}],
                "definitions": [{"id":751},{"id":752}]
            }
        });
        r.seed_table_for_test(&[(&addr1, 1), (&addr2, 2)], "gasha", "t", &meta, &[1, 2])?;
        let u_s1 = (0u32..100)
            .map(|i| format!("u-{i:09}"))
            .find(|u| crc32fast::hash(u.as_bytes()) as usize % 2 == 0)
            .unwrap_or_default();
        let u_s2 = (0u32..100)
            .map(|i| format!("u-{i:09}"))
            .find(|u| crc32fast::hash(u.as_bytes()) as usize % 2 == 1)
            .unwrap_or_default();

        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = proxy_listener.local_addr()?;
        let r2 = Arc::clone(&r);
        let init_addr = addr1.clone();
        let proxy_task = tokio::spawn(async move {
            if let Ok((client_stream, _)) = proxy_listener.accept().await
                && let Ok(Some(sess)) = Session::handshake(r2, client_stream, init_addr).await
            {
                let _ = sess.run().await;
            }
        });

        let mut cli = PacketConn::new(TcpStream::connect(proxy_addr).await?);
        let _ = cli.read().await?;
        let caps: u32 = cap::PROTOCOL_41
            | cap::SECURE_CONNECTION
            | cap::PLUGIN_AUTH
            | cap::CONNECT_WITH_DB
            | cap::DEPRECATE_EOF;
        let mut hs = Vec::new();
        hs.extend_from_slice(&caps.to_le_bytes());
        hs.extend_from_slice(&(16u32 << 20).to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"root\0");
        hs.push(0);
        hs.extend_from_slice(b"gasha\0");
        hs.extend_from_slice(b"mysql_native_password\0");
        cli.seq = 1;
        cli.send(&hs).await?;
        assert_eq!(wire::kind(&cli.read().await?), PacketKind::Ok);

        // Prepare INSERT INTO t (user_id, v) VALUES (?, ?).
        let mut prep = vec![cmd::STMT_PREPARE];
        prep.extend_from_slice(b"INSERT INTO t (user_id, v) VALUES (?, ?)");
        cli.reset_seq();
        cli.send(&prep).await?;
        assert_eq!(wire::kind(&cli.read().await?), PacketKind::Ok);
        let _ = cli.read().await?;
        let _ = cli.read().await?;

        // 1. Send truncated bound=1 (missing 2nd type pair) on backend 1: must return ERR
        //    and NOT poison backend 1's `typed` set.
        let truncated = vec![cmd::STMT_EXECUTE, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0xfe, 0];
        cli.reset_seq();
        cli.send(&truncated).await?;
        assert_eq!(wire::kind(&cli.read().await?), PacketKind::Err);

        // 2. Execute on backend 1 with types [STRING, LONGLONG].
        let mut ex1 = vec![
            cmd::STMT_EXECUTE,
            1,
            0,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            1,
            0xfe,
            0,
            0x08,
            0,
        ];
        ex1.push(u8::try_from(u_s1.len()).unwrap_or(0));
        ex1.extend_from_slice(u_s1.as_bytes());
        ex1.extend_from_slice(&42i64.to_le_bytes());
        cli.reset_seq();
        cli.send(&ex1).await?;
        assert_eq!(wire::kind(&cli.read().await?), PacketKind::Ok);

        // 3. Switch to backend 2 and rebind types to [STRING, VAR_STRING].
        let mut ex2 = vec![
            cmd::STMT_EXECUTE,
            1,
            0,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            1,
            0xfe,
            0,
            0xfd,
            0,
        ];
        ex2.push(u8::try_from(u_s2.len()).unwrap_or(0));
        ex2.extend_from_slice(u_s2.as_bytes());
        ex2.extend_from_slice(&[2, b'9', b'9']);
        cli.reset_seq();
        cli.send(&ex2).await?;
        assert_eq!(wire::kind(&cli.read().await?), PacketKind::Ok);

        // 4. Warm-switch back to backend 1 sending bound=0 (client kept [STRING, VAR_STRING]).
        //    Proxy MUST inject bound=1 with [STRING, VAR_STRING] on backend 1!
        let mut ex3 = vec![cmd::STMT_EXECUTE, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0];
        ex3.push(u8::try_from(u_s1.len()).unwrap_or(0));
        ex3.extend_from_slice(u_s1.as_bytes());
        ex3.extend_from_slice(&[2, b'7', b'7']);
        cli.reset_seq();
        cli.send(&ex3).await?;
        assert_eq!(wire::kind(&cli.read().await?), PacketKind::Ok);

        cli.reset_seq();
        cli.send(&[cmd::QUIT]).await?;
        let _ = proxy_task.await;

        let t1 = types1.lock().map(|g| g.clone()).unwrap_or_default();
        assert_eq!(
            t1,
            vec![(1, vec![0xfe, 0, 0x08, 0]), (1, vec![0xfe, 0, 0xfd, 0]),]
        );
        let t2 = types2.lock().map(|g| g.clone()).unwrap_or_default();
        assert_eq!(t2, vec![(1, vec![0xfe, 0, 0xfd, 0])]);
        Ok(())
    }

    #[test]
    fn statement_ids() {
        let mut p = vec![0x17, 7, 0, 0, 0, 0];
        assert_eq!(stmt_id(&p), Some(7));
        set_stmt_id(&mut p, 0x0102_0304);
        assert_eq!(&p[1..5], &[4, 3, 2, 1]);
        assert_eq!(stmt_id(&[0x17, 1]), None);
    }

    #[test]
    fn nullable_session_token_allows_context_capture() -> io::Result<()> {
        assert_eq!(decode_session_row(b"\x02{}\xfb")?, ("{}".into(), None));
        assert_eq!(
            decode_session_row(b"\x02{}\x01x")?,
            ("{}".into(), Some(vec![b'x']))
        );
        Ok(())
    }

    #[test]
    fn migration_requires_binary_statement_ids_and_preserves_database() -> io::Result<()> {
        let states = r#"{"current-db":"b","prepared-stmts":{"7":{"text":"select ?","db":"a","types":"CAI="},"8":{"name":"s","text":"select 1"}},"last-insert-id":42}"#;
        let live = live_states(states, &HashMap::from([(1, 7)]))?;
        assert_eq!(live["last-insert-id"], 42);
        assert_eq!(live["prepared-stmts"]["7"]["types"], "CAI=");
        let closed = live_states(states, &HashMap::new())?;
        assert!(closed["prepared-stmts"].get("7").is_none());
        assert_eq!(closed["prepared-stmts"]["8"]["name"], "s");
        assert_eq!(
            live_states(
                r#"{"prepared-stmts":{"1":{"text":"select ?"}}}"#,
                &HashMap::new()
            )?,
            serde_json::json!({})
        );
        for id in [1, 8] {
            assert!(live_states(states, &HashMap::from([(1, id)])).is_err());
        }
        assert!(live_states("not json", &HashMap::new()).is_err());
        let v = normalize_states(live);
        assert_eq!(v["prepared-stmts"]["7"]["db"], "a");
        assert_eq!(v["prepared-stmts"]["8"]["name"], "s");
        assert_eq!(v["current-db"], "b");
        assert!(v["prepared-stmts"]["7"].get("types").is_none());
        Ok(())
    }

    #[test]
    fn normalized_states_ignore_statement_results() {
        let a = normalize_states(serde_json::json!({
            "sys-vars":{"x":"1"}, "found-rows":3, "query-info":{"a":1}, "status":3, "prepared-stmt-id":9
        }));
        let b = normalize_states(serde_json::json!({"sys-vars":{"x":"1"},"status":16387}));
        assert_eq!(a, b);
        let c = normalize_states(serde_json::json!({"sys-vars":{"x":"2"},"last-insert-id":5}));
        assert_ne!(a, c);
        let d = states_diff(&a, &c);
        assert!(d.contains("sys-vars[\"x\"]"), "{d}");
        assert!(d.contains("last-insert-id"), "{d}");
    }

    // ---- stateful mock backend ---------------------------------------------

    type CmdLog = Arc<std::sync::Mutex<Vec<String>>>;

    fn new_log() -> CmdLog {
        Arc::new(std::sync::Mutex::new(Vec::new()))
    }

    fn logged(log: &CmdLog) -> Vec<String> {
        log.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn log_push(log: &CmdLog, line: String) {
        if let Ok(mut g) = log.lock() {
            g.push(line);
        }
    }

    /// Minimal `MySQL` 8.0 greeting of the mock backends (`PROTOCOL_41`,
    /// `PLUGIN_AUTH`, `DEPRECATE_EOF`).
    fn mock_greeting(conn_id: u32) -> Vec<u8> {
        let caps: u32 = cap::PROTOCOL_41
            | cap::SECURE_CONNECTION
            | cap::PLUGIN_AUTH
            | cap::CONNECT_WITH_DB
            | cap::DEPRECATE_EOF
            | 0x0001_0000; // CLIENT_MULTI_STATEMENTS
        let mut g = vec![10]; // protocol version
        g.extend_from_slice(b"8.0.11-TiDB\0");
        g.extend_from_slice(&conn_id.to_le_bytes());
        g.extend_from_slice(&[1u8; 8]); // auth-plugin-data-1
        g.push(0); // filler
        g.extend_from_slice(&((caps & 0xffff) as u16).to_le_bytes());
        g.push(45); // charset
        g.extend_from_slice(&status::AUTOCOMMIT.to_le_bytes());
        g.extend_from_slice(&(((caps >> 16) & 0xffff) as u16).to_le_bytes());
        g.push(21); // auth data length
        g.extend_from_slice(&[0u8; 10]);
        g.extend_from_slice(&[2u8; 12]);
        g.push(0);
        g.extend_from_slice(b"mysql_native_password\0");
        g
    }

    /// An OK packet that reports `LAST_INSERT_ID()` = `lii` through tracking,
    /// matching `tidb-one` (`TIDB_ONE_LAST_INSERT_ID` for `lii > 0`, and
    /// `SESSION_STATE_CHANGED` when `LAST_INSERT_ID(0)` resets it to 0).
    fn ok_with_lii(lii: u64) -> Vec<u8> {
        let mut p = vec![0x00, 1];
        wire::put_lenenc_int(&mut p, lii);
        let flag = if lii > 0 {
            status::TIDB_ONE_LAST_INSERT_ID
        } else {
            status::SESSION_STATE_CHANGED
        };
        let st = status::AUTOCOMMIT | flag;
        p.extend_from_slice(&st.to_le_bytes());
        p.extend_from_slice(&[0, 0]);
        p
    }

    /// A text result set (`DEPRECATE_EOF`) with one row of string values.
    async fn send_row(conn: &mut PacketConn, values: &[&str]) -> io::Result<()> {
        conn.write(&[u8::try_from(values.len()).unwrap_or(0)])
            .await?;
        for _ in values {
            conn.write(b"\x03def\0\0\0\x01v\0\x0c\x21\0\0\0\0\0\xfd\0\0\0\0\0")
                .await?;
        }
        let mut row = Vec::new();
        for v in values {
            wire::put_lenenc_int(&mut row, v.len() as u64);
            row.extend_from_slice(v.as_bytes());
        }
        conn.write(&row).await?;
        let st = status::AUTOCOMMIT.to_le_bytes();
        conn.write(&[0xfe, 0, 0, st[0], st[1], 0, 0]).await?;
        conn.flush().await
    }

    /// A text result set (`DEPRECATE_EOF`) with `n` single-column rows.
    async fn send_n_rows(conn: &mut PacketConn, n: u64, in_trans: bool) -> io::Result<()> {
        conn.write(&[1]).await?;
        conn.write(b"\x03def\0\0\0\x01v\0\x0c\x21\0\0\0\0\0\xfd\0\0\0\0\0")
            .await?;
        for idx in 0..n {
            let s = idx.to_string();
            let mut row = Vec::new();
            wire::put_lenenc_int(&mut row, s.len() as u64);
            row.extend_from_slice(s.as_bytes());
            conn.write(&row).await?;
        }
        let mut flags = status::AUTOCOMMIT;
        if in_trans {
            flags |= status::IN_TRANS;
        }
        let st = flags.to_le_bytes();
        conn.write(&[0xfe, 0, 0, st[0], st[1], 0, 0]).await?;
        conn.flush().await
    }

    /// The last number in `s`.
    fn last_number(s: &str) -> u64 {
        s.split(|c: char| !c.is_ascii_digit())
            .rfind(|w| !w.is_empty())
            .and_then(|w| w.parse().ok())
            .unwrap_or(0)
    }

    /// A mock `TiDB` with per-connection `LAST_INSERT_ID()` reported through
    /// tidb-one session tracking (`INSERT ... (n)` sets it to n), session
    /// states that carry it, prepared statements run by ID, and, with
    /// `idle_close`, connections closed after that much idle time like
    /// `wait_timeout`. Connection IDs start at `first_conn_id`; every command
    /// is logged as "<conn id> <command>".
    async fn spawn_state_backend(
        first_conn_id: u32,
        log: CmdLog,
        idle_close: Option<Duration>,
    ) -> io::Result<String> {
        spawn_state_backend_tls(first_conn_id, log, idle_close, None).await
    }

    async fn spawn_state_backend_tls(
        first_conn_id: u32,
        log: CmdLog,
        idle_close: Option<Duration>,
        tls: Option<Arc<rustls::ServerConfig>>,
    ) -> io::Result<String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?.to_string();
        tokio::spawn(async move {
            let mut conn_id = first_conn_id;
            while let Ok((stream, _)) = listener.accept().await {
                let log = Arc::clone(&log);
                tokio::spawn(serve_state_conn(
                    stream,
                    conn_id,
                    log,
                    idle_close,
                    tls.clone(),
                ));
                conn_id += 1;
            }
        });
        Ok(addr)
    }

    struct MockHandshake<'a> {
        user: &'a [u8],
        auth: &'a [u8],
        db: Option<&'a [u8]>,
        plugin: &'a [u8],
    }

    /// Extracts `(user, auth, db, plugin)` from a test `HandshakeResponse41`.
    fn parse_mock_handshake(p: &[u8]) -> Option<MockHandshake<'_>> {
        let caps = u32::from_le_bytes(p.get(0..4)?.try_into().ok()?);
        let mut pos = 32;
        let user = wire::nul_str(p, &mut pos)?;
        let auth = if caps & cap::PLUGIN_AUTH_LENENC != 0 {
            wire::lenenc_bytes(p, &mut pos)?
        } else if caps & cap::SECURE_CONNECTION != 0 {
            let n = usize::from(*p.get(pos)?);
            pos += 1;
            let s = p.get(pos..pos + n)?;
            pos += n;
            s
        } else {
            wire::nul_str(p, &mut pos)?
        };
        let db = if caps & cap::CONNECT_WITH_DB != 0 {
            wire::nul_str(p, &mut pos).filter(|d| !d.is_empty())
        } else {
            None
        };
        let plugin = if caps & cap::PLUGIN_AUTH != 0 && pos < p.len() {
            wire::nul_str(p, &mut pos).unwrap_or_default()
        } else {
            &[]
        };
        Some(MockHandshake {
            user,
            auth,
            db,
            plugin,
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn serve_state_conn(
        stream: TcpStream,
        id: u32,
        log: CmdLog,
        idle_close: Option<Duration>,
        tls: Option<Arc<rustls::ServerConfig>>,
    ) -> io::Result<()> {
        let mut conn = PacketConn::new(stream);
        let mut greeting = mock_greeting(id);
        if tls.is_some() {
            let g = wire::Greeting::parse(&greeting).ok_or_else(|| other("bad greeting"))?;
            g.set_capabilities(&mut greeting, g.capabilities | cap::SSL);
        }
        conn.send(&greeting).await?;
        let request = conn.read().await?;
        let hs_pkt = if let Some(config) = tls
            && request.len() == 32
        {
            assert_eq!(conn.seq, 2);
            assert_ne!(
                HandshakeResponse::flags(&request).unwrap_or_default() & cap::SSL,
                0
            );
            conn = conn.accept_tls(&config).await?;
            let packet = conn.read().await?;
            assert_eq!(conn.seq, 3);
            assert_eq!(packet.get(..32), Some(request.as_slice()));
            if let Some(hs) = parse_mock_handshake(&packet) {
                if hs.plugin == b"tidb_session_token" {
                    log_push(&log, format!("{id} TLS session token"));
                } else {
                    conn.send(b"\xfemysql_native_password\0").await?;
                    assert_eq!(conn.read().await?, b"answer");
                    assert_eq!(conn.seq, 5);
                }
            }
            packet
        } else {
            assert_eq!(
                HandshakeResponse::flags(&request).unwrap_or_default() & cap::SSL,
                0
            );
            request
        };
        let client_deprecate_eof =
            HandshakeResponse::flags(&hs_pkt).unwrap_or_default() & cap::DEPRECATE_EOF != 0;
        let mut cur_user = b"root".to_vec();
        let mut db = String::new();
        if let Some(hs) = parse_mock_handshake(&hs_pkt) {
            if hs.plugin == b"tidb_session_token"
                && let Some(tok_user) = hs.auth.strip_prefix(b"tok:")
                && tok_user != hs.user
            {
                conn.send(&wire::err_packet(
                    1045,
                    b"28000",
                    "session token user mismatch",
                ))
                .await?;
                return Ok(());
            }
            if hs.db == Some(b"bad_db") {
                conn.send(&wire::err_packet(
                    1049,
                    b"42000",
                    "Unknown database 'bad_db'",
                ))
                .await?;
                return Ok(());
            }
            cur_user = hs.user.to_vec();
            db = String::from_utf8_lossy(hs.db.unwrap_or_default()).into_owned();
        }
        conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await?;
        let ok = wire::ok_packet(status::AUTOCOMMIT);
        let mut lii = 0u64;
        let mut found_rows = 0u64;
        let mut sql_mode = String::new();
        let mut tracking = false;
        let mut in_trans = false;
        let mut one_shot_ts: Option<String> = None;
        // Transaction handoff, like `TiDB` with `tidb_one_txn_handoff`.
        let mut handoff = false;
        let mut armed: Option<u64> = None;
        let mut start_ts = 0u64;
        let mut states = MockSessionStates::default();
        let mut cursors: HashSet<u32> = HashSet::new();
        let status_ok = |in_trans: bool, tracking: bool, changed: bool, blocked: bool| {
            let mut st = status::AUTOCOMMIT;
            if in_trans {
                st |= status::IN_TRANS;
            }
            if tracking {
                if changed {
                    st |= status::SESSION_STATE_CHANGED;
                }
                if blocked {
                    st |= status::TIDB_ONE_UNMIGRATABLE;
                }
            }
            wire::ok_packet(st)
        };
        loop {
            conn.reset_seq();
            let pkt = match idle_close {
                Some(d) => {
                    if let Ok(r) = timeout(d, conn.read()).await {
                        r?
                    } else {
                        log_push(&log, format!("{id} closed idle"));
                        return Ok(());
                    }
                }
                None => conn.read().await?,
            };
            let Some(&command) = pkt.first() else {
                return Ok(());
            };
            let unknown = |sid: u32, what: &str| {
                wire::err_packet(
                    ER_UNKNOWN_STMT_HANDLER,
                    b"HY000",
                    &format!("Unknown prepared statement handler ({sid}) given to {what}"),
                )
            };
            match command {
                cmd::QUIT => return Ok(()),
                cmd::INIT_DB => {
                    let new_db = String::from_utf8_lossy(&pkt[1..]).into_owned();
                    log_push(&log, format!("{id} init_db {new_db}"));
                    if new_db.eq_ignore_ascii_case("bad_db") {
                        conn.send(&wire::err_packet(
                            1049,
                            b"42000",
                            "Unknown database 'bad_db'",
                        ))
                        .await?;
                    } else {
                        db = new_db;
                        conn.send(&ok).await?;
                    }
                }
                cmd::QUERY => {
                    let sql = String::from_utf8_lossy(&pkt[1..]).into_owned();
                    let up = sql.to_uppercase();
                    log_push(&log, format!("{id} {sql}"));
                    let plain_begin = matches!(
                        up.as_str(),
                        "BEGIN" | "BEGIN PESSIMISTIC" | "BEGIN OPTIMISTIC" | "START TRANSACTION"
                    );
                    if up.ends_with("WHERE (") {
                        // Simulate an older `TiDB` parse error before `handleStmt`,
                        // which returned `ERR 1064` without clearing `armed`.
                        conn.send(&wire::err_packet(
                            1064,
                            b"42000",
                            "You have an error in your SQL syntax",
                        ))
                        .await?;
                        continue;
                    }
                    if let Some(ts) = armed
                        && !plain_begin
                    {
                        armed = None;
                        conn.send(&wire::err_packet(
                            1105,
                            b"HY000",
                            &format!("the statement after `SET tidb_one_txn_start_ts = {ts}` must be BEGIN"),
                        ))
                        .await?;
                        continue;
                    }
                    if up.starts_with("SET SESSION TIDB_ONE_SESSION_TRACK = ON") {
                        if up.contains("TIDB_ONE_TXN_HANDOFF = ON")
                            && mock_knob(&MOCK_NO_TXN_HANDOFF, id)
                        {
                            conn.send(&wire::err_packet(
                                1193,
                                b"HY000",
                                "Unknown system variable 'tidb_one_txn_handoff'",
                            ))
                            .await?;
                        } else {
                            tracking = true;
                            handoff = up.contains("TIDB_ONE_TXN_HANDOFF = ON");
                            conn.send(&ok).await?;
                        }
                    } else if up == "SET SESSION TIDB_ONE_TXN_HANDOFF = ON" {
                        states.affected_rows = 0;
                        states.warnings.clear();
                        states.in_plan_cache = false;
                        states.in_binding = false;
                        if mock_knob(&MOCK_NO_TXN_HANDOFF, id) {
                            conn.send(&wire::err_packet(
                                1193,
                                b"HY000",
                                "Unknown system variable 'tidb_one_txn_handoff'",
                            ))
                            .await?;
                        } else {
                            handoff = true;
                            conn.send(&status_ok(in_trans, tracking, true, one_shot_ts.is_some()))
                                .await?;
                        }
                    } else if let Some(v) = up.strip_prefix("SET SESSION TIDB_ONE_TXN_START_TS = ")
                    {
                        let ts: u64 = v.trim().parse().unwrap_or(0);
                        let disarm_fail = (ts == 0)
                            .then(|| {
                                MOCK_DISARM_FAIL.lock().ok().and_then(|v| {
                                    v.iter().find(|(cid, _)| *cid == id).map(|(_, m)| *m)
                                })
                            })
                            .flatten();
                        if let Some(mode) = disarm_fail {
                            match mode {
                                "err" => {
                                    conn.send(&wire::err_packet(1105, b"HY000", "disarm refused"))
                                        .await?;
                                }
                                "malformed" => {
                                    conn.send(&[0x00, 0x00]).await?;
                                }
                                _ => {
                                    conn.send(&ok_with(0, status::AUTOCOMMIT | status::IN_TRANS))
                                        .await?;
                                }
                            }
                        } else if let Some(hmode) = (ts != 0)
                            .then(|| {
                                MOCK_HANDOFF_FAULTS.lock().ok().and_then(|v| {
                                    v.iter()
                                        .rev()
                                        .find(|(cid, _)| *cid == id)
                                        .map(|(_, m)| *m)
                                        .filter(|m| m.starts_with("arm_"))
                                })
                            })
                            .flatten()
                        {
                            match hmode {
                                "arm_err" => {
                                    conn.send(&wire::err_packet(1105, b"HY000", "arm refused"))
                                        .await?;
                                }
                                "arm_short" => {
                                    conn.send(&[0x00, 0x00]).await?;
                                }
                                "arm_missing_warnings" => {
                                    // Armed, but the OK lacks its warning count.
                                    armed = Some(ts);
                                    let mut p =
                                        ok_with(466_000_000_000_000_000, status::AUTOCOMMIT);
                                    p.truncate(p.len() - 2);
                                    conn.send(&p).await?;
                                }
                                "arm_disconnect" => {
                                    return Ok(());
                                }
                                _ => {
                                    conn.send(&ok_with(0, status::AUTOCOMMIT | status::IN_TRANS))
                                        .await?;
                                }
                            }
                        } else if !(tracking && handoff) || in_trans {
                            conn.send(&wire::err_packet(1105, b"HY000", "cannot arm a start TS"))
                                .await?;
                        } else {
                            armed = (ts != 0).then_some(ts);
                            conn.send(&status_ok(in_trans, tracking, true, false))
                                .await?;
                        }
                    } else if let Some(v) = up.strip_prefix("SET SESSION TIDB_ONE_FOUND_ROWS = ") {
                        let fr_fault = MOCK_CATCH_UP_FAULTS.lock().ok().and_then(|f| {
                            f.iter().rev().find(|(cid, _)| *cid == id).map(|(_, m)| *m)
                        });
                        if mock_knob(&MOCK_NO_FOUND_ROWS_VAR, id) || fr_fault == Some("fr_err") {
                            conn.send(&wire::err_packet(
                                1193,
                                b"HY000",
                                "Unknown system variable 'tidb_one_found_rows'",
                            ))
                            .await?;
                        } else if fr_fault == Some("fr_short") {
                            conn.send(&[0x00, 0x00]).await?;
                        } else if fr_fault == Some("fr_no_warnings") {
                            let mut p = ok_with(466_000_000_000_000_000, status::AUTOCOMMIT);
                            p.truncate(p.len() - 2);
                            conn.send(&p).await?;
                        } else if fr_fault == Some("fr_no_reply") {
                            log_push(&log, format!("{id} suppressed_fr_reply"));
                        } else if fr_fault == Some("fr_bad_status") {
                            conn.send(&ok_with(0, status::AUTOCOMMIT | status::MORE_RESULTS))
                                .await?;
                        } else {
                            // `@@tidb_one_found_rows` keeps the value.
                            if let Ok(n) = v.trim().parse::<u64>() {
                                found_rows = n;
                                log_push(&log, format!("{id} set_found_rows={n}"));
                            }
                            conn.send(&status_ok(in_trans, tracking, true, one_shot_ts.is_some()))
                                .await?;
                        }
                    } else if up == "SELECT @@TIDB_CURRENT_TS" {
                        send_row(&mut conn, &[&start_ts.to_string()]).await?;
                        found_rows = 1;
                    } else if up.starts_with("SELECT TRANSPORT FROM ") {
                        let transport = if conn.is_tls() { "TLS" } else { "plain" };
                        send_row(&mut conn, &[transport]).await?;
                        found_rows = 1;
                    } else if up == "SHOW SESSION_STATES" && in_trans {
                        conn.send(&wire::err_packet(
                            8147,
                            b"HY000",
                            "cannot migrate the current session: session has an active transaction",
                        ))
                        .await?;
                    } else if up == "SHOW SESSION_STATES" {
                        states.current_db.clone_from(&db);
                        states.handoff = handoff.then(|| "on".to_owned());
                        states.last_insert_id = lii;
                        states.found_rows = found_rows;
                        states.sql_mode.clone_from(&sql_mode);
                        states.track = tracking.then(|| "on".to_owned());
                        states.tx_read_ts.clone_from(&one_shot_ts);
                        let json = states.snapshot();
                        let tok = format!("tok:{}", String::from_utf8_lossy(&cur_user));
                        if client_deprecate_eof {
                            send_row(&mut conn, &[&json, &tok]).await?;
                        } else {
                            let st = status::AUTOCOMMIT.to_le_bytes();
                            conn.write(&[2]).await?;
                            for _ in 0..2 {
                                conn.write(b"\x03def\0\0\0\x01v\0\x0c\x21\0\0\0\0\0\xfd\0\0\0\0\0")
                                    .await?;
                            }
                            conn.write(&[0xfe, 0, 0, st[0], st[1]]).await?;
                            let mut row = Vec::new();
                            for v in [&json, &tok] {
                                wire::put_lenenc_int(&mut row, v.len() as u64);
                                row.extend_from_slice(v.as_bytes());
                            }
                            conn.write(&row).await?;
                            conn.write(&[0xfe, 0, 0, st[0], st[1]]).await?;
                            conn.flush().await?;
                        }
                        found_rows = 1;
                        states.affected_rows = 0;
                        states.warnings.clear();
                        states.in_plan_cache = false;
                        states.in_binding = false;
                    } else if up.starts_with("SET SESSION_STATES")
                        && mock_knob(&MOCK_REFUSE_STATES, id)
                    {
                        conn.send(&wire::err_packet(
                            1146,
                            b"42S02",
                            "Table 'd.dropped' doesn't exist",
                        ))
                        .await?;
                    } else if up.starts_with("SET SESSION_STATES") {
                        let is_meta_only =
                            !sql.contains(r#""sys-vars""#) && !sql.contains(r#""track""#);
                        let meta_fault = is_meta_only
                            .then(|| {
                                MOCK_META_RESTORE_FAULTS.lock().ok().and_then(|v| {
                                    v.iter().rev().find(|(cid, _)| *cid == id).map(|(_, m)| *m)
                                })
                            })
                            .flatten();
                        if let Some(mode) = meta_fault {
                            match mode {
                                "err" => {
                                    conn.send(&wire::err_packet(
                                        1105,
                                        b"HY000",
                                        "metadata restore refused",
                                    ))
                                    .await?;
                                }
                                "short" => {
                                    conn.send(&[0x00, 0x00]).await?;
                                }
                                "no_reply" => {
                                    log_push(&log, format!("{id} suppressed_meta_restore"));
                                }
                                _ => {
                                    conn.send(&ok_with(0, status::AUTOCOMMIT | status::IN_TRANS))
                                        .await?;
                                }
                            }
                        } else {
                            states.apply(&sql)?;
                            handoff = !mock_knob(&MOCK_NO_TXN_HANDOFF, id)
                                && states.handoff.as_deref() == Some("on");
                            db.clone_from(&states.current_db);
                            lii = states.last_insert_id;
                            found_rows = states.found_rows;
                            sql_mode.clone_from(&states.sql_mode);
                            tracking = states.track.as_deref() == Some("on");
                            one_shot_ts = states.tx_read_ts.clone();
                            conn.send(&status_ok(in_trans, tracking, false, one_shot_ts.is_some()))
                                .await?;
                        }
                    } else if let Some(rest) = up
                        .strip_prefix("DROP DATABASE ")
                        .or_else(|| up.strip_prefix("DROP SCHEMA "))
                    {
                        let dropped = rest
                            .trim()
                            .strip_prefix("IF EXISTS ")
                            .unwrap_or(rest.trim())
                            .trim_matches('`')
                            .trim();
                        if in_trans {
                            in_trans = false;
                            one_shot_ts = None;
                            start_ts = 0;
                        }
                        if db.eq_ignore_ascii_case(dropped) {
                            db.clear();
                        }
                        conn.send(&status_ok(false, tracking, true, false)).await?;
                    } else if up == "USE BAD_DB" {
                        conn.send(&wire::err_packet(
                            1049,
                            b"42000",
                            "Unknown database 'bad_db'",
                        ))
                        .await?;
                    } else if up.starts_with("USE ") {
                        states.affected_rows = 0;
                        states.warnings.clear();
                        states.in_plan_cache = false;
                        states.in_binding = false;
                        sql[4..].trim().clone_into(&mut db);
                        conn.send(&ok).await?;
                    } else if up.starts_with("SET TRANSACTION READ ONLY AS OF")
                        || up.starts_with("SET @@TX_READ_TS")
                    {
                        if up.contains("2099") {
                            conn.send(&wire::err_packet(
                                1105,
                                b"HY000",
                                "cannot set read timestamp to a future time",
                            ))
                            .await?;
                        } else if up.contains("''")
                            || up.contains("\"\"")
                            || up.ends_with("NULL")
                            || up.ends_with("DEFAULT")
                        {
                            one_shot_ts = None;
                            conn.send(&status_ok(in_trans, tracking, true, false))
                                .await?;
                        } else {
                            one_shot_ts = Some("2026-01-01".to_owned());
                            conn.send(&status_ok(in_trans, tracking, true, true))
                                .await?;
                        }
                    } else if up == "BEGIN WORK" {
                        conn.send(&wire::err_packet(1064, b"42000", "invalid BEGIN WORK"))
                            .await?;
                    } else if up == "BEGIN; COMMIT;" {
                        one_shot_ts = None;
                        conn.send(&status_ok(false, tracking, false, false)).await?;
                    } else if up.starts_with("BEGIN; /*!") || up.starts_with("BEGIN /* MOCK ") {
                        // Include responses to an apparently standalone BEGIN to
                        // test the wire guard independently of the tokenizer.
                        in_trans = true;
                        let st = status::AUTOCOMMIT | status::IN_TRANS;
                        let ts = status::TIDB_ONE_TXN_START_TS;
                        if up == "BEGIN /* MOCK ROWS */" {
                            conn.write(&[1]).await?;
                            conn.write(b"column").await?;
                            conn.write(b"\x011").await?;
                            let mut end = ok_with(999_999, st | ts);
                            end[0] = 0xfe;
                            conn.send(&end).await?;
                        } else {
                            let more = st | status::MORE_RESULTS;
                            if up == "BEGIN /* MOCK LAST TS */" {
                                conn.write(&ok_with(0, more)).await?;
                                conn.send(&ok_with(999_999, st | ts)).await?;
                            } else {
                                conn.write(&ok_with(999_999, more | ts)).await?;
                                if up == "BEGIN /* MOCK ERR */" {
                                    conn.send(&wire::err_packet(1062, b"23000", "duplicate"))
                                        .await?;
                                } else {
                                    let mut update = ok_with(0, st);
                                    update[1] = 1; // affected rows
                                    conn.send(&update).await?;
                                }
                            }
                        }
                    } else if plain_begin || up.starts_with("START TRANSACTION") {
                        if up.contains("AS OF") && (up.contains("2099") || one_shot_ts.is_some()) {
                            conn.send(&wire::err_packet(
                                1105,
                                b"HY000",
                                "invalid or conflicting as of timestamp",
                            ))
                            .await?;
                        } else if armed.is_some() && mock_knob(&MOCK_REFUSE_ARMED_BEGIN, id) {
                            // A failed BEGIN keeps the start TS armed.
                            conn.send(&wire::err_packet(
                                1105,
                                b"HY000",
                                "cannot start at the armed TS",
                            ))
                            .await?;
                        } else {
                            in_trans = true;
                            start_ts = armed
                                .take()
                                .unwrap_or_else(|| MOCK_TSO.fetch_add(1, Ordering::Relaxed));
                            if let Ok(mut v) = MOCK_STARTED.lock() {
                                v.push((id, start_ts));
                            }
                            let mut st = status::AUTOCOMMIT | status::IN_TRANS;
                            if tracking && one_shot_ts.is_some() {
                                st |= status::TIDB_ONE_UNMIGRATABLE;
                            }
                            let hmode = MOCK_HANDOFF_FAULTS.lock().ok().and_then(|v| {
                                v.iter().rev().find(|(cid, _)| *cid == id).map(|(_, m)| *m)
                            });
                            if id == 41700 || hmode == Some("begin_lost_reply") {
                                log_push(&log, format!("{id} lost_begin_reply"));
                                continue;
                            }
                            if hmode == Some("begin_wrong_ts") {
                                conn.send(&ok_with(
                                    start_ts + 999,
                                    st | status::TIDB_ONE_TXN_START_TS,
                                ))
                                .await?;
                            } else if hmode == Some("begin_no_flag") {
                                conn.send(&ok_with(start_ts, st)).await?;
                            } else if hmode == Some("begin_more_results") {
                                conn.send(&ok_with(
                                    start_ts,
                                    st | status::TIDB_ONE_TXN_START_TS | status::MORE_RESULTS,
                                ))
                                .await?;
                            } else if hmode == Some("begin_short") {
                                conn.send(&[0x00, 0x00]).await?;
                            } else if hmode == Some("begin_missing_warnings") {
                                // Fully framed, 9-byte start TS and the
                                // expected flags, but no warning count.
                                let mut p = ok_with(start_ts, st | status::TIDB_ONE_TXN_START_TS);
                                p.truncate(p.len() - 2);
                                log_push(&log, format!("{id} begin_missing_warnings"));
                                conn.send(&p).await?;
                            } else if hmode == Some("drop_right_after_begin_ok") {
                                conn.send(&ok_with(start_ts, st | status::TIDB_ONE_TXN_START_TS))
                                    .await?;
                                return Ok(());
                            } else if tracking && handoff {
                                conn.send(&ok_with(start_ts, st | status::TIDB_ONE_TXN_START_TS))
                                    .await?;
                            } else {
                                conn.send(&ok_with(0, st)).await?;
                            }
                        }
                    } else if up == "COMMIT" || up == "ROLLBACK" {
                        if up == "ROLLBACK" {
                            let reply = MOCK_ROLLBACK_REPLIES
                                .lock()
                                .map_err(|_| other("mock rollback replies poisoned"))?
                                .iter()
                                .find(|(cid, _)| *cid == id)
                                .map(|(_, p)| p.clone());
                            if let Some(p) = reply {
                                conn.send(&p).await?;
                                continue;
                            }
                        }
                        // Like TiDB `CleanupTxnReadTSIfUsed()`: ending an explicit
                        // transaction consumes `tx_read_ts`, whereas a bare
                        // `COMMIT` / `ROLLBACK` outside a transaction leaves an
                        // unused `tx_read_ts` armed.
                        if in_trans {
                            in_trans = false;
                            one_shot_ts = None;
                        }
                        start_ts = 0;
                        conn.send(&status_ok(false, tracking, false, one_shot_ts.is_some()))
                            .await?;
                    } else if up.starts_with("UPDATE ") && one_shot_ts.is_some() {
                        // TiDB rejects DML before it consumes `tx_read_ts`, so
                        // the one-shot setting stays armed.
                        conn.send(&wire::err_packet(
                            1105,
                            b"HY000",
                            "only support read-only statement during read-only staleness transactions",
                        ))
                        .await?;
                    } else if (matches!(id, 41300 | 43300) && up == "DO LAST_INSERT_ID(42)")
                        || (up.starts_with("DO LAST_INSERT_ID(")
                            && MOCK_CATCH_UP_FAULTS.lock().ok().is_some_and(|f| {
                                f.iter()
                                    .rev()
                                    .find(|(cid, _)| *cid == id)
                                    .is_some_and(|(_, m)| *m == "lii_err")
                            }))
                    {
                        conn.send(&wire::err_packet(1317, b"70100", "interrupted"))
                            .await?;
                    } else if up.starts_with("DO LAST_INSERT_ID(")
                        && let Some(mode) = MOCK_CATCH_UP_FAULTS.lock().ok().and_then(|f| {
                            f.iter()
                                .rev()
                                .find(|(cid, _)| *cid == id)
                                .map(|(_, m)| *m)
                                .filter(|m| m.starts_with("lii_"))
                        })
                    {
                        match mode {
                            "lii_short" => conn.send(&[0x00, 0x00]).await?,
                            "lii_no_warnings" => {
                                let mut p = ok_with(466_000_000_000_000_000, status::AUTOCOMMIT);
                                p.truncate(p.len() - 2);
                                conn.send(&p).await?;
                            }
                            "lii_no_reply" => {
                                log_push(&log, format!("{id} suppressed_lii_reply"));
                            }
                            "lii_bad_in_trans" => {
                                conn.send(&ok_with(0, status::AUTOCOMMIT | status::IN_TRANS))
                                    .await?;
                            }
                            "lii_bad_more_results" => {
                                conn.send(&ok_with(0, status::AUTOCOMMIT | status::MORE_RESULTS))
                                    .await?;
                            }
                            _ => {
                                conn.send(&wire::err_packet(1317, b"70100", "interrupted"))
                                    .await?;
                            }
                        }
                    } else if up == "UPDATE T1 SET V=V+1 WHERE ID IN (3,4)" {
                        states.affected_rows = 2;
                        states.warnings.clear();
                        states.in_plan_cache = false;
                        states.in_binding = false;
                        log_push(&log, format!("{id} affected=2"));
                        let mut p = status_ok(in_trans, tracking, false, one_shot_ts.is_some());
                        p[1] = 2;
                        conn.send(&p).await?;
                    } else if up == "UPDATE T1 SET V=V+1 WHERE ID IN (3,4,5) /* WARN_CACHE */" {
                        states.affected_rows = 3;
                        states.warnings = vec![
                            MockWarning {
                                level: "Warning".to_owned(),
                                message: "Data truncated for column 'v'".to_owned(),
                            },
                            MockWarning {
                                level: "Error".to_owned(),
                                message: "Division by 0".to_owned(),
                            },
                        ];
                        states.in_plan_cache = true;
                        states.in_binding = true;
                        let mut p = status_ok(in_trans, tracking, false, one_shot_ts.is_some());
                        p[1] = 3;
                        conn.send(&p).await?;
                    } else if up == "SELECT `ROW_COUNT`() FROM T2" {
                        let rc = states.affected_rows.to_string();
                        send_row(&mut conn, &[&rc]).await?;
                        found_rows = 1;
                        states.affected_rows = -1;
                    } else if up == "SELECT `FOUND_ROWS`() FROM T2" {
                        let fr = found_rows.to_string();
                        send_row(&mut conn, &[&fr]).await?;
                        found_rows = 1;
                        states.affected_rows = -1;
                    } else if up == "UPDATE T2 SET REF = ROW_COUNT()" {
                        log_push(
                            &log,
                            format!("{id} wrote_affected={}", states.affected_rows),
                        );
                        states.affected_rows = 1;
                        states.warnings.clear();
                        states.in_plan_cache = false;
                        states.in_binding = false;
                        conn.send(&status_ok(in_trans, tracking, false, one_shot_ts.is_some()))
                            .await?;
                    } else if up == "SELECT MOCK_RESULT_SUMMARY FROM T2"
                        || up == "SELECT MOCK_RESULT_SUMMARY FROM T1"
                    {
                        let warn_cnt = states.warnings.len();
                        let err_cnt = states
                            .warnings
                            .iter()
                            .filter(|w| w.level == "Error")
                            .count();
                        let first_msg = states
                            .warnings
                            .first()
                            .map_or("", |w| w.message.as_str())
                            .to_owned();
                        let summary = format!(
                            "rc={};fr={found_rows};lii={lii};wc={warn_cnt};ec={err_cnt};pc={};bd={};msg={first_msg}",
                            states.affected_rows,
                            u8::from(states.in_plan_cache),
                            u8::from(states.in_binding),
                        );
                        send_row(&mut conn, &[&summary]).await?;
                        found_rows = 1;
                        states.affected_rows = -1;
                        states.warnings.clear();
                        states.in_plan_cache = false;
                        states.in_binding = false;
                    } else if up == "SHOW WARNINGS" {
                        let msg = states
                            .warnings
                            .iter()
                            .map(|w| format!("{}:{}", w.level, w.message))
                            .collect::<Vec<_>>()
                            .join("|");
                        send_row(&mut conn, &[&msg]).await?;
                        found_rows = 1;
                    } else if up.starts_with("UPDATE T2 SET REF = LAST_INSERT_ID()") {
                        log_push(&log, format!("{id} wrote_lii={lii}"));
                        states.affected_rows = 0;
                        states.warnings.clear();
                        conn.send(&status_ok(in_trans, tracking, false, one_shot_ts.is_some()))
                            .await?;
                    } else if up.contains("SETVAL(") {
                        log_push(&log, format!("{id} exec_setval ts={start_ts}"));
                        let hmode = MOCK_HANDOFF_FAULTS.lock().ok().and_then(|v| {
                            v.iter().rev().find(|(cid, _)| *cid == id).map(|(_, m)| *m)
                        });
                        if (id == 41700 && in_trans) || hmode == Some("drop_after_biz_read") {
                            return Ok(());
                        }
                        if hmode == Some("truncate_biz_result") {
                            conn.write(&[1]).await?;
                            conn.write(b"\x03def\0\0\0\x01v\0\x0c\x21\0\0\0\0\0\xfd\0\0\0\0\0")
                                .await?;
                            conn.write(b"\x03100").await?;
                            conn.flush().await?;
                            return Ok(());
                        }
                        send_row(&mut conn, &["100"]).await?;
                        found_rows = 1;
                    } else if up.contains("/* MOCK_DUP */") {
                        conn.send(&wire::err_packet(1062, b"23000", "Duplicate entry '1'"))
                            .await?;
                    } else if up
                        == "UPDATE T2 SET V = 1 WHERE ID = 1; UPDATE T2 SET V = 2 WHERE ID = 1"
                    {
                        let st1 = status::AUTOCOMMIT | status::MORE_RESULTS;
                        conn.write(&ok_with(0, st1)).await?;
                        conn.send(&status_ok(in_trans, tracking, false, one_shot_ts.is_some()))
                            .await?;
                    } else if up == "SELECT 10 FROM T2; SELECT 20 FROM T2" {
                        conn.write(&[1]).await?;
                        conn.write(b"\x03def\0\0\0\x01v\0\x0c\x21\0\0\0\0\0\xfd\0\0\0\0\0")
                            .await?;
                        conn.write(b"\x0210").await?;
                        let st1 = (status::AUTOCOMMIT | status::MORE_RESULTS).to_le_bytes();
                        conn.write(&[0xfe, 0, 0, st1[0], st1[1], 0, 0]).await?;
                        conn.write(&[1]).await?;
                        conn.write(b"\x03def\0\0\0\x01v\0\x0c\x21\0\0\0\0\0\xfd\0\0\0\0\0")
                            .await?;
                        conn.write(b"\x0220").await?;
                        let st2 = status::AUTOCOMMIT.to_le_bytes();
                        conn.write(&[0xfe, 0, 0, st2[0], st2[1], 0, 0]).await?;
                        conn.flush().await?;
                        found_rows = 1;
                    } else if up == "DO LAST_INSERT_ID(42); DO LAST_INSERT_ID(0)" {
                        let flags = status::AUTOCOMMIT
                            | status::TIDB_ONE_LAST_INSERT_ID
                            | status::SESSION_STATE_CHANGED
                            | status::MORE_RESULTS;
                        conn.write(&ok_with(42, flags)).await?;
                        lii = 0;
                        conn.send(&ok_with_lii(lii)).await?;
                    } else if up.starts_with("INSERT") || up.starts_with("DO LAST_INSERT_ID(") {
                        lii = last_number(&sql);
                        states.affected_rows = i64::from(up.starts_with("INSERT"));
                        states.warnings.clear();
                        states.in_plan_cache = false;
                        states.in_binding = false;
                        conn.send(&ok_with_lii(lii)).await?;
                    } else if up == "SELECT LAST_INSERT_ID()" {
                        send_row(&mut conn, &[&lii.to_string()]).await?;
                        found_rows = 1;
                    } else if up == "SELECT FOUND_ROWS()" {
                        let cur_fr = found_rows;
                        send_row(&mut conn, &[&cur_fr.to_string()]).await?;
                        found_rows = 1;
                    } else if let Some(rest) = up.strip_prefix("SELECT MOCK_FAIL_AFTER ") {
                        // Rows, then an error. Like TiDB, LastFoundRows stays.
                        let n = rest
                            .split_whitespace()
                            .next()
                            .and_then(|w| w.parse::<u64>().ok())
                            .unwrap_or(0);
                        conn.write(&[1]).await?;
                        conn.write(b"\x03def\0\0\0\x01v\0\x0c\x21\0\0\0\0\0\xfd\0\0\0\0\0")
                            .await?;
                        for idx in 0..n {
                            let v = idx.to_string();
                            let mut row = Vec::new();
                            wire::put_lenenc_int(&mut row, v.len() as u64);
                            row.extend_from_slice(v.as_bytes());
                            conn.write(&row).await?;
                        }
                        conn.send(&wire::err_packet(
                            1317,
                            b"70100",
                            "Query execution was interrupted",
                        ))
                        .await?;
                    } else if up.starts_with("SELECT MOCK_FAIL ") {
                        conn.send(&wire::err_packet(1105, b"HY000", "mock failure"))
                            .await?;
                    } else if let Some(rest) = up.strip_prefix("SELECT MOCK_ROWS ") {
                        let n = rest
                            .split_whitespace()
                            .next()
                            .and_then(|w| w.parse::<u64>().ok())
                            .unwrap_or(0);
                        if !in_trans && (up.contains(" FROM T1") || up.contains(" FROM T2")) {
                            one_shot_ts = None;
                        }
                        send_n_rows(&mut conn, n, in_trans).await?;
                        found_rows = n;
                    } else if up == "UPDATE T2 SET REF = FOUND_ROWS()" {
                        log_push(&log, format!("{id} wrote_found_rows={found_rows}"));
                        conn.send(&status_ok(in_trans, tracking, false, one_shot_ts.is_some()))
                            .await?;
                    } else if up.starts_with("SET ")
                        && let Some(pos) = up.find("SQL_MODE")
                    {
                        let after = up[pos + "SQL_MODE".len()..].trim_start();
                        if let Some(rhs) = after.strip_prefix('=') {
                            let rhs = rhs.trim_start();
                            if let Some(inner) = rhs.strip_prefix('\'')
                                && let Some(end) = inner.find('\'')
                            {
                                inner[..end].clone_into(&mut sql_mode);
                            }
                        }
                        conn.send(&status_ok(in_trans, tracking, true, one_shot_ts.is_some()))
                            .await?;
                    } else {
                        // Only a statement that reads a real table (or `EXECUTE`)
                        // consumes `tx_read_ts`; `SELECT 1`, `SELECT EXTRACT(... FROM ...)`,
                        // tableless CTEs, `SET`, and `SHOW` leave it armed.
                        let reads_real_tbl = up.starts_with("EXECUTE ")
                            || (up.contains(" FROM T1") || up.contains(" FROM T2"));
                        if !in_trans && reads_real_tbl {
                            one_shot_ts = None;
                        }
                        conn.send(&status_ok(in_trans, tracking, false, one_shot_ts.is_some()))
                            .await?;
                    }
                }
                cmd::RESET_CONNECTION => {
                    log_push(&log, format!("{id} reset"));
                    lii = 0;
                    found_rows = 0;
                    sql_mode.clear();
                    tracking = false;
                    handoff = false;
                    armed = None;
                    start_ts = 0;
                    in_trans = false;
                    one_shot_ts = None;
                    states = MockSessionStates::default();
                    cursors.clear();
                    conn.send(&ok).await?;
                }
                cmd::SET_OPTION => {
                    let v = pkt.get(1).copied().unwrap_or(0);
                    log_push(&log, format!("{id} set_option {v}"));
                    let opt_fault = MOCK_CATCH_UP_FAULTS.lock().ok().and_then(|f| {
                        f.iter()
                            .rev()
                            .find(|(cid, _)| *cid == id)
                            .map(|(_, m)| *m)
                            .filter(|m| m.starts_with("set_option_"))
                    });
                    if let Some(mode) = opt_fault {
                        match mode {
                            "set_option_err" => {
                                conn.send(&wire::err_packet(1835, b"HY000", "bad option"))
                                    .await?;
                            }
                            "set_option_short" => {
                                conn.send(&[0xfe, 0x00]).await?;
                            }
                            "set_option_no_reply" => {
                                log_push(&log, format!("{id} suppressed_set_option_reply"));
                            }
                            "set_option_bad_in_trans" => {
                                let st = if in_trans {
                                    status::AUTOCOMMIT
                                } else {
                                    status::AUTOCOMMIT | status::IN_TRANS
                                };
                                conn.send(&ok_with(0, st)).await?;
                            }
                            "set_option_bad_more_results" => {
                                let mut st = status::AUTOCOMMIT | status::MORE_RESULTS;
                                if in_trans {
                                    st |= status::IN_TRANS;
                                }
                                conn.send(&ok_with(0, st)).await?;
                            }
                            "set_option_eof_classic" => {
                                let mut st = status::AUTOCOMMIT;
                                if in_trans {
                                    st |= status::IN_TRANS;
                                }
                                let b = st.to_le_bytes();
                                conn.send(&[0xfe, 0, 0, b[0], b[1]]).await?;
                            }
                            "set_option_eof_deprecate" => {
                                let mut st = status::AUTOCOMMIT;
                                if in_trans {
                                    st |= status::IN_TRANS;
                                }
                                let b = st.to_le_bytes();
                                conn.send(&[0xfe, 0, 0, b[0], b[1], 0, 0]).await?;
                            }
                            _ => {
                                conn.send(&wire::err_packet(1835, b"HY000", "bad option"))
                                    .await?;
                            }
                        }
                    } else if v > 1 {
                        conn.send(&wire::err_packet(1835, b"HY000", "bad option"))
                            .await?;
                    } else {
                        let mut st = status::AUTOCOMMIT;
                        if in_trans {
                            st |= status::IN_TRANS;
                        }
                        conn.send(&wire::ok_packet(st)).await?;
                    }
                }
                cmd::CHANGE_USER => {
                    log_push(&log, format!("{id} CHANGE_USER"));
                    if pkt[1..].starts_with(b"denied") {
                        conn.send(&wire::err_packet(1045, b"28000", "access denied"))
                            .await?;
                    } else {
                        if let Some((u, new_db)) = parse_change_user(&pkt, true) {
                            cur_user = u;
                            db = new_db.unwrap_or_default();
                        }
                        states = MockSessionStates::default();
                        cursors.clear();
                        lii = 0;
                        found_rows = 0;
                        sql_mode.clear();
                        tracking = false;
                        handoff = false;
                        armed = None;
                        start_ts = 0;
                        in_trans = false;
                        one_shot_ts = None;
                        conn.send(&ok).await?;
                    }
                }
                cmd::STMT_PREPARE => {
                    states.affected_rows = 0;
                    states.warnings.clear();
                    states.in_plan_cache = false;
                    states.in_binding = false;
                    let sql = String::from_utf8_lossy(&pkt[1..]).into_owned();
                    let sid = states.prepare(sql, &db);
                    let text = &states.prepared_stmts[&sid].text;
                    log_push(&log, format!("{id} prepare #{sid} {text}"));
                    let mut p = vec![0x00];
                    p.extend_from_slice(&sid.to_le_bytes());
                    p.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0]);
                    conn.send(&p).await?;
                }
                cmd::STMT_EXECUTE => {
                    let sid = stmt_id(&pkt).unwrap_or(0);
                    let use_cursor = pkt.get(5).copied().unwrap_or(0) != 0;
                    if let Some(stmt) = states.prepared_stmts.get(&sid) {
                        let sql = &stmt.text;
                        log_push(&log, format!("{id} execute #{sid} {sql}"));
                        if armed.take().is_some() {
                            conn.send(&wire::err_packet(1105, b"HY000", "must be BEGIN"))
                                .await?;
                            continue;
                        }
                        if use_cursor {
                            cursors.insert(sid);
                            conn.write(&[1]).await?;
                            conn.write(b"\x03def\0\0\0\x01v\0\x0c\x21\0\0\0\0\0\xfd\0\0\0\0\0")
                                .await?;
                            // Like TiDB `writeEOF` under `DEPRECATE_EOF`: an
                            // OK-formatted `0xfe` packet carrying `lii`.
                            let mut eof = vec![0xfe, 0];
                            wire::put_lenenc_int(&mut eof, lii);
                            let st = status::AUTOCOMMIT | status::CURSOR_EXISTS;
                            eof.extend_from_slice(&st.to_le_bytes());
                            eof.extend_from_slice(&[0, 0]);
                            conn.write(&eof).await?;
                            conn.flush().await?;
                        } else {
                            cursors.remove(&sid);
                            let up_stmt = sql.to_uppercase();
                            if (up_stmt.starts_with("UPDATE ")
                                || up_stmt.starts_with("INSERT ")
                                || up_stmt.starts_with("DELETE "))
                                && one_shot_ts.is_some()
                            {
                                conn.send(&wire::err_packet(
                                    1105,
                                    b"HY000",
                                    "only support read-only statement during read-only staleness transactions",
                                ))
                                .await?;
                                continue;
                            }
                            if up_stmt == "BEGIN PESSIMISTIC" {
                                conn.send(&wire::err_packet(
                                    1105,
                                    b"HY000",
                                    "cannot open transaction",
                                ))
                                .await?;
                                continue;
                            }
                            let mut reported = 0;
                            if up_stmt == "BEGIN" || up_stmt.starts_with("START TRANSACTION") {
                                in_trans = true;
                                start_ts = MOCK_TSO.fetch_add(1, Ordering::Relaxed);
                                if tracking && handoff {
                                    reported = start_ts;
                                }
                            } else if up_stmt == "COMMIT" || up_stmt == "ROLLBACK" {
                                if in_trans {
                                    in_trans = false;
                                    one_shot_ts = None;
                                }
                                start_ts = 0;
                            } else if !in_trans {
                                one_shot_ts = None;
                            }
                            if up_stmt == "UPDATE T2 SET REF = FOUND_ROWS()" {
                                log_push(&log, format!("{id} wrote_found_rows={found_rows}"));
                            } else if up_stmt.starts_with("UPDATE T2 SET REF = LAST_INSERT_ID()") {
                                log_push(&log, format!("{id} wrote_lii={lii}"));
                            } else if up_stmt.contains("SETVAL(") {
                                log_push(&log, format!("{id} exec_setval ts={start_ts}"));
                                let hmode = MOCK_HANDOFF_FAULTS.lock().ok().and_then(|v| {
                                    v.iter().rev().find(|(cid, _)| *cid == id).map(|(_, m)| *m)
                                });
                                if hmode == Some("drop_after_biz_read") {
                                    return Ok(());
                                }
                            }
                            if reported != 0 {
                                let st = status::AUTOCOMMIT
                                    | status::IN_TRANS
                                    | status::TIDB_ONE_TXN_START_TS;
                                conn.send(&ok_with(reported, st)).await?;
                            } else {
                                conn.send(&status_ok(
                                    in_trans,
                                    tracking,
                                    false,
                                    one_shot_ts.is_some(),
                                ))
                                .await?;
                            }
                        }
                    } else {
                        log_push(&log, format!("{id} execute #{sid} unknown"));
                        conn.send(&unknown(sid, "stmt_execute")).await?;
                    }
                }
                cmd::STMT_CLOSE => {
                    let sid = stmt_id(&pkt).unwrap_or(0);
                    log_push(&log, format!("{id} close #{sid}"));
                    states.prepared_stmts.remove(&sid);
                    cursors.remove(&sid);
                }
                cmd::STMT_SEND_LONG_DATA => {
                    let sid = stmt_id(&pkt).unwrap_or(0);
                    log_push(&log, format!("{id} long_data #{sid}"));
                    if !states.prepared_stmts.contains_key(&sid) {
                        // Like TiDB: an error packet nobody asked for.
                        conn.send(&unknown(sid, "stmt_send_longdata")).await?;
                    }
                }
                cmd::STMT_RESET => {
                    let sid = stmt_id(&pkt).unwrap_or(0);
                    log_push(&log, format!("{id} reset #{sid}"));
                    if states.prepared_stmts.contains_key(&sid) {
                        cursors.remove(&sid);
                        conn.send(&ok).await?;
                    } else {
                        conn.send(&unknown(sid, "stmt_reset")).await?;
                    }
                }
                cmd::STMT_FETCH => {
                    let sid = stmt_id(&pkt).unwrap_or(0);
                    log_push(&log, format!("{id} fetch #{sid}"));
                    if pkt.len() != 9 {
                        conn.send(&wire::err_packet(1835, b"HY000", "malform packet error"))
                            .await?;
                    } else if cursors.remove(&sid) {
                        conn.write(&[0x00, 0x00, 1, b'1']).await?;
                        let mut eof = vec![0xfe, 0];
                        wire::put_lenenc_int(&mut eof, lii);
                        eof.extend_from_slice(&status::AUTOCOMMIT.to_le_bytes());
                        eof.extend_from_slice(&[0, 0]);
                        conn.write(&eof).await?;
                        conn.flush().await?;
                    } else if states.prepared_stmts.contains_key(&sid) {
                        conn.send(&wire::err_packet(
                            ER_SP_CURSOR_NOT_OPEN,
                            b"24000",
                            "Cursor is not open",
                        ))
                        .await?;
                    } else {
                        conn.send(&unknown(sid, "stmt_fetch")).await?;
                    }
                }
                _ => conn.send(&ok).await?,
            }
        }
    }

    /// Seeds `tables` (name → leader store) in database `d`, each led by
    /// the backend with that store.
    fn seed_tables(r: &Router, backends: &[(&str, u64)], tables: &[(&str, u64)]) -> io::Result<()> {
        for (i, (table, store)) in (0i64..).zip(tables) {
            let meta = serde_json::json!({ "id": 1000 + i });
            r.seed_table_for_test(backends, "d", table, &meta, &[*store])?;
        }
        Ok(())
    }

    /// Accepts one client and runs its session; the task returns how the
    /// session ended.
    async fn spawn_proxy(
        r: Arc<Router>,
        first: String,
    ) -> io::Result<(
        std::net::SocketAddr,
        tokio::task::JoinHandle<io::Result<()>>,
    )> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        Ok((addr, serve_one(Arc::new(listener), r, first)))
    }

    fn serve_one(
        listener: Arc<tokio::net::TcpListener>,
        r: Arc<Router>,
        first: String,
    ) -> tokio::task::JoinHandle<io::Result<()>> {
        tokio::spawn(async move {
            let (client, _) = listener.accept().await?;
            match Session::handshake(r, client, first).await? {
                Some(s) => s.run().await,
                None => Err(other("login rejected")),
            }
        })
    }

    /// Logs in as root to database `d` through the router at `addr`.
    async fn connect_client(addr: std::net::SocketAddr) -> io::Result<PacketConn> {
        connect_client_tls(addr, None).await
    }

    async fn connect_client_tls(
        addr: std::net::SocketAddr,
        tls: Option<&Arc<rustls::ClientConfig>>,
    ) -> io::Result<PacketConn> {
        connect_client_flags(addr, tls, tls.is_some()).await
    }

    async fn connect_client_flags(
        addr: std::net::SocketAddr,
        tls: Option<&Arc<rustls::ClientConfig>>,
        claim_ssl: bool,
    ) -> io::Result<PacketConn> {
        let mut cli = PacketConn::new(TcpStream::connect(addr).await?);
        let greeting = cli.read().await?;
        let caps: u32 = cap::PROTOCOL_41
            | cap::SECURE_CONNECTION
            | cap::PLUGIN_AUTH
            | cap::CONNECT_WITH_DB
            | cap::DEPRECATE_EOF
            | 0x0001_0000; // CLIENT_MULTI_STATEMENTS
        let mut hs = Vec::new();
        hs.extend_from_slice(&caps.to_le_bytes());
        hs.extend_from_slice(&(16u32 << 20).to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        if let Some(config) = tls {
            let g = wire::Greeting::parse(&greeting).ok_or_else(|| other("bad greeting"))?;
            assert_ne!(g.capabilities & cap::SSL, 0);
            hs[..4].copy_from_slice(&(caps | cap::SSL).to_le_bytes());
            cli.send(&hs).await?;
            cli = cli.connect_tls(&addr.to_string(), config).await?;
        }
        let response_caps = if claim_ssl { caps | cap::SSL } else { caps };
        hs[..4].copy_from_slice(&response_caps.to_le_bytes());
        hs.extend_from_slice(b"root\0");
        hs.push(0);
        hs.extend_from_slice(b"d\0");
        hs.extend_from_slice(b"mysql_native_password\0");
        cli.send(&hs).await?;
        let mut expected = cli.seq + 1;
        let mut ok = cli.read().await?;
        assert_eq!(cli.seq, expected);
        if ok.first() == Some(&0xfe) {
            cli.send(b"answer").await?;
            expected += 2;
            ok = cli.read().await?;
            assert_eq!(cli.seq, expected);
        }
        if wire::kind(&ok) != PacketKind::Ok {
            return Err(other(format!("login: {}", err_text(&ok))));
        }
        Ok(cli)
    }

    /// Sends one command and returns its first response packet.
    async fn command(cli: &mut PacketConn, pkt: &[u8]) -> io::Result<Vec<u8>> {
        cli.reset_seq();
        cli.send(pkt).await?;
        cli.read().await
    }

    async fn expect_ok(cli: &mut PacketConn, sql: &str) -> io::Result<()> {
        let p = command(cli, &query_packet(sql.as_bytes())).await?;
        if wire::kind(&p) == PacketKind::Ok {
            Ok(())
        } else {
            Err(other(format!("{sql}: {}", err_text(&p))))
        }
    }

    /// Runs a query that returns one value and returns it.
    async fn query_value(cli: &mut PacketConn, sql: &str) -> io::Result<String> {
        let first = command(cli, &query_packet(sql.as_bytes())).await?;
        if wire::kind(&first) != PacketKind::Data {
            return Err(other(format!("{sql}: {}", err_text(&first))));
        }
        cli.read().await?; // column definition
        let row = cli.read().await?;
        cli.read().await?; // terminator
        let mut pos = 0;
        let v = wire::lenenc_bytes(&row, &mut pos).ok_or_else(|| other("bad row"))?;
        Ok(String::from_utf8_lossy(v).into_owned())
    }

    async fn quit(mut cli: PacketConn, task: tokio::task::JoinHandle<io::Result<()>>) {
        cli.reset_seq();
        let _ = cli.send(&[cmd::QUIT]).await;
        let ended = task.await.map_err(io::Error::other).and_then(|r| r);
        assert!(ended.is_ok(), "session ended with {ended:?}");
    }

    fn execute_packet(id: u32) -> Vec<u8> {
        let mut p = vec![cmd::STMT_EXECUTE];
        p.extend_from_slice(&id.to_le_bytes());
        p.extend_from_slice(&[0, 1, 0, 0, 0]);
        p
    }

    fn stmt_packet(command: u8, id: u32) -> Vec<u8> {
        let mut p = vec![command];
        p.extend_from_slice(&id.to_le_bytes());
        p
    }

    fn fetch_packet(id: u32, rows: u32) -> Vec<u8> {
        let mut p = stmt_packet(cmd::STMT_FETCH, id);
        p.extend_from_slice(&rows.to_le_bytes());
        p
    }

    /// Waits until the session's current backend is not `addr` and returns
    /// the new one.
    async fn moved_off(client_conn_id: u32, addr: &str) -> io::Result<String> {
        for _ in 0..200 {
            if let Some(h) = kill::lookup(u64::from(client_conn_id)) {
                let (cur, _) = h.current();
                if cur != addr {
                    return Ok(cur);
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Err(other("the session did not move"))
    }

    #[tokio::test]
    async fn tls_independent_hops_auth_switch_and_session_migration() -> io::Result<()> {
        for (front, back, mutual) in [
            (true, true, true),
            (true, false, false),
            (false, true, false),
        ] {
            let mut tls = crate::tls::test_config("127.0.0.1", mutual)?;
            let server = if back { tls.frontend.clone() } else { None };
            let client = if front { tls.backend.clone() } else { None };
            if !front {
                tls.frontend = None;
            }
            if !back {
                tls.backend = None;
            }
            let a = spawn_state_backend_tls(98001, new_log(), None, server.clone()).await?;
            let log = new_log();
            let b = spawn_state_backend_tls(98002, Arc::clone(&log), None, server).await?;
            let r = Router::with_options(
                vec![],
                vec![],
                SessionOptions {
                    tls,
                    ..SessionOptions::default()
                },
            );
            seed_tables(&r, &[(&a, 1), (&b, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(r, a).await?;
            let mut cli = connect_client_tls(proxy, client.as_ref()).await?;
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            expect_ok(&mut cli, "SELECT * FROM t1").await?;
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            assert_eq!(
                logged(&log)
                    .iter()
                    .filter(|s| s.contains("TLS session token"))
                    .count(),
                usize::from(back)
            );
            assert_eq!(
                logged(&log)
                    .iter()
                    .filter(|s| s.contains("SELECT * FROM t2"))
                    .count(),
                2
            );
            quit(cli, task).await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn follow_client_pins_transport_through_switch_drain_and_redial() -> io::Result<()> {
        let tls = crate::tls::test_config_with_mode("127.0.0.1", false, Some("follow-client"))?;
        let client = tls
            .backend
            .clone()
            .ok_or_else(|| other("missing TLS client"))?;
        let a = spawn_state_backend_tls(98300, new_log(), None, tls.frontend.clone()).await?;
        let b = spawn_state_backend_tls(98400, new_log(), None, tls.frontend.clone()).await?;
        let r = Router::with_options(
            vec![],
            vec![],
            SessionOptions {
                tls,
                ..SessionOptions::default()
            },
        );
        seed_tables(&r, &[(&a, 1), (&b, 2)], &[("t1", 1), ("t2", 2)])?;
        let listener = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await?);
        let addr = listener.local_addr()?;

        // Deliberately disagree with the real transport in both final
        // handshake responses. Only an actual SSLRequest upgrade counts.
        let secure_task = serve_one(Arc::clone(&listener), Arc::clone(&r), a.clone());
        let mut secure = connect_client_flags(addr, Some(&client), false).await?;
        let plain_task = serve_one(listener, Arc::clone(&r), a);
        let mut plain = connect_client_flags(addr, None, true).await?;
        for table in ["t1", "t2", "t1", "t2"] {
            let query = format!("SELECT transport FROM {table}");
            let (secure_result, plain_result) = tokio::try_join!(
                query_value(&mut secure, &query),
                query_value(&mut plain, &query)
            )?;
            assert_eq!(secure_result, "TLS");
            assert_eq!(plain_result, "plain");
        }
        assert!(r.counters.switch_warm.load(Ordering::Relaxed) >= 2);
        let open = r.conn_counter(&b);
        assert_eq!(open.load(Ordering::Relaxed), 2);
        r.drain(&b);
        timeout(Duration::from_secs(2), async {
            while open.load(Ordering::Relaxed) != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(|_| other("sessions did not drain"))?;
        r.resume(&b);
        let query = "SELECT transport FROM t2";
        assert_eq!(query_value(&mut secure, query).await?, "TLS");
        assert_eq!(query_value(&mut plain, query).await?, "plain");
        assert_eq!(r.counters.switch_dial.load(Ordering::Relaxed), 4);
        assert_eq!(r.counters.switch_failed.load(Ordering::Relaxed), 0);
        quit(secure, secure_task).await;
        quit(plain, plain_task).await;
        Ok(())
    }

    #[tokio::test]
    async fn follow_client_refuses_insecure_login_and_migration_targets() -> io::Result<()> {
        let tls = crate::tls::test_config_with_mode("127.0.0.1", false, Some("follow-client"))?;
        let client = tls
            .backend
            .clone()
            .ok_or_else(|| other("missing TLS client"))?;
        let a = spawn_state_backend_tls(98500, new_log(), None, tls.frontend.clone()).await?;
        let b = spawn_state_backend(98600, new_log(), None).await?;
        let untrusted = crate::tls::test_config("127.0.0.1", false)?;
        let c = spawn_state_backend_tls(98700, new_log(), None, untrusted.frontend).await?;
        let r = Router::with_options(
            vec![],
            vec![],
            SessionOptions {
                tls,
                ..SessionOptions::default()
            },
        );
        seed_tables(
            &r,
            &[(&a, 1), (&b, 2), (&c, 3)],
            &[("t1", 1), ("t2", 2), ("t3", 3)],
        )?;
        for backend in [b, c] {
            let (proxy, task) = spawn_proxy(Arc::clone(&r), backend).await?;
            assert!(connect_client_tls(proxy, Some(&client)).await.is_err());
            assert!(task.await.map_err(io::Error::other)?.is_err());
        }
        let (proxy, task) = spawn_proxy(Arc::clone(&r), a).await?;
        let mut secure = connect_client_tls(proxy, Some(&client)).await?;
        // A failed switch keeps the session on the original secure backend.
        for table in ["t2", "t3"] {
            let query = format!("SELECT transport FROM {table}");
            assert_eq!(query_value(&mut secure, &query).await?, "TLS");
        }
        assert_eq!(r.counters.switch_failed.load(Ordering::Relaxed), 2);
        assert_eq!(r.counters.switch_dial.load(Ordering::Relaxed), 0);
        quit(secure, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn frontend_tls_can_be_optional_or_required_without_client_cert() -> io::Result<()> {
        let mut tls = crate::tls::test_config("127.0.0.1", false)?;
        let client = tls.backend.take();
        let a = spawn_state_backend(98005, new_log(), None).await?;
        for required in [false, true] {
            tls.require_secure_transport = required;
            let r = Router::with_options(
                vec![],
                vec![],
                SessionOptions {
                    tls: tls.clone(),
                    ..SessionOptions::default()
                },
            );
            let (proxy, task) = spawn_proxy(Arc::clone(&r), a.clone()).await?;
            let login = connect_client(proxy).await;
            if required {
                assert!(login.is_err());
                assert!(task.await.map_err(io::Error::other)?.is_err());
            } else {
                quit(login?, task).await;
            }
            let (proxy, task) = spawn_proxy(r, a.clone()).await?;
            let cli = connect_client_tls(proxy, client.as_ref()).await?;
            quit(cli, task).await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn frontend_mtls_rejects_plain_and_missing_or_untrusted_identity() -> io::Result<()> {
        let tls = crate::tls::test_config("127.0.0.1", true)?;
        let config = tls
            .backend
            .as_ref()
            .ok_or_else(|| other("missing client policy"))?;
        let mut no_cert = config.as_ref().clone();
        let no_identity = crate::tls::test_config("127.0.0.1", false)?
            .backend
            .ok_or_else(|| other("missing client config"))?;
        no_cert.client_auth_cert_resolver = Arc::clone(&no_identity.client_auth_cert_resolver);
        let mut untrusted = config.as_ref().clone();
        let other_identity = crate::tls::test_config("127.0.0.1", true)?
            .backend
            .ok_or_else(|| other("missing client config"))?;
        untrusted.client_auth_cert_resolver = Arc::clone(&other_identity.client_auth_cert_resolver);
        let r = Router::with_options(
            vec![],
            vec![],
            SessionOptions {
                tls,
                ..SessionOptions::default()
            },
        );
        let a = spawn_state_backend(98101, new_log(), None).await?;
        for client in [None, Some(Arc::new(no_cert)), Some(Arc::new(untrusted))] {
            let (proxy, task) = spawn_proxy(Arc::clone(&r), a.clone()).await?;
            assert!(connect_client_tls(proxy, client.as_ref()).await.is_err());
            assert!(task.await.map_err(io::Error::other)?.is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn backend_tls_refuses_plain_and_wrong_san() -> io::Result<()> {
        let tls = crate::tls::test_config("wrong-name.test", false)?;
        let wrong_name =
            spawn_state_backend_tls(98201, new_log(), None, tls.frontend.clone()).await?;
        let r = Router::with_options(
            vec![],
            vec![],
            SessionOptions {
                tls,
                ..SessionOptions::default()
            },
        );
        let plain = spawn_state_backend(98202, new_log(), None).await?;
        for backend in [plain, wrong_name] {
            let (proxy, task) = spawn_proxy(Arc::clone(&r), backend).await?;
            assert!(connect_client(proxy).await.is_err());
            assert!(task.await.map_err(io::Error::other)?.is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn warm_switch_replaces_connection_the_server_closed() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(1100, Arc::clone(&log_a), None).await?;
        // Backend b closes connections idle for 200 ms (wait_timeout).
        let addr_b =
            spawn_state_backend(1200, Arc::clone(&log_b), Some(Duration::from_millis(200))).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a.clone()).await?;
        let mut cli = connect_client(proxy).await?;

        expect_ok(&mut cli, "SELECT * FROM t2").await?; // opens a connection to b
        expect_ok(&mut cli, "SELECT * FROM t1").await?; // back to a (warm)
        // The client keeps working on a while b's connection sits idle and
        // b closes it.
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(80)).await;
            expect_ok(&mut cli, "SELECT * FROM t1").await?;
        }
        assert!(logged(&log_b).contains(&"1200 closed idle".to_owned()));
        // Switching back to b must not reuse the closed connection: that
        // lost the client's session.
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        quit(cli, task).await;

        assert_eq!(r.counters.stale_conns.load(Ordering::Relaxed), 1);
        assert_eq!(r.counters.switch_dial.load(Ordering::Relaxed), 2);
        let lb = logged(&log_b);
        assert!(lb.contains(&"1201 SELECT * FROM t2".to_owned()), "{lb:?}");
        Ok(())
    }

    #[tokio::test]
    async fn unknown_prepare_context_never_rolls_back_the_source() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let a = spawn_state_backend(13200, Arc::clone(&log_a), None).await?;
        let b = spawn_state_backend(13300, Arc::clone(&log_b), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&a, 1), (&b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), a).await?;
        let mut cli = connect_client(proxy).await?;
        // No migration has taken a snapshot. SHOW is forbidden in this txn.
        expect_ok(&mut cli, "BEGIN").await?;
        let prep = command(&mut cli, b"\x16SELECT * FROM t2").await?;
        let id = stmt_id(&prep).ok_or_else(|| other("prepare failed"))?;
        expect_ok(&mut cli, "COMMIT").await?;
        expect_ok(&mut cli, "BEGIN").await?;
        let exec = command(&mut cli, &execute_packet(id)).await?;
        assert_eq!(wire::kind(&exec), PacketKind::Ok);
        expect_ok(&mut cli, "COMMIT").await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert!(logged(&log_b).is_empty());
        assert!(!logged(&log_a).iter().any(|l| l.ends_with("ROLLBACK")));
        assert_eq!(r.counters.switch_prepare_unknown.load(Ordering::Relaxed), 2);
        cli.reset_seq();
        cli.send(&stmt_packet_for(cmd::STMT_CLOSE, id)).await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        quit(cli, task).await;
        assert!(
            logged(&log_b)
                .iter()
                .any(|s| s.ends_with("SELECT * FROM t2"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn full_restore_remaps_every_live_statement_after_the_reset() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let a = spawn_state_backend(2300, Arc::clone(&log_a), None).await?;
        let b = spawn_state_backend(2400, Arc::clone(&log_b), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&a, 1), (&b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), a).await?;
        let mut cli = connect_client(proxy).await?;

        // Both connections are warm before either PREPARE, but a session
        // state change before each PREPARE leaves the other one behind, so it
        // needs the base session restored before preparing either statement.
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        for (sql, id) in [
            (b"\x16SELECT 'first' FROM t2".as_slice(), 1),
            (b"\x16SELECT 'second' FROM t1", 2),
        ] {
            expect_ok(&mut cli, "SET @@tx_read_ts = ''").await?;
            let prep = command(&mut cli, sql).await?;
            assert_eq!(stmt_id(&prep), Some(id));
            let reply = command(&mut cli, &execute_packet(id)).await?;
            assert_eq!(wire::kind(&reply), PacketKind::Ok);
        }
        quit(cli, task).await;

        // A prepares client #1. B re-prepares it as #2 and assigns #3 to
        // client #2. Back on A these become #4 and #5 respectively.
        let log_a = logged(&log_a);
        let log_b = logged(&log_b);
        assert!(
            log_a
                .iter()
                .any(|s| s == "2300 execute #5 SELECT 'second' FROM t1"),
            "{log_a:?}"
        );
        assert!(
            log_b
                .iter()
                .any(|s| s == "2400 execute #2 SELECT 'first' FROM t2"),
            "{log_b:?}"
        );
        assert!(
            log_a
                .iter()
                .any(|l| l.contains("prepare #4 SELECT 'first' FROM t2"))
        );
        assert!(
            log_a
                .iter()
                .any(|l| l.contains("prepare #5 SELECT 'second' FROM t1"))
        );
        assert!(log_b.iter().all(|l| !l.contains("prepared-stmts")));
        assert_eq!(r.counters.switch_migrate.load(Ordering::Relaxed), 2);
        Ok(())
    }

    #[tokio::test]
    async fn unknown_statement_ids_are_not_forwarded() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(2100, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(2200, Arc::clone(&log_b), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a.clone()).await?;
        let mut cli = connect_client(proxy).await?;

        // Reserve backend ID 1, as a previous text PREPARE could have done.
        // Client IDs 1 and 2 map to 2 and 3 on A, then 4 and 5 on B.
        expect_ok(
            &mut cli,
            r#"SET SESSION_STATES '{"current-db":"d","prepared-stmt-id":1,"track":"on"}'"#,
        )
        .await?;
        for sql in ["SELECT * FROM t1", "SELECT * FROM t2"] {
            let mut p = vec![cmd::STMT_PREPARE];
            p.extend_from_slice(sql.as_bytes());
            assert_eq!(wire::kind(&command(&mut cli, &p).await?), PacketKind::Ok);
        }
        // S2 runs on B under its new backend ID.
        assert_eq!(
            wire::kind(&command(&mut cli, &execute_packet(2)).await?),
            PacketKind::Ok
        );
        // Close S1. Client ID 5 must also be rejected even though it names
        // a live statement on b.
        cli.reset_seq();
        cli.send(&stmt_packet(cmd::STMT_CLOSE, 1)).await?;
        for (pkt, what) in [
            (execute_packet(1), "stmt_execute"),
            (execute_packet(5), "stmt_execute"),
            (stmt_packet(cmd::STMT_RESET, 1), "stmt_reset"),
            (fetch_packet(1, 1), "stmt_fetch"),
        ] {
            let id = stmt_id(&pkt).unwrap_or(0);
            let p = timeout(Duration::from_secs(2), command(&mut cli, &pkt))
                .await
                .map_err(io::Error::other)??;
            assert_eq!(wire::kind(&p), PacketKind::Err);
            assert_eq!(
                p.get(1..3),
                Some(&ER_UNKNOWN_STMT_HANDLER.to_le_bytes()[..])
            );
            let want = format!("Unknown prepared statement handler ({id}) given to {what}");
            assert_eq!(err_text(&p), want);
        }
        // Long data has no response: dropped, and the next command still
        // gets its own response.
        let mut long = stmt_packet(cmd::STMT_SEND_LONG_DATA, 1);
        long.extend_from_slice(&[0, 0, b'x']);
        cli.reset_seq();
        cli.send(&long).await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        quit(cli, task).await;

        let lb = logged(&log_b);
        let executed: Vec<_> = lb.iter().filter(|l| l.contains("execute")).collect();
        assert_eq!(executed, ["2200 execute #5 SELECT * FROM t2"], "{lb:?}");
        assert!(lb.iter().any(|s| s.contains(" close #4")), "{lb:?}");
        assert!(
            !lb.iter().any(|l| l.contains("long_data")
                || l.contains(" reset #")
                || l.contains(" fetch #")),
            "{lb:?}"
        );
        assert!(!logged(&log_a).iter().any(|l| l.contains("long_data")));
        Ok(())
    }

    #[tokio::test]
    async fn drain_catch_up_reaches_the_connection_it_was_computed_for() -> io::Result<()> {
        let logs = [new_log(), new_log(), new_log()];
        let addr_a = spawn_state_backend(3100, Arc::clone(&logs[0]), None).await?;
        let addr_b = spawn_state_backend(3200, Arc::clone(&logs[1]), None).await?;
        let addr_c = spawn_state_backend(3300, Arc::clone(&logs[2]), None).await?;
        // With --verify-session-states: every switch compares the states of
        // the two connections, except from one that still owes its catch-up.
        let r = Router::with_options(
            vec![],
            vec![],
            SessionOptions {
                verify_session_states: true,
                ..SessionOptions::default()
            },
        );
        let backends = [
            (addr_a.as_str(), 1),
            (addr_b.as_str(), 2),
            (addr_c.as_str(), 3),
        ];
        seed_tables(&r, &backends, &[("t1", 1), ("t2", 2), ("t3", 3)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a.clone()).await?;
        let mut cli = connect_client(proxy).await?;

        // Open connections to b and c, then insert on a: LAST_INSERT_ID() = 42.
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "SELECT * FROM t3").await?;
        expect_ok(&mut cli, "INSERT INTO t1 VALUES (42)").await?;
        // a drains while the client is idle: the session moves to b or c.
        r.drain(&addr_a);
        let moved_to = moved_off(3100, &addr_a).await?;
        let (other_table, moved_table) = if moved_to == addr_b {
            ("t3", "t2")
        } else {
            ("t2", "t3")
        };
        // Visit the other backend first, then come back. The catch-up
        // computed for the drain target used to be sent to the other one.
        expect_ok(&mut cli, &format!("SELECT * FROM {other_table}")).await?;
        expect_ok(&mut cli, &format!("SELECT * FROM {moved_table}")).await?;
        assert_eq!(
            query_value(&mut cli, "SELECT LAST_INSERT_ID()").await?,
            "42"
        );
        expect_ok(&mut cli, &format!("SELECT * FROM {other_table}")).await?;
        assert_eq!(
            query_value(&mut cli, "SELECT LAST_INSERT_ID()").await?,
            "42"
        );
        quit(cli, task).await;

        // Each of b and c got the value once.
        for log in &logs[1..] {
            let lines = logged(log);
            let count = lines
                .iter()
                .filter(|line| line.ends_with("DO LAST_INSERT_ID(42)"))
                .count();
            assert_eq!(count, 1, "{lines:?}");
        }
        assert_eq!(r.counters.drain_moved.load(Ordering::Relaxed), 1);
        assert_eq!(r.counters.verify_mismatch.load(Ordering::Relaxed), 0);
        assert!(r.counters.verify_ok.load(Ordering::Relaxed) >= 4);
        Ok(())
    }

    #[tokio::test]
    async fn stale_set_option_is_not_replayed() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(4100, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(4200, Arc::clone(&log_b), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a.clone()).await?;
        let mut cli = connect_client(proxy).await?;

        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        // Multi-statements on (0), on a.
        let p = command(&mut cli, &[cmd::SET_OPTION, 0, 0]).await?;
        assert_eq!(wire::kind(&p), PacketKind::Ok);
        // a drains: drain_to confirms `set_option 0` on b before retiring a.
        r.drain(&addr_a);
        assert_eq!(moved_off(4100, &addr_a).await?, addr_b);
        // The client turns multi-statements off (1) on b, then runs a
        // statement there: the earlier option must not be replayed after it.
        let p = command(&mut cli, &[cmd::SET_OPTION, 1, 0]).await?;
        assert_eq!(wire::kind(&p), PacketKind::Ok);
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        quit(cli, task).await;

        let options: Vec<_> = logged(&log_b)
            .into_iter()
            .filter(|l| l.contains("set_option"))
            .collect();
        assert_eq!(options, ["4200 set_option 0", "4200 set_option 1"]);
        Ok(())
    }

    // Start on A with an idle connection to B. Each test uses a distinct range
    // of connection IDs because the KILL registry is process-wide.
    async fn pair_for_review(
        first_id: u32,
        timeout_b: Option<Duration>,
    ) -> io::Result<(
        Arc<Router>,
        String,
        String,
        PacketConn,
        tokio::task::JoinHandle<io::Result<()>>,
        CmdLog,
    )> {
        let addr_a = spawn_state_backend(first_id, new_log(), None).await?;
        let log_b = new_log();
        let addr_b = spawn_state_backend(first_id + 10, log_b.clone(), timeout_b).await?;
        let router = Router::new(vec![], vec![]);
        seed_tables(
            &router,
            &[(&addr_a, 1), (&addr_b, 2)],
            &[("t1", 1), ("t2", 2)],
        )?;
        let (addr, task) = spawn_proxy(router.clone(), addr_a.clone()).await?;
        let mut client = connect_client(addr).await?;
        expect_ok(&mut client, "SELECT * FROM t2").await?;
        expect_ok(&mut client, "SELECT * FROM t1").await?;
        Ok((router, addr_a, addr_b, client, task, log_b))
    }

    #[tokio::test]
    async fn review_option_after_change_user() -> io::Result<()> {
        let (router, addr_a, addr_b, mut client, task, log) = pair_for_review(6100, None).await?;
        assert_eq!(
            wire::kind(&command(&mut client, &[cmd::SET_OPTION, 1, 0]).await?),
            PacketKind::Ok
        );
        router.drain(&addr_a);
        assert_eq!(moved_off(6100, &addr_a).await?, addr_b);
        let change = b"\x11root\0\0d\0\x2d\0mysql_native_password\0";
        assert_eq!(change[0], cmd::CHANGE_USER);
        assert_eq!(
            wire::kind(&command(&mut client, change).await?),
            PacketKind::Ok
        );
        expect_ok(&mut client, "SELECT * FROM t2").await?;
        quit(client, task).await;
        let lines = logged(&log);
        let select = lines
            .iter()
            .rposition(|s| s.ends_with("SELECT * FROM t2"))
            .ok_or_else(|| other("no SELECT on B"))?;
        assert!(
            lines[..select].iter().any(|s| s.ends_with("set_option 1")),
            "missing disable: {lines:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn review_option_after_rejected_set() -> io::Result<()> {
        let (router, addr_a, addr_b, mut client, task, log) = pair_for_review(6200, None).await?;
        assert_eq!(
            wire::kind(&command(&mut client, &[cmd::SET_OPTION, 1, 0]).await?),
            PacketKind::Ok
        );
        router.drain(&addr_a);
        assert_eq!(moved_off(6200, &addr_a).await?, addr_b);
        assert_eq!(
            wire::kind(&command(&mut client, &[cmd::SET_OPTION, 2, 0]).await?),
            PacketKind::Err
        );
        expect_ok(&mut client, "SELECT * FROM t2").await?;
        quit(client, task).await;
        let lines = logged(&log);
        assert!(
            lines.iter().any(|s| s.ends_with("set_option 1")),
            "missing disable: {lines:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn review_rejected_change_user_keeps_stmt() -> io::Result<()> {
        let (_r, _a, _b, mut client, task, _log) = pair_for_review(6300, None).await?;
        let p = command(&mut client, b"\x16SELECT * FROM t1").await?;
        let id = stmt_id(&p).ok_or_else(|| other("prepare failed"))?;
        let change = b"\x11denied\0\0d\0\x2d\0mysql_native_password\0";
        assert_eq!(
            wire::kind(&command(&mut client, change).await?),
            PacketKind::Err
        );
        let p = command(&mut client, &execute_packet(id)).await?;
        quit(client, task).await;
        assert_eq!(wire::kind(&p), PacketKind::Ok, "{}", err_text(&p));
        Ok(())
    }

    #[tokio::test]
    async fn review_drain_timeout() -> io::Result<()> {
        // At drain time B has spent 400 ms of its 600 ms timeout idle.
        // The client waits just 330 ms after its last successful insert.
        let (router, addr_a, addr_b, mut client, task, log) =
            pair_for_review(6400, Some(Duration::from_millis(600))).await?;
        tokio::time::sleep(Duration::from_millis(400)).await;
        expect_ok(&mut client, "INSERT INTO t1 VALUES (42)").await?;
        let last = Instant::now();
        router.drain(&addr_a);
        assert_eq!(moved_off(6400, &addr_a).await?, addr_b);
        assert!(!logged(&log).iter().any(|s| s.contains("closed idle")));
        tokio::time::sleep(Duration::from_millis(330)).await;
        assert!(last.elapsed() < Duration::from_millis(600));
        let got = query_value(&mut client, "SELECT LAST_INSERT_ID()").await;
        assert_eq!(
            got.as_deref().ok(),
            Some("42"),
            "result: {got:?}, log: {:?}",
            logged(&log)
        );
        quit(client, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn review_idle_close_statements() -> io::Result<()> {
        let (_r, _a, _b, mut client, task, log) =
            pair_for_review(6500, Some(Duration::from_millis(180))).await?;
        expect_ok(&mut client, "SELECT * FROM t2").await?;
        let mut ids = Vec::new();
        for sql in [
            b"\x16SELECT * FROM t2".as_slice(),
            b"\x16SELECT 1 FROM t2",
            b"\x16SELECT 2 FROM t2",
        ] {
            ids.push(
                stmt_id(&command(&mut client, sql).await?)
                    .ok_or_else(|| other("prepare failed"))?,
            );
        }
        expect_ok(&mut client, "SELECT * FROM t1").await?;
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(70)).await;
            expect_ok(&mut client, "SELECT * FROM t1").await?;
        }
        assert!(logged(&log).iter().any(|s| s.contains("closed idle")));
        // The first close can succeed locally before TCP reports the error.
        for id in ids {
            client.reset_seq();
            client.send(&stmt_packet(cmd::STMT_CLOSE, id)).await?;
            tokio::time::sleep(Duration::from_millis(50)).await;
            if task.is_finished() {
                return Err(other(format!(
                    "active session ended after close {id}: {:?}, log: {:?}",
                    task.await,
                    logged(&log)
                )));
            }
            expect_ok(&mut client, "SELECT * FROM t1").await?;
        }
        quit(client, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn review_retired_id() -> io::Result<()> {
        let (_r, _a, _b, mut client, task, log) =
            pair_for_review(6600, Some(Duration::from_millis(180))).await?;
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(70)).await;
            expect_ok(&mut client, "SELECT * FROM t1").await?;
        }
        expect_ok(&mut client, "SELECT * FROM t2").await?;
        assert_eq!(kill::lookup(6600).map(|h| h.current().1), Some(6611));
        assert!(
            kill::lookup(6610).is_none(),
            "dead backend ID still maps to {:?}, log: {:?}",
            kill::lookup(6610).map(|h| h.current()),
            logged(&log)
        );
        quit(client, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn review_rejected_change_user_keeps_insert_id() -> io::Result<()> {
        let (router, addr_a, addr_b, mut client, task, log) = pair_for_review(6700, None).await?;
        expect_ok(&mut client, "INSERT INTO t1 VALUES (42)").await?;
        router.drain(&addr_a);
        assert_eq!(moved_off(6700, &addr_a).await?, addr_b);
        let change = b"\x11denied\0\0d\0\x2d\0mysql_native_password\0";
        assert_eq!(
            wire::kind(&command(&mut client, change).await?),
            PacketKind::Err
        );
        let got = query_value(&mut client, "SELECT LAST_INSERT_ID()").await?;
        quit(client, task).await;
        assert_eq!(got, "42", "{:?}", logged(&log));
        Ok(())
    }

    #[tokio::test]
    async fn review_fetch_valid_id_without_cursor() -> io::Result<()> {
        let (_r, _a, _b, mut client, task, _log) = pair_for_review(6800, None).await?;
        let p = command(&mut client, b"\x16SELECT * FROM t1").await?;
        let id = stmt_id(&p).ok_or_else(|| other("prepare failed"))?;
        expect_ok(&mut client, "SELECT * FROM t2").await?;
        let mut fetch = stmt_packet(cmd::STMT_FETCH, id);
        fetch.extend_from_slice(&1u32.to_le_bytes());
        let response = timeout(Duration::from_secs(2), command(&mut client, &fetch))
            .await
            .map_err(io::Error::other)??;
        quit(client, task).await;
        assert_eq!(wire::kind(&response), PacketKind::Err);
        assert_eq!(
            response.get(1..3),
            Some(&1326u16.to_le_bytes()[..]),
            "{}",
            err_text(&response)
        );
        Ok(())
    }

    #[tokio::test]
    async fn change_user_updates_user_db_verify_and_preserves_option_across_redial()
    -> io::Result<()> {
        let (log_a, log_b, log_c) = (new_log(), new_log(), new_log());
        let addr_a = spawn_state_backend(7100, log_a, None).await?;
        let addr_b = spawn_state_backend(7200, Arc::clone(&log_b), None).await?;
        let addr_c = spawn_state_backend(7300, Arc::clone(&log_c), None).await?;
        let r = Router::with_options(
            vec![],
            vec![],
            SessionOptions {
                verify_session_states: true,
                ..SessionOptions::default()
            },
        );
        let backends = [
            (addr_a.as_str(), 1),
            (addr_b.as_str(), 2),
            (addr_c.as_str(), 3),
        ];
        seed_tables(&r, &backends, &[("t1", 1), ("t2", 2)])?;
        r.seed_table_for_test(
            &backends,
            "d2",
            "t3",
            &serde_json::json!({ "id": 1009 }),
            &[3],
        )?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        // Disable multi-statements on A, then warm B and switch back to A so
        // `verify_from` would point to slot 1 on a switch before COM_CHANGE_USER.
        assert_eq!(
            wire::kind(&command(&mut cli, &[cmd::SET_OPTION, 1, 0]).await?),
            PacketKind::Ok
        );
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "SELECT * FROM t1").await?;

        // Change user from `root` (db `d`) to `alice` (db `d2`).
        let change = b"\x11alice\0\0d2\0\x2d\0mysql_native_password\0";
        assert_eq!(
            wire::kind(&command(&mut cli, change).await?),
            PacketKind::Ok
        );
        // Unqualified `SELECT * FROM t3` must route using `d2` to C, dial C
        // authenticating as `alice` with `tok:alice`, and replay `set_option 1`
        // on C without panicking in `--verify-session-states`.
        expect_ok(&mut cli, "SELECT * FROM t3").await?;
        assert_eq!(r.counters.backend_conns.load(Ordering::Relaxed), 2);
        quit(cli, task).await;
        assert_eq!(r.counters.backend_conns.load(Ordering::Relaxed), 0);
        assert_eq!(r.counters.switch_failed.load(Ordering::Relaxed), 0);
        assert_eq!(r.counters.verify_mismatch.load(Ordering::Relaxed), 0);

        let lc = logged(&log_c);
        let sel = lc
            .iter()
            .rposition(|s| s.ends_with("SELECT * FROM t3"))
            .ok_or_else(|| other(format!("t3 did not route to C: {lc:?}")))?;
        assert!(
            lc[..sel].iter().any(|s| s.ends_with("set_option 1")),
            "redialed C missed set_option 1: {lc:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn last_insert_id_zero_is_not_overwritten_after_switch() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(7400, log_a, None).await?;
        let addr_b = spawn_state_backend(7500, Arc::clone(&log_b), None).await?;
        let r = Router::with_options(
            vec![],
            vec![],
            SessionOptions {
                verify_session_states: true,
                ..SessionOptions::default()
            },
        );
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "INSERT INTO t1 VALUES (42)").await?;
        expect_ok(&mut cli, "DO LAST_INSERT_ID(0)").await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert_eq!(query_value(&mut cli, "SELECT LAST_INSERT_ID()").await?, "0");

        // An earlier result in the same command must not overwrite the
        // reset delivered in the last OK when the session switches again.
        let batch = query_packet(b"DO LAST_INSERT_ID(42); DO LAST_INSERT_ID(0)");
        let first = command(&mut cli, &batch).await?;
        assert_eq!(wire::ok_last_insert_id(&first), Some(42));
        assert_eq!(
            wire::ok_status(&first),
            Some(status::AUTOCOMMIT | status::MORE_RESULTS)
        );
        assert_eq!(wire::ok_last_insert_id(&cli.read().await?), Some(0));
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        let got = query_value(&mut cli, "SELECT LAST_INSERT_ID()").await?;
        quit(cli, task).await;

        assert_eq!(got, "0", "{:?}", logged(&log_b));
        assert_eq!(r.counters.verify_mismatch.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn rejected_use_and_init_db_preserve_current_database() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(7600, log_a, None).await?;
        let addr_b = spawn_state_backend(7700, Arc::clone(&log_b), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        assert_eq!(
            wire::kind(&command(&mut cli, &query_packet(b"USE bad_db")).await?),
            PacketKind::Err
        );
        let mut init_bad = vec![cmd::INIT_DB];
        init_bad.extend_from_slice(b"bad_db");
        assert_eq!(
            wire::kind(&command(&mut cli, &init_bad).await?),
            PacketKind::Err
        );
        // `self.db` must still be `d` so `SELECT * FROM t2` routes to B and
        // `dial_and_apply` does not request `bad_db` in HandshakeResponse41.
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        quit(cli, task).await;

        assert_eq!(r.counters.switch_failed.load(Ordering::Relaxed), 0);
        assert!(
            logged(&log_b)
                .iter()
                .any(|s| s.ends_with("SELECT * FROM t2"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn long_data_unpins_session_after_execute() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(7800, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(7900, Arc::clone(&log_b), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        // Prepare a statement targeting t2 on A, send LONG_DATA (pins to A for
        // that execution), execute it, and verify the session can route to B
        // again afterwards.
        let p = command(&mut cli, b"\x16SELECT * FROM t2").await?;
        let id = stmt_id(&p).ok_or_else(|| other("prepare failed"))?;
        let mut long = stmt_packet(cmd::STMT_SEND_LONG_DATA, id);
        long.extend_from_slice(&[0, 0, b'a', b'b']);
        cli.reset_seq();
        cli.send(&long).await?;
        assert_eq!(
            wire::kind(&command(&mut cli, &execute_packet(id)).await?),
            PacketKind::Ok
        );
        // Pinned execution ran on A; next query on t2 must route to B!
        assert!(logged(&log_a).iter().any(|s| s.contains("execute #1")));
        assert!(logged(&log_b).is_empty());

        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        quit(cli, task).await;
        assert!(
            logged(&log_b)
                .iter()
                .any(|s| s.ends_with("SELECT * FROM t2")),
            "session stayed permanently sticky: {:?}",
            logged(&log_b)
        );
        Ok(())
    }

    #[tokio::test]
    async fn failed_redial_retires_dead_backend_slot() -> io::Result<()> {
        let log_a = new_log();
        let log_b = new_log();
        let addr_a = spawn_state_backend(8100, log_a, None).await?;
        // Single-accept listener for B: serves connection 8200 with a 150 ms
        // idle timeout, then closes the listener so redialing B fails.
        let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr_b = listener_b.local_addr()?.to_string();
        let log_b2 = Arc::clone(&log_b);
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener_b.accept().await {
                drop(listener_b);
                let _ =
                    serve_state_conn(stream, 8200, log_b2, Some(Duration::from_millis(150)), None)
                        .await;
            }
        });
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        let p = command(&mut cli, b"\x16SELECT * FROM t2").await?;
        let id = stmt_id(&p).ok_or_else(|| other("prepare failed"))?;
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(70)).await;
            expect_ok(&mut cli, "SELECT * FROM t1").await?;
        }
        assert!(logged(&log_b).iter().any(|s| s.contains("closed idle")));

        // Switching to t2 detects stale B, retires 8200, fails to redial B,
        // and falls back to A without keeping the dead slot.
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert_eq!(r.counters.switch_failed.load(Ordering::Relaxed), 1);
        assert_eq!(r.counters.backend_conns.load(Ordering::Relaxed), 1);
        assert!(kill::lookup(8200).is_none());

        // Closing the prepared statement must not touch the retired dead slot.
        cli.reset_seq();
        cli.send(&stmt_packet(cmd::STMT_CLOSE, id)).await?;
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        quit(cli, task).await;
        assert_eq!(r.counters.backend_conns.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn cursor_after_large_insert_id_pins_and_unpins_cleanly() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(8300, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(8400, Arc::clone(&log_b), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        // Set `LAST_INSERT_ID()` >= 251 (3-byte lenenc `[0xfc, 0x2c, 0x01]`),
        // shifting the status offset in `0xfe` OK-as-EOF packets from 3 to 5.
        expect_ok(&mut cli, "INSERT INTO t1 VALUES (300)").await?;
        let p = command(&mut cli, b"\x16SELECT * FROM t1").await?;
        let id = stmt_id(&p).ok_or_else(|| other("prepare failed"))?;

        // Execute with `CURSOR_TYPE_READ_ONLY` (0x01).
        let mut exec_cursor = execute_packet(id);
        exec_cursor[5] = 0x01;
        let ncols = timeout(Duration::from_secs(2), command(&mut cli, &exec_cursor))
            .await
            .map_err(io::Error::other)??;
        assert_eq!(ncols, [1]);
        let _col = cli.read().await?;
        let eof = cli.read().await?;
        assert_eq!(wire::kind(&eof), PacketKind::Eof);

        // While the cursor is open on A, queries to t2 stay pinned on A.
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert!(logged(&log_b).is_empty(), "{:?}", logged(&log_b));

        // Fetch to completion: `CURSOR_EXISTS` clears, unpinning the session.
        let row = timeout(
            Duration::from_secs(2),
            command(&mut cli, &fetch_packet(id, 4)),
        )
        .await
        .map_err(io::Error::other)??;
        assert_eq!(row, [0, 0, 1, b'1']);
        let fetch_eof = cli.read().await?;
        assert_eq!(wire::kind(&fetch_eof), PacketKind::Eof);

        // Next query on t2 routes to B again!
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        quit(cli, task).await;
        assert!(
            logged(&log_b)
                .iter()
                .any(|s| s.ends_with("SELECT * FROM t2")),
            "session stayed pinned after cursor closed: {:?}",
            logged(&log_b)
        );
        Ok(())
    }

    #[tokio::test]
    async fn failed_begin_returns_backend_error_on_the_original_command() -> io::Result<()> {
        let log = new_log();
        let addr = spawn_state_backend(8450, Arc::clone(&log), None).await?;
        let (proxy, task) = spawn_proxy(Router::new(vec![], vec![]), addr).await?;
        let mut cli = connect_client(proxy).await?;

        // A caller that writes only after a successful BEGIN must see the
        // backend's rejection here, before it decides whether to send DML.
        let reply = command(&mut cli, &query_packet(b"BEGIN WORK")).await?;
        assert_eq!(
            reply,
            wire::err_packet(1064, b"42000", "invalid BEGIN WORK")
        );
        expect_ok(&mut cli, "SELECT 1").await?;

        // A successful PREPARE does not guarantee successful EXECUTE.
        let prep = command(&mut cli, b"\x16BEGIN PESSIMISTIC").await?;
        let sid = stmt_id(&prep).ok_or_else(|| other("prepare failed"))?;
        let reply = command(&mut cli, &execute_packet(sid)).await?;
        assert_eq!(
            reply,
            wire::err_packet(1105, b"HY000", "cannot open transaction")
        );
        expect_ok(&mut cli, "SELECT 2").await?;
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn explicit_transaction_moves_to_its_first_statement_with_its_start_ts() -> io::Result<()>
    {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(9100, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(9200, Arc::clone(&log_b), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        // 1. BEGIN runs on A. The client sees neither the start TS nor its flag.
        let begin = command(&mut cli, &query_packet(b"BEGIN")).await?;
        assert_eq!(wire::kind(&begin), PacketKind::Ok);
        assert_eq!(wire::ok_last_insert_id(&begin), Some(0));
        let st = wire::ok_status(&begin).unwrap_or(0);
        assert_ne!(st & status::IN_TRANS, 0);
        assert_eq!(st & status::TIDB_ONE_MASK, 0);
        let ts = mock_started(9100)[0];

        // 2. The first statement belongs on B, which has no connection yet: the
        // empty transaction on A is rolled back, the session moves, and B
        // starts the transaction at A's start TS before the statement.
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert_eq!(
            query_value(&mut cli, "SELECT @@tidb_current_ts").await?,
            ts.to_string()
        );
        assert!(logged_in_order(
            &log_a,
            &["BEGIN", "ROLLBACK", "SHOW SESSION_STATES"]
        ));
        assert!(logged_in_order(
            &log_b,
            &[
                "SET SESSION_STATES",
                &format!("SET SESSION tidb_one_txn_start_ts = {ts}"),
                "BEGIN",
                "SELECT * FROM t2",
                "SELECT @@tidb_current_ts",
            ]
        ));
        expect_ok(&mut cli, "COMMIT").await?;

        // 3. A transaction whose first statement is local stays.
        let b_before = logged(&log_b).len();
        expect_ok(&mut cli, "BEGIN").await?;
        expect_ok(&mut cli, "UPDATE t2 SET v = 1 WHERE id = 1").await?;
        expect_ok(&mut cli, "COMMIT").await?;
        let b_new = logged(&log_b)[b_before..].to_vec();
        assert_eq!(b_new.len(), 3, "{b_new:?}");

        // 4. A warm target takes the transaction in the same write as the
        // statement; the empty transaction left on B is rolled back after.
        let a_before = logged(&log_a).len();
        expect_ok(&mut cli, "BEGIN").await?;
        let ts = last_started(9200);
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        expect_ok(&mut cli, "COMMIT").await?;
        let a_new = logged(&log_a)[a_before..].to_vec();
        assert_eq!(
            a_new,
            [
                format!("9100 SET SESSION tidb_one_txn_start_ts = {ts}"),
                "9100 BEGIN".to_owned(),
                "9100 SELECT * FROM t1".to_owned(),
                "9100 COMMIT".to_owned(),
            ]
        );
        assert!(
            logged(&log_b)
                .last()
                .is_some_and(|l| l.ends_with("ROLLBACK"))
        );

        // 5. A statement prepared inside the transaction is prepared on the
        // warm target by its SQL instead of migrating the session.
        let prep = command(&mut cli, b"\x16SELECT * FROM t2").await?;
        let sid = stmt_id(&prep).ok_or_else(|| other("prepare failed"))?;
        expect_ok(&mut cli, "BEGIN").await?;
        let ts = last_started(9100);
        let reply = command(&mut cli, &execute_packet(sid)).await?;
        assert_eq!(wire::kind(&reply), PacketKind::Ok);
        expect_ok(&mut cli, "COMMIT").await?;
        assert!(logged_in_order(
            &log_b,
            &[
                "prepare #",
                &format!("SET SESSION tidb_one_txn_start_ts = {ts}"),
                "BEGIN",
                "execute #",
                "COMMIT",
            ]
        ));
        let c = &r.counters;
        assert_eq!(c.txn_handoff.load(Ordering::Relaxed), 3);
        assert_eq!(c.txn_handoff_failed.load(Ordering::Relaxed), 0);
        assert_eq!(c.lazy_prepare.load(Ordering::Relaxed), 1);
        assert_eq!(c.switch_migrate.load(Ordering::Relaxed), 0);
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn unconfirmed_rollback_retires_source_after_warm_handoff() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(15900, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(16000, Arc::clone(&log_b), None).await?;
        MOCK_ROLLBACK_REPLIES
            .lock()
            .map_err(|_| other("mock rollback replies poisoned"))?
            .extend([
                // OK header and length, but a truncated length-encoded integer.
                (16000, vec![0x00, 0xfe, 0, 0, 0, 0, 0]),
                (
                    16001,
                    wire::ok_packet(status::AUTOCOMMIT | status::MORE_RESULTS),
                ),
                (
                    16002,
                    wire::ok_packet(status::AUTOCOMMIT | status::IN_TRANS),
                ),
                (16003, wire::err_packet(1105, b"HY000", "rollback refused")),
            ]);
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;

        // A successful move to warm A must survive a bad reply from B. The
        // next trip to B must redial unless its rollback was confirmed.
        for id in 16000..=16004 {
            let write = format!("UPDATE t1 SET v = {id} WHERE id = 1");
            expect_ok(&mut cli, "BEGIN").await?;
            expect_ok(&mut cli, &write).await?;
            expect_ok(&mut cli, "COMMIT").await?;
            assert!(logged(&log_a).contains(&format!("15900 {write}")));
            assert_eq!(logged(&log_b).last(), Some(&format!("{id} ROLLBACK")));
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            let next = (id + 1).min(16004);
            assert_eq!(
                logged(&log_b).last(),
                Some(&format!("{next} SELECT * FROM t2"))
            );
        }
        assert_eq!(r.counters.txn_handoff.load(Ordering::Relaxed), 5);
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn failed_handoff_runs_the_statement_where_the_transaction_began() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(9300, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(9400, Arc::clone(&log_b), None).await?;
        set_mock_knob(&MOCK_REFUSE_ARMED_BEGIN, 9400);
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;
        // Warm B up, then return to A.
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "SELECT * FROM t1").await?;

        // B fails the armed BEGIN, so it rejects the statement too; the
        // statement then runs in the transaction still open on A.
        expect_ok(&mut cli, "BEGIN").await?;
        let ts = mock_started(9300)[0];
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert_eq!(
            query_value(&mut cli, "SELECT @@tidb_current_ts").await?,
            ts.to_string()
        );
        expect_ok(&mut cli, "COMMIT").await?;
        assert!(logged_in_order(
            &log_b,
            &[
                &format!("SET SESSION tidb_one_txn_start_ts = {ts}"),
                "BEGIN",
                "SET SESSION tidb_one_txn_start_ts = 0",
            ]
        ));
        let b_after_begin: Vec<_> = logged(&log_b)
            .into_iter()
            .skip_while(|l| !l.ends_with("BEGIN"))
            .collect();
        assert!(
            !b_after_begin
                .iter()
                .any(|l| l.ends_with("SELECT * FROM t2")),
            "business SQL must not reach B before BEGIN is confirmed: {b_after_begin:?}"
        );
        let a = logged(&log_a);
        let from_begin: Vec<_> = a.iter().skip_while(|l| !l.ends_with("BEGIN")).collect();
        assert_eq!(
            from_begin,
            [
                "9300 BEGIN",
                "9300 SELECT * FROM t2",
                "9300 SELECT @@tidb_current_ts",
                "9300 COMMIT"
            ]
        );
        assert_eq!(r.counters.txn_handoff_failed.load(Ordering::Relaxed), 1);

        // While the session backs off, neither transactions nor autocommit
        // statements try B again.
        let b_before = logged(&log_b).len();
        expect_ok(&mut cli, "BEGIN").await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "COMMIT").await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert_eq!(logged(&log_b).len(), b_before);
        assert!(r.counters.switch_backoff.load(Ordering::Relaxed) >= 1);
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn handoff_starts_the_transaction_again_when_the_target_refuses_the_session()
    -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(9500, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(9600, Arc::clone(&log_b), None).await?;
        set_mock_knob(&MOCK_REFUSE_STATES, 9600);
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        // The empty transaction on A was rolled back to move the session, and
        // B refused the session: A starts the transaction again at its start
        // TS and runs the statement in it.
        expect_ok(&mut cli, "BEGIN").await?;
        let ts = mock_started(9500)[0];
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert_eq!(
            query_value(&mut cli, "SELECT @@tidb_current_ts").await?,
            ts.to_string()
        );
        expect_ok(&mut cli, "COMMIT").await?;
        assert!(logged_in_order(
            &log_a,
            &[
                "BEGIN",
                "ROLLBACK",
                "SHOW SESSION_STATES",
                &format!("SET SESSION tidb_one_txn_start_ts = {ts}"),
                "BEGIN",
                "SELECT * FROM t2",
                "COMMIT",
            ]
        ));
        assert_eq!(mock_started(9500), [ts, ts]);
        let c = &r.counters;
        assert_eq!(c.txn_handoff_failed.load(Ordering::Relaxed), 1);
        assert_eq!(c.switch_failed.load(Ordering::Relaxed), 1);
        // No retry while the session backs off.
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert_eq!(
            logged(&log_b)
                .iter()
                .filter(|l| l.contains("SET SESSION_STATES"))
                .count(),
            1
        );
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn refused_session_states_do_not_redial_and_back_off() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(9700, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(9800, Arc::clone(&log_b), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        // The session state changes, and B refuses the new states (as TiDB
        // does when a prepared statement's table was dropped).
        set_mock_knob(&MOCK_REFUSE_STATES, 9800);
        let reply = command(&mut cli, b"\x02d").await?;
        assert_eq!(wire::kind(&reply), PacketKind::Ok);
        for _ in 0..3 {
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
        }
        let b = logged(&log_b);
        assert_eq!(
            b.iter().filter(|l| l.ends_with(" reset")).count(),
            1,
            "{b:?}"
        );
        assert_eq!(
            b.iter()
                .filter(|l| l.contains("SET SESSION_STATES"))
                .count(),
            2,
            "{b:?}"
        );
        let c = &r.counters;
        assert_eq!(c.switch_failed.load(Ordering::Relaxed), 1);
        assert_eq!(c.switch_backoff.load(Ordering::Relaxed), 2);
        // After the backoff the switch is tried again on the same connection.
        // The statement must not run there in the fresh session the reset left.
        tokio::time::sleep(SWITCH_BACKOFF_MIN + Duration::from_millis(100)).await;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        let b = logged(&log_b);
        assert_eq!(
            b.iter().filter(|l| l.ends_with(" reset")).count(),
            2,
            "{b:?}"
        );
        assert!(b.iter().all(|l| l.starts_with("9800 ")), "{b:?}");
        // Only the first statement, before the knob, ran on B.
        assert_eq!(
            b.iter().filter(|l| l.ends_with("SELECT * FROM t2")).count(),
            1,
            "{b:?}"
        );
        assert!(
            logged(&log_a)
                .last()
                .is_some_and(|l| l.ends_with("SELECT * FROM t2")),
            "{:?}",
            logged(&log_a)
        );
        assert_eq!(c.switch_failed.load(Ordering::Relaxed), 2);
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn verify_compares_lazily_prepared_statements_by_client_id() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(12100, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(12200, Arc::clone(&log_b), None).await?;
        let r = Router::with_options(
            vec![],
            vec![],
            SessionOptions {
                verify_session_states: true,
                ..SessionOptions::default()
            },
        );
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        // A prepares the statements as #1 and #2. After the first closes, B
        // prepares the second by its SQL as its #1.
        let first = command(&mut cli, b"\x16SELECT * FROM t1").await?;
        let first = stmt_id(&first).ok_or_else(|| other("prepare failed"))?;
        let second = command(&mut cli, b"\x16SELECT * FROM t2").await?;
        let second = stmt_id(&second).ok_or_else(|| other("prepare failed"))?;
        cli.reset_seq();
        cli.send(&stmt_packet_for(cmd::STMT_CLOSE, first)).await?;
        let reply = command(&mut cli, &execute_packet(second)).await?;
        assert_eq!(wire::kind(&reply), PacketKind::Ok);
        quit(cli, task).await;
        let b = logged(&log_b);
        assert!(
            b.iter().any(|l| l.ends_with("prepare #1 SELECT * FROM t2")),
            "{b:?}"
        );
        assert!(
            logged(&log_a)
                .iter()
                .any(|l| l.ends_with("prepare #2 SELECT * FROM t2"))
        );
        let c = &r.counters;
        assert_eq!(c.lazy_prepare.load(Ordering::Relaxed), 1);
        assert_eq!(c.verify_mismatch.load(Ordering::Relaxed), 0);
        assert!(c.verify_ok.load(Ordering::Relaxed) >= 1);
        Ok(())
    }

    #[tokio::test]
    async fn empty_transactions_reach_backend_in_the_original_protocol() -> io::Result<()> {
        let log = new_log();
        let addr = spawn_state_backend(8451, Arc::clone(&log), None).await?;
        let (proxy, task) = spawn_proxy(Router::new(vec![], vec![]), addr).await?;
        let mut cli = connect_client(proxy).await?;

        for prepared in [false, true] {
            for sql in [
                "BEGIN",
                "ROLLBACK",
                "START TRANSACTION READ WRITE",
                "COMMIT",
            ] {
                let (pkt, expected) = if prepared {
                    let prep = command(
                        &mut cli,
                        &[&[cmd::STMT_PREPARE][..], sql.as_bytes()].concat(),
                    )
                    .await?;
                    let sid = stmt_id(&prep).ok_or_else(|| other("prepare failed"))?;
                    (execute_packet(sid), format!("8451 execute #{sid} {sql}"))
                } else {
                    (query_packet(sql.as_bytes()), format!("8451 {sql}"))
                };
                let reply = command(&mut cli, &pkt).await?;
                assert_eq!(logged(&log).last(), Some(&expected));
                let in_trans = matches!(sql, "BEGIN" | "START TRANSACTION READ WRITE");
                assert_eq!(
                    wire::ok_status(&reply).unwrap_or(0) & status::IN_TRANS != 0,
                    in_trans
                );
            }
        }
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn start_transaction_as_of_and_consistent_snapshot_execute_immediately() -> io::Result<()>
    {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(8500, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(8600, Arc::clone(&log_b), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        // 1. A standalone BEGIN opens the snapshot on A before the client sees
        // OK. Its first statement moves it to B with the same start TS.
        expect_ok(&mut cli, "BEGIN").await?;
        assert!(logged(&log_a).iter().any(|s| s.ends_with("BEGIN")));
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "COMMIT").await?;
        let ts = mock_started(8500)[0];
        assert!(logged_in_order(
            &log_b,
            &[
                &format!("SET SESSION tidb_one_txn_start_ts = {ts}"),
                "BEGIN",
                "SELECT * FROM t2",
                "COMMIT"
            ]
        ));
        // Back to A for the rest.
        expect_ok(&mut cli, "SELECT * FROM t1").await?;

        // 2. Invalid/future `START TRANSACTION READ ONLY AS OF TIMESTAMP ...` fails
        // immediately on START TRANSACTION instead of faking OK and poisoning the next query.
        let bad = command(
            &mut cli,
            &query_packet(b"START TRANSACTION READ ONLY AS OF TIMESTAMP '2099-01-01 00:00:00'"),
        )
        .await?;
        assert_eq!(wire::kind(&bad), PacketKind::Err);
        expect_ok(&mut cli, "SELECT * FROM t1").await?;

        // 3. Valid `START TRANSACTION READ ONLY AS OF TIMESTAMP ...` reaches the backend
        // before the client sends any follow-up query (no snapshot-time drift), and keeps
        // the transaction open on that backend until COMMIT.
        let as_of_sql = "START TRANSACTION READ ONLY AS OF TIMESTAMP NOW() - INTERVAL 5 SECOND";
        let ok_pkt = command(&mut cli, &query_packet(as_of_sql.as_bytes())).await?;
        assert_eq!(wire::kind(&ok_pkt), PacketKind::Ok);
        assert_ne!(wire::ok_status(&ok_pkt).unwrap_or(0) & status::IN_TRANS, 0);
        assert!(
            logged(&log_a).iter().any(|s| s.ends_with(as_of_sql)),
            "AS OF START TRANSACTION was held instead of sent immediately: {:?}",
            logged(&log_a)
        );
        let b_len_before = logged(&log_b).len();
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert_eq!(
            logged(&log_b).len(),
            b_len_before,
            "in-transaction query switched backends: {:?}",
            logged(&log_b)
        );
        expect_ok(&mut cli, "COMMIT").await?;

        // 4. `START TRANSACTION WITH CONSISTENT SNAPSHOT` and `/*!40100 ... */` also
        // execute immediately on the backend.
        expect_ok(&mut cli, "START TRANSACTION WITH CONSISTENT SNAPSHOT").await?;
        assert!(
            logged(&log_a)
                .iter()
                .any(|s| s.ends_with("START TRANSACTION WITH CONSISTENT SNAPSHOT"))
        );
        expect_ok(&mut cli, "ROLLBACK").await?;

        // 5. Binary-protocol prepared `START TRANSACTION READ ONLY AS OF TIMESTAMP ?`
        // executes via COM_STMT_EXECUTE immediately instead of queuing raw SQL with `?`.
        let prep = command(
            &mut cli,
            b"\x16START TRANSACTION READ ONLY AS OF TIMESTAMP ?",
        )
        .await?;
        let sid = stmt_id(&prep).ok_or_else(|| other("prepare failed"))?;
        assert_eq!(
            wire::kind(&command(&mut cli, &execute_packet(sid)).await?),
            PacketKind::Ok
        );
        assert!(
            logged(&log_a)
                .iter()
                .any(|s| s.contains("execute #") && s.contains("AS OF TIMESTAMP ?")),
            "prepared START TRANSACTION AS OF was not executed immediately: {:?}",
            logged(&log_a)
        );
        expect_ok(&mut cli, "COMMIT").await?;
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn one_shot_set_transaction_pins_empty_begin_commit_and_untracked_warm_switch()
    -> io::Result<()> {
        for session_track in [true, false] {
            let (log_a, log_b) = (new_log(), new_log());
            let addr_a = spawn_state_backend(8700, Arc::clone(&log_a), None).await?;
            let addr_b = spawn_state_backend(8800, Arc::clone(&log_b), None).await?;
            let r = Router::with_options(
                vec![],
                vec![],
                SessionOptions {
                    session_track,
                    verify_session_states: true,
                    ..SessionOptions::default()
                },
            );
            seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
            let mut cli = connect_client(proxy).await?;

            // Warm both B and A, landing on A.
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            expect_ok(&mut cli, "SELECT * FROM t1").await?;

            // 1. Arm one-shot stale read on A, then query t2: session must stay pinned on A
            // so A consumes its tx_read_ts, and a later warm return to A has no zombie state.
            expect_ok(
                &mut cli,
                "SET TRANSACTION READ ONLY AS OF TIMESTAMP '2026-01-01 00:00:00'",
            )
            .await?;
            let b_before = logged(&log_b).len();
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            assert_eq!(
                logged(&log_b).len(),
                b_before,
                "stale read migrated away from A (track={session_track}): {:?}",
                logged(&log_b)
            );
            // Next live query on t2 migrates cleanly to B, and warm return to A allows live UPDATE.
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            assert!(logged(&log_b).len() > b_before);
            expect_ok(&mut cli, "UPDATE t1 SET v = 2 WHERE id = 1").await?;

            // 1b. Statements that do not read a real table (`SELECT 1`, `SET`,
            // `SELECT EXTRACT(YEAR FROM NOW())`, tableless CTEs, and bare autocommit
            // `ROLLBACK` / `COMMIT`) plus DML rejected under the pending stale read
            // all leave `tx_read_ts` armed on A, so the session must stay pinned
            // until a real table read consumes it.
            expect_ok(
                &mut cli,
                "SET TRANSACTION READ ONLY AS OF TIMESTAMP '2026-01-01 00:00:00'",
            )
            .await?;
            expect_ok(&mut cli, "SELECT 1").await?;
            expect_ok(&mut cli, "SET @x = 1").await?;
            expect_ok(&mut cli, "ROLLBACK").await?;
            expect_ok(&mut cli, "COMMIT").await?;
            expect_ok(&mut cli, "SELECT EXTRACT(YEAR FROM NOW())").await?;
            expect_ok(&mut cli, "WITH cte AS (SELECT 1) SELECT * FROM cte").await?;
            let rejected =
                command(&mut cli, &query_packet(b"UPDATE t1 SET v = 9 WHERE id = 1")).await?;
            assert_eq!(wire::kind(&rejected), PacketKind::Err);
            let b_before = logged(&log_b).len();
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            assert_eq!(
                logged(&log_b).len(),
                b_before,
                "stale read after non-consuming statements migrated away from A \
                 (track={session_track}): {:?}",
                logged(&log_b)
            );
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            assert!(logged(&log_b).len() > b_before);
            expect_ok(&mut cli, "UPDATE t1 SET v = 2 WHERE id = 1").await?;

            // 2. Empty transaction `SET @@tx_read_ts = ...; BEGIN; COMMIT;` must reach A
            // so A consumes tx_read_ts.
            expect_ok(&mut cli, "SET @@tx_read_ts = '2026-01-01 00:00:00'").await?;
            expect_ok(&mut cli, "BEGIN").await?;
            expect_ok(&mut cli, "COMMIT").await?;
            expect_ok(&mut cli, "UPDATE t1 SET v = 3 WHERE id = 1").await?;
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            expect_ok(&mut cli, "SELECT * FROM t1").await?;

            quit(cli, task).await;
            assert_eq!(
                r.counters.verify_mismatch.load(Ordering::Relaxed),
                0,
                "session state mismatch (track={session_track})"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn one_shot_untracked_unpins_on_derived_table_execute_clear_and_binary_stmt()
    -> io::Result<()> {
        for session_track in [true, false] {
            let (log_a, log_b) = (new_log(), new_log());
            let addr_a = spawn_state_backend(8750, Arc::clone(&log_a), None).await?;
            let addr_b = spawn_state_backend(8850, Arc::clone(&log_b), None).await?;
            let r = Router::with_options(
                vec![],
                vec![],
                SessionOptions {
                    session_track,
                    verify_session_states: true,
                    ..SessionOptions::default()
                },
            );
            seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
            let mut cli = connect_client(proxy).await?;

            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            expect_ok(&mut cli, "SELECT * FROM t1").await?;

            // 1. Derived-table SELECTs, text-protocol EXECUTE, multi-statement
            // `BEGIN; COMMIT;`, and `SET @@tx_read_ts = ''` all consume/clear `tx_read_ts`
            // and must unpin the session so the very next query on t2 routes to B.
            for consume_sql in [
                "SELECT v FROM (SELECT v FROM t2 WHERE id = 5) sub",
                "EXECUTE stmt_t2",
                "BEGIN; COMMIT;",
                "SET @@tx_read_ts = ''",
            ] {
                expect_ok(&mut cli, "SET @@tx_read_ts = '2026-01-01 00:00:00'").await?;
                expect_ok(&mut cli, consume_sql).await?;
                let b_before = logged(&log_b).len();
                expect_ok(&mut cli, "SELECT * FROM t2").await?;
                assert!(
                    logged(&log_b).len() > b_before,
                    "session stayed stuck pinned after `{consume_sql}` (track={session_track})"
                );
                expect_ok(&mut cli, "UPDATE t1 SET v = 4 WHERE id = 1").await?;
            }

            // 2. Binary-protocol `COM_STMT_EXECUTE` of `SELECT 1` consumes `tx_read_ts`
            // in TiDB (`OnExecutePreparedStmt`), whereas a prepared `ROLLBACK` outside a
            // transaction leaves `tx_read_ts` armed.
            let prep_sel = command(&mut cli, b"\x16SELECT 1").await?;
            let sid_sel = stmt_id(&prep_sel).ok_or_else(|| other("prepare SELECT 1 failed"))?;
            let prep_rb = command(&mut cli, b"\x16ROLLBACK").await?;
            let sid_rb = stmt_id(&prep_rb).ok_or_else(|| other("prepare ROLLBACK failed"))?;
            expect_ok(&mut cli, "SET @@tx_read_ts = '2026-01-01 00:00:00'").await?;
            assert_eq!(
                wire::kind(&command(&mut cli, &execute_packet(sid_rb)).await?),
                PacketKind::Ok
            );
            let b_before = logged(&log_b).len();
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            assert_eq!(
                logged(&log_b).len(),
                b_before,
                "prepared ROLLBACK outside txn unpinned early (track={session_track})"
            );
            expect_ok(&mut cli, "SET @@tx_read_ts = '2026-01-01 00:00:00'").await?;
            assert_eq!(
                wire::kind(&command(&mut cli, &execute_packet(sid_sel)).await?),
                PacketKind::Ok
            );
            let b_before = logged(&log_b).len();
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            assert!(
                logged(&log_b).len() > b_before,
                "prepared SELECT 1 left session stuck pinned (track={session_track})"
            );
            expect_ok(&mut cli, "UPDATE t1 SET v = 5 WHERE id = 1").await?;

            quit(cli, task).await;
            assert_eq!(
                r.counters.verify_mismatch.load(Ordering::Relaxed),
                0,
                "session state mismatch (track={session_track})"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn kill_connection_in_flight_race_and_rejected_kill() -> io::Result<()> {
        // Use a dedicated mock backend that:
        // 1. Holds `SELECT SLEEP(10)` until a `KILL <id>` arrives, then immediately
        //    drops the target's backend socket BEFORE waiting 50 ms to reply `OK`
        //    to the killer — deterministically reproducing the race where the target
        //    session sees `UnexpectedEof` before `on_kill` finishes `relay_one()`.
        // 2. Replies with `ERR 1095` to `KILL 99102` (rejected kill) without dropping
        //    connection 99102, verifying an unconfirmed `PendingKillGuard` does not
        //    terminate or mark the target session.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let backend_addr = listener.local_addr()?.to_string();
        let next_id = Arc::new(std::sync::atomic::AtomicU32::new(99_101));
        let kill_drop = Arc::new(tokio::sync::Notify::new());
        let query_entered = Arc::new(tokio::sync::Notify::new());
        let kill_drop_srv = Arc::clone(&kill_drop);
        let query_entered_srv = Arc::clone(&query_entered);
        let next_id_srv = Arc::clone(&next_id);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let conn_id = next_id_srv.fetch_add(1, Ordering::Relaxed);
                let drop_sig = Arc::clone(&kill_drop_srv);
                let entered_sig = Arc::clone(&query_entered_srv);
                tokio::spawn(async move {
                    let mut conn = PacketConn::new(stream);
                    conn.seq = 0;
                    if conn.send(&mock_greeting(conn_id)).await.is_err() {
                        return;
                    }
                    if conn.read().await.is_err() {
                        return;
                    }
                    if conn
                        .send(&wire::ok_packet(status::AUTOCOMMIT))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    while let Ok(pkt) = conn.read().await {
                        if pkt.first() == Some(&cmd::QUIT) {
                            return;
                        }
                        let sql = String::from_utf8_lossy(pkt.get(1..).unwrap_or(&[])).to_string();
                        if sql.contains("SLEEP") {
                            entered_sig.notify_one();
                            drop_sig.notified().await;
                            // Drop socket immediately without replying (simulates TiDB KILL).
                            return;
                        }
                        if sql.contains("KILL") && sql.contains("99101") {
                            drop_sig.notify_one();
                            // Delay OK reply so target sees EOF while `on_kill` is still in-flight.
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                            continue;
                        }
                        if sql.contains("KILL") && sql.contains("99102") {
                            let _ = conn
                                .send(&wire::err_packet(
                                    1095,
                                    b"HY000",
                                    "You are not owner of thread 99102",
                                ))
                                .await;
                            continue;
                        }
                        let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                    }
                });
            }
        });

        let r = Router::new(vec![], vec![]);
        let proxy_listener = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await?);
        let proxy_addr = proxy_listener.local_addr()?;

        // Target 1 (conn_id 99101): killed mid-query while `on_kill` is still waiting for OK.
        let t1_task = serve_one(
            Arc::clone(&proxy_listener),
            Arc::clone(&r),
            backend_addr.clone(),
        );
        let mut t1_cli = connect_client(proxy_addr).await?;
        // Target 2 (conn_id 99102): receives a rejected KILL and must survive cleanly.
        let t2_task = serve_one(
            Arc::clone(&proxy_listener),
            Arc::clone(&r),
            backend_addr.clone(),
        );
        let mut t2_cli = connect_client(proxy_addr).await?;
        // Killer (conn_id 99103).
        let killer_task = serve_one(
            Arc::clone(&proxy_listener),
            Arc::clone(&r),
            backend_addr.clone(),
        );
        let mut killer_cli = connect_client(proxy_addr).await?;

        // Put target 1 into an active query on backend.
        t1_cli.reset_seq();
        t1_cli.send(&query_packet(b"SELECT SLEEP(10)")).await?;
        query_entered.notified().await;

        // Kill target 1: backend tears down target 1's socket 50 ms before OK returns.
        expect_ok(&mut killer_cli, "KILL 99101").await?;
        let t1_res = timeout(Duration::from_secs(2), t1_task)
            .await
            .map_err(|_| other("target 1 session did not exit after KILL"))?
            .map_err(|e| other(format!("target 1 task join error: {e}")))?;
        assert!(
            t1_res.is_ok(),
            "in-flight KILL CONNECTION must exit Ok(()), got {t1_res:?}"
        );
        drop(t1_cli);

        // Rejected KILL on target 2 must NOT kill or wake target 2.
        let err_reply = command(&mut killer_cli, &query_packet(b"KILL 99102")).await?;
        assert_eq!(wire::kind(&err_reply), PacketKind::Err);
        expect_ok(&mut t2_cli, "SELECT 1").await?;

        quit(t2_cli, t2_task).await;
        quit(killer_cli, killer_task).await;
        Ok(())
    }

    #[tokio::test]
    async fn failed_handoff_disarms_target_after_early_parse_error() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(10100, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(10200, Arc::clone(&log_b), None).await?;
        set_mock_knob(&MOCK_REFUSE_ARMED_BEGIN, 10200);
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        // Warm B up, then switch back to A.
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "SELECT * FROM t1").await?;

        // B refuses the armed BEGIN and returns ERR 1064 on the malformed
        // SELECT before clearing `armed`; `begin_at` must disarm B explicitly.
        expect_ok(&mut cli, "BEGIN").await?;
        let bad = command(&mut cli, &query_packet(b"SELECT * FROM t2 WHERE (")).await?;
        assert_eq!(wire::kind(&bad), PacketKind::Err);
        expect_ok(&mut cli, "ROLLBACK").await?;
        assert!(
            logged(&log_b)
                .iter()
                .any(|l| l.ends_with("SET SESSION tidb_one_txn_start_ts = 0")),
            "{:?}",
            logged(&log_b)
        );

        // After the switch backoff expires, warm B must serve autocommit
        // queries cleanly instead of failing with "must be BEGIN".
        tokio::time::sleep(SWITCH_BACKOFF_MIN + Duration::from_millis(100)).await;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn drop_current_database_clears_router_db_hint_and_verifies_states() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(10300, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(10400, Arc::clone(&log_b), None).await?;
        let r = Router::with_options(
            vec![],
            vec![],
            SessionOptions {
                verify_session_states: true,
                ..SessionOptions::default()
            },
        );
        r.set_backends_for_test(&[&addr_a, &addr_b]);
        let meta = serde_json::json!({
            "id": 1,
            "cols": [{"name":{"L":"id"},"offset":0,"type":{"Tp":8,"Flag":2}}],
            "pk_is_handle": true
        });
        r.seed_table_for_test(&[(&addr_a, 1), (&addr_b, 2)], "d1", "t1", &meta, &[1])?;
        r.seed_table_for_test(&[(&addr_a, 1), (&addr_b, 2)], "d1", "t2", &meta, &[2])?;
        r.seed_table_for_test(&[(&addr_a, 1), (&addr_b, 2)], "d2", "t2", &meta, &[2])?;

        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        expect_ok(&mut cli, "USE d1").await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?; // warms B with current_db = d1
        expect_ok(&mut cli, "SELECT * FROM t1").await?; // back to A
        expect_ok(&mut cli, "DROP DATABASE d1").await?;

        // `self.db` must now be `None`: an unqualified `SELECT * FROM t2`
        // stays on A rather than routing by stale `d1.t2` to B.
        let b_before = logged(&log_b).len();
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert_eq!(logged(&log_b).len(), b_before);

        // Switching to B via fully-qualified `d2.t2` re-synchronizes B's
        // cleared `current_db` with zero verify mismatches.
        expect_ok(&mut cli, "SELECT * FROM d2.t2").await?;
        assert_eq!(r.counters.verify_mismatch.load(Ordering::Relaxed), 0);
        assert!(r.counters.verify_ok.load(Ordering::Relaxed) >= 1);
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn pipelined_and_serial_executes_preserve_found_rows_after_handoff() -> io::Result<()> {
        for (a, b, pipelined) in [(29100, 29200, false), (29300, 29400, true)] {
            let (log_a, log_b) = (new_log(), new_log());
            let addr_a = spawn_state_backend(a, Arc::clone(&log_a), None).await?;
            let addr_b = spawn_state_backend(b, Arc::clone(&log_b), None).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
            let mut cli = connect_client(proxy).await?;
            let mut ids = vec![];
            for sql in [
                "UPDATE t2 SET v = 4 WHERE id = 1",
                "UPDATE t2 SET ref = FOUND_ROWS()",
            ] {
                let mut prep = vec![cmd::STMT_PREPARE];
                prep.extend_from_slice(sql.as_bytes());
                ids.push(stmt_id(&command(&mut cli, &prep).await?).ok_or_else(|| other("prep"))?);
            }
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 2 FROM t2", 2).await?;
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 3 FROM t1", 3).await?;
            expect_ok(&mut cli, "BEGIN").await?;
            expect_ok(&mut cli, "UPDATE t2 SET v = 2 WHERE id = 1").await?;
            for id in ids {
                cli.reset_seq();
                cli.write(&execute_packet(id)).await?;
                if !pipelined {
                    cli.flush().await?;
                    assert_eq!(wire::kind(&cli.read().await?), PacketKind::Ok);
                }
            }
            if pipelined {
                cli.flush().await?;
                for _ in 0..2 {
                    assert_eq!(wire::kind(&cli.read().await?), PacketKind::Ok);
                }
            }
            expect_ok(&mut cli, "COMMIT").await?;
            let lb = logged(&log_b);
            let writes: Vec<_> = lb
                .iter()
                .filter(|l| l.contains("wrote_found_rows="))
                .collect();
            let expected = format!("{b} wrote_found_rows=3");
            assert_eq!(writes, [&expected], "pipelined={pipelined}");
            quit(cli, task).await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn handoff_fallback_preserves_found_rows_and_start_ts() -> io::Result<()> {
        for (a, b, mode) in [
            (27100, 27200, "normal"),
            (27300, 27400, "unsupported"),
            (27500, 27600, "refused"),
            (27700, 27800, "warm-refused"),
            (27900, 28000, "old-refused"),
            (28100, 28200, "old-unsupported"),
        ] {
            let (log_a, log_b) = (new_log(), new_log());
            let addr_a = spawn_state_backend(a, Arc::clone(&log_a), None).await?;
            let addr_b = spawn_state_backend(b, Arc::clone(&log_b), None).await?;
            if mode.starts_with("old-") {
                set_mock_knob(&MOCK_NO_FOUND_ROWS_VAR, a);
                set_mock_knob(&MOCK_NO_FOUND_ROWS_VAR, b);
            }
            if mode.ends_with("unsupported") {
                set_mock_knob(&MOCK_NO_TXN_HANDOFF, b);
            }
            if mode.ends_with("refused") {
                set_mock_knob(&MOCK_REFUSE_ARMED_BEGIN, b);
            }
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
            let mut cli = connect_client(proxy).await?;
            if mode == "warm-refused" {
                query_n_rows(&mut cli, "SELECT MOCK_ROWS 2 FROM t2", 2).await?;
            }
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 3 FROM t1", 3).await?;
            expect_ok(&mut cli, "BEGIN").await?;
            let ts = mock_started(a)[0];
            expect_ok(&mut cli, "UPDATE t2 SET v = 2 WHERE id = 1").await?;
            expect_ok(&mut cli, "UPDATE t2 SET ref = FOUND_ROWS()").await?;
            assert_eq!(
                query_value(&mut cli, "SELECT @@tidb_current_ts").await?,
                ts.to_string()
            );
            expect_ok(&mut cli, "COMMIT").await?;
            let (la, lb) = (logged(&log_a), logged(&log_b));
            let writes: Vec<_> = la
                .iter()
                .chain(lb.iter())
                .filter(|l| l.contains("wrote_found_rows="))
                .collect();
            let expected = format!(
                "{} wrote_found_rows=3",
                if mode == "normal" { b } else { a }
            );
            assert_eq!(writes, [&expected], "mode={mode}");
            quit(cli, task).await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn rolling_upgrade_target_without_handoff_never_runs_unarmed_dml() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(10500, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(10600, Arc::clone(&log_b), None).await?;
        set_mock_knob(&MOCK_NO_TXN_HANDOFF, 10600);
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        // B is not yet dialed when the first explicit transaction tries to
        // hand off to it. `dial_and_apply` discovers B lacks `tidb_one_txn_handoff`,
        // so neither `BEGIN` nor `INSERT` may be sent to B; A restarts at `ts`.
        expect_ok(&mut cli, "BEGIN").await?;
        let ts = mock_started(10500)[0];
        expect_ok(&mut cli, "INSERT INTO t2 VALUES (77)").await?;
        assert_eq!(
            query_value(&mut cli, "SELECT @@tidb_current_ts").await?,
            ts.to_string()
        );
        expect_ok(&mut cli, "COMMIT").await?;
        let b_lines = logged(&log_b);
        assert!(
            !b_lines
                .iter()
                .any(|l| l.ends_with("BEGIN") || l.contains("INSERT INTO t2")),
            "un-upgraded target must never receive un-armed BEGIN + DML: {b_lines:?}"
        );
        assert_eq!(r.counters.txn_handoff_failed.load(Ordering::Relaxed), 1);

        // Normal autocommit routing still uses warm B, and subsequent
        // transactions skip handoff to B without failing.
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert!(
            logged(&log_b)
                .iter()
                .any(|l| l.ends_with("SELECT * FROM t2"))
        );
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        expect_ok(&mut cli, "BEGIN").await?;
        expect_ok(&mut cli, "INSERT INTO t2 VALUES (88)").await?;
        expect_ok(&mut cli, "COMMIT").await?;
        assert_eq!(r.counters.txn_handoff_failed.load(Ordering::Relaxed), 1);
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn only_a_single_top_level_begin_ok_can_move_a_transaction() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(10900, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(11000, Arc::clone(&log_b), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;
        let st = status::AUTOCOMMIT | status::IN_TRANS;
        for warm in [false, true] {
            if warm {
                expect_ok(&mut cli, "SELECT * FROM t2").await?;
                expect_ok(&mut cli, "SELECT * FROM t1").await?;
            }
            let before = logged(&log_b);
            for sql in [
                "BEGIN; /*!40101 UPDATE t1 SET v=v+7 WHERE id=9 */",
                "BEGIN /* MOCK FIRST TS */",
                "BEGIN /* MOCK LAST TS */",
                "BEGIN /* MOCK ERR */",
                "BEGIN /* MOCK ROWS */",
            ] {
                let first = command(&mut cli, &query_packet(sql.as_bytes())).await?;
                if sql == "BEGIN /* MOCK ROWS */" {
                    assert_eq!(first, [1]);
                    assert_eq!(cli.read().await?, b"column");
                    assert_eq!(cli.read().await?, b"\x011");
                    let mut end = ok_with(0, st);
                    end[0] = 0xfe;
                    assert_eq!(cli.read().await?, end);
                } else {
                    assert_eq!(first, ok_with(0, st | status::MORE_RESULTS));
                    let last = cli.read().await?;
                    if sql == "BEGIN /* MOCK ERR */" {
                        assert_eq!(last, wire::err_packet(1062, b"23000", "duplicate"));
                    } else {
                        let mut expected = ok_with(0, st);
                        expected[1] = u8::from(sql != "BEGIN /* MOCK LAST TS */");
                        assert_eq!(last, expected);
                    }
                }
                expect_ok(&mut cli, "SELECT * FROM t2").await?;
                expect_ok(&mut cli, "COMMIT").await?;
                assert_eq!(logged(&log_b), before, "{sql}");
            }
        }
        assert!(!logged(&log_a).iter().any(|s| s.ends_with("ROLLBACK")));
        assert_eq!(r.counters.txn_handoff.load(Ordering::Relaxed), 0);
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn multi_statement_query_after_begin_stays_in_place() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(10700, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(10800, Arc::clone(&log_b), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        expect_ok(&mut cli, "BEGIN").await?;
        expect_ok(&mut cli, "SELECT * FROM t2; SELECT * FROM t2").await?;
        expect_ok(&mut cli, "COMMIT").await?;
        expect_ok(&mut cli, "BEGIN").await?;
        expect_ok(&mut cli, "SELECT * FROM t2; /*!40101 COMMIT */").await?;
        expect_ok(&mut cli, "COMMIT").await?;
        assert!(logged(&log_b).is_empty(), "{:?}", logged(&log_b));
        assert_eq!(r.counters.txn_handoff.load(Ordering::Relaxed), 0);
        assert_eq!(r.counters.txn_handoff_failed.load(Ordering::Relaxed), 0);
        quit(cli, task).await;
        Ok(())
    }

    #[test]
    fn alloc_client_stmt_id_skips_live_handles_on_wraparound() {
        let mut next = u32::MAX;
        let live = HashMap::from([(1u32, 10u8), (3u32, 30u8)]);
        assert_eq!(next_client_stmt_id(&mut next, &live), u32::MAX);
        assert_eq!(next_client_stmt_id(&mut next, &live), 2);
        assert_eq!(next_client_stmt_id(&mut next, &live), 4);
    }

    #[tokio::test]
    async fn full_restore_handles_empty_database_and_many_statements() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(14100, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(14200, Arc::clone(&log_b), None).await?;
        let r = Router::with_options(
            vec![],
            vec![],
            SessionOptions {
                verify_session_states: true,
                ..SessionOptions::default()
            },
        );
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        // 1. Drop active database `d` so current-db becomes "", prepare 70
        // qualified statements (> PREPARE_BATCH_LIMIT = 64), then USE d and
        // prepare 5 more statements, and migrate to B.
        expect_ok(&mut cli, "DROP DATABASE d").await?;
        let mut empty_db_ids = Vec::with_capacity(70);
        for n in 0..70 {
            let mut p = vec![cmd::STMT_PREPARE];
            p.extend_from_slice(format!("SELECT {n} FROM d.t2").as_bytes());
            let reply = command(&mut cli, &p).await?;
            empty_db_ids.push(stmt_id(&reply).ok_or_else(|| other("prepare failed"))?);
        }
        expect_ok(&mut cli, "USE d").await?;
        let mut d_ids = Vec::with_capacity(5);
        for n in 0..5 {
            let mut p = vec![cmd::STMT_PREPARE];
            p.extend_from_slice(format!("SELECT {n} FROM t2").as_bytes());
            let reply = command(&mut cli, &p).await?;
            d_ids.push(stmt_id(&reply).ok_or_else(|| other("prepare failed"))?);
        }
        // Switch to B and execute both an empty-db statement and a `d`-db statement.
        assert_eq!(
            wire::kind(&command(&mut cli, &execute_packet(empty_db_ids[69])).await?),
            PacketKind::Ok
        );
        assert_eq!(
            wire::kind(&command(&mut cli, &execute_packet(d_ids[4])).await?),
            PacketKind::Ok
        );

        // 2. Now drop `d` on B (current-db becomes "") while keeping `d_ids`
        // (prepared in `d`) and `empty_db_ids` (prepared in "") alive, then
        // switch back to A and verify session states match with 0 mismatches.
        expect_ok(&mut cli, "DROP DATABASE d").await?;
        expect_ok(&mut cli, "SELECT * FROM d.t1").await?;
        expect_ok(&mut cli, "SELECT 1").await?;
        quit(cli, task).await;

        assert_eq!(r.counters.prepare_restore_failed.load(Ordering::Relaxed), 0);
        assert_eq!(r.counters.prepare_restore_ok.load(Ordering::Relaxed), 2);
        assert_eq!(r.counters.verify_mismatch.load(Ordering::Relaxed), 0);
        assert!(r.counters.verify_ok.load(Ordering::Relaxed) >= 2);
        Ok(())
    }

    /// Runs a statement whose first reply must be an error.
    async fn expect_err(cli: &mut PacketConn, sql: &str) -> io::Result<()> {
        let p = command(cli, &query_packet(sql.as_bytes())).await?;
        if wire::kind(&p) == PacketKind::Err {
            Ok(())
        } else {
            Err(other(format!("{sql}: expected an error")))
        }
    }

    /// Runs a query that sends `rows` rows and then fails.
    async fn expect_err_after_rows(cli: &mut PacketConn, sql: &str, rows: usize) -> io::Result<()> {
        let first = command(cli, &query_packet(sql.as_bytes())).await?;
        if wire::kind(&first) != PacketKind::Data {
            return Err(other(format!("{sql}: {}", err_text(&first))));
        }
        cli.read().await?; // column definition
        for _ in 0..rows {
            let row = cli.read().await?;
            assert_ne!(row.first(), Some(&0xfe), "premature EOF for {sql}");
        }
        let last = cli.read().await?;
        if wire::kind(&last) == PacketKind::Err {
            Ok(())
        } else {
            Err(other(format!("{sql}: expected an error after {rows} rows")))
        }
    }

    async fn query_n_rows(cli: &mut PacketConn, sql: &str, want: usize) -> io::Result<()> {
        let first = command(cli, &query_packet(sql.as_bytes())).await?;
        if wire::kind(&first) != PacketKind::Data {
            return Err(other(format!("{sql}: {}", err_text(&first))));
        }
        cli.read().await?; // column definition
        for _ in 0..want {
            let row = cli.read().await?;
            assert_ne!(row.first(), Some(&0xfe), "premature EOF for {sql}");
        }
        let term = cli.read().await?;
        assert_eq!(term.first(), Some(&0xfe), "expected EOF after {want} rows");
        Ok(())
    }

    #[tokio::test]
    async fn found_rows_catch_up_failure_ends_the_session() -> io::Result<()> {
        for (a, b, txn) in [(31000, 31100, false), (31200, 31300, true)] {
            let (log_a, log_b) = (new_log(), new_log());
            let addr_a = spawn_state_backend(a, Arc::clone(&log_a), None).await?;
            let addr_b = spawn_state_backend(b, Arc::clone(&log_b), None).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
            let mut cli = connect_client(proxy).await?;
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 2 FROM t2", 2).await?;
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 3 FROM t1", 3).await?;
            // The setup probe succeeded, but the catch-up SET fails.
            set_mock_knob(&MOCK_NO_FOUND_ROWS_VAR, b);
            if txn {
                expect_ok(&mut cli, "BEGIN").await?;
            }
            expect_ok(&mut cli, "UPDATE t2 SET v = 1 WHERE id = 1").await?;
            // The reader behind the failed SET may have read B's own count,
            // so the client must not get its result.
            assert!(
                expect_ok(&mut cli, "UPDATE t2 SET ref = FOUND_ROWS()")
                    .await
                    .is_err()
            );
            let Err(error) = task.await.map_err(io::Error::other)? else {
                return Err(other("session continued after a failed catch-up"));
            };
            assert!(
                error.to_string().contains("FOUND_ROWS() catch-up failed"),
                "{error}"
            );
            assert!(logged_in_order(
                &log_b,
                &["UPDATE t2 SET v = 1", "SET SESSION tidb_one_found_rows = 3"]
            ));
            assert!(!logged(&log_a).iter().any(|l| l.contains("UPDATE t2")));
        }
        Ok(())
    }

    #[tokio::test]
    async fn found_rows_source_restore_failure_stops_the_session() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(31400, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(31500, Arc::clone(&log_b), None).await?;
        set_mock_knob(&MOCK_REFUSE_STATES, 31400);
        set_mock_knob(&MOCK_REFUSE_STATES, 31500);
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(r, addr_a).await?;
        let mut cli = connect_client(proxy).await?;
        query_n_rows(&mut cli, "SELECT MOCK_ROWS 3 FROM t1", 3).await?;
        assert!(
            command(&mut cli, &query_packet(b"UPDATE t2 SET v = 1 WHERE id = 1"))
                .await
                .is_err()
        );
        let Err(error) = task.await.map_err(io::Error::other)? else {
            return Err(other("session continued after a failed source restore"));
        };
        assert!(error.to_string().contains("restore"), "{error}");
        for log in [log_a, log_b] {
            assert!(logged_in_order(&log, &["SET SESSION_STATES"]));
            assert!(!logged(&log).iter().any(|s| s.contains("UPDATE t2")));
        }
        Ok(())
    }

    #[tokio::test]
    async fn found_rows_catch_up_waits_for_a_reader() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(17500, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(17600, Arc::clone(&log_b), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;
        let sets = |log: &CmdLog| {
            logged(log)
                .iter()
                .filter(|l| l.contains("set_found_rows="))
                .count()
        };

        // B holds 2, the session 3: statements that do not read FOUND_ROWS()
        // switch to B without setting it. Failed statements, with or without
        // rows, leave the count on both sides, so B still owes it.
        query_n_rows(&mut cli, "SELECT MOCK_ROWS 2 FROM t2", 2).await?;
        query_n_rows(&mut cli, "SELECT MOCK_ROWS 3 FROM t1", 3).await?;
        expect_ok(&mut cli, "UPDATE t2 SET v = 1 WHERE id = 1").await?;
        expect_err(&mut cli, "SELECT MOCK_FAIL FROM t2").await?;
        expect_err_after_rows(&mut cli, "SELECT MOCK_FAIL_AFTER 2 FROM t2", 2).await?;
        expect_ok(&mut cli, "UPDATE t2 SET v = 2 WHERE id = 1").await?;
        assert_eq!(sets(&log_b), 0);
        // The first reader gets it in the same write.
        expect_ok(&mut cli, "UPDATE t2 SET ref = FOUND_ROWS()").await?;
        assert_eq!(sets(&log_b), 1);
        assert!(logged_in_order(
            &log_b,
            &[
                "UPDATE t2 SET v = 2",
                "set_found_rows=3",
                "wrote_found_rows=3"
            ]
        ));

        // A result set read on B makes B current again: nothing to set.
        query_n_rows(&mut cli, "SELECT MOCK_ROWS 4 FROM t1", 4).await?;
        query_n_rows(&mut cli, "SELECT MOCK_ROWS 1 FROM t2", 1).await?;
        expect_ok(&mut cli, "UPDATE t2 SET ref = FOUND_ROWS()").await?;
        quit(cli, task).await;

        assert_eq!(sets(&log_b), 1);
        let writes: Vec<String> = logged(&log_b)
            .into_iter()
            .filter(|l| l.contains("wrote_found_rows="))
            .collect();
        assert_eq!(writes.len(), 2, "{writes:?}");
        assert!(writes[0].ends_with("wrote_found_rows=3"), "{writes:?}");
        assert!(writes[1].ends_with("wrote_found_rows=1"), "{writes:?}");
        assert_eq!(sets(&log_a), 0);
        // No switch waited for a count.
        assert_eq!(r.counters.switch_delta.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn found_rows_preserved_across_warm_migrate_handoff_and_verify() -> io::Result<()> {
        // Servers with `tidb_one_found_rows` get the value in catch-ups;
        // older ones through `SHOW SESSION_STATES` + `SET SESSION_STATES`.
        for (verify_states, found_rows_var) in
            [(false, true), (true, true), (false, false), (true, false)]
        {
            let (log_a, log_b) = (new_log(), new_log());
            let base = match (verify_states, found_rows_var) {
                (false, true) => 15100,
                (true, true) => 15300,
                (false, false) => 17100,
                (true, false) => 17300,
            };
            if !found_rows_var {
                set_mock_knob(&MOCK_NO_FOUND_ROWS_VAR, base);
                set_mock_knob(&MOCK_NO_FOUND_ROWS_VAR, base + 100);
            }
            let addr_a = spawn_state_backend(base, Arc::clone(&log_a), None).await?;
            let addr_b = spawn_state_backend(base + 100, Arc::clone(&log_b), None).await?;
            let r = Router::with_options(
                vec![],
                vec![],
                SessionOptions {
                    verify_session_states: verify_states,
                    ..SessionOptions::default()
                },
            );
            seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
            let mut cli = connect_client(proxy).await?;

            // 1. Autocommit warm switch: seed stale 2 rows on B, then 3 rows on A,
            // switch to B on a non-prev_dependent UPDATE, then write FOUND_ROWS().
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 2 FROM t2", 2).await?;
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 3 FROM t1", 3).await?;
            expect_ok(&mut cli, "UPDATE t2 SET v = 1 WHERE id = 1").await?;
            expect_ok(&mut cli, "UPDATE t2 SET ref = FOUND_ROWS()").await?;

            // 2. Explicit BEGIN transaction handoff to warm B: seed stale 4 rows
            // on B, then 3 rows on A, BEGIN on A, hand off UPDATE to B, then
            // write FOUND_ROWS() on B inside the transaction.
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 4 FROM t2", 4).await?;
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 3 FROM t1", 3).await?;
            expect_ok(&mut cli, "BEGIN").await?;
            expect_ok(&mut cli, "UPDATE t2 SET v = 2 WHERE id = 1").await?;
            expect_ok(&mut cli, "UPDATE t2 SET ref = FOUND_ROWS()").await?;
            expect_ok(&mut cli, "COMMIT").await?;

            // 3. Cold migrate_to after durable session state change on A.
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 5 FROM t2", 5).await?;
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 3 FROM t1", 3).await?;
            expect_ok(&mut cli, "SET SESSION sql_mode = 'STRICT_TRANS_TABLES'").await?;
            expect_ok(&mut cli, "UPDATE t2 SET v = 3 WHERE id = 1").await?;
            expect_ok(&mut cli, "UPDATE t2 SET ref = FOUND_ROWS()").await?;

            // 4. Binary prepared DML execution across backends + 0-row result set.
            let mut p1 = vec![cmd::STMT_PREPARE];
            p1.extend_from_slice(b"UPDATE t2 SET v = 4 WHERE id = 1");
            let id1 = stmt_id(&command(&mut cli, &p1).await?).ok_or_else(|| other("prep 1"))?;
            let mut p2 = vec![cmd::STMT_PREPARE];
            p2.extend_from_slice(b"UPDATE t2 SET ref = FOUND_ROWS()");
            let id2 = stmt_id(&command(&mut cli, &p2).await?).ok_or_else(|| other("prep 2"))?;

            query_n_rows(&mut cli, "SELECT MOCK_ROWS 2 FROM t2", 2).await?;
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 3 FROM t1", 3).await?;
            assert_eq!(
                wire::kind(&command(&mut cli, &execute_packet(id1)).await?),
                PacketKind::Ok
            );
            assert_eq!(
                wire::kind(&command(&mut cli, &execute_packet(id2)).await?),
                PacketKind::Ok
            );

            query_n_rows(&mut cli, "SELECT MOCK_ROWS 0 FROM t1", 0).await?;
            assert_eq!(
                wire::kind(&command(&mut cli, &execute_packet(id1)).await?),
                PacketKind::Ok
            );
            assert_eq!(
                wire::kind(&command(&mut cli, &execute_packet(id2)).await?),
                PacketKind::Ok
            );

            quit(cli, task).await;

            let writes: Vec<String> = logged(&log_b)
                .into_iter()
                .filter(|l| l.contains("wrote_found_rows="))
                .collect();
            assert_eq!(
                writes.len(),
                5,
                "all 5 FOUND_ROWS() writes must execute on target B (verify={verify_states}): {writes:?}"
            );
            assert!(
                writes[..4]
                    .iter()
                    .all(|l| l.ends_with("wrote_found_rows=3")),
                "first 4 writes must record 3 (verify={verify_states}): {writes:?}"
            );
            assert!(
                writes[4].ends_with("wrote_found_rows=0"),
                "0-row query must record 0 (verify={verify_states}): {writes:?}"
            );
            assert!(
                !logged(&log_a)
                    .iter()
                    .any(|l| l.contains("wrote_found_rows=")),
                "t2 writes must not stay pinned on A"
            );
            let catch_ups = logged(&log_b)
                .iter()
                .filter(|l| l.contains("set_found_rows="))
                .count();
            if found_rows_var {
                assert!(
                    catch_ups >= 3,
                    "B must get FOUND_ROWS() in catch-ups (verify={verify_states}): {catch_ups}"
                );
            } else {
                assert_eq!(catch_ups, 0, "an older server has no tidb_one_found_rows");
            }
            assert_eq!(r.counters.verify_mismatch.load(Ordering::Relaxed), 0);
            if verify_states {
                assert!(r.counters.verify_ok.load(Ordering::Relaxed) >= 5);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn in_transaction_prepare_after_multi_dml_migrates_and_unknown_context_recovers_on_close()
    -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(15500, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(15600, Arc::clone(&log_b), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        // 1. Prepare outside txn (caches parse_context on A), then enter a
        // transaction, run a multi-statement SELECT/DML batch (`dirty = true`
        // without changing parser context), and prepare a second statement
        // inside the open transaction that remains cached open (`cachePrepStmts=true`).
        let mut p1 = vec![cmd::STMT_PREPARE];
        p1.extend_from_slice(b"UPDATE t1 SET v = 1 WHERE id = 1");
        let s1 = stmt_id(&command(&mut cli, &p1).await?).ok_or_else(|| other("prep s1"))?;
        expect_ok(&mut cli, "BEGIN").await?;
        expect_ok(
            &mut cli,
            "SELECT * FROM t1; UPDATE t1 SET v = 2 WHERE id = 1; SELECT * FROM t1",
        )
        .await?;
        let mut p2 = vec![cmd::STMT_PREPARE];
        p2.extend_from_slice(b"SELECT * FROM t1");
        let s2 = stmt_id(&command(&mut cli, &p2).await?).ok_or_else(|| other("prep s2"))?;
        expect_ok(&mut cli, "COMMIT").await?;

        // Both s1 and s2 remain open; autocommit routing to t2 must migrate to B
        // with zero prepare_context_unknown skips!
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert!(
            logged(&log_b)
                .iter()
                .any(|l| l.ends_with("SELECT * FROM t2")),
            "{:?}",
            logged(&log_b)
        );
        assert_eq!(r.counters.switch_prepare_unknown.load(Ordering::Relaxed), 0);
        // Reusing s1 and s2 after migration works.
        assert_eq!(
            wire::kind(&command(&mut cli, &execute_packet(s1)).await?),
            PacketKind::Ok
        );
        assert_eq!(
            wire::kind(&command(&mut cli, &execute_packet(s2)).await?),
            PacketKind::Ok
        );

        // 2. A genuine parser-context change inside an open transaction clears
        // `parse_context`, so a handle prepared mid-txn pins routing with
        // `prepare_context_unknown` until closed or reset.
        expect_ok(&mut cli, "BEGIN").await?;
        expect_ok(&mut cli, "SET SESSION sql_mode = 'ANSI_QUOTES'").await?;
        let mut p3 = vec![cmd::STMT_PREPARE];
        p3.extend_from_slice(b"SELECT * FROM t1");
        let s3 = stmt_id(&command(&mut cli, &p3).await?).ok_or_else(|| other("prep s3"))?;
        expect_ok(&mut cli, "COMMIT").await?;

        let b_before = logged(&log_b).len();
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert_eq!(
            logged(&log_b).len(),
            b_before,
            "unknown-context stmt must pin"
        );
        assert_eq!(r.counters.switch_prepare_unknown.load(Ordering::Relaxed), 1);

        // Closing s3 immediately restores cross-node migration!
        cli.reset_seq();
        cli.send(&stmt_packet(cmd::STMT_CLOSE, s3)).await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert!(logged(&log_b).len() > b_before, "close must unpin routing");

        // 3. Same recovery via COM_RESET_CONNECTION on B.
        expect_ok(&mut cli, "BEGIN").await?;
        expect_ok(&mut cli, "SET SESSION sql_mode = ''").await?;
        let mut p4 = vec![cmd::STMT_PREPARE];
        p4.extend_from_slice(b"SELECT * FROM t2");
        assert_eq!(wire::kind(&command(&mut cli, &p4).await?), PacketKind::Ok);
        expect_ok(&mut cli, "COMMIT").await?;

        let a_before = logged(&log_a).len();
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        assert_eq!(
            logged(&log_a).len(),
            a_before,
            "unknown-context stmt on B must pin"
        );
        assert_eq!(r.counters.switch_prepare_unknown.load(Ordering::Relaxed), 2);

        assert_eq!(
            wire::kind(&command(&mut cli, &[cmd::RESET_CONNECTION]).await?),
            PacketKind::Ok
        );
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        assert!(logged(&log_a).len() > a_before, "reset must unpin routing");

        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn failed_disarm_retires_target_without_duplicating_write() -> io::Result<()> {
        let (log_a, log_b) = (new_log(), new_log());
        let addr_a = spawn_state_backend(15700, Arc::clone(&log_a), None).await?;
        let addr_b = spawn_state_backend(15800, Arc::clone(&log_b), None).await?;
        set_mock_knob(&MOCK_REFUSE_ARMED_BEGIN, 15800);
        if let Ok(mut k) = MOCK_DISARM_FAIL.lock() {
            k.push((15800, "err"));
            k.push((15801, "malformed"));
            k.push((15802, "bad_status"));
        }
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&addr_a, 1), (&addr_b, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), addr_a).await?;
        let mut cli = connect_client(proxy).await?;

        for (idx, val) in [(0u32, 77u32), (1, 88), (2, 99)] {
            // Warm B on connection `15800 + idx`, then switch back to A.
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            expect_ok(&mut cli, "SELECT * FROM t1").await?;
            let dead_id = 15800 + idx;
            assert!(
                logged(&log_b)
                    .iter()
                    .any(|l| l.starts_with(&format!("{dead_id} "))),
                "expected B conn {dead_id}: {:?}",
                logged(&log_b)
            );

            // Attempt transaction handoff to B; BEGIN is refused and disarming
            // `tidb_one_txn_start_ts = 0` fails (`err`, `malformed`, `bad_status`).
            // Target connection `dead_id` must be retired and the write must
            // execute once on A without running on B.
            let write_sql = format!("INSERT INTO t2 VALUES ({val})");
            expect_ok(&mut cli, "BEGIN").await?;
            expect_ok(&mut cli, &write_sql).await?;
            expect_ok(&mut cli, "COMMIT").await?;

            let a_writes = logged(&log_a)
                .into_iter()
                .filter(|l| l.ends_with(&write_sql))
                .count();
            assert_eq!(a_writes, 1, "write {val} must execute once on A");
            let dead_after_disarm: Vec<String> = logged(&log_b)
                .into_iter()
                .filter(|l| l.starts_with(&format!("{dead_id} ")))
                .collect();
            let disarm_pos = dead_after_disarm
                .iter()
                .position(|l| l.ends_with("SET SESSION tidb_one_txn_start_ts = 0"))
                .ok_or_else(|| other("target must attempt explicit disarm"))?;
            assert_eq!(
                disarm_pos + 1,
                dead_after_disarm.len(),
                "retired target {dead_id} must receive no further commands after failed disarm: {dead_after_disarm:?}"
            );

            // Wait for switch backoff so the next iteration proves B dials a
            // fresh connection (`dead_id + 1`) rather than reusing `dead_id`.
            tokio::time::sleep(SWITCH_BACKOFF_MIN + Duration::from_millis(100)).await;
        }

        // Finally verify the fresh connection `15803` is dialed on B and none of
        // `15800..=15802` were ever reused.
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert!(
            logged(&log_b)
                .iter()
                .any(|l| l.starts_with("15803 ") && l.ends_with("SELECT * FROM t2")),
            "{:?}",
            logged(&log_b)
        );
        quit(cli, task).await;
        Ok(())
    }

    fn set_catch_up_fault(conn_id: u32, mode: &'static str) {
        if let Ok(mut list) = MOCK_CATCH_UP_FAULTS.lock() {
            list.push((conn_id, mode));
        }
    }

    fn set_addr_internal_timeout_ms(addr: &str, ms: u64) {
        if let Ok(mut list) = MOCK_ADDR_INTERNAL_TIMEOUT_MS.lock() {
            list.push((addr.to_owned(), ms));
        }
    }

    async fn connect_client_classic_eof(addr: std::net::SocketAddr) -> io::Result<PacketConn> {
        let mut cli = PacketConn::new(TcpStream::connect(addr).await?);
        let _greeting = cli.read().await?;
        let caps: u32 = cap::PROTOCOL_41
            | cap::SECURE_CONNECTION
            | cap::PLUGIN_AUTH
            | cap::CONNECT_WITH_DB
            | 0x0001_0000;
        let mut hs = Vec::new();
        hs.extend_from_slice(&caps.to_le_bytes());
        hs.extend_from_slice(&(16u32 << 20).to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"root\0");
        hs.push(0);
        hs.extend_from_slice(b"d\0");
        hs.extend_from_slice(b"mysql_native_password\0");
        cli.send(&hs).await?;
        let mut ok = cli.read().await?;
        if ok.first() == Some(&0xfe) {
            cli.send(b"answer").await?;
            ok = cli.read().await?;
        }
        if wire::kind(&ok) != PacketKind::Ok {
            return Err(other(format!("classic login: {}", err_text(&ok))));
        }
        Ok(cli)
    }

    fn execute_one_i64_param(id: u32, val: i64, bound: bool) -> Vec<u8> {
        let mut p = vec![cmd::STMT_EXECUTE];
        p.extend_from_slice(&id.to_le_bytes());
        p.extend_from_slice(&[0, 1, 0, 0, 0]);
        p.push(0); // null bitmap for 1 param
        if bound {
            p.push(1);
            p.extend_from_slice(&[0x08, 0x00]); // MYSQL_TYPE_LONGLONG
        } else {
            p.push(0);
        }
        p.extend_from_slice(&val.to_le_bytes());
        p
    }

    #[tokio::test]
    async fn arch_found_rows_rejection() -> io::Result<()> {
        for verify_states in [false, true] {
            check_found_rows_rejection(false, verify_states).await?;
            check_found_rows_rejection(true, verify_states).await?;
        }
        Ok(())
    }

    async fn check_found_rows_rejection(fault: bool, verify_states: bool) -> io::Result<()> {
        let (a, b) = match (fault, verify_states) {
            (false, false) => (42000, 42100),
            (true, false) => (41000, 41100),
            (false, true) => (43000, 43100),
            (true, true) => (43400, 43500),
        };
        let (la, lb) = (new_log(), new_log());
        let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
        let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
        let r = Router::with_options(
            vec![],
            vec![],
            SessionOptions {
                verify_session_states: verify_states,
                ..SessionOptions::default()
            },
        );
        seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
        let mut cli = connect_client(proxy).await?;
        query_n_rows(&mut cli, "SELECT MOCK_ROWS 2 FROM t2", 2).await?;
        query_n_rows(&mut cli, "SELECT MOCK_ROWS 3 FROM t1", 3).await?;
        if fault {
            set_mock_knob(&MOCK_NO_FOUND_ROWS_VAR, b);
        }
        expect_ok(&mut cli, "UPDATE t2 SET v = 1 WHERE id = 1").await?;
        let reply = expect_ok(&mut cli, "UPDATE t2 SET ref = FOUND_ROWS()").await;
        drop(cli);
        let ended = task.await.map_err(io::Error::other)?;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let b_logs = logged(&lb);
        if !fault {
            assert!(reply.is_ok(), "control failed: {reply:?}");
            assert!(ended.is_ok(), "control session ended with {ended:?}");
            assert!(logged_in_order(
                &lb,
                &[
                    "SET SESSION tidb_one_found_rows = 3",
                    "UPDATE t2 SET ref = FOUND_ROWS()",
                    "wrote_found_rows=3",
                ]
            ));
        } else {
            assert!(reply.is_err(), "fault unexpectedly succeeded");
            let Err(err) = ended else {
                return Err(other("session continued after failed FOUND_ROWS catch-up"));
            };
            assert!(
                err.to_string().contains("FOUND_ROWS() catch-up failed"),
                "{err}"
            );
            assert!(logged_in_order(
                &lb,
                &["SET SESSION tidb_one_found_rows = 3"]
            ));
            assert!(
                !b_logs
                    .iter()
                    .any(|l| l.contains("UPDATE t2 SET ref = FOUND_ROWS()")),
                "business SQL reached unconfirmed B: {b_logs:?}"
            );
            assert!(
                !b_logs.iter().any(|l| l.contains("wrote_found_rows=")),
                "unconfirmed B executed FOUND_ROWS reader: {b_logs:?}"
            );
            assert!(
                !logged(&la).iter().any(|l| l.contains("UPDATE t2")),
                "committed-cur catch-up failure must not silently jump back to A"
            );
        }
        assert!(
            !logged_in_order(&lb, &["wrote_found_rows=2"]),
            "stale FOUND_ROWS on B"
        );
        Ok(())
    }

    #[tokio::test]
    async fn arch_insert_id_rejection() -> io::Result<()> {
        for verify_states in [false, true] {
            check_insert_id_rejection(false, verify_states).await?;
            check_insert_id_rejection(true, verify_states).await?;
        }
        Ok(())
    }

    async fn check_insert_id_rejection(fault: bool, verify_states: bool) -> io::Result<()> {
        let (a, b) = match (fault, verify_states) {
            (false, false) => (42200, 42300),
            (true, false) => (41200, 41300),
            (false, true) => (43600, 43700),
            (true, true) => (43200, 43300),
        };
        let (la, lb) = (new_log(), new_log());
        let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
        let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
        let r = Router::with_options(
            vec![],
            vec![],
            SessionOptions {
                verify_session_states: verify_states,
                ..SessionOptions::default()
            },
        );
        seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
        let mut cli = connect_client(proxy).await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "INSERT INTO t1 VALUES (42)").await?;
        let reply = expect_ok(&mut cli, "UPDATE t2 SET ref = LAST_INSERT_ID()").await;
        assert!(
            reply.is_ok(),
            "fault={fault} verify={verify_states}: {reply:?}"
        );
        // Verify subsequent t2 read honors backoff on fault vs stays on B on control.
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        quit(cli, task).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            logged_in_order(&lb, &["DO LAST_INSERT_ID(42)"]),
            "no catch-up exercised on B: {:?}",
            logged(&lb)
        );
        if !fault {
            assert!(logged_in_order(
                &lb,
                &[
                    "DO LAST_INSERT_ID(42)",
                    "UPDATE t2 SET ref = LAST_INSERT_ID()",
                    "wrote_lii=42",
                ]
            ));
            assert!(
                !logged(&la)
                    .iter()
                    .any(|l| l.contains("UPDATE t2 SET ref = LAST_INSERT_ID()"))
            );
            assert_eq!(r.counters.switch_failed.load(Ordering::Relaxed), 0);
        } else {
            let b_logs = logged(&lb);
            assert!(
                !b_logs
                    .iter()
                    .any(|l| l.contains("UPDATE t2 SET ref = LAST_INSERT_ID()")),
                "business SQL reached unconfirmed B: {b_logs:?}"
            );
            assert!(
                !b_logs.iter().any(|l| l.contains("wrote_lii=")),
                "stale LAST_INSERT_ID executed on B: {b_logs:?}"
            );
            let a_writes: Vec<_> = logged(&la)
                .into_iter()
                .filter(|l| l.contains("wrote_lii="))
                .collect();
            assert_eq!(
                a_writes,
                vec![format!("{a} wrote_lii=42")],
                "expected single fallback execution on A"
            );
            assert_eq!(r.counters.switch_failed.load(Ordering::Relaxed), 1);
        }
        assert!(
            !logged_in_order(&lb, &["wrote_lii=0"]),
            "stale LAST_INSERT_ID on B"
        );
        Ok(())
    }

    #[tokio::test]
    async fn catch_up_set_option_faults_and_eof_variants() -> io::Result<()> {
        // 1. Warm switch fallback across all COM_SET_OPTION fault modes.
        for (idx, mode) in [
            "set_option_err",
            "set_option_short",
            "set_option_no_reply",
            "set_option_bad_in_trans",
            "set_option_bad_more_results",
        ]
        .into_iter()
        .enumerate()
        {
            let step = u32::try_from(idx).unwrap_or(0) * 200;
            let (a, b) = (110_000 + step, 110_100 + step);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            if mode == "set_option_no_reply" {
                set_addr_internal_timeout_ms(&ab, 100);
            }
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            expect_ok(&mut cli, "SELECT * FROM t1").await?;
            assert_eq!(
                wire::kind(&command(&mut cli, &[cmd::SET_OPTION, 0, 0]).await?),
                PacketKind::Ok
            );
            set_catch_up_fault(b, mode);
            expect_ok(&mut cli, "UPDATE t2 SET v = 9 WHERE id = 1").await?;
            quit(cli, task).await;
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(
                logged(&lb).iter().any(|l| l.ends_with("set_option 0")),
                "mode={mode}: B did not receive set_option"
            );
            assert!(
                !logged(&lb).iter().any(|l| l.contains("UPDATE t2")),
                "mode={mode}: business packet reached unconfirmed B: {:?}",
                logged(&lb)
            );
            let a_updates = logged(&la)
                .into_iter()
                .filter(|l| l.contains("UPDATE t2 SET v = 9 WHERE id = 1"))
                .count();
            assert_eq!(a_updates, 1, "mode={mode}: expected single fallback on A");
            assert_eq!(r.counters.switch_failed.load(Ordering::Relaxed), 1);
        }

        // 2. Cold migrated switch failure during COM_SET_OPTION catch-up restores
        //    SHOW SESSION_STATES's side effect (`FOUND_ROWS()`) on source A.
        {
            let (a, b) = (112_000, 112_100);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            set_catch_up_fault(b, "set_option_err");
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 5 FROM t1", 5).await?;
            assert_eq!(
                wire::kind(&command(&mut cli, &[cmd::SET_OPTION, 0, 0]).await?),
                PacketKind::Ok
            );
            // Triggers cold migrate A -> B (running SHOW SESSION_STATES on A),
            // then COM_SET_OPTION catch-up on B fails -> source A restores FOUND_ROWS=5!
            expect_ok(&mut cli, "UPDATE t2 SET v = 1 WHERE id = 1").await?;
            assert_eq!(query_value(&mut cli, "SELECT FOUND_ROWS()").await?, "5");
            quit(cli, task).await;
            assert!(
                !logged(&lb).iter().any(|l| l.contains("UPDATE t2")),
                "cold switch business SQL reached unconfirmed B"
            );
            assert!(logged_in_order(&la, &["UPDATE t2 SET v = 1 WHERE id = 1"]));
        }

        // 3. Drain confirms COM_SET_OPTION before retiring `aa`: a target
        //    `set_option_err` during drain keeps the session safely on `aa`,
        //    and a successful drain needs 0 extra COM_SET_OPTION on the next query.
        {
            let (a, b) = (112_400, 112_500);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa.clone()).await?;
            let mut cli = connect_client(proxy).await?;
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            expect_ok(&mut cli, "SELECT * FROM t1").await?;
            assert_eq!(
                wire::kind(&command(&mut cli, &[cmd::SET_OPTION, 0, 0]).await?),
                PacketKind::Ok
            );
            set_catch_up_fault(b, "set_option_err");
            r.drain(&aa);
            for _ in 0..50 {
                if r.counters.switch_failed.load(Ordering::Relaxed) >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(r.counters.switch_failed.load(Ordering::Relaxed), 1);
            assert_eq!(r.counters.drain_moved.load(Ordering::Relaxed), 0);
            expect_ok(&mut cli, "UPDATE t1 SET v = 77 WHERE id = 1").await?;
            assert!(!logged(&lb).iter().any(|l| l.contains("UPDATE t1")));
            quit(cli, task).await;
        }

        // 4. Valid 0xfe EOF packets under both DEPRECATE_EOF and classic !DEPRECATE_EOF.
        for (idx, deprecate) in [true, false].into_iter().enumerate() {
            let step = u32::try_from(idx).unwrap_or(0) * 200;
            let (a, b) = (113_000 + step, 113_100 + step);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            set_catch_up_fault(
                b,
                if deprecate {
                    "set_option_eof_deprecate"
                } else {
                    "set_option_eof_classic"
                },
            );
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = if deprecate {
                connect_client(proxy).await?
            } else {
                connect_client_classic_eof(proxy).await?
            };
            expect_ok(&mut cli, "SELECT * FROM t1").await?;
            let opt_reply = command(&mut cli, &[cmd::SET_OPTION, 0, 0]).await?;
            assert!(matches!(
                wire::kind(&opt_reply),
                PacketKind::Ok | PacketKind::Eof
            ));
            expect_ok(&mut cli, "UPDATE t2 SET v = 1 WHERE id = 1").await?;
            quit(cli, task).await;
            assert!(logged_in_order(
                &lb,
                &["set_option 0", "UPDATE t2 SET v = 1 WHERE id = 1"]
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn catch_up_rejects_ok_without_warning_bytes() -> io::Result<()> {
        // A catch-up OK whose 9-byte `last-insert-id` hides a missing
        // warning-count tail passes the fixed 7-byte minimum but is not a
        // complete Protocol 4.1 OK. It must never confirm the connection.
        //
        // 1. LII catch-up on a switch target: retire the target, run the
        //    business statement once on the source.
        let (a, b) = (160_000, 160_100);
        let (la, lb) = (new_log(), new_log());
        let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
        let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
        let mut cli = connect_client(proxy).await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "INSERT INTO t1 VALUES (42)").await?;
        set_catch_up_fault(b, "lii_no_warnings");
        expect_ok(&mut cli, "UPDATE t2 SET v = 7 WHERE id = 1").await?;
        assert_eq!(
            query_value(&mut cli, "SELECT LAST_INSERT_ID()").await?,
            "42"
        );
        quit(cli, task).await;
        let business = "UPDATE t2 SET v = 7 WHERE id = 1";
        assert!(
            logged_in_order(&lb, &["DO LAST_INSERT_ID(42)"]),
            "{:?}",
            logged(&lb)
        );
        assert!(
            !logged(&lb).iter().any(|l| l.contains(business)),
            "business SQL reached unconfirmed target: {:?}",
            logged(&lb)
        );
        assert_eq!(
            logged(&la).iter().filter(|l| l.contains(business)).count(),
            1,
            "{:?}",
            logged(&la)
        );
        assert_eq!(r.counters.switch_failed.load(Ordering::Relaxed), 1);

        // 2. FOUND_ROWS() catch-up on the current connection: nothing can be
        //    proven about the source any more, so the session ends and the
        //    business statement is never sent.
        let (a, b) = (160_200, 160_300);
        let (la, lb) = (new_log(), new_log());
        let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
        let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
        let mut cli = connect_client(proxy).await?;
        query_n_rows(&mut cli, "SELECT MOCK_ROWS 2 FROM t2", 2).await?;
        query_n_rows(&mut cli, "SELECT MOCK_ROWS 3 FROM t1", 3).await?;
        expect_ok(&mut cli, "UPDATE t2 SET v = 1 WHERE id = 1").await?;
        set_catch_up_fault(b, "fr_no_warnings");
        let reply = expect_ok(&mut cli, "UPDATE t2 SET ref = FOUND_ROWS()").await;
        drop(cli);
        let ended = task.await.map_err(io::Error::other)?;
        assert!(reply.is_err(), "truncated catch-up OK was accepted");
        let Err(err) = ended else {
            return Err(other(
                "session continued after truncated FOUND_ROWS catch-up",
            ));
        };
        assert!(
            err.to_string().contains("FOUND_ROWS() catch-up failed"),
            "{err}"
        );
        assert!(logged_in_order(
            &lb,
            &["SET SESSION tidb_one_found_rows = 3"]
        ));
        for log in [&la, &lb] {
            assert!(
                !logged(log)
                    .iter()
                    .any(|l| l.contains("UPDATE t2 SET ref = FOUND_ROWS()")),
                "business SQL sent after truncated catch-up: {:?}",
                logged(log)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn catch_up_duplicate_key_and_multi_result() -> io::Result<()> {
        // Duplicate-key error (ERR 1062) on control vs catch-up fault fallback.
        for (idx, fault) in [false, true].into_iter().enumerate() {
            let step = u32::try_from(idx).unwrap_or(0) * 200;
            let (a, b) = (114_000 + step, 114_100 + step);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            expect_ok(&mut cli, "INSERT INTO t1 VALUES (42)").await?;
            if fault {
                set_catch_up_fault(b, "lii_short");
            }
            let dup_sql = b"INSERT INTO t2 VALUES (1) /* MOCK_DUP */";
            let p = command(&mut cli, &query_packet(dup_sql)).await?;
            assert_eq!(wire::kind(&p), PacketKind::Err);
            assert!(err_text(&p).contains("Duplicate entry"));
            assert_eq!(
                query_value(&mut cli, "SELECT LAST_INSERT_ID()").await?,
                "42"
            );
            quit(cli, task).await;
            if !fault {
                assert!(logged_in_order(
                    &lb,
                    &[
                        "DO LAST_INSERT_ID(42)",
                        "INSERT INTO t2 VALUES (1) /* MOCK_DUP */",
                    ]
                ));
            } else {
                assert!(!logged(&lb).iter().any(|l| l.contains("/* MOCK_DUP */")));
                let a_dups = logged(&la)
                    .into_iter()
                    .filter(|l| l.contains("/* MOCK_DUP */"))
                    .count();
                assert_eq!(a_dups, 1);
            }
        }

        // Multi-result query (`SELECT 10 FROM t2; SELECT 20 FROM t2`) with COM_SET_OPTION 0.
        for (idx, fault) in [false, true].into_iter().enumerate() {
            let step = u32::try_from(idx).unwrap_or(0) * 200;
            let (a, b) = (115_000 + step, 115_100 + step);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            expect_ok(&mut cli, "SELECT * FROM t1").await?;
            assert_eq!(
                wire::kind(&command(&mut cli, &[cmd::SET_OPTION, 0, 0]).await?),
                PacketKind::Ok
            );
            if fault {
                set_catch_up_fault(b, "set_option_err");
            }
            let first = command(
                &mut cli,
                &query_packet(b"SELECT 10 FROM t2; SELECT 20 FROM t2"),
            )
            .await?;
            assert_eq!(wire::kind(&first), PacketKind::Data);
            let _col1 = cli.read().await?;
            let row1 = cli.read().await?;
            assert_eq!(&row1[1..], b"10");
            let eof1 = cli.read().await?;
            assert_ne!(
                wire::ok_status(&eof1).unwrap_or(0) & status::MORE_RESULTS,
                0
            );
            let hdr2 = cli.read().await?;
            assert_eq!(wire::kind(&hdr2), PacketKind::Data);
            let _col2 = cli.read().await?;
            let row2 = cli.read().await?;
            assert_eq!(&row2[1..], b"20");
            let eof2 = cli.read().await?;
            assert_eq!(
                wire::ok_status(&eof2).unwrap_or(0) & status::MORE_RESULTS,
                0
            );
            quit(cli, task).await;
            if !fault {
                assert!(logged_in_order(
                    &lb,
                    &["set_option 0", "SELECT 10 FROM t2; SELECT 20 FROM t2"]
                ));
            } else {
                assert!(
                    !logged(&lb)
                        .iter()
                        .any(|l| l.contains("SELECT 10 FROM t2; SELECT 20 FROM t2"))
                );
                assert!(logged_in_order(
                    &la,
                    &["SELECT 10 FROM t2; SELECT 20 FROM t2"]
                ));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn catch_up_prepared_cursor_and_pipelined_batch() -> io::Result<()> {
        // 1. Binary COM_STMT_EXECUTE with parameter types maps stmt_id & types for
        //    source A when target B times out on catch-up.
        {
            let (a, b) = (116_000, 116_100);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            set_addr_internal_timeout_ms(&ab, 100);
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;
            let mut burn = vec![cmd::STMT_PREPARE];
            burn.extend_from_slice(b"SELECT * FROM t1");
            let _ = command(&mut cli, &burn).await?;

            let mut prep = vec![cmd::STMT_PREPARE];
            prep.extend_from_slice(b"UPDATE t2 SET ref = LAST_INSERT_ID() WHERE id = ?");
            let sid = stmt_id(&command(&mut cli, &prep).await?).ok_or_else(|| other("prep"))?;
            let r1 = command(&mut cli, &execute_one_i64_param(sid, 7, true)).await?;
            assert_eq!(wire::kind(&r1), PacketKind::Ok);
            expect_ok(&mut cli, "INSERT INTO t1 VALUES (42)").await?;
            set_catch_up_fault(b, "lii_no_reply");
            let r2 = command(&mut cli, &execute_one_i64_param(sid, 7, false)).await?;
            assert_eq!(wire::kind(&r2), PacketKind::Ok);
            quit(cli, task).await;
            let b_execs = logged(&lb)
                .into_iter()
                .filter(|l| l.contains("execute #"))
                .count();
            assert_eq!(b_execs, 1, "unconfirmed B received second execute!");
            assert!(logged_in_order(
                &la,
                &[
                    "execute #2 UPDATE t2 SET ref = LAST_INSERT_ID() WHERE id = ?",
                    "wrote_lii=42",
                ]
            ));
        }

        // 2. Cursor COM_STMT_EXECUTE on committed `cur` confirms FOUND_ROWS catch-up first.
        {
            let (a, b) = (116_400, 116_500);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;
            let mut prep = vec![cmd::STMT_PREPARE];
            prep.extend_from_slice(b"SELECT * FROM t2");
            let sid = stmt_id(&command(&mut cli, &prep).await?).ok_or_else(|| other("prep"))?;
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 2 FROM t2", 2).await?;
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 4 FROM t1", 4).await?;
            set_catch_up_fault(b, "fr_short");
            expect_ok(&mut cli, "UPDATE t2 SET v = 1 WHERE id = 1").await?;
            let mut cur_exec = execute_packet(sid);
            cur_exec[5] = 0x01;
            assert!(command(&mut cli, &cur_exec).await.is_err());
            let Err(err) = task.await.map_err(io::Error::other)? else {
                return Err(other(
                    "cursor execute continued after short FOUND_ROWS reply",
                ));
            };
            assert!(
                err.to_string().contains("FOUND_ROWS() catch-up failed"),
                "{err}"
            );
            assert!(!logged(&lb).iter().any(|l| l.contains("execute #")));
        }

        // 3. Pipelined in-transaction COM_STMT_EXECUTE batch (`can_pipeline_execute`)
        //    confirms owed catch-up before staging or flushing any business execute.
        for (idx, fault) in [false, true].into_iter().enumerate() {
            let step = u32::try_from(idx).unwrap_or(0) * 200;
            let (a, b) = (117_000 + step, 117_100 + step);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;
            let mut prep = vec![cmd::STMT_PREPARE];
            prep.extend_from_slice(b"UPDATE t2 SET v = 4 WHERE id = 1");
            let sid = stmt_id(&command(&mut cli, &prep).await?).ok_or_else(|| other("prep"))?;
            let mut prep_fr = vec![cmd::STMT_PREPARE];
            prep_fr.extend_from_slice(b"UPDATE t2 SET ref = FOUND_ROWS()");
            let sid_fr =
                stmt_id(&command(&mut cli, &prep_fr).await?).ok_or_else(|| other("prep_fr"))?;
            assert_eq!(
                wire::kind(&command(&mut cli, &execute_packet(sid)).await?),
                PacketKind::Ok
            );
            assert_eq!(
                wire::kind(&command(&mut cli, &execute_packet(sid_fr)).await?),
                PacketKind::Ok
            );
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 6 FROM t1", 6).await?;
            if fault {
                set_catch_up_fault(b, "fr_bad_status");
            }
            expect_ok(&mut cli, "BEGIN").await?;
            expect_ok(&mut cli, "UPDATE t2 SET v = 1 WHERE id = 1").await?;
            let pre_execs = logged(&lb)
                .iter()
                .filter(|l| l.contains("execute #"))
                .count();

            for pkt in [
                execute_packet(sid_fr),
                execute_packet(sid),
                query_packet(b"COMMIT"),
            ] {
                cli.reset_seq();
                cli.write(&pkt).await?;
            }
            cli.flush().await?;
            if !fault {
                for _ in 0..3 {
                    assert_eq!(wire::kind(&cli.read().await?), PacketKind::Ok);
                }
                quit(cli, task).await;
                let post_execs = logged(&lb)
                    .iter()
                    .filter(|l| l.contains("execute #"))
                    .count();
                assert_eq!(post_execs - pre_execs, 2);
                assert!(logged_in_order(&lb, &["wrote_found_rows=6"]));
            } else {
                let _ = cli.read().await;
                drop(cli);
                let Err(err) = task.await.map_err(io::Error::other)? else {
                    return Err(other(
                        "pipelined batch continued after bad FOUND_ROWS status",
                    ));
                };
                assert!(
                    err.to_string().contains("FOUND_ROWS() catch-up failed"),
                    "{err}"
                );
                tokio::time::sleep(Duration::from_millis(30)).await;
                let post_execs = logged(&lb)
                    .iter()
                    .filter(|l| l.contains("execute #"))
                    .count();
                assert_eq!(
                    post_execs,
                    pre_execs,
                    "pipelined business execute leaked onto unconfirmed B: {:?}",
                    logged(&lb)
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn catch_up_zero_extra_rtt_when_synced() -> io::Result<()> {
        let (a, b) = (118_000, 118_100);
        let (la, lb) = (new_log(), new_log());
        let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
        let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
        let mut cli = connect_client(proxy).await?;

        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        let rtt_base = r.counters.switch_round_trips.load(Ordering::Relaxed);
        for _ in 0..3 {
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            expect_ok(&mut cli, "SELECT * FROM t1").await?;
        }
        assert_eq!(
            r.counters.switch_round_trips.load(Ordering::Relaxed),
            rtt_base,
            "warm switch with matching state must cost 0 extra RTT"
        );

        // Dirty all 3 catch-up items on A (`LII`, `FOUND_ROWS`, `COM_SET_OPTION`),
        // then switch to warm B with a multi-statement query (`prev_dependent == false`,
        // `may_read_found_rows == true`): all 3 catch-up commands coalesce into ONE
        // round trip (+1), and subsequent commands on B cost +0!
        expect_ok(&mut cli, "INSERT INTO t1 VALUES (99)").await?;
        query_n_rows(&mut cli, "SELECT MOCK_ROWS 7 FROM t1", 7).await?;
        assert_eq!(
            wire::kind(&command(&mut cli, &[cmd::SET_OPTION, 0, 0]).await?),
            PacketKind::Ok
        );
        let before_coalesced = r.counters.switch_round_trips.load(Ordering::Relaxed);
        let p1 = command(
            &mut cli,
            &query_packet(b"UPDATE t2 SET v = 1 WHERE id = 1; UPDATE t2 SET v = 2 WHERE id = 1"),
        )
        .await?;
        assert_eq!(wire::kind(&p1), PacketKind::Ok);
        let p2 = cli.read().await?;
        assert_eq!(wire::kind(&p2), PacketKind::Ok);
        assert_eq!(
            r.counters.switch_round_trips.load(Ordering::Relaxed),
            before_coalesced + 1,
            "coalesced LII + FOUND_ROWS + SET_OPTION catch-up must take 1 RTT"
        );
        expect_ok(&mut cli, "UPDATE t2 SET ref = FOUND_ROWS()").await?;
        expect_ok(&mut cli, "UPDATE t2 SET ref = LAST_INSERT_ID()").await?;
        assert_eq!(
            r.counters.switch_round_trips.load(Ordering::Relaxed),
            before_coalesced + 1,
            "already-confirmed B must take 0 extra RTT on subsequent queries"
        );
        assert!(logged_in_order(
            &lb,
            &["wrote_found_rows=7", "wrote_lii=99"]
        ));
        quit(cli, task).await;
        Ok(())
    }
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn internal_control_reads_time_out_cleanly_on_wedged_backend() -> io::Result<()> {
        // Spawn a bespoke backend that greets and authenticates normally, then
        // silently stalls on whichever internal command `wedge_mode` names.
        async fn spawn_wedge_backend(
            conn_id: u32,
            wedge_mode: Arc<std::sync::Mutex<&'static str>>,
        ) -> io::Result<String> {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?.to_string();
            tokio::spawn(async move {
                let mut next_id = conn_id;
                while let Ok((stream, _)) = listener.accept().await {
                    let id = next_id;
                    next_id += 1;
                    let mode_ref = Arc::clone(&wedge_mode);
                    tokio::spawn(async move {
                        let mut conn = PacketConn::new(stream);
                        let cur_mode = || mode_ref.lock().map_or("", |g| *g);
                        if cur_mode() == "greeting" {
                            std::future::pending::<()>().await;
                            return;
                        }
                        if conn.send(&mock_greeting(id)).await.is_err() {
                            return;
                        }
                        if conn.read().await.is_err() {
                            return;
                        }
                        if cur_mode() == "auth" {
                            std::future::pending::<()>().await;
                            return;
                        }
                        if conn
                            .send(&wire::ok_packet(status::AUTOCOMMIT))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        while let Ok(pkt) = conn.read().await {
                            let m = cur_mode();
                            match pkt.first().copied() {
                                Some(cmd::QUIT) => break,
                                Some(cmd::PING) => {
                                    if m == "ping" {
                                        std::future::pending::<()>().await;
                                        return;
                                    }
                                    let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                                }
                                Some(cmd::RESET_CONNECTION) => {
                                    if m == "reset" {
                                        std::future::pending::<()>().await;
                                        return;
                                    }
                                    let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                                }
                                Some(cmd::STMT_PREPARE) => {
                                    if m == "prepare" {
                                        std::future::pending::<()>().await;
                                        return;
                                    }
                                    let mut ok = vec![0x00, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                                    ok.truncate(12);
                                    let _ = conn.send(&ok).await;
                                }
                                Some(cmd::QUERY) => {
                                    let sql = String::from_utf8_lossy(&pkt[1..]);
                                    let up = sql.to_ascii_uppercase();
                                    if (m == "show_states" && up.starts_with("SHOW SESSION_STATES"))
                                        || (m == "set_states"
                                            && up.starts_with("SET SESSION_STATES"))
                                        || (m == "rollback" && up == "ROLLBACK")
                                    {
                                        std::future::pending::<()>().await;
                                        return;
                                    }
                                    if up.starts_with("SHOW SESSION_STATES") {
                                        conn.write(&[2]).await.ok();
                                        conn.write(b"\x03def\0\0\0\x06states\0\x0c\x3f\0\xff\0\0\0\xfd\0\0\0\0\0").await.ok();
                                        conn.write(b"\x03def\0\0\0\x05token\0\x0c\x3f\0\xff\0\0\0\xfd\0\0\0\0\0").await.ok();
                                        let state_json = r#"{"current-db":"d","sys-vars":{"sql_mode":"","character_set_client":"utf8mb4","character_set_connection":"utf8mb4","collation_connection":"utf8mb4_bin","tidb_enable_window_function":"on","tidb_enable_strict_double_type_check":"on","character_set_database":"utf8mb4","collation_database":"utf8mb4_bin"}}"#;
                                        let mut row = Vec::new();
                                        for col in [state_json.as_bytes(), b"tok:root".as_slice()] {
                                            if let Ok(len8) = u8::try_from(col.len())
                                                && len8 < 251
                                            {
                                                row.push(len8);
                                            } else {
                                                let len16 =
                                                    u16::try_from(col.len()).unwrap_or(u16::MAX);
                                                row.push(0xfc);
                                                row.extend_from_slice(&len16.to_le_bytes());
                                            }
                                            row.extend_from_slice(col);
                                        }
                                        conn.write(&row).await.ok();
                                        let st = status::AUTOCOMMIT.to_le_bytes();
                                        conn.write(&[0xfe, 0, 0, st[0], st[1]]).await.ok();
                                        let _ = conn.flush().await;
                                    } else {
                                        let _ =
                                            conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                                    }
                                }
                                _ => {
                                    let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                                }
                            }
                        }
                    });
                }
            });
            Ok(addr)
        }

        // 1. Target wedged on greeting / SET SESSION_STATES / COM_STMT_PREPARE / COM_PING:
        //    switch falls back cleanly within ~80ms instead of hanging!
        for mode in ["greeting", "auth", "set_states", "prepare"] {
            let (la, _) = (new_log(), new_log());
            let aa = spawn_state_backend(150_000, Arc::clone(&la), None).await?;
            let wedge_mode = Arc::new(std::sync::Mutex::new(mode));
            let ab = spawn_wedge_backend(150_100, Arc::clone(&wedge_mode)).await?;
            set_addr_internal_timeout_ms(&ab, 70);

            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;

            if mode == "prepare" {
                if let Ok(mut g) = wedge_mode.lock() {
                    *g = "";
                }
                let mut prep = vec![cmd::STMT_PREPARE];
                prep.extend_from_slice(b"SELECT * FROM t1");
                assert_eq!(wire::kind(&command(&mut cli, &prep).await?), PacketKind::Ok);
                if let Ok(mut g) = wedge_mode.lock() {
                    *g = "prepare";
                }
            }

            let t0 = Instant::now();
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "mode={mode} hung instead of timing out"
            );
            assert!(
                r.counters.switch_failed.load(Ordering::Relaxed) >= 1,
                "mode={mode} should record switch_failed"
            );
            quit(cli, task).await;
        }

        // 2. Wedged COM_PING on warm backend and wedged ROLLBACK on handoff source
        //    both time out cleanly via `internal_cmd_timeout_for` without hanging.
        {
            let wedge_mode = Arc::new(std::sync::Mutex::new(""));
            let ab = spawn_wedge_backend(150_300, Arc::clone(&wedge_mode)).await?;
            set_addr_internal_timeout_ms(&ab, 70);
            let r = Router::new(vec![], vec![]);
            let client_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let caddr = client_listener.local_addr()?;
            let accept_fut = client_listener.accept();
            let cli_task = tokio::spawn(async move { connect_client(caddr).await });
            let (client_stream, _) = accept_fut.await?;
            let Some(mut sess) =
                Session::handshake(Arc::clone(&r), client_stream, ab.clone()).await?
            else {
                return Err(other("handshake failed"));
            };
            let _cli = cli_task.await.map_err(io::Error::other)??;
            if let Ok(mut g) = wedge_mode.lock() {
                *g = "ping";
            }
            let t0 = Instant::now();
            assert!(!sess.ping_backend(0).await);
            assert!(t0.elapsed() < Duration::from_secs(2));

            if let Ok(mut g) = wedge_mode.lock() {
                *g = "rollback";
            }
            let ab2 = spawn_wedge_backend(150_350, Arc::clone(&wedge_mode)).await?;
            set_addr_internal_timeout_ms(&ab2, 70);
            let client_listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let caddr2 = client_listener2.local_addr()?;
            let accept_fut2 = client_listener2.accept();
            let cli_task2 = tokio::spawn(async move { connect_client(caddr2).await });
            let (client_stream2, _) = accept_fut2.await?;
            let Some(mut sess2) = Session::handshake(Arc::clone(&r), client_stream2, ab2).await?
            else {
                return Err(other("handshake 2 failed"));
            };
            let _cli2 = cli_task2.await.map_err(io::Error::other)??;
            let t1 = Instant::now();
            let Err(rb_err) = sess2.end_txn(0).await else {
                return Err(other("wedged ROLLBACK unexpectedly succeeded"));
            };
            assert_eq!(rb_err.kind(), io::ErrorKind::TimedOut, "{rb_err}");
            assert!(t1.elapsed() < Duration::from_secs(2));
        }

        // 3. Source wedged on SHOW SESSION_STATES returns io::ErrorKind::TimedOut!
        {
            let lb = new_log();
            let wedge_mode = Arc::new(std::sync::Mutex::new(""));
            let aa = spawn_wedge_backend(150_400, Arc::clone(&wedge_mode)).await?;
            let ab = spawn_state_backend(150_500, Arc::clone(&lb), None).await?;
            set_addr_internal_timeout_ms(&aa, 70);

            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;
            if let Ok(mut g) = wedge_mode.lock() {
                *g = "show_states";
            }
            let _ = cli.send(&query_packet(b"SELECT * FROM t2")).await;
            let Err(err) = timeout(Duration::from_secs(2), task)
                .await
                .map_err(|_| other("session task hung on wedged SHOW SESSION_STATES"))?
                .map_err(io::Error::other)?
            else {
                return Err(other("session survived wedged SHOW SESSION_STATES"));
            };
            assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
            drop(cli);
        }
        Ok(())
    }

    #[tokio::test]
    async fn internal_protocol_enforces_auth_switch_cap_ncols_bound_and_whole_command_deadline()
    -> io::Result<()> {
        // 1. `dial_and_apply` rejects endless `0xfe` auth-switch loops after MAX_TOKEN_AUTH_SWITCHES.
        {
            let auth_loop_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let auth_loop_addr = auth_loop_listener.local_addr()?.to_string();
            let switches_sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let switches_srv = Arc::clone(&switches_sent);
            tokio::spawn(async move {
                while let Ok((stream, _)) = auth_loop_listener.accept().await {
                    let switches_srv = Arc::clone(&switches_srv);
                    tokio::spawn(async move {
                        let mut conn = PacketConn::new(stream);
                        if conn.send(&mock_greeting(151_000)).await.is_err() {
                            return;
                        }
                        if conn.read().await.is_err() {
                            return;
                        }
                        for _ in 0..10 {
                            switches_srv.fetch_add(1, Ordering::Relaxed);
                            if conn.send(&[0xfe, b'x', 0]).await.is_err() {
                                return;
                            }
                            if conn.read().await.is_err() {
                                return;
                            }
                        }
                    });
                }
            });

            let la = new_log();
            let aa = spawn_state_backend(151_100, Arc::clone(&la), None).await?;
            set_addr_internal_timeout_ms(&auth_loop_addr, 500);
            let r = Router::new(vec![], vec![]);
            let client_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let caddr = client_listener.local_addr()?;
            let accept_fut = client_listener.accept();
            let cli_task = tokio::spawn(async move { connect_client(caddr).await });
            let (client_stream, _) = accept_fut.await?;
            let Some(mut sess) = Session::handshake(Arc::clone(&r), client_stream, aa).await?
            else {
                return Err(other("handshake failed"));
            };
            let _cli = cli_task.await.map_err(io::Error::other)??;

            let Err(err) = sess
                .dial_and_apply(&auth_loop_addr, Some(b"tok:root"), "{}", false)
                .await
            else {
                return Err(other(
                    "endless 0xfe auth-switch loop unexpectedly succeeded",
                ));
            };
            assert!(
                err.to_string()
                    .contains("too many session token auth switches"),
                "unexpected error: {err}"
            );
            assert!(
                switches_sent.load(Ordering::Relaxed) <= MAX_TOKEN_AUTH_SWITCHES + 2,
                "auth-switch loop was not bounded: sent={}",
                switches_sent.load(Ordering::Relaxed)
            );
        }

        // 2. `show_session_states` rejects excessive `ncols > MAX_SESSION_STATES_COLS` immediately.
        {
            let bad_cols_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let bad_cols_addr = bad_cols_listener.local_addr()?.to_string();
            tokio::spawn(async move {
                while let Ok((stream, _)) = bad_cols_listener.accept().await {
                    tokio::spawn(async move {
                        let mut conn = PacketConn::new(stream);
                        if conn.send(&mock_greeting(151_200)).await.is_err() {
                            return;
                        }
                        if conn.read().await.is_err() {
                            return;
                        }
                        if conn
                            .send(&wire::ok_packet(status::AUTOCOMMIT))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        while let Ok(pkt) = conn.read().await {
                            if pkt.first() == Some(&cmd::QUIT) {
                                break;
                            }
                            if pkt.first() == Some(&cmd::QUERY)
                                && pkt[1..].eq_ignore_ascii_case(b"SHOW SESSION_STATES")
                            {
                                // Claim 16 columns (> MAX_SESSION_STATES_COLS = 8).
                                let _ = conn.send(&[16]).await;
                                std::future::pending::<()>().await;
                                return;
                            }
                            let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                        }
                    });
                }
            });

            set_addr_internal_timeout_ms(&bad_cols_addr, 500);
            let r = Router::new(vec![], vec![]);
            let client_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let caddr = client_listener.local_addr()?;
            let accept_fut = client_listener.accept();
            let cli_task = tokio::spawn(async move { connect_client(caddr).await });
            let (client_stream, _) = accept_fut.await?;
            let Some(mut sess) =
                Session::handshake(Arc::clone(&r), client_stream, bad_cols_addr).await?
            else {
                return Err(other("handshake failed"));
            };
            let _cli = cli_task.await.map_err(io::Error::other)??;

            let t0 = Instant::now();
            let Err(err) = sess.show_session_states(0).await else {
                return Err(other(
                    "oversized SHOW SESSION_STATES ncols unexpectedly succeeded",
                ));
            };
            assert!(
                err.to_string()
                    .contains("invalid SHOW SESSION_STATES column count 16"),
                "unexpected error: {err}"
            );
            assert!(
                t0.elapsed() < Duration::from_millis(250),
                "bad ncols should fail immediately without waiting for timeout"
            );
        }

        // 3. Whole-command deadline bounds slow-drip multi-packet `show_session_states`
        //    even when each individual packet arrives faster than `cmd_timeout`.
        {
            let drip_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let drip_addr = drip_listener.local_addr()?.to_string();
            tokio::spawn(async move {
                while let Ok((stream, _)) = drip_listener.accept().await {
                    tokio::spawn(async move {
                        let mut conn = PacketConn::new(stream);
                        if conn.send(&mock_greeting(151_300)).await.is_err() {
                            return;
                        }
                        if conn.read().await.is_err() {
                            return;
                        }
                        if conn
                            .send(&wire::ok_packet(status::AUTOCOMMIT))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        while let Ok(pkt) = conn.read().await {
                            if pkt.first() == Some(&cmd::QUIT) {
                                break;
                            }
                            if pkt.first() == Some(&cmd::QUERY)
                                && pkt[1..].eq_ignore_ascii_case(b"SHOW SESSION_STATES")
                            {
                                // 5 packets spaced 45 ms apart (= 225 ms total > 100 ms cmd_timeout,
                                // while every single gap is 45 ms < 100 ms).
                                for frame in [
                                    [2u8].as_slice(),
                                    b"\x03def\0\0\0\x06states\0\x0c\x3f\0\xff\0\0\0\xfd\0\0\0\0\0",
                                    b"\x03def\0\0\0\x05token\0\x0c\x3f\0\xff\0\0\0\xfd\0\0\0\0\0",
                                    b"\x02{}\x01t",
                                    &[0xfe, 0, 0, 2, 0],
                                ] {
                                    tokio::time::sleep(Duration::from_millis(45)).await;
                                    if conn.send(frame).await.is_err() {
                                        return;
                                    }
                                }
                                continue;
                            }
                            let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                        }
                    });
                }
            });

            let r = Router::new(vec![], vec![]);
            let client_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let caddr = client_listener.local_addr()?;
            let accept_fut = client_listener.accept();
            let cli_task = tokio::spawn(async move { connect_client(caddr).await });
            let (client_stream, _) = accept_fut.await?;
            let Some(mut sess) =
                Session::handshake(Arc::clone(&r), client_stream, drip_addr.clone()).await?
            else {
                return Err(other("handshake failed"));
            };
            let _cli = cli_task.await.map_err(io::Error::other)??;

            set_addr_internal_timeout_ms(&drip_addr, 100);
            let t0 = Instant::now();
            let Err(err) = sess.show_session_states(0).await else {
                return Err(other(
                    "slow-drip SHOW SESSION_STATES unexpectedly succeeded",
                ));
            };
            assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
            assert!(
                t0.elapsed() < Duration::from_millis(200),
                "whole-command deadline did not fire on time: {:?}",
                t0.elapsed()
            );
        }

        // 4. Write timeout (`send_internal_at`) fires on a stalled peer that never reads.
        {
            let stall_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let stall_addr = stall_listener.local_addr()?.to_string();
            let _hold_peer = tokio::spawn(async move {
                if let Ok((_sock, _)) = stall_listener.accept().await {
                    std::future::pending::<()>().await;
                }
            });
            let mut conn = dial(&stall_addr).await?;
            let payload = vec![b'a'; 64 * 1024];
            let deadline = TokioInstant::now() + Duration::from_millis(80);
            let t0 = Instant::now();
            let mut got_timeout = false;
            for _ in 0..512 {
                match send_internal_at(&mut conn, &stall_addr, "stall write", &payload, deadline)
                    .await
                {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                        got_timeout = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            assert!(
                got_timeout,
                "send_internal_at did not time out on stalled peer"
            );
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "write timeout took too long: {:?}",
                t0.elapsed()
            );
        }

        Ok(())
    }

    #[tokio::test]
    async fn probe_and_ping_replies_require_strict_idle_ok() -> io::Result<()> {
        async fn run_probe_case(
            handoff_reply: Vec<u8>,
            fr_reply: Vec<u8>,
        ) -> io::Result<(Vec<u8>, bool, bool)> {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?.to_string();
            let server = tokio::spawn(async move {
                let (sock, _) = listener.accept().await?;
                let mut conn = PacketConn::new(sock);
                conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await?;
                conn.reset_seq();
                conn.send(&handoff_reply).await?;
                conn.reset_seq();
                conn.send(&fr_reply).await?;
                Ok::<_, io::Error>(())
            });
            let mut client = dial(&addr).await?;
            let res = read_states_and_handoff_probe_at(
                &mut client,
                &addr,
                true,
                true,
                TokioInstant::now() + Duration::from_secs(2),
            )
            .await;
            let _ = server.await;
            res
        }

        let valid_ok = wire::ok_packet(status::AUTOCOMMIT);
        let mut short_ok = wire::ok_packet(status::AUTOCOMMIT);
        short_ok.truncate(short_ok.len() - 2);
        let in_trans_ok = wire::ok_packet(status::AUTOCOMMIT | status::IN_TRANS);
        let more_results_ok = wire::ok_packet(status::AUTOCOMMIT | status::MORE_RESULTS);
        let err_pkt = wire::err_packet(1193, b"HY000", "unknown variable");
        let eof_pkt = vec![0xfe, 0, 0, 2, 0];

        // 1. `read_states_and_handoff_probe_at` accepts valid idle OK and ERR,
        //    and rejects truncated OK, non-idle OK, or unexpected packets.

        let (_, handoff_ok, fr_ok) = run_probe_case(valid_ok.clone(), err_pkt.clone()).await?;
        assert!(handoff_ok);
        assert!(!fr_ok);

        for bad in [&short_ok, &in_trans_ok, &more_results_ok, &eof_pkt] {
            assert!(
                run_probe_case(bad.clone(), valid_ok.clone()).await.is_err(),
                "handoff probe accepted malformed reply {bad:02x?}"
            );
            assert!(
                run_probe_case(valid_ok.clone(), bad.clone()).await.is_err(),
                "found_rows probe accepted malformed reply {bad:02x?}"
            );
        }

        // 2. `ping_backend` rejects truncated OK, non-idle OK, and non-OK replies.
        for (bad_ping, label) in [
            (short_ok.clone(), "short_ok"),
            (in_trans_ok.clone(), "in_trans_ok"),
            (more_results_ok.clone(), "more_results_ok"),
            (eof_pkt.clone(), "eof"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?.to_string();
            let ping_reply = bad_ping.clone();
            let _srv = tokio::spawn(async move {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                let mut conn = PacketConn::new(sock);
                let _ = conn.send(&mock_greeting(1)).await;
                let Ok(_) = conn.read().await else { return };
                let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                while let Ok(pkt) = conn.read().await {
                    if pkt.first() == Some(&cmd::PING) {
                        let _ = conn.send(&ping_reply).await;
                    } else {
                        let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                    }
                }
            });
            let r = Router::new(vec![], vec![]);
            let cl = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let caddr = cl.local_addr()?;
            let cli_task = tokio::spawn(async move { connect_client(caddr).await });
            let (client_stream, _) = cl.accept().await?;
            let Some(mut sess) = Session::handshake(Arc::clone(&r), client_stream, addr).await?
            else {
                return Err(other("handshake failed"));
            };
            let _cli = cli_task.await.map_err(io::Error::other)??;
            assert!(
                !sess.ping_backend(0).await,
                "ping_backend unexpectedly accepted {label}"
            );
        }

        // 3. `enable_tracking` rejects truncated OK, non-idle OK, and unexpected packets
        //    on either the tracking setup or found_rows probe reply.
        for (track_reply, fr_reply, label) in [
            (short_ok.clone(), valid_ok.clone(), "track_short_ok"),
            (in_trans_ok.clone(), valid_ok.clone(), "track_in_trans_ok"),
            (eof_pkt.clone(), valid_ok.clone(), "track_eof"),
            (valid_ok.clone(), short_ok.clone(), "fr_short_ok"),
            (
                valid_ok.clone(),
                more_results_ok.clone(),
                "fr_more_results_ok",
            ),
            (valid_ok.clone(), eof_pkt.clone(), "fr_eof"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?.to_string();
            let _srv = tokio::spawn(async move {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                let mut conn = PacketConn::new(sock);
                let _ = conn.send(&mock_greeting(2)).await;
                let Ok(_) = conn.read().await else { return };
                let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                let Ok(_) = conn.read().await else { return };
                let Ok(_) = conn.read().await else { return };
                let _ = conn.send(&track_reply).await;
                conn.reset_seq();
                let _ = conn.send(&fr_reply).await;
            });
            let r = Router::new(vec![], vec![]);
            let cl = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let caddr = cl.local_addr()?;
            let cli_task = tokio::spawn(async move { connect_client(caddr).await });
            let (client_stream, _) = cl.accept().await?;
            let res = Session::handshake(Arc::clone(&r), client_stream, addr).await;
            let _ = cli_task.await;
            assert!(
                res.is_err(),
                "enable_tracking unexpectedly accepted {label}"
            );
        }

        Ok(())
    }

    fn set_handoff_fault(conn_id: u32, mode: &'static str) {
        if let Ok(mut list) = MOCK_HANDOFF_FAULTS.lock() {
            list.push((conn_id, mode));
        }
    }

    fn count_setval_execs(log: &CmdLog) -> usize {
        logged(log)
            .into_iter()
            .filter(|l| l.contains("exec_setval"))
            .count()
    }

    #[tokio::test]
    async fn arch_handoff_lost_begin() -> io::Result<()> {
        check_handoff_lost_begin(false).await?;
        check_handoff_lost_begin(true).await
    }

    async fn check_handoff_lost_begin(fault: bool) -> io::Result<()> {
        let (a, b) = if fault {
            (41600, 41700)
        } else {
            (42600, 42700)
        };
        let (la, lb) = (new_log(), new_log());
        let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
        let ab = spawn_state_backend(b, Arc::clone(&lb), Some(Duration::from_millis(250))).await?;
        if fault {
            set_addr_internal_timeout_ms(&ab, 150);
        }
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
        let mut cli = connect_client(proxy).await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        expect_ok(&mut cli, "BEGIN").await?;
        let orig_ts = last_started(a);
        let sql = "SELECT SETVAL(seq,100) FROM t2 WHERE id=1";
        let val = query_value(&mut cli, sql).await?;
        assert_eq!(val, "100");
        assert_eq!(
            query_value(&mut cli, "SELECT @@tidb_current_ts").await?,
            orig_ts.to_string()
        );
        expect_ok(&mut cli, "COMMIT").await?;
        quit(cli, task).await;

        let exec_a = count_setval_execs(&la);
        let exec_b = count_setval_execs(&lb);
        assert!(
            exec_a + exec_b <= 1,
            "business SQL executed more than once! A={exec_a} B={exec_b}"
        );
        if fault {
            assert!(
                logged_in_order(&lb, &["lost_begin_reply"]),
                "no handoff fault exercised: {:?}",
                logged(&lb)
            );
            assert!(
                !logged(&lb).iter().any(|l| l.contains(sql)),
                "unconfirmed B received SETVAL SQL: {:?}",
                logged(&lb)
            );
            assert_eq!((exec_a, exec_b), (1, 0));
            assert_eq!(r.counters.txn_handoff_failed.load(Ordering::Relaxed), 1);
        } else {
            assert_eq!((exec_a, exec_b), (0, 1));
            assert!(logged_in_order(
                &lb,
                &[sql, &format!("exec_setval ts={orig_ts}")]
            ));
            assert_eq!(r.counters.txn_handoff.load(Ordering::Relaxed), 1);
        }
        assert!(
            !(logged_in_order(&lb, &[sql]) && logged_in_order(&la, &[sql])),
            "business SQL reached both servers"
        );
        Ok(())
    }

    #[tokio::test]
    async fn handoff_pre_business_faults_fallback_safely_once() -> io::Result<()> {
        let modes = [
            ("arm_err", false),
            ("arm_short", true),
            ("arm_disconnect", false),
            ("begin_wrong_ts", false),
            ("begin_no_flag", true),
            ("begin_more_results", false),
            ("begin_short", false),
            ("begin_lost_reply", true),
            ("begin_missing_warnings", false),
            ("arm_missing_warnings", true),
        ];
        for (idx, (mode, cold)) in modes.into_iter().enumerate() {
            let step = u32::try_from(idx).unwrap_or(0) * 200;
            let (a, b) = (120_000 + step, 120_100 + step);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            if mode == "begin_lost_reply" {
                set_addr_internal_timeout_ms(&ab, 120);
            }
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;
            if !cold {
                expect_ok(&mut cli, "SELECT * FROM t2").await?;
            }
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 4 FROM t1", 4).await?;
            set_handoff_fault(b, mode);

            expect_ok(&mut cli, "BEGIN").await?;
            let orig_ts = last_started(a);
            let val = query_value(&mut cli, "SELECT SETVAL(seq,100) FROM t2 WHERE id=1").await?;
            assert_eq!(val, "100", "mode={mode} cold={cold}");
            assert_eq!(
                query_value(&mut cli, "SELECT @@tidb_current_ts").await?,
                orig_ts.to_string(),
                "mode={mode} cold={cold}: start_ts changed"
            );
            expect_ok(&mut cli, "COMMIT").await?;
            quit(cli, task).await;

            assert!(
                !logged(&lb).iter().any(|l| l.contains("SETVAL(")),
                "mode={mode} cold={cold}: business SQL leaked to unconfirmed B: {:?}",
                logged(&lb)
            );
            assert_eq!(
                (count_setval_execs(&la), count_setval_execs(&lb)),
                (1, 0),
                "mode={mode} cold={cold}: expected exact 1 execution on A and 0 on B"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn handoff_post_business_faults_never_replay_on_source() -> io::Result<()> {
        for (idx, (mode, cold, want_b_exec)) in [
            ("drop_after_biz_read", false, 1usize),
            ("drop_after_biz_read", true, 1usize),
            ("truncate_biz_result", false, 1usize),
            ("truncate_biz_result", true, 1usize),
            ("drop_right_after_begin_ok", false, 0usize),
        ]
        .into_iter()
        .enumerate()
        {
            let step = u32::try_from(idx).unwrap_or(0) * 200;
            let (a, b) = (122_000 + step, 122_100 + step);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;
            if !cold {
                expect_ok(&mut cli, "SELECT * FROM t2").await?;
            }
            expect_ok(&mut cli, "SELECT * FROM t1").await?;
            set_handoff_fault(b, mode);

            expect_ok(&mut cli, "BEGIN").await?;
            let res = query_value(&mut cli, "SELECT SETVAL(seq,100) FROM t2 WHERE id=1").await;
            assert!(
                res.is_err(),
                "mode={mode} cold={cold}: ambiguous outcome must fail client command"
            );
            drop(cli);
            let ended = task.await.map_err(io::Error::other)?;
            assert!(
                ended.is_err(),
                "mode={mode} cold={cold}: session must end after ambiguous business send"
            );
            tokio::time::sleep(Duration::from_millis(40)).await;

            let exec_a = count_setval_execs(&la);
            let exec_b = count_setval_execs(&lb);
            assert_eq!(
                exec_a,
                0,
                "mode={mode} cold={cold}: NEVER replay onto source A! A logs={:?}",
                logged(&la)
            );
            assert_eq!(exec_b, want_b_exec, "mode={mode} cold={cold}");
            assert!(exec_a + exec_b <= 1);
            assert!(
                logged(&la).iter().any(|l| l.ends_with("ROLLBACK")),
                "mode={mode} cold={cold}: source A empty txn must be rolled back"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn handoff_binary_stmt_execute_and_cold_source_rebuild_failure() -> io::Result<()> {
        // 1. Binary COM_STMT_EXECUTE handoff: normal, pre-pkt fault, and post-pkt disconnect.
        for (idx, (mode, cold)) in [
            ("ok", false),
            ("ok", true),
            ("begin_wrong_ts", false),
            ("drop_after_biz_read", false),
        ]
        .into_iter()
        .enumerate()
        {
            let step = u32::try_from(idx).unwrap_or(0) * 200;
            let (a, b) = (124_000 + step, 124_100 + step);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;

            let mut prep = vec![cmd::STMT_PREPARE];
            prep.extend_from_slice(b"UPDATE t2 SET v = SETVAL(seq, 100) WHERE id = ?");
            let sid = stmt_id(&command(&mut cli, &prep).await?).ok_or_else(|| other("prep"))?;
            if !cold {
                // Warm B and bind types, then return to A.
                let warm = command(&mut cli, &execute_one_i64_param(sid, 1, true)).await?;
                assert_eq!(wire::kind(&warm), PacketKind::Ok);
            } else {
                // Record parameter types on A while staying cold on B!
                let mut prep_a = vec![cmd::STMT_PREPARE];
                prep_a.extend_from_slice(b"SELECT * FROM t1 WHERE id = ?");
                let _ = command(&mut cli, &prep_a).await?;
            }
            expect_ok(&mut cli, "SELECT * FROM t1").await?;
            let base_a = count_setval_execs(&la);
            let base_b = count_setval_execs(&lb);
            if mode != "ok" {
                set_handoff_fault(b, mode);
            }

            expect_ok(&mut cli, "BEGIN").await?;
            let orig_ts = last_started(a);
            let pkt = execute_one_i64_param(sid, 1, cold);
            let reply = command(&mut cli, &pkt).await;
            if mode == "drop_after_biz_read" {
                assert!(reply.is_err());
                drop(cli);
                let ended = task.await.map_err(io::Error::other)?;
                assert!(ended.is_err());
                tokio::time::sleep(Duration::from_millis(30)).await;
                assert_eq!(count_setval_execs(&la) - base_a, 0);
                assert_eq!(count_setval_execs(&lb) - base_b, 1);
            } else {
                assert_eq!(wire::kind(&reply?), PacketKind::Ok);
                assert_eq!(
                    query_value(&mut cli, "SELECT @@tidb_current_ts").await?,
                    orig_ts.to_string()
                );
                expect_ok(&mut cli, "COMMIT").await?;
                quit(cli, task).await;
                let da = count_setval_execs(&la) - base_a;
                let db = count_setval_execs(&lb) - base_b;
                if mode == "ok" {
                    assert_eq!((da, db), (0, 1), "cold={cold}");
                } else {
                    assert_eq!((da, db), (1, 0), "cold={cold}");
                }
            }
        }

        // 2. Cold handoff where target B fails BEGIN AND source A fails to rebuild
        //    the transaction at original `start_ts` -> 0 executions anywhere, session ends!
        {
            let (a, b) = (125_000, 125_100);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 3 FROM t1", 3).await?;
            expect_ok(&mut cli, "BEGIN").await?;
            // Both B and A refuse armed BEGIN during handoff & cold source rebuild!
            set_mock_knob(&MOCK_REFUSE_ARMED_BEGIN, b);
            set_mock_knob(&MOCK_REFUSE_ARMED_BEGIN, a);
            assert!(
                query_value(&mut cli, "SELECT SETVAL(seq,100) FROM t2 WHERE id=1")
                    .await
                    .is_err()
            );
            drop(cli);
            let Err(err) = task.await.map_err(io::Error::other)? else {
                return Err(other("session survived failed source txn rebuild"));
            };
            assert!(
                err.to_string()
                    .contains("could not be moved or started again")
                    || err
                        .to_string()
                        .contains("failed to disarm tidb_one_txn_start_ts"),
                "{err}"
            );
            assert_eq!((count_setval_execs(&la), count_setval_execs(&lb)), (0, 0));
        }

        // 3. Cold handoff where source A starts at wrong TS on rebuild -> fails directly
        //    with an unconfirmed BEGIN error, 0 executions anywhere, plus DDL after BEGIN
        //    does not double-execute on fault.
        {
            let (a, b) = (125_400, 125_500);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 3 FROM t1", 3).await?;
            expect_ok(&mut cli, "BEGIN").await?;
            set_handoff_fault(b, "begin_wrong_ts");
            set_handoff_fault(a, "begin_wrong_ts");
            assert!(
                query_value(&mut cli, "SELECT SETVAL(seq,100) FROM t2 WHERE id=1")
                    .await
                    .is_err()
            );
            drop(cli);
            let Err(err) = task.await.map_err(io::Error::other)? else {
                return Err(other("session survived wrong-TS source txn rebuild"));
            };
            assert!(
                err.to_string().contains("did not confirm start TS"),
                "{err}"
            );
            assert_eq!((count_setval_execs(&la), count_setval_execs(&lb)), (0, 0));
        }
        {
            let (a, b) = (125_800, 125_900);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            expect_ok(&mut cli, "SELECT * FROM t1").await?;
            expect_ok(&mut cli, "BEGIN").await?;
            set_handoff_fault(b, "begin_wrong_ts");
            expect_ok(&mut cli, "ALTER TABLE t2 ADD COLUMN c2 INT").await?;
            quit(cli, task).await;
            let a_ddl = logged(&la)
                .into_iter()
                .filter(|l| l.contains("ALTER TABLE t2"))
                .count();
            let b_ddl = logged(&lb)
                .into_iter()
                .filter(|l| l.contains("ALTER TABLE t2"))
                .count();
            assert!(
                a_ddl + b_ddl == 1,
                "DDL executed {a_ddl} on A, {b_ddl} on B"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn handoff_unconfirmed_begin_ok_retires_target_connection() -> io::Result<()> {
        for (idx, mode) in ["begin_wrong_ts", "begin_no_flag"].into_iter().enumerate() {
            let step = u32::try_from(idx).unwrap_or(0) * 200;
            let (a, b) = (126_000 + step, 126_100 + step);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
            let mut cli = connect_client(proxy).await?;

            // Warm B so it is held open in the session before the faulty handoff.
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            expect_ok(&mut cli, "SELECT * FROM t1").await?;
            assert_eq!(r.conn_counter(&ab).load(Ordering::Relaxed), 1);

            set_handoff_fault(b, mode);
            expect_ok(&mut cli, "BEGIN").await?;
            let orig_ts = last_started(a);
            let val = query_value(&mut cli, "SELECT SETVAL(seq,100) FROM t2 WHERE id=1").await?;
            assert_eq!(val, "100");
            assert_eq!(
                query_value(&mut cli, "SELECT @@tidb_current_ts").await?,
                orig_ts.to_string()
            );
            // Target B must have been retired cleanly rather than kept warm.
            assert_eq!(
                r.conn_counter(&ab).load(Ordering::Relaxed),
                0,
                "mode={mode}: anomalous target connection was not retired"
            );
            expect_ok(&mut cli, "COMMIT").await?;
            quit(cli, task).await;
            assert_eq!((count_setval_execs(&la), count_setval_execs(&lb)), (1, 0));
        }
        Ok(())
    }

    fn set_meta_restore_fault(conn_id: u32, mode: &'static str) {
        if let Ok(mut list) = MOCK_META_RESTORE_FAULTS.lock() {
            list.push((conn_id, mode));
        }
    }

    #[tokio::test]
    async fn arch_drain_affected_rows() -> io::Result<()> {
        for verify_states in [false, true] {
            check_drain_affected_rows(false, verify_states).await?;
            check_drain_affected_rows(true, verify_states).await?;
        }
        check_three_node_warm_drain_affected_rows().await
    }

    async fn check_drain_affected_rows(fault: bool, verify_states: bool) -> io::Result<()> {
        let (a, b) = match (fault, verify_states) {
            (false, false) => (42400, 42500),
            (true, false) => (41400, 41500),
            (false, true) => (44000, 44100),
            (true, true) => (44200, 44300),
        };
        let (la, lb) = (new_log(), new_log());
        let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
        let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
        let r = Router::with_options(
            vec![],
            vec![],
            SessionOptions {
                verify_session_states: verify_states,
                ..SessionOptions::default()
            },
        );
        seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), aa.clone()).await?;
        let mut cli = connect_client(proxy).await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "UPDATE t1 SET v=v+1 WHERE id IN (3,4)").await?;
        assert!(logged_in_order(&la, &["affected=2"]));
        if fault {
            r.drain(&aa);
            assert_eq!(moved_off(a, &aa).await?, ab);
            assert_eq!(r.counters.drain_moved.load(Ordering::Relaxed), 1);
        }
        expect_ok(&mut cli, "UPDATE t2 SET ref = ROW_COUNT()").await?;
        quit(cli, task).await;
        assert!(
            logged_in_order(if fault { &lb } else { &la }, &["wrote_affected=2"]),
            "missing previous result after drain={fault} verify={verify_states}: A={:?} B={:?}",
            logged(&la),
            logged(&lb)
        );
        if verify_states {
            assert_eq!(r.counters.verify_mismatch.load(Ordering::Relaxed), 0);
        }
        Ok(())
    }

    async fn check_three_node_warm_drain_affected_rows() -> io::Result<()> {
        let (la, lb, lc) = (new_log(), new_log(), new_log());
        let aa = spawn_state_backend(130_000, Arc::clone(&la), None).await?;
        let ab = spawn_state_backend(130_100, Arc::clone(&lb), None).await?;
        let ac = spawn_state_backend(130_200, Arc::clone(&lc), None).await?;
        let r = Router::with_options(
            vec![],
            vec![],
            SessionOptions {
                verify_session_states: true,
                ..SessionOptions::default()
            },
        );
        seed_tables(
            &r,
            &[(&aa, 1), (&ab, 2), (&ac, 3)],
            &[("t1", 1), ("t2", 2), ("t3", 3)],
        )?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), aa.clone()).await?;
        let mut cli = connect_client(proxy).await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "SELECT * FROM t3").await?;
        expect_ok(&mut cli, "UPDATE t1 SET v=v+1 WHERE id IN (3,4)").await?;
        r.drain(&aa);
        let moved_target = moved_off(130_000, &aa).await?;
        assert!(moved_target == ab || moved_target == ac);
        expect_ok(&mut cli, "UPDATE t2 SET ref = ROW_COUNT()").await?;
        quit(cli, task).await;
        let target_log = if moved_target == ab { &lb } else { &lc };
        assert!(
            logged_in_order(target_log, &["wrote_affected=2"]),
            "3-node drain lost ROW_COUNT() on {moved_target}: {:?}",
            logged(target_log)
        );
        assert_eq!(r.counters.verify_mismatch.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn previous_result_variable_readers_stay_on_current_connection() -> io::Result<()> {
        // Round-2 audit P0: on a normal move the target answers plan-cache,
        // binding and warning variables from its own previous statement, even
        // with the same durable version. Every spelling, text or prepared,
        // with or without verification, must keep the statement where the
        // previous statement ran.
        let sqls = [
            "UPDATE t2 SET v = @@port, ref = @@last_plan_from_cache WHERE id = 1",
            "UPDATE t2 SET v = @@port, ref = @@SESSION.last_plan_from_binding WHERE id = 1",
            "UPDATE t2 SET v = @@port, ref = @@session.`warning_count` WHERE id = 1",
            "UPDATE t2 SET v = @@port, ref = @@`warning_count` WHERE id = 1",
            "UPDATE t2 SET v = @@port, ref = @@'error_count' WHERE id = 1",
            "UPDATE t2 SET v = @@port, ref = @@'warning_count' WHERE id = 1",
            r#"UPDATE t2 SET v = @@port, ref = @@"last_plan_from_cache" WHERE id = 1"#,
            r"UPDATE t2 SET v = @@port, ref = @@'w\arning_count' WHERE id = 1",
            r"UPDATE t2 SET v = @@port, ref = @@session.'\warning_count' WHERE id = 1",
            r#"UPDATE t2 SET v = @@port, ref = @@"l\ast_plan_from_cache" WHERE id = 1"#,
            r"UPDATE t2 SET v = @@port, ref = @@local.'\error_count' WHERE id = 1",
            r"UPDATE t2 SET v = @@port, msg = @'a\';\'b', ref = ROW_COUNT() WHERE id = 1",
            r"UPDATE t2 SET v = @@port, msg = @'a\';\'b', ref = @@warning_count WHERE id = 1",
            r"UPDATE t2 SET v = @@port, msg = @'a'';''b', ref = @@last_plan_from_cache WHERE id = 1",
        ];
        let mut idx = 0u32;
        for sql in sqls {
            for (prepared, verify_states) in
                [(false, false), (false, true), (true, false), (true, true)]
            {
                let (a, b) = (161_000 + idx * 200, 161_100 + idx * 200);
                idx += 1;
                let (la, lb) = (new_log(), new_log());
                let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
                let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
                let r = Router::with_options(
                    vec![],
                    vec![],
                    SessionOptions {
                        verify_session_states: verify_states,
                        ..SessionOptions::default()
                    },
                );
                seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
                let (proxy, task) = spawn_proxy(Arc::clone(&r), aa.clone()).await?;
                let mut cli = connect_client(proxy).await?;
                // Warm the t2 leader, then end on the t1 leader.
                expect_ok(&mut cli, "SELECT * FROM t2").await?;
                expect_ok(&mut cli, "SELECT * FROM t1").await?;
                // Control: independent t2 statements (including normal quoted user
                // variables and backtick identifiers containing a literal backslash) move.
                expect_ok(
                    &mut cli,
                    "UPDATE t2 SET v = @@port, msg = @'my_var' WHERE id = 2",
                )
                .await?;
                expect_ok(&mut cli, "SELECT * FROM t1").await?;
                expect_ok(
                    &mut cli,
                    r"UPDATE t2 SET v = @@port, ref = @@`back\slash` WHERE id = 2",
                )
                .await?;
                expect_ok(&mut cli, "SELECT * FROM t1").await?;
                if prepared {
                    let mut p = vec![cmd::STMT_PREPARE];
                    p.extend_from_slice(sql.as_bytes());
                    let reply = command(&mut cli, &p).await?;
                    let id = stmt_id(&reply).ok_or_else(|| other("prepare failed"))?;
                    expect_ok(&mut cli, "SELECT * FROM t1").await?;
                    let reply = command(&mut cli, &execute_packet(id)).await?;
                    assert_eq!(wire::kind(&reply), PacketKind::Ok, "{sql}");
                } else {
                    expect_ok(&mut cli, sql).await?;
                }
                quit(cli, task).await;
                let ran = |log: &CmdLog| {
                    logged(log)
                        .iter()
                        .filter(|l| l.ends_with(sql) && !l.contains(" prepare #"))
                        .count()
                };
                assert_eq!(
                    (ran(&la), ran(&lb)),
                    (1, 0),
                    "prepared={prepared} verify={verify_states} {sql}: A={:?} B={:?}",
                    logged(&la),
                    logged(&lb)
                );
                for ctrl in [
                    "UPDATE t2 SET v = @@port, msg = @'my_var' WHERE id = 2",
                    r"UPDATE t2 SET v = @@port, ref = @@`back\slash` WHERE id = 2",
                ] {
                    assert!(
                        logged(&lb).iter().any(|l| l.ends_with(ctrl)),
                        "control {ctrl} did not move: {:?}",
                        logged(&lb)
                    );
                }
                assert!(r.counters.switch_prev_dependent.load(Ordering::Relaxed) >= 1);
                if verify_states {
                    assert_eq!(r.counters.verify_mismatch.load(Ordering::Relaxed), 0);
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn drain_preserves_warnings_plan_flags_and_combined_results_warm_and_cold()
    -> io::Result<()> {
        for (idx, (warm, verify_states)) in
            [(true, false), (true, true), (false, false), (false, true)]
                .into_iter()
                .enumerate()
        {
            let step = u32::try_from(idx).unwrap_or(0) * 200;
            let (a, b) = (131_000 + step, 131_100 + step);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::with_options(
                vec![],
                vec![],
                SessionOptions {
                    verify_session_states: verify_states,
                    ..SessionOptions::default()
                },
            );
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa.clone()).await?;
            let mut cli = connect_client(proxy).await?;

            if warm {
                query_n_rows(&mut cli, "SELECT MOCK_ROWS 9 FROM t2", 9).await?;
            }
            expect_ok(&mut cli, "INSERT INTO t1 VALUES (77)").await?;
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 5 FROM t1", 5).await?;
            expect_ok(
                &mut cli,
                "UPDATE t1 SET v=v+1 WHERE id IN (3,4,5) /* WARN_CACHE */",
            )
            .await?;

            r.drain(&aa);
            assert_eq!(moved_off(a, &aa).await?, ab);
            assert_eq!(r.counters.drain_moved.load(Ordering::Relaxed), 1);

            assert_eq!(
                query_value(&mut cli, "SHOW WARNINGS").await?,
                "Warning:Data truncated for column 'v'|Error:Division by 0",
                "warm={warm} verify={verify_states}"
            );
            assert_eq!(
                query_value(&mut cli, "SELECT MOCK_RESULT_SUMMARY FROM t2").await?,
                "rc=3;fr=1;lii=77;wc=2;ec=1;pc=1;bd=1;msg=Data truncated for column 'v'",
                "warm={warm} verify={verify_states}"
            );
            quit(cli, task).await;
            if verify_states {
                assert_eq!(r.counters.verify_mismatch.load(Ordering::Relaxed), 0);
            }
        }

        {
            let (a, b) = (132_000, 132_100);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::with_options(
                vec![],
                vec![],
                SessionOptions {
                    verify_session_states: true,
                    ..SessionOptions::default()
                },
            );
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa.clone()).await?;
            let mut cli = connect_client(proxy).await?;
            expect_ok(&mut cli, "INSERT INTO t1 VALUES (88)").await?;
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 6 FROM t1", 6).await?;
            expect_ok(
                &mut cli,
                "UPDATE t1 SET v=v+1 WHERE id IN (3,4,5) /* WARN_CACHE */",
            )
            .await?;
            r.drain(&aa);
            assert_eq!(moved_off(a, &aa).await?, ab);
            assert_eq!(
                query_value(&mut cli, "SELECT MOCK_RESULT_SUMMARY FROM t2").await?,
                "rc=3;fr=6;lii=88;wc=2;ec=1;pc=1;bd=1;msg=Data truncated for column 'v'"
            );
            quit(cli, task).await;
            assert_eq!(r.counters.verify_mismatch.load(Ordering::Relaxed), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn drain_with_prepared_statements_across_dbs_keeps_target_handle_counter()
    -> io::Result<()> {
        for (idx, warm) in [false, true].into_iter().enumerate() {
            let step = u32::try_from(idx).unwrap_or(0) * 200;
            let (a, b) = (133_000 + step, 133_100 + step);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::with_options(
                vec![],
                vec![],
                SessionOptions {
                    verify_session_states: true,
                    ..SessionOptions::default()
                },
            );
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa.clone()).await?;
            let mut cli = connect_client(proxy).await?;

            for _ in 0..3 {
                let mut p = vec![cmd::STMT_PREPARE];
                p.extend_from_slice(b"SELECT * FROM t1");
                let tmp = stmt_id(&command(&mut cli, &p).await?).ok_or_else(|| other("prep"))?;
                cli.reset_seq();
                cli.send(&stmt_packet(cmd::STMT_CLOSE, tmp)).await?;
            }

            let mut p1 = vec![cmd::STMT_PREPARE];
            p1.extend_from_slice(b"SELECT * FROM t1");
            let s1 = stmt_id(&command(&mut cli, &p1).await?).ok_or_else(|| other("prep1"))?;
            expect_ok(&mut cli, "USE d2").await?;
            let mut p2 = vec![cmd::STMT_PREPARE];
            p2.extend_from_slice(b"UPDATE t2 SET ref = ROW_COUNT()");
            let s2 = stmt_id(&command(&mut cli, &p2).await?).ok_or_else(|| other("prep2"))?;
            expect_ok(&mut cli, "USE d").await?;

            if warm {
                expect_ok(&mut cli, "SELECT * FROM t2").await?;
                expect_ok(&mut cli, "SELECT * FROM t1").await?;
            }
            expect_ok(&mut cli, "UPDATE t1 SET v=v+1 WHERE id IN (3,4)").await?;

            r.drain(&aa);
            assert_eq!(moved_off(a, &aa).await?, ab);

            assert_eq!(
                query_value(&mut cli, "SELECT MOCK_RESULT_SUMMARY FROM t2").await?,
                "rc=2;fr=0;lii=0;wc=0;ec=0;pc=0;bd=0;msg=",
                "warm={warm}: drain with cross-db prepared statements lost ROW_COUNT()"
            );
            assert_eq!(
                wire::kind(&command(&mut cli, &execute_packet(s1)).await?),
                PacketKind::Ok
            );
            assert_eq!(
                wire::kind(&command(&mut cli, &execute_packet(s2)).await?),
                PacketKind::Ok
            );
            let mut p3 = vec![cmd::STMT_PREPARE];
            p3.extend_from_slice(b"SELECT * FROM t2");
            let s3 = stmt_id(&command(&mut cli, &p3).await?).ok_or_else(|| other("prep3"))?;
            assert_eq!(
                wire::kind(&command(&mut cli, &execute_packet(s3)).await?),
                PacketKind::Ok
            );
            quit(cli, task).await;
            assert_eq!(r.counters.verify_mismatch.load(Ordering::Relaxed), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn drain_target_metadata_rejection_preserves_source_or_ends_when_source_uncertain()
    -> io::Result<()> {
        for (idx, (warm, mode)) in [
            (true, "err"),
            (false, "err"),
            (true, "short"),
            (false, "bad_status"),
            (true, "no_reply"),
        ]
        .into_iter()
        .enumerate()
        {
            let step = u32::try_from(idx).unwrap_or(0) * 200;
            let (a, b) = (134_000 + step, 134_100 + step);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            if mode == "no_reply" {
                set_addr_internal_timeout_ms(&ab, 100);
            }
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa.clone()).await?;
            let mut cli = connect_client(proxy).await?;

            if warm {
                expect_ok(&mut cli, "SELECT * FROM t2").await?;
            }
            expect_ok(&mut cli, "INSERT INTO t1 VALUES (55)").await?;
            query_n_rows(&mut cli, "SELECT MOCK_ROWS 4 FROM t1", 4).await?;
            expect_ok(
                &mut cli,
                "UPDATE t1 SET v=v+1 WHERE id IN (3,4,5) /* WARN_CACHE */",
            )
            .await?;

            set_meta_restore_fault(b, mode);
            r.drain(&aa);
            for _ in 0..100 {
                if r.counters.switch_failed.load(Ordering::Relaxed) >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                r.counters.switch_failed.load(Ordering::Relaxed),
                1,
                "warm={warm} mode={mode}"
            );
            assert_eq!(
                r.counters.drain_moved.load(Ordering::Relaxed),
                0,
                "warm={warm} mode={mode}: failed drain must NOT increment drain_moved"
            );
            let h = kill::lookup(u64::from(a)).ok_or_else(|| other("handle missing"))?;
            assert_eq!(h.current().0, aa, "warm={warm} mode={mode}: must stay on A");

            assert_eq!(
                query_value(&mut cli, "SELECT MOCK_RESULT_SUMMARY FROM t1").await?,
                "rc=3;fr=4;lii=55;wc=2;ec=1;pc=1;bd=1;msg=Data truncated for column 'v'",
                "warm={warm} mode={mode}: source A result metadata was corrupted by failed drain"
            );
            quit(cli, task).await;
        }

        {
            let (a, b) = (135_200, 135_300);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa.clone()).await?;
            let mut cli = connect_client(proxy).await?;
            expect_ok(&mut cli, "UPDATE t1 SET v=v+1 WHERE id IN (3,4)").await?;
            set_meta_restore_fault(b, "err");
            set_meta_restore_fault(a, "err");
            r.drain(&aa);
            let Err(err) = task.await.map_err(io::Error::other)? else {
                return Err(other(
                    "session survived failed source restore after failed drain",
                ));
            };
            assert!(
                err.to_string()
                    .contains("unable to restore result metadata"),
                "{err}"
            );
            assert_eq!(r.counters.drain_moved.load(Ordering::Relaxed), 0);
            drop(cli);
        }
        Ok(())
    }
    #[tokio::test]
    async fn idle_drain_syncs_set_option_before_result_metadata_with_zero_next_query_catchup()
    -> io::Result<()> {
        for (idx, (warm, multi_val)) in [(true, 0u8), (true, 1u8), (false, 0u8)]
            .into_iter()
            .enumerate()
        {
            let step = u32::try_from(idx).unwrap_or(0) * 200;
            let (a, b) = (154_000 + step, 154_100 + step);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::with_options(
                vec![],
                vec![],
                SessionOptions {
                    verify_session_states: true,
                    ..SessionOptions::default()
                },
            );
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa.clone()).await?;
            let mut cli = connect_client(proxy).await?;

            // Enable multi-statements on A, optionally warm B, then set the final
            // COM_SET_OPTION on A so warm B has `option_synced < option_version`.
            assert_eq!(
                wire::kind(&command(&mut cli, &[cmd::SET_OPTION, 0, 0]).await?),
                PacketKind::Ok
            );
            if warm {
                expect_ok(&mut cli, "SELECT * FROM t2").await?;
                expect_ok(&mut cli, "SELECT * FROM t1").await?;
            }
            assert_eq!(
                wire::kind(&command(&mut cli, &[cmd::SET_OPTION, multi_val, 0]).await?),
                PacketKind::Ok
            );
            expect_ok(&mut cli, "UPDATE t1 SET v=v+1 WHERE id IN (3,4)").await?;

            r.drain(&aa);
            assert_eq!(moved_off(a, &aa).await?, ab);

            let want_opt = format!("set_option {multi_val}");
            let pre_b_logs = logged(&lb);
            let pre_opt_count = pre_b_logs
                .iter()
                .filter(|l| l.contains("set_option"))
                .count();
            assert!(
                pre_b_logs.iter().any(|l| l.ends_with(&want_opt)),
                "warm={warm} multi={multi_val}: drain_to did not sync {want_opt} on B before retiring A: {pre_b_logs:?}"
            );
            let pre_rtt = r.counters.switch_round_trips.load(Ordering::Relaxed);

            // Next query on B must need 0 extra `set_option` catch-up AND see `ROW_COUNT() == 2`!
            assert_eq!(
                query_value(&mut cli, "SELECT MOCK_RESULT_SUMMARY FROM t2").await?,
                "rc=2;fr=0;lii=0;wc=0;ec=0;pc=0;bd=0;msg=",
                "warm={warm} multi={multi_val}: ROW_COUNT() lost after drain with COM_SET_OPTION"
            );
            let post_opt_count = logged(&lb)
                .iter()
                .filter(|l| l.contains("set_option"))
                .count();
            assert_eq!(
                post_opt_count, pre_opt_count,
                "warm={warm} multi={multi_val}: next query sent an extra COM_SET_OPTION catch-up"
            );
            assert_eq!(
                r.counters.switch_round_trips.load(Ordering::Relaxed),
                pre_rtt,
                "warm={warm} multi={multi_val}: next query incurred an extra catch-up round trip"
            );
            quit(cli, task).await;
            assert_eq!(r.counters.verify_mismatch.load(Ordering::Relaxed), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn idle_drain_recovers_from_closed_warm_socket_and_retries_after_backoff()
    -> io::Result<()> {
        // (b1) Warm B socket closes server-side while idle before drain of A:
        //      drain_to immediately redials B cold and drains off A with 0 client packets!
        {
            let (a, b) = (152_000, 152_100);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab =
                spawn_state_backend(b, Arc::clone(&lb), Some(Duration::from_millis(70))).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa.clone()).await?;
            let mut cli = connect_client(proxy).await?;

            assert_eq!(
                wire::kind(&command(&mut cli, &[cmd::SET_OPTION, 0, 0]).await?),
                PacketKind::Ok
            );
            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            expect_ok(&mut cli, "UPDATE t1 SET v=v+1 WHERE id IN (3,4)").await?;
            for _ in 0..40 {
                if logged(&lb).iter().any(|l| l.ends_with("closed idle")) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                logged(&lb).iter().any(|l| l.ends_with("closed idle")),
                "warm B did not close server-side before drain"
            );

            let t0 = Instant::now();
            r.drain(&aa);
            assert_eq!(moved_off(a, &aa).await?, ab);
            assert!(
                t0.elapsed() <= Duration::from_millis(1500),
                "stale warm B drain took {:?}",
                t0.elapsed()
            );
            assert!(r.counters.stale_conns.load(Ordering::Relaxed) >= 1);
            assert_eq!(r.counters.drain_moved.load(Ordering::Relaxed), 1);
            assert_eq!(
                query_value(&mut cli, "SELECT MOCK_RESULT_SUMMARY FROM t2").await?,
                "rc=2;fr=0;lii=0;wc=0;ec=0;pc=0;bd=0;msg="
            );
            quit(cli, task).await;
        }

        // (b2) Warm B fails once and enters 1s `back_off(ab)`: idle session must
        //      automatically wake on backoff expiry and drain off A within <= 1.5s
        //      without any client packet or second `r.drain()` call!
        {
            let (a, b) = (152_200, 152_300);
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(a, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(b, Arc::clone(&lb), None).await?;
            let r = Router::new(vec![], vec![]);
            seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa.clone()).await?;
            let mut cli = connect_client(proxy).await?;

            expect_ok(&mut cli, "SELECT * FROM t2").await?;
            expect_ok(&mut cli, "UPDATE t1 SET v=v+1 WHERE id IN (3,4)").await?;
            // Fault ONLY connection `b` (first warm drain attempt -> 1s backoff);
            // the redialed connection `b + 1` after backoff expiry succeeds cleanly.
            set_meta_restore_fault(b, "err");

            let t0 = Instant::now();
            r.drain(&aa);
            for _ in 0..50 {
                if r.counters.switch_failed.load(Ordering::Relaxed) >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(r.counters.switch_failed.load(Ordering::Relaxed), 1);
            assert_eq!(r.counters.drain_moved.load(Ordering::Relaxed), 0);

            // Wait passively with ZERO client packets and ZERO second `drain()` calls!
            for _ in 0..150 {
                if r.counters.drain_moved.load(Ordering::Relaxed) >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let elapsed = t0.elapsed();
            assert_eq!(
                r.counters.drain_moved.load(Ordering::Relaxed),
                1,
                "idle session remained stranded on draining A after backoff expired (elapsed={elapsed:?})"
            );
            assert!(
                elapsed <= Duration::from_millis(1500),
                "idle backoff drain retry took {elapsed:?} > 1.5s"
            );
            let h = kill::lookup(u64::from(a)).ok_or_else(|| other("handle missing"))?;
            assert_eq!(h.current().0, ab);
            assert_eq!(
                query_value(&mut cli, "SELECT MOCK_RESULT_SUMMARY FROM t2").await?,
                "rc=2;fr=0;lii=0;wc=0;ec=0;pc=0;bd=0;msg="
            );
            quit(cli, task).await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn expired_backoff_drain_retry_does_not_strand_and_removed_cur_drains() -> io::Result<()>
    {
        // 1. R2B-P1-01: An open target whose backoff entry expired (`until <= now`)
        //    between `leave_draining()` and `drain_retry_delay()` MUST still return
        //    `Some(5ms)` so an idle session retries and drains instead of stranding.
        {
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(155_000, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(155_100, Arc::clone(&lb), None).await?;
            let r = Router::new(vec![], vec![]);
            r.set_backends_for_test(&[&aa, &ab]);

            let client_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let caddr = client_listener.local_addr()?;
            let accept_fut = client_listener.accept();
            let cli_task = tokio::spawn(async move { connect_client(caddr).await });
            let (client_stream, _) = accept_fut.await?;
            let Some(mut sess) =
                Session::handshake(Arc::clone(&r), client_stream, aa.clone()).await?
            else {
                return Err(other("handshake failed"));
            };
            let mut cli = cli_task.await.map_err(io::Error::other)??;

            // Drain `aa` and install an already-expired backoff entry for `ab`.
            // Expired entries must NOT schedule a 5ms busy-spin timer; `leave_draining()`
            // runs immediately at loop entry once backoff expires.
            r.drain(&aa);
            sess.backoff.insert(
                ab.clone(),
                (
                    Instant::now()
                        .checked_sub(Duration::from_millis(5))
                        .unwrap_or_else(Instant::now),
                    SWITCH_BACKOFF_MIN,
                ),
            );
            assert_eq!(
                sess.drain_retry_delay(),
                None,
                "expired backoff entry must not schedule a 5ms idle busy-spin"
            );

            // An active backoff entry DOES schedule a bounded retry delay.
            sess.backoff.insert(
                ab.clone(),
                (
                    Instant::now() + Duration::from_millis(40),
                    SWITCH_BACKOFF_MIN,
                ),
            );
            assert!(
                sess.drain_retry_delay().is_some_and(
                    |d| d >= Duration::from_millis(5) && d <= Duration::from_millis(45)
                ),
                "active backoff entry must schedule retry: {:?}",
                sess.drain_retry_delay()
            );

            // Running the session while completely idle MUST drain off `aa` to `ab`!
            let task = tokio::spawn(sess.run());
            let moved = timeout(Duration::from_secs(2), async {
                loop {
                    if r.counters.drain_moved.load(Ordering::Relaxed) >= 1 {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .is_ok();
            assert!(
                moved,
                "idle session with expired backoff stranded on draining backend"
            );
            expect_ok(&mut cli, "SELECT 1").await?;
            assert!(
                logged(&lb).iter().any(|l| l.contains("SELECT 1")),
                "post-drain query did not run on target B: {:?}",
                logged(&lb)
            );
            quit(cli, task).await;
        }

        // 2. R2B-P2-03: When `cur` is removed from `/info/all` (`any_draining() == false`
        //    but `is_draining(&cur) == true`), `Session::run()` still runs `leave_draining()`.
        {
            let (la, lb) = (new_log(), new_log());
            let aa = spawn_state_backend(155_200, Arc::clone(&la), None).await?;
            let ab = spawn_state_backend(155_300, Arc::clone(&lb), None).await?;
            let r = Router::new(vec![], vec![]);
            r.set_backends_for_test(&[&aa, &ab]);
            let (proxy, task) = spawn_proxy(Arc::clone(&r), aa.clone()).await?;
            let mut cli = connect_client(proxy).await?;

            // Remove `aa` from topology without marking any entry in `drains`.
            r.set_backends_for_test(&[&ab]);
            assert!(!r.any_draining());
            assert!(r.is_draining(&aa));

            // One client command wakes the loop; after it runs, the next loop
            // iteration gates on `is_draining(&cur)` and drains off `aa` to `ab`!
            expect_ok(&mut cli, "SELECT 1").await?;
            let moved = timeout(Duration::from_secs(2), async {
                loop {
                    if r.counters.drain_moved.load(Ordering::Relaxed) >= 1 {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .is_ok();
            assert!(
                moved,
                "session did not leave backend removed from /info/all"
            );
            expect_ok(&mut cli, "SELECT 2").await?;
            assert!(
                logged(&lb).iter().any(|l| l.contains("SELECT 2")),
                "post-removal query did not run on B: {:?}",
                logged(&lb)
            );
            quit(cli, task).await;
        }

        Ok(())
    }

    #[tokio::test]
    async fn drain_source_show_session_states_unsupported_does_not_loop_or_backoff_targets()
    -> io::Result<()> {
        // Source A returns ERR (`Unsupported`) for `SHOW SESSION_STATES` until
        // toggled off; two healthy open targets B and C are available.
        let show_err = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let show_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let show_err_srv = Arc::clone(&show_err);
        let show_calls_srv = Arc::clone(&show_calls);
        let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let aa = listener_a.local_addr()?.to_string();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener_a.accept().await {
                let show_err_srv = Arc::clone(&show_err_srv);
                let show_calls_srv = Arc::clone(&show_calls_srv);
                tokio::spawn(async move {
                    let mut conn = PacketConn::new(stream);
                    if conn.send(&mock_greeting(152_400)).await.is_err() {
                        return;
                    }
                    if conn.read().await.is_err() {
                        return;
                    }
                    if conn
                        .send(&wire::ok_packet(status::AUTOCOMMIT))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    while let Ok(pkt) = conn.read().await {
                        if pkt.first() == Some(&cmd::QUIT) {
                            break;
                        }
                        if pkt.first() == Some(&cmd::QUERY)
                            && pkt[1..].eq_ignore_ascii_case(b"SHOW SESSION_STATES")
                        {
                            show_calls_srv.fetch_add(1, Ordering::Relaxed);
                            if show_err_srv.load(Ordering::Relaxed) {
                                let _ = conn
                                    .send(&wire::err_packet(
                                        1105,
                                        b"HY000",
                                        "SHOW SESSION_STATES unsupported",
                                    ))
                                    .await;
                            } else {
                                let _ = conn.write(&[2]).await;
                                let _ = conn
                                    .write(b"\x03def\0\0\0\x06states\0\x0c\x3f\0\xff\0\0\0\xfd\0\0\0\0\0")
                                    .await;
                                let _ = conn
                                    .write(b"\x03def\0\0\0\x05token\0\x0c\x3f\0\xff\0\0\0\xfd\0\0\0\0\0")
                                    .await;
                                let state_json = r#"{"current-db":"d","sys-vars":{"sql_mode":"","character_set_client":"utf8mb4","character_set_connection":"utf8mb4","collation_connection":"utf8mb4_bin","tidb_enable_window_function":"on","tidb_enable_strict_double_type_check":"on","character_set_database":"utf8mb4","collation_database":"utf8mb4_bin"}}"#;
                                let mut row = Vec::new();
                                for col in [state_json.as_bytes(), b"tok:root".as_slice()] {
                                    let len16 = u16::try_from(col.len()).unwrap_or(u16::MAX);
                                    if col.len() < 251 {
                                        row.push(u8::try_from(col.len()).unwrap_or(0));
                                    } else {
                                        row.push(0xfc);
                                        row.extend_from_slice(&len16.to_le_bytes());
                                    }
                                    row.extend_from_slice(col);
                                }
                                let _ = conn.write(&row).await;
                                let st = status::AUTOCOMMIT.to_le_bytes();
                                let _ = conn.send(&[0xfe, 0, 0, st[0], st[1]]).await;
                            }
                            continue;
                        }
                        let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                    }
                });
            }
        });

        let (lb, lc) = (new_log(), new_log());
        let ab = spawn_state_backend(152_500, Arc::clone(&lb), None).await?;
        let ac = spawn_state_backend(152_600, Arc::clone(&lc), None).await?;
        let r = Router::new(vec![], vec![]);
        r.set_backends_for_test(&[&aa, &ab, &ac]);

        let client_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let caddr = client_listener.local_addr()?;
        let accept_fut = client_listener.accept();
        let cli_task = tokio::spawn(async move { connect_client(caddr).await });
        let (client_stream, _) = accept_fut.await?;
        let Some(mut sess) = Session::handshake(Arc::clone(&r), client_stream, aa.clone()).await?
        else {
            return Err(other("handshake failed"));
        };
        let mut cli = cli_task.await.map_err(io::Error::other)??;

        r.drain(&aa);
        sess.leave_draining().await?;
        assert_eq!(
            show_calls.load(Ordering::Relaxed),
            1,
            "Unsupported source SHOW SESSION_STATES must NOT loop across all targets"
        );
        assert!(
            sess.backoff.is_empty(),
            "Unsupported source error must NOT back off healthy targets: {:?}",
            sess.backoff.keys().collect::<Vec<_>>()
        );
        assert_eq!(
            sess.drain_unsupported_at_version,
            Some(sess.durable_version)
        );
        assert_eq!(
            sess.drain_retry_delay(),
            None,
            "idle drain_retry_delay must be None while source is unsupported"
        );

        // Repeated idle wakeups MUST exit immediately without re-probing source.
        sess.leave_draining().await?;
        assert_eq!(show_calls.load(Ordering::Relaxed), 1);

        // Once client activity occurs and source supports SHOW SESSION_STATES again,
        // `drain_unsupported_at_version` clears and idle drain completes cleanly.
        show_err.store(false, Ordering::Relaxed);
        let task = tokio::spawn(sess.run());
        expect_ok(&mut cli, "SELECT 1").await?;
        let moved = timeout(Duration::from_secs(2), async {
            loop {
                if r.counters.drain_moved.load(Ordering::Relaxed) >= 1 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok();
        assert!(
            moved,
            "drain did not resume after client activity cleared unsupported state"
        );
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn backtick_quoted_row_count_and_found_rows_stay_on_current_connection() -> io::Result<()>
    {
        let (la, lb) = (new_log(), new_log());
        let aa = spawn_state_backend(152_700, Arc::clone(&la), None).await?;
        let ab = spawn_state_backend(152_800, Arc::clone(&lb), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
        let mut cli = connect_client(proxy).await?;

        expect_ok(&mut cli, "UPDATE t1 SET v=v+1 WHERE id IN (3,4)").await?;
        let rc_sql = "SELECT `ROW_COUNT`() FROM t2";
        assert_eq!(query_value(&mut cli, rc_sql).await?, "2");
        assert!(
            logged(&la).iter().any(|l| l.contains(rc_sql)),
            "backticked ROW_COUNT() did not stay on A: {:?}",
            logged(&la)
        );
        assert!(
            !logged(&lb).iter().any(|l| l.contains(rc_sql)),
            "backticked ROW_COUNT() switched to B: {:?}",
            logged(&lb)
        );

        query_n_rows(&mut cli, "SELECT MOCK_ROWS 4 FROM t1", 4).await?;
        let fr_sql = "SELECT `FOUND_ROWS`() FROM t2";
        assert_eq!(query_value(&mut cli, fr_sql).await?, "4");
        assert!(
            logged(&la).iter().any(|l| l.contains(fr_sql)),
            "backticked FOUND_ROWS() did not stay on A: {:?}",
            logged(&la)
        );
        assert!(
            !logged(&lb).iter().any(|l| l.contains(fr_sql)),
            "backticked FOUND_ROWS() switched to B: {:?}",
            logged(&lb)
        );
        assert_eq!(r.counters.switch_prev_dependent.load(Ordering::Relaxed), 2);
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn ansi_double_quoted_calls_stay_on_cur_while_double_quoted_literals_route()
    -> io::Result<()> {
        for sql in [
            r#"SELECT * FROM t2 WHERE name = "foo""#,
            r#"SELECT * FROM t2 WHERE name = "row_count""#,
            r#"SELECT * FROM t2 WHERE v = "a""b""#,
        ] {
            let c = classify::classify(sql.as_bytes());
            assert!(!c.prev_dependent, "{sql}");
            assert!(!may_read_found_rows(Some(&c)), "{sql}");
            assert!(!c.dirty, "{sql}");
        }

        let (la, lb) = (new_log(), new_log());
        let aa = spawn_state_backend(152_900, Arc::clone(&la), None).await?;
        let ab = spawn_state_backend(153_000, Arc::clone(&lb), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
        let mut cli = connect_client(proxy).await?;

        query_n_rows(&mut cli, "SELECT MOCK_ROWS 4 FROM t1", 4).await?;
        for pinned_sql in [
            r#"SELECT "ROW_COUNT"() FROM t2"#,
            r#"SELECT "FOUND_ROWS"() FROM t2"#,
            r#"SELECT @@"error_count" FROM t2"#,
            r#"SELECT "ROW""_COUNT"() FROM t2"#,
        ] {
            expect_ok(&mut cli, pinned_sql).await?;
            assert!(
                logged(&la).iter().any(|l| l.contains(pinned_sql)),
                "{pinned_sql} did not stay on A: {:?}",
                logged(&la)
            );
            assert!(
                !logged(&lb).iter().any(|l| l.contains(pinned_sql)),
                "{pinned_sql} switched to B: {:?}",
                logged(&lb)
            );
        }
        assert_eq!(r.counters.switch_prev_dependent.load(Ordering::Relaxed), 4);

        // Non-call `"row_count"` literal in WHERE routes cleanly to B without FOUND_ROWS catch-up.
        let routed_sql = r#"SELECT id FROM t2 WHERE name = "row_count""#;
        expect_ok(&mut cli, routed_sql).await?;
        assert!(
            logged(&lb).iter().any(|l| l.contains(routed_sql)),
            "{routed_sql} did not route to B: {:?}",
            logged(&lb)
        );
        assert!(
            !logged(&lb).iter().any(|l| l.contains("set_found_rows")),
            "unexpected FOUND_ROWS catch-up on B: {:?}",
            logged(&lb)
        );
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn drain_retry_delay_never_busy_spins_on_expired_or_partial_backoff_or_missing_context()
    -> io::Result<()> {
        let (la, lb, lc) = (new_log(), new_log(), new_log());
        let aa = spawn_state_backend(152_900, Arc::clone(&la), None).await?;
        let ab = spawn_state_backend(153_000, Arc::clone(&lb), None).await?;
        let ac = spawn_state_backend(153_100, Arc::clone(&lc), None).await?;
        let r = Router::new(vec![], vec![]);
        r.set_backends_for_test(&[&aa, &ab, &ac]);

        let cl = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let caddr = cl.local_addr()?;
        let cli_task = tokio::spawn(async move { connect_client(caddr).await });
        let (client_stream, _) = cl.accept().await?;
        let Some(mut sess) = Session::handshake(Arc::clone(&r), client_stream, aa.clone()).await?
        else {
            return Err(other("handshake failed"));
        };
        let _cli = cli_task.await.map_err(io::Error::other)??;

        r.drain(&aa);
        // 1. Only one of two open targets has active backoff -> None (no 5ms spin).
        sess.backoff.insert(
            ab.clone(),
            (
                Instant::now() + Duration::from_millis(80),
                SWITCH_BACKOFF_MIN,
            ),
        );
        assert_eq!(sess.drain_retry_delay(), None);

        // 2. One active + one expired -> None (expired entry does not trigger retry timer).
        sess.backoff.insert(
            ac.clone(),
            (
                Instant::now()
                    .checked_sub(Duration::from_millis(5))
                    .unwrap_or_else(Instant::now),
                SWITCH_BACKOFF_MIN,
            ),
        );
        assert_eq!(sess.drain_retry_delay(), None);

        // 3. Both open targets actively backed off -> returns min wait (~40ms).
        sess.backoff.insert(
            ac.clone(),
            (
                Instant::now() + Duration::from_millis(40),
                SWITCH_BACKOFF_MIN,
            ),
        );
        assert!(
            sess.drain_retry_delay()
                .is_some_and(|d| d >= Duration::from_millis(5) && d <= Duration::from_millis(45)),
            "expected ~40ms min wait, got {:?}",
            sess.drain_retry_delay()
        );

        // 4. `drain_to` encountering `!stmts.is_empty() && current.is_none()` marks
        //    `drain_unsupported_at_version` so idle drain stops probing until activity.
        let show_calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let show_calls_srv = Arc::clone(&show_calls);
        let no_ctx_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let no_ctx_addr = no_ctx_listener.local_addr()?.to_string();
        let _srv = tokio::spawn(async move {
            let Ok((sock, _)) = no_ctx_listener.accept().await else {
                return;
            };
            let mut conn = PacketConn::new(sock);
            let _ = conn.send(&mock_greeting(153_200)).await;
            let Ok(_) = conn.read().await else { return };
            let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
            while let Ok(pkt) = conn.read().await {
                let text = String::from_utf8_lossy(pkt.get(1..).unwrap_or_default());
                if pkt.first() == Some(&cmd::QUERY)
                    && text.eq_ignore_ascii_case("SHOW SESSION_STATES")
                {
                    show_calls_srv.fetch_add(1, Ordering::Relaxed);
                    let _ = conn.write(&[2]).await;
                    let _ = conn
                        .write(b"\x03def\0\0\0\x06states\0\x0c\x3f\0\xff\0\0\0\xfd\0\0\0\0\0")
                        .await;
                    let _ = conn
                        .write(b"\x03def\0\0\0\x05token\0\x0c\x3f\0\xff\0\0\0\xfd\0\0\0\0\0")
                        .await;
                    let state_json =
                        br#"{"current-db":"d","prepared-stmts":{"1":{"text":"SELECT 1"}}}"#;
                    let mut row = Vec::new();
                    for col in [state_json.as_slice(), b"tok:root".as_slice()] {
                        row.push(u8::try_from(col.len()).unwrap_or(0));
                        row.extend_from_slice(col);
                    }
                    let _ = conn.write(&row).await;
                    let st = status::AUTOCOMMIT.to_le_bytes();
                    let _ = conn.send(&[0xfe, 0, 0, st[0], st[1]]).await;
                } else {
                    let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                }
            }
        });

        let r2 = Router::new(vec![], vec![]);
        r2.set_backends_for_test(&[&no_ctx_addr, &ab]);
        let cl2 = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let caddr2 = cl2.local_addr()?;
        let cli_task2 = tokio::spawn(async move { connect_client(caddr2).await });
        let (client_stream2, _) = cl2.accept().await?;
        let Some(mut sess2) =
            Session::handshake(Arc::clone(&r2), client_stream2, no_ctx_addr.clone()).await?
        else {
            return Err(other("handshake2 failed"));
        };
        let _cli2 = cli_task2.await.map_err(io::Error::other)??;

        let dummy_ctx = Arc::new(
            PrepareContext::read(&serde_json::json!({
                "sys-vars": {
                    "sql_mode": "",
                    "character_set_client": "utf8mb4",
                    "character_set_connection": "utf8mb4",
                    "collation_connection": "utf8mb4_bin",
                    "tidb_enable_window_function": "on",
                    "tidb_enable_strict_double_type_check": "on",
                    "character_set_database": "utf8mb4",
                    "collation_database": "utf8mb4_bin"
                }
            }))
            .ok_or_else(|| other("dummy ctx"))?,
        );
        sess2.stmts.insert(
            1,
            Stmt {
                context: Some(dummy_ctx),
                db: Some("d".to_owned()),
                sql: b"SELECT 1".to_vec(),
                version: 0,
                entry: Arc::new(classify::classify(b"SELECT 1")),
                num_params: 0,
                num_columns: 1,
                types: None,
            },
        );
        sess2.backends[0].stmt_ids.insert(1, 1);
        r2.drain(&no_ctx_addr);
        sess2.leave_draining().await?;
        assert_eq!(show_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            sess2.drain_unsupported_at_version,
            Some(sess2.durable_version)
        );
        assert_eq!(sess2.drain_retry_delay(), None);
        sess2.leave_draining().await?;
        assert_eq!(show_calls.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn routing_metrics_separate_candidate_switch_skip_fallback_and_confirmed_routed()
    -> io::Result<()> {
        let (la, lb) = (new_log(), new_log());
        let aa = spawn_state_backend(140_000, Arc::clone(&la), None).await?;
        let ab = spawn_state_backend(140_100, Arc::clone(&lb), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), aa.clone()).await?;
        let mut cli = connect_client(proxy).await?;
        let c = &r.counters;

        // 1. Already-local autocommit hit on A (`t1`).
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 1);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 1);
        assert_eq!(c.txn_exec_local.load(Ordering::Relaxed), 1);
        assert_eq!(c.txn_exec_switched.load(Ordering::Relaxed), 0);
        assert_eq!(c.txn_exec_fallback.load(Ordering::Relaxed), 0);

        // 2. Routed switched hit `A -> B` (`t2`).
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 2);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 2);
        assert_eq!(c.txn_exec_switched.load(Ordering::Relaxed), 1);
        assert_eq!(c.switch_dial.load(Ordering::Relaxed), 1);

        // 3. Skipped switch (`prev_dependent` on `t1` while on B): `txn_routed` stays 2!
        expect_ok(&mut cli, "UPDATE t1 SET ref = ROW_COUNT()").await?;
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 3);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 2);
        assert_eq!(c.switch_prev_dependent.load(Ordering::Relaxed), 1);
        assert_eq!(c.txn_exec_fallback.load(Ordering::Relaxed), 1);

        // 4. Unrouted statement (`SELECT 1`).
        expect_ok(&mut cli, "SELECT 1").await?;
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 3);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 2);
        assert_eq!(c.txn_exec_unrouted.load(Ordering::Relaxed), 1);

        // 5. Binary prepared local hit on B, then skipped switch due to
        //    `unmigratable` (`SET TRANSACTION READ ONLY AS OF ...` sets `blocked=true`).
        let mut prep_t2 = vec![cmd::STMT_PREPARE];
        prep_t2.extend_from_slice(b"SELECT * FROM t2");
        let sid_t2 = stmt_id(&command(&mut cli, &prep_t2).await?).ok_or_else(|| other("prep"))?;
        let mut prep_t1 = vec![cmd::STMT_PREPARE];
        prep_t1.extend_from_slice(b"SELECT * FROM t1");
        let sid_t1 = stmt_id(&command(&mut cli, &prep_t1).await?).ok_or_else(|| other("prep"))?;
        assert_eq!(
            wire::kind(&command(&mut cli, &execute_packet(sid_t2)).await?),
            PacketKind::Ok
        );
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 4);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 3);
        assert_eq!(c.txn_exec_local.load(Ordering::Relaxed), 2);

        expect_ok(
            &mut cli,
            "SET TRANSACTION READ ONLY AS OF TIMESTAMP '2026-01-01 00:00:00'",
        )
        .await?;
        assert_eq!(
            wire::kind(&command(&mut cli, &execute_packet(sid_t1)).await?),
            PacketKind::Ok
        );
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 5);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 3);
        assert_eq!(c.switch_pinned.load(Ordering::Relaxed), 1);
        assert_eq!(c.txn_exec_fallback.load(Ordering::Relaxed), 2);

        // 6. Re-sync A at current durable version, return to B with LII=42, then
        //    fail warm catch-up on A (`switch_failed=1`) + subsequent `backoff` skip.
        expect_ok(&mut cli, "SELECT * FROM t1").await?; // switched=2, txn_routed=4, candidate=6
        expect_ok(&mut cli, "INSERT INTO t2 VALUES (42)").await?; // switched=3, txn_routed=5, candidate=7
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 7);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 5);
        set_catch_up_fault(140_000, "lii_err");
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 8);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 5);
        assert_eq!(c.switch_failed.load(Ordering::Relaxed), 1);
        assert_eq!(c.txn_exec_fallback.load(Ordering::Relaxed), 3);

        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 9);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 5);
        assert_eq!(c.switch_backoff.load(Ordering::Relaxed), 1);
        assert_eq!(c.txn_exec_fallback.load(Ordering::Relaxed), 4);

        tokio::time::sleep(SWITCH_BACKOFF_MIN + Duration::from_millis(100)).await;

        // 7. Explicit BEGIN / COMMIT / ROLLBACK must NOT inflate `txn_exec_unrouted`
        //    (neither in `COM_QUERY` nor in `COM_STMT_EXECUTE`).
        let unrouted_before_explicit = c.txn_exec_unrouted.load(Ordering::Relaxed);
        //    (a) Already-local first statement on B.
        expect_ok(&mut cli, "BEGIN").await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "COMMIT").await?;
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 10);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 6);
        assert_eq!(c.txn_exec_local.load(Ordering::Relaxed), 3);
        assert_eq!(
            c.txn_exec_unrouted.load(Ordering::Relaxed),
            unrouted_before_explicit,
            "explicit BEGIN/COMMIT must not increment txn_exec_unrouted"
        );
        // Standalone ROLLBACK at boundary and prepared BEGIN/COMMIT via COM_STMT_EXECUTE.
        expect_ok(&mut cli, "ROLLBACK").await?;
        let mut prep_begin = vec![cmd::STMT_PREPARE];
        prep_begin.extend_from_slice(b"BEGIN");
        let sid_begin =
            stmt_id(&command(&mut cli, &prep_begin).await?).ok_or_else(|| other("prep begin"))?;
        let mut prep_commit = vec![cmd::STMT_PREPARE];
        prep_commit.extend_from_slice(b"COMMIT");
        let sid_commit =
            stmt_id(&command(&mut cli, &prep_commit).await?).ok_or_else(|| other("prep commit"))?;
        assert_eq!(
            wire::kind(&command(&mut cli, &execute_packet(sid_begin)).await?),
            PacketKind::Ok
        );
        assert_eq!(
            wire::kind(&command(&mut cli, &execute_packet(sid_commit)).await?),
            PacketKind::Ok
        );
        cli.reset_seq();
        cli.send(&stmt_packet_for(cmd::STMT_CLOSE, sid_begin))
            .await?;
        cli.reset_seq();
        cli.send(&stmt_packet_for(cmd::STMT_CLOSE, sid_commit))
            .await?;
        assert_eq!(
            c.txn_exec_unrouted.load(Ordering::Relaxed),
            unrouted_before_explicit,
            "prepared BEGIN/COMMIT and boundary ROLLBACK must not increment txn_exec_unrouted"
        );

        //    (b) Ineligible handoff (`BEGIN` on B + multi-statement batch on `t1`).
        expect_ok(&mut cli, "BEGIN").await?;
        expect_ok(&mut cli, "SELECT * FROM t1; SELECT * FROM t1").await?;
        expect_ok(&mut cli, "COMMIT").await?;
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 11);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 6);
        assert_eq!(c.switch_handoff_ineligible.load(Ordering::Relaxed), 1);
        assert_eq!(c.txn_exec_fallback.load(Ordering::Relaxed), 5);

        //    (c) Re-establish known `FOUND_ROWS()` on B, then successful cold handoff `B -> A`.
        query_n_rows(&mut cli, "SELECT MOCK_ROWS 2 FROM t2", 2).await?; // candidate=12, local=4, txn_routed=7
        expect_ok(&mut cli, "BEGIN").await?;
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        expect_ok(&mut cli, "COMMIT").await?;
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 13);
        assert_eq!(c.txn_handoff.load(Ordering::Relaxed), 1);
        assert_eq!(c.txn_exec_switched.load(Ordering::Relaxed), 4);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 8);

        //    (d) Failed handoff `A -> B` (`begin_wrong_ts` on B).
        set_handoff_fault(140_100, "begin_wrong_ts");
        expect_ok(&mut cli, "BEGIN").await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "COMMIT").await?;
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 14);
        assert_eq!(c.txn_handoff_failed.load(Ordering::Relaxed), 1);
        assert_eq!(c.txn_exec_fallback.load(Ordering::Relaxed), 6);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 8);
        assert_eq!(
            c.txn_exec_unrouted.load(Ordering::Relaxed),
            unrouted_before_explicit,
            "explicit BEGIN/COMMIT/ROLLBACK transactions must keep txn_exec_unrouted unchanged"
        );

        assert_eq!(
            c.txn_routed.load(Ordering::Relaxed),
            c.txn_exec_switched.load(Ordering::Relaxed) + c.txn_exec_local.load(Ordering::Relaxed)
        );
        assert_eq!(
            c.txn_candidate.load(Ordering::Relaxed),
            c.txn_routed.load(Ordering::Relaxed) + c.txn_exec_fallback.load(Ordering::Relaxed)
        );
        assert_eq!(SwitchSkipReason::Draining.as_str(), "draining");
        let metrics = r.render_metrics();
        for expected_line in [
            "tiproxy_locality_txn_candidate_total 14",
            "tiproxy_locality_txn_routed_total 8",
            "tiproxy_locality_txn_executed_total{outcome=\"switched\"} 4",
            "tiproxy_locality_txn_executed_total{outcome=\"already_local\"} 4",
            "tiproxy_locality_txn_executed_total{outcome=\"fallback\"} 6",
            "tiproxy_locality_switch_total{kind=\"failed\"} 1",
            "tiproxy_locality_switch_skipped_total{reason=\"unmigratable\"} 1",
            "tiproxy_locality_switch_skipped_total{reason=\"prev_dependent\"} 1",
            "tiproxy_locality_switch_skipped_total{reason=\"backoff\"} 1",
            "tiproxy_locality_switch_skipped_total{reason=\"draining\"} 0",
            "tiproxy_locality_switch_skipped_total{reason=\"handoff_ineligible\"} 1",
        ] {
            assert!(
                metrics.lines().any(|l| l == expected_line),
                "missing metric line `{expected_line}` in:\n{metrics}"
            );
        }

        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn routing_metrics_do_not_count_txn_routed_when_post_handoff_execution_disconnects()
    -> io::Result<()> {
        let (la, lb) = (new_log(), new_log());
        let aa = spawn_state_backend(140_400, Arc::clone(&la), None).await?;
        let ab = spawn_state_backend(140_500, Arc::clone(&lb), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
        let mut cli = connect_client(proxy).await?;

        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "SELECT * FROM t1").await?;
        let routed_before = r.counters.txn_routed.load(Ordering::Relaxed);
        assert_eq!(routed_before, 2);

        set_handoff_fault(140_500, "drop_after_biz_read");
        expect_ok(&mut cli, "BEGIN").await?;
        assert!(
            query_value(&mut cli, "SELECT SETVAL(seq,100) FROM t2 WHERE id=1")
                .await
                .is_err()
        );
        drop(cli);
        let _ = task.await;
        assert_eq!(r.counters.txn_candidate.load(Ordering::Relaxed), 3);
        assert_eq!(
            r.counters.txn_routed.load(Ordering::Relaxed),
            routed_before,
            "unconfirmed/disconnected execution must NOT increment txn_routed"
        );
        assert_eq!(
            r.counters.txn_handoff.load(Ordering::Relaxed),
            0,
            "disconnected post-handoff execution must NOT increment txn_handoff_total{{result=\"ok\"}}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn routing_metrics_record_draining_skip_and_fallback_for_draining_target()
    -> io::Result<()> {
        let (la, lb) = (new_log(), new_log());
        let aa = spawn_state_backend(140_800, Arc::clone(&la), None).await?;
        let ab = spawn_state_backend(140_900, Arc::clone(&lb), None).await?;
        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&aa, 1), (&ab, 2)], &[("t1", 1), ("t2", 2)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
        let mut cli = connect_client(proxy).await?;

        // Drain B (leader of t2) while the session is on open backend A.
        r.drain(&ab);
        let c = &r.counters;

        // 1. Autocommit text query targeting draining table leader B.
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        assert_eq!(c.route_default.load(Ordering::Relaxed), 1);
        assert_eq!(c.route_table.load(Ordering::Relaxed), 0);
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 1);
        assert_eq!(c.switch_draining.load(Ordering::Relaxed), 1);
        assert_eq!(c.txn_exec_fallback.load(Ordering::Relaxed), 1);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 0);

        // 2. Explicit transaction first statement targeting draining table leader B.
        expect_ok(&mut cli, "BEGIN").await?;
        expect_ok(&mut cli, "SELECT * FROM t2").await?;
        expect_ok(&mut cli, "COMMIT").await?;
        assert_eq!(c.route_default.load(Ordering::Relaxed), 2);
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 2);
        assert_eq!(c.switch_draining.load(Ordering::Relaxed), 2);
        assert_eq!(c.txn_exec_fallback.load(Ordering::Relaxed), 2);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 0);

        // 3. Prepared COM_STMT_EXECUTE targeting draining table leader B.
        let mut prep_t2 = vec![cmd::STMT_PREPARE];
        prep_t2.extend_from_slice(b"SELECT * FROM t2");
        let sid_t2 = stmt_id(&command(&mut cli, &prep_t2).await?).ok_or_else(|| other("prep"))?;
        assert_eq!(
            wire::kind(&command(&mut cli, &execute_packet(sid_t2)).await?),
            PacketKind::Ok
        );
        assert_eq!(c.route_default.load(Ordering::Relaxed), 3);
        assert_eq!(c.txn_candidate.load(Ordering::Relaxed), 3);
        assert_eq!(c.switch_draining.load(Ordering::Relaxed), 3);
        assert_eq!(c.txn_exec_fallback.load(Ordering::Relaxed), 3);
        assert_eq!(c.txn_routed.load(Ordering::Relaxed), 0);

        // Verify Prometheus output and zero queries sent to draining B.
        let metrics = r.render_metrics();
        assert!(
            metrics
                .lines()
                .any(|l| l == "tiproxy_locality_switch_skipped_total{reason=\"draining\"} 3"),
            "missing draining skip metric in:\n{metrics}"
        );
        assert!(
            metrics
                .lines()
                .any(|l| l == "tiproxy_locality_txn_executed_total{outcome=\"fallback\"} 3"),
            "missing fallback metric in:\n{metrics}"
        );
        assert!(
            logged(&lb).is_empty(),
            "draining backend B should not have been dialed or queried: {:?}",
            logged(&lb)
        );
        quit(cli, task).await;
        Ok(())
    }

    #[tokio::test]
    async fn pipelined_batch_records_packet1_placement_when_packet2_disconnects() -> io::Result<()>
    {
        // Custom mock backend A: answers PREPARE, BEGIN, and the 1st STMT_EXECUTE with OK,
        // then closes the socket immediately on the 2nd STMT_EXECUTE in the pipelined batch.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let aa = listener.local_addr()?.to_string();
        let _srv = tokio::spawn(async move {
            let Ok((sock, _)) = listener.accept().await else {
                return;
            };
            let mut conn = PacketConn::new(sock);
            let _ = conn.send(&mock_greeting(141_200)).await;
            let Ok(_) = conn.read().await else { return };
            let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
            let mut in_trans = false;
            let mut exec_count = 0usize;
            while let Ok(pkt) = conn.read().await {
                match pkt.first().copied() {
                    Some(cmd::QUERY) => {
                        let sql = String::from_utf8_lossy(&pkt[1..]);
                        if sql.eq_ignore_ascii_case("SHOW SESSION_STATES") {
                            let _ = conn.write(&[2]).await;
                            let _ = conn
                                .write(
                                    b"\x03def\0\0\0\x06states\0\x0c\x3f\0\xff\0\0\0\xfd\0\0\0\0\0",
                                )
                                .await;
                            let _ = conn
                                .write(
                                    b"\x03def\0\0\0\x05token\0\x0c\x3f\0\xff\0\0\0\xfd\0\0\0\0\0",
                                )
                                .await;
                            let state_json = br#"{"current-db":"d","sys-vars":{"sql_mode":"","character_set_client":"utf8mb4","character_set_connection":"utf8mb4","collation_connection":"utf8mb4_bin","tidb_enable_window_function":"on","tidb_enable_strict_double_type_check":"on","character_set_database":"utf8mb4","collation_database":"utf8mb4_bin"}}"#;
                            let mut row = Vec::new();
                            for col in [state_json.as_slice(), b"tok:root".as_slice()] {
                                if col.len() < 251 {
                                    row.push(u8::try_from(col.len()).unwrap_or(0));
                                } else {
                                    row.push(0xfc);
                                    row.extend_from_slice(
                                        &u16::try_from(col.len()).unwrap_or(u16::MAX).to_le_bytes(),
                                    );
                                }
                                row.extend_from_slice(col);
                            }
                            let _ = conn.write(&row).await;
                            let st = status::AUTOCOMMIT.to_le_bytes();
                            let _ = conn.send(&[0xfe, 0, 0, st[0], st[1]]).await;
                        } else if sql.eq_ignore_ascii_case("BEGIN") {
                            in_trans = true;
                            let st = status::AUTOCOMMIT
                                | status::IN_TRANS
                                | status::TIDB_ONE_TXN_START_TS;
                            let _ = conn.send(&ok_with(460_000_000_000_000_001, st)).await;
                        } else {
                            let st = if in_trans {
                                status::AUTOCOMMIT | status::IN_TRANS
                            } else {
                                status::AUTOCOMMIT
                            };
                            let _ = conn.send(&wire::ok_packet(st)).await;
                        }
                    }
                    Some(cmd::STMT_PREPARE) => {
                        // OK prepare reply: status=0, stmt_id=1, num_cols=0, num_params=0, filler=0, warnings=0
                        let mut p = vec![0u8];
                        p.extend_from_slice(&1u32.to_le_bytes());
                        p.extend_from_slice(&0u16.to_le_bytes());
                        p.extend_from_slice(&0u16.to_le_bytes());
                        p.push(0);
                        p.extend_from_slice(&0u16.to_le_bytes());
                        let _ = conn.send(&p).await;
                    }
                    Some(cmd::STMT_EXECUTE) => {
                        exec_count += 1;
                        if exec_count == 1 {
                            let _ = conn
                                .write(&wire::ok_packet(status::AUTOCOMMIT | status::IN_TRANS))
                                .await;
                        } else {
                            // Coalesce packet 1's OK with packet 2's 1-column result-set
                            // header in one TCP write (`has_buffered_data() == true` after
                            // `idx == 0`), then disconnect before column definitions.
                            let _ = conn.write(&[1]).await;
                            let _ = conn.flush().await;
                            return;
                        }
                    }
                    _ => {
                        let _ = conn.send(&wire::ok_packet(status::AUTOCOMMIT)).await;
                    }
                }
            }
        });

        let r = Router::new(vec![], vec![]);
        seed_tables(&r, &[(&aa, 1)], &[("t1", 1)])?;
        let (proxy, task) = spawn_proxy(Arc::clone(&r), aa).await?;
        let mut cli = connect_client(proxy).await?;

        let mut prep = vec![cmd::STMT_PREPARE];
        prep.extend_from_slice(b"UPDATE t1 SET v = 1");
        let sid = stmt_id(&command(&mut cli, &prep).await?).ok_or_else(|| other("prep"))?;
        expect_ok(&mut cli, "BEGIN").await?;

        // Pipeline TWO COM_STMT_EXECUTE packets in one write so `execute_pipelined_batch`
        // handles both: packet 1 completes (AlreadyLocal), packet 2 disconnects.
        let p1 = execute_packet(sid);
        let p2 = execute_packet(sid);
        cli.reset_seq();
        cli.write(&p1).await?;
        cli.reset_seq();
        cli.send(&p2).await?;

        // Packet 1's buffered OK reply MUST be flushed to the client socket before
        // packet 2's mid-result EOF closes the session (`R5-P2-04`).
        let pkt1_reply = cli.read().await?;
        assert_eq!(pkt1_reply.first().copied(), Some(0x00), "{pkt1_reply:?}");
        drop(cli);
        let ended = task.await.map_err(io::Error::other)?;
        assert!(ended.is_err(), "expected disconnect error on packet 2");

        // Packet 1's confirmed placement MUST have been recorded right after idx == 0.
        assert_eq!(r.counters.txn_candidate.load(Ordering::Relaxed), 1);
        assert_eq!(r.counters.txn_routed.load(Ordering::Relaxed), 1);
        assert_eq!(r.counters.txn_exec_local.load(Ordering::Relaxed), 1);
        Ok(())
    }
}
