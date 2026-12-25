// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Routing table: which tidb-one backend runs next to the Region leader of a
//! table or row.
//!
//! Sources, refreshed in the background:
//! * `TiDB` `/info/all`: SQL backends and their `tidb_one_store_id` label (the
//!   `TiKV` store embedded in the same process);
//! * `TiDB` `/schema/{db}/{table}`: table ID, integer-handle column, hash
//!   partitions;
//! * PD `/pd/api/v1/regions/key`: Regions and leaders of each physical table's
//!   key range.
//!
//! Lookups only read cached state; a miss schedules a fetch and the statement
//! falls back to the current backend.
//!
//! Backends can be drained: no new session or transaction goes to a draining
//! backend, and sessions leave it at their next transaction boundary (see
//! `Session::leave_draining`). A backend drains when an operator asks for it
//! (`POST /api/backends/drain` on the status port, used by `TiUP` before it
//! restarts a node), when its `/status` fails twice in a row (`TiDB` answers
//! 500 once it starts shutting down), or when it leaves `/info/all`.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{Instant as TokioInstant, timeout, timeout_at};

use crate::keycodec;
use crate::tls::{Stream, TlsConfig};

/// Label that carries the ID of the `TiKV` store embedded in a tidb-one server.
pub const STORE_ID_LABEL: &str = "tidb_one_store_id";

const HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const TABLE_META_TTL: Duration = Duration::from_secs(30);
/// Page size for PD `/pd/api/v1/regions/key` queries; `table_regions` pages
/// past this limit until the entire physical table key range is covered.
const PD_REGIONS_PAGE_SIZE: usize = 4096;
/// Safety cap on total Regions loaded for one physical table / partition.
const MAX_REGIONS_PER_PHYSICAL: usize = 65_536;
/// Default LRU table cache capacity (`R5`).
const DEFAULT_MAX_CACHED_TABLES: usize = 2048;
/// Default idle TTL before an unused table route is evicted (`R5`).
const DEFAULT_TABLE_IDLE_TTL: Duration = Duration::from_secs(300);
/// Default maximum concurrent table refreshes in one cycle (`R5`).
const DEFAULT_REFRESH_CONCURRENCY: usize = 8;
/// Default maximum cached tables refreshed per tick (newly wanted tables are
/// always refreshed immediately) so PD QPS stays bounded under many tables.
const DEFAULT_MAX_TABLES_PER_REFRESH: usize = 128;
/// Timeout of one `/status` probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);
/// Maximum interval between `/status` health probe rounds even when topology or
/// table refresh intervals are configured longer, keeping backend isolation well
/// within the 15 s RTO target.
const MAX_PROBE_INTERVAL: Duration = Duration::from_secs(2);
/// Maximum concurrent `/status` HTTP probes in flight at once.
const MAX_PROBE_CONCURRENCY: usize = 32;
/// Hard ceiling on one `/status` probe round across all backends.
const PROBE_ROUND_TIMEOUT: Duration = Duration::from_secs(3);
/// Hard ceiling on one `/info/all` topology discovery round.
const TOPOLOGY_ROUND_TIMEOUT: Duration = Duration::from_secs(5);
/// Hard ceiling on refreshing a single table's schema + PD Regions.
const TABLE_REFRESH_TIMEOUT: Duration = Duration::from_secs(10);
/// Hard ceiling on one batch round of table refreshes.
const TABLE_BATCH_TIMEOUT: Duration = Duration::from_secs(15);
/// Consecutive failed probes after which a backend drains.
const PROBE_FAILURES: u32 = 2;
/// Most tables waiting for their first refresh. The set is drained every
/// refresh; the cap keeps a client that names many tables that do not exist
/// from making one refresh cycle (and the probes in it) arbitrarily long.
const MAX_WANTED: usize = 1024;

/// Asks the refresh loop to load a table it does not know yet.
fn want(w: &mut HashSet<(String, String)>, item: (String, String)) {
    if w.len() < MAX_WANTED {
        w.insert(item);
    }
}

/// The `TiDB` status API path of a table's schema. Database and table names
/// come from client SQL (a quoted identifier may hold spaces, `?`, `#`, `/`
/// or CR LF), so they are percent-encoded to keep the HTTP request line
/// well-formed. `TiDB`'s Gorilla `mux` status router matches routes after
/// percent-decoding the path, so encoded spaces, `?`, `#`, etc. round-trip,
/// while names containing `/` (or `.` / `..` segments) return 404/301 and
/// fall back to default (current-backend) routing.
fn schema_path(db: &str, table: &str) -> String {
    format!(
        "/schema/{}/{}",
        keycodec::url_escape(db.as_bytes()),
        keycodec::url_escape(table.as_bytes())
    )
}

/// Escapes a Prometheus text-format label value (`\`, `"`, `\n`).
fn prom_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

/// Why a backend is draining.
#[derive(Debug, Clone, Default)]
struct Drain {
    /// An operator asked for it (`POST /api/backends/drain`).
    api: bool,
    /// Its `/status` failed `PROBE_FAILURES` times in a row.
    unhealthy: bool,
    /// Consecutive failed probes.
    failures: u32,
    /// When the backend started draining.
    since: Option<Instant>,
}

impl Drain {
    fn active(&self) -> bool {
        self.api || self.unhealthy
    }
}

/// One SQL backend.
#[derive(Debug, Clone)]
pub struct Backend {
    /// `MySQL` protocol address.
    pub sql_addr: String,
    /// HTTP status address.
    pub status_addr: String,
    /// Embedded store, 0 if unknown.
    pub store_id: u64,
}

#[derive(Debug, Clone)]
struct Region {
    start: Vec<u8>,
    end: Vec<u8>, // empty = +inf
    leader_store: u64,
}

#[derive(Debug, Clone)]
struct Physical {
    id: i64,
    regions: Vec<Region>, // regions overlapping the whole table range, sorted
}

/// A scalar value (from SQL literals or `COM_STMT_EXECUTE` parameters) used to
/// select a partition or row Region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteVal<'a> {
    /// Signed 64-bit integer.
    Int(i64),
    /// Unsigned 64-bit integer (used when a value exceeds `i64::MAX`).
    Uint(u64),
    /// Raw UTF-8 or binary bytes from a string literal or binary parameter.
    Bytes(&'a [u8]),
}

impl RouteVal<'_> {
    #[inline]
    fn as_i64(self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(v),
            Self::Uint(v) => i64::try_from(v).ok(),
            Self::Bytes(_) => None,
        }
    }
}

#[derive(Debug, Clone)]
struct ColRef {
    name: String,
    offset: usize,
    unsigned: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyColKind {
    /// `VARCHAR` with `ascii_bin` or `latin1_bin` (`PAD SPACE`): ASCII bytes without trailing space.
    AsciiBinPad,
    /// `VARCHAR` with `utf8_bin` / `utf8mb3_bin` (`PAD SPACE`, BMP UTF-8): valid BMP UTF-8 without trailing space.
    Utf8BinPad,
    /// `VARCHAR` with `utf8mb4_bin` (`PAD SPACE`): valid UTF-8 without trailing space.
    Utf8mb4BinPad,
    /// `VARCHAR` with `utf8mb4_0900_bin` (`NO PAD`): valid UTF-8 verbatim (trailing spaces preserved).
    Utf8mb40900Bin,
    /// `VARBINARY` (`binary` collation, `NO PAD`): raw bytes verbatim.
    Binary,
    /// Signed integer column (`TINYINT`..`BIGINT`) with valid range `[min, max]`.
    SignedInt { min: i64, max: i64 },
    /// Unsigned integer column (`TINYINT`..`BIGINT UNSIGNED`) with valid range `[0, max]`.
    UnsignedInt { max: u64 },
}

impl KeyColKind {
    const fn is_bytes(self) -> bool {
        matches!(
            self,
            Self::AsciiBinPad
                | Self::Utf8BinPad
                | Self::Utf8mb4BinPad
                | Self::Utf8mb40900Bin
                | Self::Binary
        )
    }

    const fn is_pad_space(self) -> bool {
        matches!(
            self,
            Self::AsciiBinPad | Self::Utf8BinPad | Self::Utf8mb4BinPad
        )
    }
}

#[derive(Debug, Clone)]
struct KeyPartition {
    column: String,
    col_offset: usize,
    kind: KeyColKind,
    max_len: usize,
}

impl KeyPartition {
    /// Returns the raw bytes if `val` matches this string/binary column without
    /// truncation, charset mismatch, or `PAD SPACE` ambiguity.
    fn validate_bytes<'a>(&self, val: RouteVal<'a>) -> Option<&'a [u8]> {
        let RouteVal::Bytes(b) = val else {
            return None;
        };
        match self.kind {
            KeyColKind::AsciiBinPad => {
                (b.len() <= self.max_len && b.is_ascii() && b.last() != Some(&b' ')).then_some(b)
            }
            KeyColKind::Utf8BinPad => {
                if b.last() == Some(&b' ') {
                    return None;
                }
                if b.is_ascii() {
                    return (b.len() <= self.max_len).then_some(b);
                }
                let s = std::str::from_utf8(b).ok()?;
                let mut chars = 0usize;
                for ch in s.chars() {
                    if ch.len_utf8() > 3 {
                        return None;
                    }
                    chars += 1;
                    if chars > self.max_len {
                        return None;
                    }
                }
                Some(b)
            }
            KeyColKind::Utf8mb4BinPad => {
                if b.last() == Some(&b' ') {
                    return None;
                }
                if b.is_ascii() {
                    return (b.len() <= self.max_len).then_some(b);
                }
                let s = std::str::from_utf8(b).ok()?;
                (s.chars().count() <= self.max_len).then_some(b)
            }
            KeyColKind::Utf8mb40900Bin => {
                if b.is_ascii() {
                    return (b.len() <= self.max_len).then_some(b);
                }
                let s = std::str::from_utf8(b).ok()?;
                (s.chars().count() <= self.max_len).then_some(b)
            }
            KeyColKind::Binary => (b.len() <= self.max_len).then_some(b),
            KeyColKind::SignedInt { .. } | KeyColKind::UnsignedInt { .. } => None,
        }
    }

    /// Computes `TiDB`'s `CRC32` IEEE hash for a single-column `KEY` partition.
    fn hash_value(&self, val: RouteVal<'_>) -> Option<u32> {
        match self.kind {
            KeyColKind::AsciiBinPad
            | KeyColKind::Utf8BinPad
            | KeyColKind::Utf8mb4BinPad
            | KeyColKind::Utf8mb40900Bin
            | KeyColKind::Binary => Some(crc32fast::hash(self.validate_bytes(val)?)),
            KeyColKind::SignedInt { min, max } => {
                let v = val.as_i64()?;
                if v < min || v > max {
                    return None;
                }
                let mut buf = [0u8; 24];
                Some(crc32fast::hash(fmt_i64_stack(v, &mut buf)))
            }
            KeyColKind::UnsignedInt { max } => {
                let u = match val {
                    RouteVal::Uint(u) => u,
                    RouteVal::Int(v) => u64::try_from(v).ok()?,
                    RouteVal::Bytes(_) => return None,
                };
                if u > max {
                    return None;
                }
                let mut buf = [0u8; 24];
                Some(crc32fast::hash(fmt_u64_stack(u, &mut buf)))
            }
        }
    }

    fn partition_index(&self, val: RouteVal<'_>, num_parts: usize) -> Option<usize> {
        if num_parts < 2 {
            return None;
        }
        let h = self.hash_value(val)?;
        Some(h as usize % num_parts)
    }
}

#[derive(Debug, Clone)]
enum RangeBounds {
    Bytes(Vec<Option<Vec<u8>>>),
    SignedInt(Vec<Option<i64>>),
    UnsignedInt(Vec<Option<u64>>),
}

#[derive(Debug, Clone)]
struct RangeColumnsPartition {
    col: KeyPartition,
    bounds: RangeBounds,
}

impl RangeColumnsPartition {
    fn partition_index(&self, val: RouteVal<'_>) -> Option<usize> {
        match &self.bounds {
            RangeBounds::Bytes(bounds) => {
                let b = self.col.validate_bytes(val)?;
                if self.col.kind.is_pad_space() && b.iter().any(|&c| c < b' ') {
                    return None;
                }
                let idx = bounds.partition_point(|bound| match bound {
                    Some(lim) => b >= lim.as_slice(),
                    None => false,
                });
                (idx < bounds.len()).then_some(idx)
            }
            RangeBounds::SignedInt(bounds) => {
                let KeyColKind::SignedInt { min, max } = self.col.kind else {
                    return None;
                };
                let v = val.as_i64()?;
                if v < min || v > max {
                    return None;
                }
                let idx = bounds.partition_point(|bound| match bound {
                    Some(lim) => v >= *lim,
                    None => false,
                });
                (idx < bounds.len()).then_some(idx)
            }
            RangeBounds::UnsignedInt(bounds) => {
                let KeyColKind::UnsignedInt { max } = self.col.kind else {
                    return None;
                };
                let u = match val {
                    RouteVal::Uint(u) => u,
                    RouteVal::Int(v) => u64::try_from(v).ok()?,
                    RouteVal::Bytes(_) => return None,
                };
                if u > max {
                    return None;
                }
                let idx = bounds.partition_point(|bound| match bound {
                    Some(lim) => u >= *lim,
                    None => false,
                });
                (idx < bounds.len()).then_some(idx)
            }
        }
    }
}

fn fmt_u64_stack(mut v: u64, buf: &mut [u8; 24]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + u8::try_from(v % 10).unwrap_or(0);
        v /= 10;
        if v == 0 {
            break;
        }
    }
    &buf[i..]
}

fn fmt_i64_stack(v: i64, buf: &mut [u8; 24]) -> &[u8] {
    let neg = v < 0;
    let mag = v.unsigned_abs();
    let mut i = buf.len();
    let mut rem = mag;
    loop {
        i -= 1;
        buf[i] = b'0' + u8::try_from(rem % 10).unwrap_or(0);
        rem /= 10;
        if rem == 0 {
            break;
        }
    }
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    &buf[i..]
}

fn find_region<'a>(regions: &'a [Region], key: &[u8]) -> Option<&'a Region> {
    let idx = regions.partition_point(|r| r.start.as_slice() <= key);
    let r = regions.get(idx.checked_sub(1)?)?;
    (r.end.is_empty() || key < r.end.as_slice()).then_some(r)
}

fn find_val<'a>(
    col: &str,
    offset: usize,
    named: &[(&str, RouteVal<'a>)],
    positional: &[(usize, RouteVal<'a>)],
) -> Option<RouteVal<'a>> {
    if let Some((_, v)) = named.iter().find(|(c, _)| *c == col) {
        return Some(*v);
    }
    if offset != usize::MAX
        && let Some((_, v)) = positional.iter().find(|(o, _)| *o == offset)
    {
        return Some(*v);
    }
    None
}

impl Physical {
    fn single_leader(&self) -> Option<u64> {
        let mut leaders = self.regions.iter().map(|r| r.leader_store);
        let first = leaders.next().filter(|l| *l != 0)?;
        leaders.all(|l| l == first).then_some(first)
    }
}

#[derive(Debug, Clone)]
struct TableRoute {
    handle_col: Option<ColRef>,
    hash_partition_col: Option<ColRef>,
    key_partition: Option<KeyPartition>,
    range_columns_partition: Option<RangeColumnsPartition>,
    common_handle_prefix: Option<KeyPartition>,
    physicals: Vec<Physical>,
    /// Leader store when every Region of every physical table has the same
    /// leader (table / partition affinity), else 0.
    table_leader: u64,
    meta_at: Instant,
    /// Monotonic generation assigned before fetching this snapshot; stale
    /// refreshes with `generation <= current.generation` are discarded.
    generation: u64,
    /// Monotonic milliseconds since `Router::started_at` when this table was
    /// last looked up, used for lock-free idle TTL and LRU eviction (`R5`).
    last_used_ms: Arc<AtomicU64>,
}

impl TableRoute {
    fn select_partition(
        &self,
        named: &[(&str, RouteVal<'_>)],
        positional: &[(usize, RouteVal<'_>)],
    ) -> Option<&Physical> {
        let n = self.physicals.len();
        if n < 2 {
            return None;
        }
        if let Some(kp) = &self.key_partition
            && let Some(v) = find_val(&kp.column, kp.col_offset, named, positional)
            && let Some(idx) = kp.partition_index(v, n)
        {
            return self.physicals.get(idx);
        }
        if let Some(rc) = &self.range_columns_partition
            && let Some(v) = find_val(&rc.col.column, rc.col.col_offset, named, positional)
            && let Some(idx) = rc.partition_index(v)
        {
            return self.physicals.get(idx);
        }
        if let Some(hc) = &self.hash_partition_col
            && let Some(v) =
                find_val(&hc.name, hc.offset, named, positional).and_then(RouteVal::as_i64)
            && let Ok(n_i64) = i64::try_from(n)
            && let Ok(idx) = usize::try_from((v % n_i64).abs())
        {
            return self.physicals.get(idx);
        }
        None
    }

    fn select_hash_partition(&self, named: &[(&str, RouteVal<'_>)]) -> Option<&Physical> {
        let n = self.physicals.len();
        if n < 2 {
            return None;
        }
        let hc = self.hash_partition_col.as_ref()?;
        let v = named
            .iter()
            .find(|(c, _)| *c == hc.name)
            .and_then(|(_, v)| v.as_i64())?;
        let n_i64 = i64::try_from(n).ok()?;
        let idx = usize::try_from((v % n_i64).abs()).ok()?;
        self.physicals.get(idx)
    }

    fn point_store(
        &self,
        keyspace_id: Option<u32>,
        named: &[(&str, RouteVal<'_>)],
        positional: &[(usize, RouteVal<'_>)],
    ) -> Option<u64> {
        let physical = if self.physicals.len() == 1 {
            self.physicals.first()
        } else {
            self.select_partition(named, positional)
        }?;
        if let Some(h) = &self.handle_col
            && let Some(handle) =
                find_val(&h.name, h.offset, named, positional).and_then(RouteVal::as_i64)
            && (!h.unsigned || handle >= 0)
        {
            let k = keycodec::encode_region_key(
                keyspace_id,
                &keycodec::record_key(physical.id, handle),
            );
            if let Some(r) = find_region(&physical.regions, &k)
                && r.leader_store != 0
            {
                return Some(r.leader_store);
            }
        }
        if let Some(ch) = &self.common_handle_prefix
            && let Some(bytes) = find_val(&ch.column, ch.col_offset, named, positional)
                .and_then(|v| ch.validate_bytes(v))
        {
            let (lo, hi) = keycodec::common_handle_bytes_prefix_range_with_keyspace(
                keyspace_id,
                physical.id,
                bytes,
            );
            if let Some(r) = find_region(&physical.regions, &lo)
                && r.leader_store != 0
                && (r.end.is_empty() || hi.as_slice() <= r.end.as_slice())
            {
                return Some(r.leader_store);
            }
        }
        None
    }
}

#[derive(Default)]
struct State {
    backends: Vec<Backend>,
    backends_gen: u64,
    tables: HashMap<String, HashMap<String, TableRoute>>,
}

/// Why a statement went to the backend it went to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Region of the row selected by its integer handle.
    Point,
    /// The single leader of an affinity table / partition.
    Table,
    /// The single leader of the hash partition selected by an equality on
    /// the partition column (partition groups: partition i of every member
    /// table shares one Region).
    Partition,
    /// No locality information; the current backend is kept.
    Default,
}

/// Resolved locality target for a statement before switch evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteTarget {
    /// Open (non-draining) backend owning the resolved locality target.
    Open(String),
    /// Resolved locality target whose backend is currently draining.
    Draining(String),
    /// No locality target could be resolved.
    None,
}

/// Prometheus-style counters.
#[derive(Default)]
pub struct Counters {
    /// Routes by point key.
    pub route_point: AtomicU64,
    /// Routes by table leader.
    pub route_table: AtomicU64,
    /// Routes by the hash partition of an equality on the partition column.
    pub route_partition: AtomicU64,
    /// Statements without locality information.
    pub route_default: AtomicU64,
    /// Backend switches to a connection that was already in sync.
    pub switch_warm: AtomicU64,
    /// Switches to an open connection that only needed pipelined catch-up
    /// statements (`DO LAST_INSERT_ID(n)`, `COM_SET_OPTION`), or, on a server
    /// without `tidb_one_found_rows`, a `FOUND_ROWS()` update before it.
    pub switch_delta: AtomicU64,
    /// Switches that re-synchronized an open connection
    /// (`SHOW SESSION_STATES`, then `COM_RESET_CONNECTION` + `SET SESSION_STATES`).
    pub switch_migrate: AtomicU64,
    /// Switches that had to open and authenticate a new connection.
    pub switch_dial: AtomicU64,
    /// Failed switches (the session stayed on its backend).
    pub switch_failed: AtomicU64,
    /// Switches skipped because the session holds unmigratable state.
    pub switch_pinned: AtomicU64,
    /// Switches skipped for unverified prepared statement state.
    pub switch_prepare_unknown: AtomicU64,
    /// Successful full restores of binary statements.
    pub prepare_restore_ok: AtomicU64,
    /// Failed restores for which the partial target was retired.
    pub prepare_restore_failed: AtomicU64,
    /// Switches skipped because a switch to the same backend failed recently.
    pub switch_backoff: AtomicU64,
    /// Prepared statements a switch prepared on a warm connection instead of
    /// migrating the session.
    pub lazy_prepare: AtomicU64,
    /// Switches skipped because the statement reads the previous statement's
    /// results (`ROW_COUNT()`, `FOUND_ROWS()`, warnings).
    pub switch_prev_dependent: AtomicU64,
    /// Switches skipped because the candidate backend is draining.
    pub switch_draining: AtomicU64,
    /// Transaction handoffs skipped because the first statement or target is
    /// ineligible for handoff (cursor, multi-statement, non-DML, or no handoff support).
    pub switch_handoff_ineligible: AtomicU64,
    /// Duration of switches by kind (see `SWITCH_KINDS`).
    pub switch_seconds: [Histogram; 4],
    /// Round trips added on the critical path by switches.
    pub switch_round_trips: AtomicU64,
    /// Session-state changes reported by tidb-one session tracking.
    pub state_changed: AtomicU64,
    /// `KILL` statements rewritten to the connection that runs the session.
    pub kill_rewritten: AtomicU64,
    /// Session-state verifications that matched.
    pub verify_ok: AtomicU64,
    /// Session-state verifications that did not match.
    pub verify_mismatch: AtomicU64,
    /// Open backend connections.
    pub backend_conns: AtomicI64,
    /// Boundary or first-in-transaction statements that resolved a locality
    /// candidate backend (before switch/skip/fallback evaluation).
    pub txn_candidate: AtomicU64,
    /// Transactions whose first statement actually executed on the routed
    /// locality target (`txn_exec_switched + txn_exec_local`).
    pub txn_routed: AtomicU64,
    /// Transactions executed on the routed target after a confirmed switch or handoff.
    pub txn_exec_switched: AtomicU64,
    /// Transactions executed on the routed target because `cur` was already local.
    pub txn_exec_local: AtomicU64,
    /// Transactions that had a remote locality candidate but executed on `cur`
    /// after a skipped or failed switch/handoff.
    pub txn_exec_fallback: AtomicU64,
    /// Boundary or first-in-transaction statements without a locality candidate.
    pub txn_exec_unrouted: AtomicU64,
    /// Explicit transactions moved with their start TS to the backend of
    /// their first statement.
    pub txn_handoff: AtomicU64,
    /// A BEGIN timestamp was part of a larger command response.
    pub handoff_multi_result: AtomicU64,
    /// Transaction handoffs that failed; the transaction stayed where it began.
    pub txn_handoff_failed: AtomicU64,
    /// Client connections accepted.
    pub connections: AtomicU64,
    /// Backends that could not be reached for a new session (dial or
    /// greeting failed); the session tried another backend.
    pub handshake_backend_failed: AtomicU64,
    /// New sessions that failed before or during authentication.
    pub handshake_failed: AtomicU64,
    /// Sessions ended by an error on the client or a backend connection.
    pub session_errors: AtomicU64,
    /// Sessions moved off a draining backend.
    pub drain_moved: AtomicU64,
    /// Failed `accept()` calls on the `MySQL` or status listener (retried).
    pub accept_errors: AtomicU64,
    /// Idle backend connections found closed by the server (for example
    /// `wait_timeout`) when a session switched back to them; replaced by a
    /// new connection instead of receiving the statement.
    pub stale_conns: AtomicU64,
    /// Table routes evicted due to idle TTL or cache capacity (`R5`).
    pub tables_evicted: AtomicU64,
}

/// Switch kinds, index into `Counters::switch_seconds`.
pub const SWITCH_KINDS: [&str; 4] = ["warm", "delta", "migrate", "dial"];

/// Finite enum of reasons why a candidate backend switch or handoff was skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchSkipReason {
    /// Session holds unmigratable state (temporary table, lock, cursor, long data, one-shot txn).
    Unmigratable,
    /// Statement reads previous-statement result state (`ROW_COUNT()`, `FOUND_ROWS()`, warnings).
    PrevDependent,
    /// Target backend failed a switch recently and is in backoff.
    Backoff,
    /// Prepared statement parser context is not yet known.
    PrepareContextUnknown,
    /// Target backend is marked draining.
    Draining,
    /// Explicit-transaction first statement or target is ineligible for handoff.
    HandoffIneligible,
}

impl SwitchSkipReason {
    /// Canonical Prometheus `reason` label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unmigratable => "unmigratable",
            Self::PrevDependent => "prev_dependent",
            Self::Backoff => "backoff",
            Self::PrepareContextUnknown => "prepare_context_unknown",
            Self::Draining => "draining",
            Self::HandoffIneligible => "handoff_ineligible",
        }
    }
}

impl Counters {
    /// Increments the counter for `reason`.
    pub fn record_switch_skip(&self, reason: SwitchSkipReason) {
        let counter = match reason {
            SwitchSkipReason::Unmigratable => &self.switch_pinned,
            SwitchSkipReason::PrevDependent => &self.switch_prev_dependent,
            SwitchSkipReason::Backoff => &self.switch_backoff,
            SwitchSkipReason::PrepareContextUnknown => &self.switch_prepare_unknown,
            SwitchSkipReason::Draining => &self.switch_draining,
            SwitchSkipReason::HandoffIneligible => &self.switch_handoff_ineligible,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// A fixed-bucket latency histogram.
#[derive(Default)]
pub struct Histogram {
    buckets: [AtomicU64; 12],
    sum_us: AtomicU64,
    count: AtomicU64,
}

const BUCKETS_US: [u64; 12] = [
    25,
    50,
    100,
    200,
    400,
    800,
    1_600,
    3_200,
    6_400,
    12_800,
    51_200,
    u64::MAX,
];

impl Histogram {
    /// Records one observation.
    pub fn observe(&self, d: Duration) {
        let us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        let i = BUCKETS_US
            .iter()
            .position(|&b| us <= b)
            .unwrap_or(BUCKETS_US.len() - 1);
        self.buckets[i].fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(us, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    fn render(&self, out: &mut String, name: &str, label: &str) {
        let mut acc = 0;
        for (i, b) in BUCKETS_US.iter().enumerate() {
            acc += self.buckets[i].load(Ordering::Relaxed);
            let le = if *b == u64::MAX {
                "+Inf".to_owned()
            } else {
                format!("{}", Duration::from_micros(*b).as_secs_f64())
            };
            let _ = writeln!(out, "{name}_bucket{{{label},le=\"{le}\"}} {acc}");
        }
        let sum = Duration::from_micros(self.sum_us.load(Ordering::Relaxed)).as_secs_f64();
        let _ = writeln!(out, "{name}_sum{{{label}}} {sum}");
        let _ = writeln!(
            out,
            "{name}_count{{{label}}} {}",
            self.count.load(Ordering::Relaxed)
        );
    }
}

/// Session behavior switches, from the command line.
#[derive(Debug, Clone)]
pub struct SessionOptions {
    /// Enable tidb-one session tracking on backend connections.
    pub session_track: bool,
    /// Move an explicit transaction with its start TS to the backend of its
    /// first statement (needs session tracking).
    pub txn_handoff: bool,
    /// After every switch, compare `SHOW SESSION_STATES` of the old and the new
    /// connection (testing only; adds round trips).
    pub verify_session_states: bool,
    /// TLS identities and trust roots loaded before listening.
    pub tls: TlsConfig,
    /// Optional API v2 transactional keyspace ID (`None` for API v1).
    pub keyspace_id: Option<u32>,
    /// Maximum cached table routes retained before LRU eviction.
    pub max_cached_tables: usize,
    /// Idle duration after which an unreferenced table route is evicted (`Duration::ZERO` disables TTL).
    pub table_idle_ttl: Duration,
    /// Maximum number of concurrent table refreshes per refresh cycle.
    pub refresh_concurrency: usize,
    /// Maximum number of already-cached tables refreshed per tick (round-robin).
    pub max_tables_per_refresh: usize,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            session_track: true,
            txn_handoff: true,
            verify_session_states: false,
            tls: TlsConfig::default(),
            keyspace_id: None,
            max_cached_tables: DEFAULT_MAX_CACHED_TABLES,
            table_idle_ttl: DEFAULT_TABLE_IDLE_TTL,
            refresh_concurrency: DEFAULT_REFRESH_CONCURRENCY,
            max_tables_per_refresh: DEFAULT_MAX_TABLES_PER_REFRESH,
        }
    }
}

/// Shared routing table.
pub struct Router {
    seeds: Vec<String>,
    pd: Vec<String>,
    /// Try the last healthy PD first when refreshing the next table.
    preferred_pd: AtomicUsize,
    state: RwLock<State>,
    wanted: RwLock<HashSet<(String, String)>>,
    rr: AtomicUsize,
    /// Monotonic origin for lock-free per-table `last_used_ms` timestamps.
    started_at: Instant,
    /// Round-robin cursor into cached tables when `len > max_tables_per_refresh`.
    refresh_cursor: AtomicUsize,
    /// Round-robin starting index across `/status` probe rounds so tail backends
    /// cannot starve when earlier backends stall past `PROBE_ROUND_TIMEOUT`.
    probe_cursor: AtomicUsize,
    /// Monotonic generation counter for topology (`/info/all`) snapshots.
    topology_gen: AtomicU64,
    /// Monotonic generation counter for per-table route snapshots.
    table_gen: AtomicU64,
    /// Notifies the probe loop immediately when initial backend discovery completes.
    topology_notify: watch::Sender<u64>,
    /// Drain state by SQL address.
    drains: Mutex<HashMap<String, Drain>>,
    /// Number of draining SQL addresses, for a lock-free check per command.
    draining: AtomicUsize,
    /// Bumped whenever the set of draining backends changes; sessions watch it.
    drain_epoch: watch::Sender<u64>,
    /// Open backend connections by SQL address.
    conns: Mutex<HashMap<String, Arc<AtomicI64>>>,
    /// Counters exported on the status port.
    pub counters: Counters,
    /// Session behavior.
    pub options: SessionOptions,
}

impl Router {
    /// Creates a router that discovers backends through the `TiDB` status
    /// addresses `seeds` and Regions through PD.
    #[must_use]
    pub fn new(seeds: Vec<String>, pd: Vec<String>) -> Arc<Self> {
        Self::with_options(seeds, pd, SessionOptions::default())
    }

    /// Like `new`, with explicit session options.
    #[must_use]
    pub fn with_options(seeds: Vec<String>, pd: Vec<String>, options: SessionOptions) -> Arc<Self> {
        Arc::new(Self {
            seeds,
            pd,
            preferred_pd: AtomicUsize::new(0),
            state: RwLock::new(State::default()),
            wanted: RwLock::new(HashSet::new()),
            rr: AtomicUsize::new(0),
            started_at: Instant::now(),
            refresh_cursor: AtomicUsize::new(0),
            probe_cursor: AtomicUsize::new(0),
            topology_gen: AtomicU64::new(0),
            table_gen: AtomicU64::new(0),
            topology_notify: watch::channel(0).0,
            drains: Mutex::new(HashMap::new()),
            draining: AtomicUsize::new(0),
            drain_epoch: watch::channel(0).0,
            conns: Mutex::new(HashMap::new()),
            counters: Counters::default(),
            options,
        })
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Current backends.
    pub fn backends(&self) -> Vec<Backend> {
        self.state
            .read()
            .map(|s| s.backends.clone())
            .unwrap_or_default()
    }

    /// Replaces the backend list with servers at `sql_addrs` (tests only).
    fn next_topology_gen(&self) -> u64 {
        self.topology_gen.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn next_table_gen(&self) -> u64 {
        self.table_gen.fetch_add(1, Ordering::Relaxed) + 1
    }

    #[cfg(test)]
    pub(crate) fn set_backends_for_test(&self, sql_addrs: &[&str]) {
        let seq_gen = self.next_topology_gen();
        if let Ok(mut s) = self.state.write() {
            s.backends_gen = seq_gen;
            s.backends = sql_addrs
                .iter()
                .map(|a| Backend {
                    sql_addr: (*a).into(),
                    status_addr: String::new(),
                    store_id: 0,
                })
                .collect();
        }
    }

    /// Seeds backends and one table route from schema JSON (tests only).
    #[cfg(test)]
    pub(crate) fn seed_table_for_test(
        &self,
        backends: &[(&str, u64)],
        db: &str,
        table: &str,
        meta: &Json,
        partition_leaders: &[u64],
    ) -> io::Result<()> {
        let parsed = parse_table_meta(meta)?;
        let mut s = self
            .state
            .write()
            .map_err(|_| io::Error::other("router state"))?;
        s.backends = backends
            .iter()
            .map(|&(addr, store_id)| Backend {
                sql_addr: addr.into(),
                status_addr: String::new(),
                store_id,
            })
            .collect();
        let physicals = parsed
            .physical_ids
            .into_iter()
            .zip(partition_leaders.iter().copied())
            .map(|(id, leader_store)| Physical {
                id,
                regions: vec![Region {
                    start: vec![],
                    end: vec![],
                    leader_store,
                }],
            })
            .collect::<Vec<_>>();
        // Like `refresh_table`: one leader for every Region leads the table.
        let first = partition_leaders.first().copied().unwrap_or(0);
        let table_leader = if partition_leaders.iter().all(|&l| l == first) {
            first
        } else {
            0
        };
        s.tables.entry(db.into()).or_default().insert(
            table.into(),
            TableRoute {
                handle_col: parsed.handle_col,
                hash_partition_col: parsed.hash_partition_col,
                key_partition: parsed.key_partition,
                range_columns_partition: parsed.range_columns_partition,
                common_handle_prefix: parsed.common_handle_prefix,
                physicals,
                table_leader,
                meta_at: Instant::now(),
                generation: self.next_table_gen(),
                last_used_ms: Arc::new(AtomicU64::new(self.now_ms())),
            },
        );
        Ok(())
    }

    /// Picks the backend of a new connection (round robin over the backends
    /// that are not draining; any backend if all are).
    pub fn pick_default(&self) -> Option<String> {
        let mut backends = self.backends();
        if backends.is_empty() {
            return None;
        }
        if self.any_draining() {
            let open: Vec<Backend> = backends
                .iter()
                .filter(|b| !self.is_draining(&b.sql_addr))
                .cloned()
                .collect();
            if !open.is_empty() {
                backends = open;
            }
        }
        let i = self.rr.fetch_add(1, Ordering::Relaxed) % backends.len();
        Some(backends[i].sql_addr.clone())
    }

    /// Like `pick_default`, but never a draining backend.
    pub fn pick_open(&self) -> Option<String> {
        self.pick_default().filter(|a| !self.is_draining(a))
    }

    /// Whether any backend is draining (one atomic load).
    pub fn any_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire) > 0
    }

    /// Fast check when `sql_addr` is already known to be present in `state.backends`.
    #[inline]
    fn is_marked_draining(&self, sql_addr: &str) -> bool {
        self.any_draining()
            && self
                .drains
                .lock()
                .is_ok_and(|d| d.get(sql_addr).is_some_and(Drain::active))
    }

    /// Whether sessions must leave the backend at `sql_addr`: it is draining,
    /// or it is no longer in `/info/all`.
    pub fn is_draining(&self, sql_addr: &str) -> bool {
        if self.is_marked_draining(sql_addr) {
            return true;
        }
        self.state.read().is_ok_and(|s| {
            !s.backends.is_empty() && !s.backends.iter().any(|b| b.sql_addr == sql_addr)
        })
    }

    /// Receives a new value whenever the set of draining backends changes.
    pub fn subscribe_drain(&self) -> watch::Receiver<u64> {
        self.drain_epoch.subscribe()
    }

    fn update_drain(&self, sql_addr: &str, f: impl FnOnce(&mut Drain)) {
        let Ok(mut drains) = self.drains.lock() else {
            return;
        };
        let d = drains.entry(sql_addr.to_owned()).or_default();
        let was = d.active();
        f(d);
        let now = d.active();
        if now && !was {
            d.since = Some(Instant::now());
        } else if !now {
            d.since = None;
        }
        if !now && d.failures == 0 {
            drains.remove(sql_addr);
        }
        let n = drains.values().filter(|d| d.active()).count();
        self.draining.store(n, Ordering::Release);
        drop(drains);
        if now != was {
            eprintln!(
                "locality-router: backend {sql_addr} {}",
                if now { "draining" } else { "open" }
            );
            self.drain_epoch.send_modify(|e| *e += 1);
        }
    }

    /// Starts draining `sql_addr` on an operator's request.
    pub fn drain(&self, sql_addr: &str) {
        self.update_drain(sql_addr, |d| d.api = true);
    }

    /// Ends an operator's drain of `sql_addr`. A backend whose probe fails
    /// keeps draining until it is healthy again. A drain also ends when the
    /// backend becomes unhealthy and then healthy again (it restarted), so a
    /// node restarted without a `resume` call does not stay drained.
    pub fn resume(&self, sql_addr: &str) {
        self.update_drain(sql_addr, |d| d.api = false);
    }

    /// Counter of open connections to `sql_addr`, shared by the sessions.
    pub fn conn_counter(&self, sql_addr: &str) -> Arc<AtomicI64> {
        self.conns.lock().map_or_else(
            |_| Arc::new(AtomicI64::new(0)),
            |mut c| Arc::clone(c.entry(sql_addr.to_owned()).or_default()),
        )
    }

    fn conn_count(&self, sql_addr: &str) -> i64 {
        self.conns.lock().map_or(0, |c| {
            c.get(sql_addr).map_or(0, |n| n.load(Ordering::Relaxed))
        })
    }

    /// Backends with their drain state and open connections, for
    /// `GET /api/backends`. Draining addresses that left `/info/all` are
    /// included until their last connection closes.
    pub fn backends_json(&self) -> Json {
        let backends = self.backends();
        let drains = self.drains.lock().map(|d| d.clone()).unwrap_or_default();
        let mut addrs: Vec<String> = backends.iter().map(|b| b.sql_addr.clone()).collect();
        for a in drains.keys() {
            if !addrs.contains(a) {
                addrs.push(a.clone());
            }
        }
        if let Ok(c) = self.conns.lock() {
            for (a, n) in c.iter() {
                if n.load(Ordering::Relaxed) > 0 && !addrs.contains(a) {
                    addrs.push(a.clone());
                }
            }
        }
        addrs.sort();
        let list: Vec<Json> = addrs
            .iter()
            .map(|a| {
                let b = backends.iter().find(|b| &b.sql_addr == a);
                let d = drains.get(a).cloned().unwrap_or_default();
                json!({
                    "addr": a,
                    "status_addr": b.map(|b| b.status_addr.clone()),
                    "store_id": b.map_or(0, |b| b.store_id),
                    "registered": b.is_some(),
                    "draining": self.is_draining(a),
                    "drain_requested": d.api,
                    "healthy": !d.unhealthy,
                    "draining_seconds": d.since.map(|t| t.elapsed().as_secs_f64()),
                    "connections": self.conn_count(a),
                })
            })
            .collect();
        Json::Array(list)
    }

    fn apply_probe_outcome(&self, addr: &str, ok: bool) {
        self.update_drain(addr, |d| {
            if ok {
                if d.unhealthy {
                    // The backend went away and came back: it restarted,
                    // which ends a drain requested for the restart.
                    d.api = false;
                }
                d.failures = 0;
                d.unhealthy = false;
            } else {
                d.failures += 1;
                if d.failures >= PROBE_FAILURES {
                    d.unhealthy = true;
                }
            }
        });
    }

    /// Probes `/status` of every backend once with bounded concurrency and a
    /// bounded round deadline. Once less than `probe_timeout` remains before
    /// the round deadline, no additional probes are started, and the next round
    /// resumes at the first backend whose probe did not complete so no tail
    /// slice starves or suffers false deadline failures.
    async fn probe_backends(&self) {
        self.probe_backends_bounded(PROBE_TIMEOUT, PROBE_ROUND_TIMEOUT, MAX_PROBE_CONCURRENCY)
            .await;
    }

    async fn probe_backends_bounded(
        &self,
        probe_timeout: Duration,
        round_timeout: Duration,
        max_concurrency: usize,
    ) {
        let probeable: Vec<Backend> = self
            .backends()
            .into_iter()
            .filter(|b| !b.status_addr.is_empty())
            .collect();
        if probeable.is_empty() {
            return;
        }
        let n = probeable.len();
        let max_conc = max_concurrency.max(1);
        let start = self.probe_cursor.load(Ordering::Relaxed) % n;
        let round_deadline = TokioInstant::now() + round_timeout;
        let mut completed = vec![false; n];
        let mut inflight: HashMap<usize, (String, TokioInstant)> = HashMap::new();
        let _ = timeout_at(round_deadline, async {
            let mut probes: tokio::task::JoinSet<(usize, String, bool)> =
                tokio::task::JoinSet::new();
            for offset in 0..n {
                while probes.len() >= max_conc {
                    if let Some(Ok((done_off, addr, ok))) = probes.join_next().await {
                        inflight.remove(&done_off);
                        completed[done_off] = true;
                        self.apply_probe_outcome(&addr, ok);
                    }
                }
                if offset >= max_conc && TokioInstant::now() + probe_timeout > round_deadline {
                    break;
                }
                let b = &probeable[(start + offset) % n];
                let addr = b.sql_addr.clone();
                let status_addr = b.status_addr.clone();
                let tls = self.options.tls.cluster.clone();
                inflight.insert(offset, (addr.clone(), TokioInstant::now()));
                probes.spawn(async move {
                    let ok = matches!(
                        timeout(
                            probe_timeout,
                            http_get(&status_addr, "/status", tls.as_ref())
                        )
                        .await,
                        Ok(Ok(_))
                    );
                    (offset, addr, ok)
                });
            }
            while let Some(res) = probes.join_next().await {
                if let Ok((done_off, addr, ok)) = res {
                    inflight.remove(&done_off);
                    completed[done_off] = true;
                    self.apply_probe_outcome(&addr, ok);
                }
            }
        })
        .await;
        let ended_at = TokioInstant::now();
        for (off, (addr, spawned_at)) in inflight {
            if ended_at.saturating_duration_since(spawned_at) >= probe_timeout {
                completed[off] = true;
                self.apply_probe_outcome(&addr, false);
            }
        }
        let advance = completed.iter().position(|&done| !done).unwrap_or(n);
        self.probe_cursor
            .store((start + advance) % n, Ordering::Relaxed);
    }

    /// Routes one statement against cached table metadata in a single lock
    /// acquisition, trying partition routing (`KEY`, `RANGE COLUMNS`, `HASH`),
    /// row/prefix point routing (`IntHandle` or `CommonHandle`), and
    /// single-leader table routing in order. Increments the route counters
    /// exactly once per statement.
    pub fn route_statement(
        &self,
        default_db: Option<&str>,
        table: (Option<&str>, &str),
        join_tables: &[(Option<&str>, &str)],
        named: &[(&str, RouteVal<'_>)],
        positional: &[(usize, RouteVal<'_>)],
    ) -> (Option<String>, Reason) {
        let (target, reason) =
            self.route_statement_target(default_db, table, join_tables, named, positional);
        let addr = match target {
            RouteTarget::Open(a) => Some(a),
            RouteTarget::Draining(_) | RouteTarget::None => None,
        };
        (addr, reason)
    }

    /// Like [`Router::route_statement`], but distinguishes an unresolved target
    /// ([`RouteTarget::None`]) from a resolved locality target whose backend is
    /// currently draining ([`RouteTarget::Draining`]) so callers can record
    /// `switch_skipped_total{reason="draining"}` while keeping `route_default`.
    pub fn route_statement_target(
        &self,
        default_db: Option<&str>,
        table: (Option<&str>, &str),
        join_tables: &[(Option<&str>, &str)],
        named: &[(&str, RouteVal<'_>)],
        positional: &[(usize, RouteVal<'_>)],
    ) -> (RouteTarget, Reason) {
        let Ok(state) = self.state.read() else {
            return (RouteTarget::None, Reason::Default);
        };
        let primary_db = table.0.or(default_db);
        let primary = primary_db.and_then(|db| state.tables.get(db).and_then(|t| t.get(table.1)));
        let now_ms = self.now_ms();
        if let Some(route) = primary {
            route.last_used_ms.store(now_ms, Ordering::Relaxed);
        }
        let missing_primary = primary_db.is_some() && primary.is_none();
        let mut missing_joins: Vec<(String, String)> = Vec::new();
        let mut store = 0u64;
        let mut reason = Reason::Default;

        if join_tables.is_empty() {
            if let Some(route) = primary
                && let Some(s) = route
                    .select_partition(named, positional)
                    .and_then(Physical::single_leader)
            {
                store = s;
                reason = Reason::Partition;
            }
        } else {
            if let Some(route) = primary
                && let Some(s) = route
                    .select_hash_partition(named)
                    .and_then(Physical::single_leader)
            {
                store = s;
                reason = Reason::Partition;
            }
            if store == 0 {
                for &(jdb, jtbl) in join_tables {
                    let Some(db) = jdb.or(default_db) else {
                        continue;
                    };
                    if let Some(route) = state.tables.get(db).and_then(|t| t.get(jtbl)) {
                        route.last_used_ms.store(now_ms, Ordering::Relaxed);
                        if let Some(s) = route
                            .select_hash_partition(named)
                            .and_then(Physical::single_leader)
                        {
                            store = s;
                            reason = Reason::Partition;
                            break;
                        }
                    } else {
                        missing_joins.push((db.to_owned(), jtbl.to_owned()));
                    }
                }
            }
        }

        if store == 0
            && let Some(route) = primary
        {
            if let Some(s) = route.point_store(self.options.keyspace_id, named, positional) {
                store = s;
                reason = Reason::Point;
            } else if route.table_leader != 0 {
                store = route.table_leader;
                reason = Reason::Table;
            }
        }

        let addr = (store != 0)
            .then(|| {
                state
                    .backends
                    .iter()
                    .find(|b| b.store_id == store)
                    .map(|b| b.sql_addr.clone())
            })
            .flatten();
        drop(state);

        if (missing_primary || !missing_joins.is_empty())
            && let Ok(mut w) = self.wanted.write()
        {
            if missing_primary && let Some(db) = primary_db {
                want(&mut w, (db.to_owned(), table.1.to_owned()));
            }
            for item in missing_joins {
                want(&mut w, item);
            }
        }

        let (target, out_reason) = match addr {
            Some(a) if self.is_marked_draining(&a) => (RouteTarget::Draining(a), Reason::Default),
            Some(a) => (RouteTarget::Open(a), reason),
            None => (RouteTarget::None, Reason::Default),
        };
        let counter = match (&target, out_reason) {
            (RouteTarget::Open(_), Reason::Partition) => &self.counters.route_partition,
            (RouteTarget::Open(_), Reason::Point) => &self.counters.route_point,
            (RouteTarget::Open(_), Reason::Table) => &self.counters.route_table,
            _ => &self.counters.route_default,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        (target, out_reason)
    }

    /// Finds the backend next to the leader of the row `handle` of `db.table`,
    /// or of the whole table when it has a single leader.
    pub fn locate(
        &self,
        db: &str,
        table: &str,
        point: Option<(&str, i64)>,
    ) -> (Option<String>, Reason) {
        let Ok(state) = self.state.read() else {
            return (None, Reason::Default);
        };
        let Some(route) = state.tables.get(db).and_then(|t| t.get(table)) else {
            drop(state);
            if let Ok(mut w) = self.wanted.write() {
                want(&mut w, (db.to_owned(), table.to_owned()));
            }
            self.counters.route_default.fetch_add(1, Ordering::Relaxed);
            return (None, Reason::Default);
        };
        route.last_used_ms.store(self.now_ms(), Ordering::Relaxed);
        let mut store = 0;
        let mut reason = Reason::Default;
        if let Some((col, handle)) = point
            && route.handle_col.as_ref().map(|h| h.name.as_str()) == Some(col)
        {
            let physical = if route.physicals.len() > 1 {
                if route.hash_partition_col.as_ref().map(|h| h.name.as_str()) == Some(col) {
                    let n = i64::try_from(route.physicals.len()).unwrap_or(i64::MAX);
                    route
                        .physicals
                        .get(usize::try_from((handle % n).abs()).unwrap_or(0))
                } else {
                    None
                }
            } else {
                route.physicals.first()
            };
            if let Some(p) = physical {
                let k = keycodec::encode_region_key(
                    self.options.keyspace_id,
                    &keycodec::record_key(p.id, handle),
                );
                if let Some(r) = find_region(&p.regions, &k) {
                    store = r.leader_store;
                    reason = Reason::Point;
                }
            }
        }
        if store == 0 && route.table_leader != 0 {
            store = route.table_leader;
            reason = Reason::Table;
        }
        let addr = (store != 0)
            .then(|| {
                state
                    .backends
                    .iter()
                    .find(|b| b.store_id == store)
                    .map(|b| b.sql_addr.clone())
            })
            .flatten();
        drop(state);
        // A draining backend gets no new transactions; the leader is about to
        // move anyway (TiUP evicts leaders before it drains). `addr` came from
        // `state.backends`, so only the drain map needs to be checked.
        let addr = addr.filter(|a| !self.is_marked_draining(a));
        let counter = match (addr.is_some(), reason) {
            (true, Reason::Point) => &self.counters.route_point,
            (true, Reason::Table) => &self.counters.route_table,
            _ => &self.counters.route_default,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        if addr.is_none() {
            reason = Reason::Default;
        }
        (addr, reason)
    }

    /// Backend of the hash partition of `db.table` selected by `col = value`,
    /// when `col` is the table's HASH partition column and every Region of
    /// that partition has the same leader. Only counts a route when it finds
    /// one: the caller falls back to [`Router::locate`]'s answer otherwise.
    #[must_use]
    pub fn locate_partition(&self, db: &str, table: &str, col: &str, value: i64) -> Option<String> {
        self.partition_backend(db, table, |route| {
            if route.hash_partition_col.as_ref().map(|h| h.name.as_str()) != Some(col) {
                return None;
            }
            let n = i64::try_from(route.physicals.len()).ok()?;
            usize::try_from((value % n).abs()).ok()
        })
    }

    /// Routes exact byte values for a single-column `TiDB` `KEY` partition.
    /// Avoid coercion, truncation and `PAD SPACE` ambiguity; normal routing
    /// handles everything else. `TiDB` hashes the collation key with `CRC32`
    /// IEEE.
    pub fn locate_ascii_key(
        &self,
        db: &str,
        table: &str,
        col: &str,
        value: &[u8],
    ) -> Option<String> {
        self.partition_backend(db, table, |route| {
            let key = route.key_partition.as_ref()?;
            if key.column != col {
                return None;
            }
            key.partition_index(RouteVal::Bytes(value), route.physicals.len())
        })
    }

    fn partition_backend(
        &self,
        db: &str,
        table: &str,
        partition: impl FnOnce(&TableRoute) -> Option<usize>,
    ) -> Option<String> {
        let state = self.state.read().ok()?;
        let Some(route) = state.tables.get(db).and_then(|t| t.get(table)) else {
            drop(state);
            if let Ok(mut w) = self.wanted.write() {
                want(&mut w, (db.to_owned(), table.to_owned()));
            }
            return None;
        };
        route.last_used_ms.store(self.now_ms(), Ordering::Relaxed);
        if route.physicals.len() < 2 {
            return None;
        }
        let first = route.physicals.get(partition(route)?)?.single_leader()?;
        let addr = state
            .backends
            .iter()
            .find(|b| b.store_id == first)
            .map(|b| b.sql_addr.clone())?;
        drop(state);
        if self.is_marked_draining(&addr) {
            return None;
        }
        self.counters
            .route_partition
            .fetch_add(1, Ordering::Relaxed);
        Some(addr)
    }

    /// Evicts idle tables (exceeding `table_idle_ttl`) and, if still above
    /// `max_cached_tables`, evicts the least-recently-used entries (`R5`).
    pub fn evict_idle_tables(&self) -> usize {
        let now_ms = self.now_ms();
        let ttl_ms = u64::try_from(self.options.table_idle_ttl.as_millis()).unwrap_or(u64::MAX);
        let max_tables = self.options.max_cached_tables.max(1);
        let Ok(mut state) = self.state.write() else {
            return 0;
        };
        let mut evicted = 0usize;
        if ttl_ms > 0 {
            for ts in state.tables.values_mut() {
                let before = ts.len();
                ts.retain(|_, route| {
                    let last = route.last_used_ms.load(Ordering::Relaxed);
                    now_ms.saturating_sub(last) <= ttl_ms
                });
                evicted += before.saturating_sub(ts.len());
            }
            state.tables.retain(|_, ts| !ts.is_empty());
        }
        let total: usize = state.tables.values().map(HashMap::len).sum();
        if total > max_tables {
            let mut entries: Vec<(u64, String, String)> = Vec::with_capacity(total);
            for (db, ts) in &state.tables {
                for (tbl, route) in ts {
                    entries.push((
                        route.last_used_ms.load(Ordering::Relaxed),
                        db.clone(),
                        tbl.clone(),
                    ));
                }
            }
            entries.sort_unstable_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
            });
            let to_drop = total - max_tables;
            for (_, db, tbl) in entries.into_iter().take(to_drop) {
                if let Some(ts) = state.tables.get_mut(&db)
                    && ts.remove(&tbl).is_some()
                {
                    evicted += 1;
                }
            }
            state.tables.retain(|_, ts| !ts.is_empty());
        }
        if evicted > 0 {
            self.counters.tables_evicted.fetch_add(
                u64::try_from(evicted).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
        }
        evicted
    }

    /// Selects the tables to refresh in one tick: all newly `wanted` tables
    /// plus a bounded round-robin slice of already-cached tables (`R5`).
    fn select_refresh_keys(&self) -> Vec<(String, String)> {
        let mut wanted_keys: Vec<(String, String)> = self
            .wanted
            .write()
            .map(|mut w| w.drain().collect())
            .unwrap_or_default();
        wanted_keys.sort();
        wanted_keys.dedup();

        let mut cached: Vec<(String, String)> = self
            .state
            .read()
            .map(|s| {
                s.tables
                    .iter()
                    .flat_map(|(db, ts)| ts.keys().map(move |t| (db.clone(), t.clone())))
                    .collect()
            })
            .unwrap_or_default();
        cached.sort();

        let batch = self.options.max_tables_per_refresh.max(1);
        let mut keys = wanted_keys;
        if cached.len() <= batch {
            keys.extend(cached);
        } else {
            let start = self.refresh_cursor.fetch_add(batch, Ordering::Relaxed) % cached.len();
            for offset in 0..batch {
                keys.push(cached[(start + offset) % cached.len()].clone());
            }
        }
        keys.sort();
        keys.dedup();
        keys
    }

    /// Refreshes a batch of tables with bounded concurrency and per-table /
    /// per-batch deadlines (`R5`, `P1-J`). Dropping `JoinSet` on batch timeout
    /// cancels any stalled in-flight tasks so they cannot accumulate or publish
    /// late snapshots.
    async fn refresh_tables_batch(self: &Arc<Self>, keys: Vec<(String, String)>) {
        self.refresh_tables_batch_bounded(keys, TABLE_REFRESH_TIMEOUT, TABLE_BATCH_TIMEOUT)
            .await;
    }

    async fn refresh_tables_batch_bounded(
        self: &Arc<Self>,
        keys: Vec<(String, String)>,
        per_table_timeout: Duration,
        batch_timeout: Duration,
    ) {
        if keys.is_empty() {
            return;
        }
        let max_conc = self.options.refresh_concurrency.max(1);
        let _ = timeout(batch_timeout, async {
            let mut inflight = tokio::task::JoinSet::new();
            for (db, table) in keys {
                while inflight.len() >= max_conc {
                    let _ = inflight.join_next().await;
                }
                let router = Arc::clone(self);
                let seq_gen = self.next_table_gen();
                inflight.spawn(async move {
                    match timeout(
                        per_table_timeout,
                        router.refresh_table_with_gen(&db, &table, seq_gen),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) if e.kind() == io::ErrorKind::NotFound => {}
                        Ok(Err(e)) => {
                            eprintln!("locality-router: refresh {db}.{table}: {e}");
                        }
                        Err(_) => {
                            eprintln!(
                                "locality-router: refresh {db}.{table} timed out after {per_table_timeout:?} (seq_gen {seq_gen} discarded)"
                            );
                        }
                    }
                });
            }
            while inflight.join_next().await.is_some() {}
        })
        .await;
    }

    /// Runs `/status` health probing, `/info/all` topology discovery, and
    /// table Region refreshes on three decoupled schedules so slow PD scans or
    /// large table backlogs never delay health probes or backend isolation.
    pub async fn refresh_loop(self: Arc<Self>, every: Duration) {
        let probe_every = every.min(MAX_PROBE_INTERVAL);
        let probe_router = Arc::clone(&self);
        let topo_router = Arc::clone(&self);
        let table_router = self;
        let mut topo_rx = topo_router.topology_notify.subscribe();

        let topology_loop = async move {
            loop {
                let started = Instant::now();
                match timeout(TOPOLOGY_ROUND_TIMEOUT, topo_router.refresh_backends()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => eprintln!("locality-router: refresh backends: {e}"),
                    Err(_) => eprintln!(
                        "locality-router: refresh backends timed out after {TOPOLOGY_ROUND_TIMEOUT:?}"
                    ),
                }
                tokio::time::sleep(every.saturating_sub(started.elapsed())).await;
            }
        };

        let probe_loop = async move {
            // If topology has not populated yet, wake immediately once the
            // first discovery round publishes backends (or after `probe_every`).
            if probe_router.backends().is_empty() {
                let _ = timeout(probe_every, topo_rx.changed()).await;
            }
            loop {
                let started = Instant::now();
                probe_router.probe_backends().await;
                tokio::time::sleep(probe_every.saturating_sub(started.elapsed())).await;
            }
        };

        let table_loop = async move {
            loop {
                let started = Instant::now();
                let _ = table_router.evict_idle_tables();
                let keys = table_router.select_refresh_keys();
                table_router.refresh_tables_batch(keys).await;
                tokio::time::sleep(every.saturating_sub(started.elapsed())).await;
            }
        };

        tokio::join!(topology_loop, probe_loop, table_loop);
    }

    fn is_probe_unhealthy(&self, sql_addr: &str) -> bool {
        self.drains
            .lock()
            .ok()
            .and_then(|d| d.get(sql_addr).map(|st| st.unhealthy))
            .unwrap_or(false)
    }

    async fn status_get(&self, path: &str) -> io::Result<Json> {
        let mut last = io::Error::other("no TiDB status address");
        let mut not_found: Option<io::Error> = None;
        let backends = self.backends();
        let mut healthy_addrs: Vec<String> = Vec::new();
        let mut unhealthy_addrs: Vec<String> = Vec::new();
        for b in &backends {
            if b.status_addr.is_empty() {
                continue;
            }
            let dst = if self.is_probe_unhealthy(&b.sql_addr) {
                &mut unhealthy_addrs
            } else {
                &mut healthy_addrs
            };
            if !dst.contains(&b.status_addr) {
                dst.push(b.status_addr.clone());
            }
        }
        for seed in &self.seeds {
            if !healthy_addrs.contains(seed) && !unhealthy_addrs.contains(seed) {
                healthy_addrs.push(seed.clone());
            }
        }
        healthy_addrs.extend(unhealthy_addrs);
        for a in healthy_addrs {
            match http_get_json(&a, path, self.options.tls.cluster.as_ref()).await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    let err = io::Error::new(e.kind(), format!("GET {a}{path}: {e}"));
                    if e.kind() == io::ErrorKind::NotFound && not_found.is_none() {
                        not_found = Some(err);
                    } else {
                        last = err;
                    }
                }
            }
        }
        Err(not_found.unwrap_or(last))
    }

    /// Check the Region API before listening. PD may still be bootstrapping,
    /// so retry once. Each round is bounded by one HTTP timeout, regardless of
    /// how many PD addresses are unreachable.
    pub(crate) async fn check_pd(&self) -> io::Result<()> {
        if self.pd.is_empty() {
            return Err(io::Error::other("no PD address"));
        }
        if self.check_pd_once().await.is_err() {
            tokio::time::sleep(Duration::from_secs(1)).await;
            self.check_pd_once().await?;
        }
        Ok(())
    }

    async fn check_pd_once(&self) -> io::Result<()> {
        let mut probes = tokio::task::JoinSet::new();
        for (index, addr) in self.pd.iter().enumerate() {
            let addr = addr.clone();
            let tls = self.options.tls.cluster.clone();
            probes.spawn(async move { (index, pd_regions(&addr, "", "", 1, tls.as_ref()).await) });
        }
        let mut errors = Vec::new();
        while let Some(result) = probes.join_next().await {
            let (index, result) = result.map_err(io::Error::other)?;
            match result {
                Ok(_) => {
                    self.preferred_pd.store(index, Ordering::Relaxed);
                    return Ok(()); // Dropping the set cancels outstanding probes.
                }
                Err(e) => errors.push(e.to_string()),
            }
        }
        Err(io::Error::other(format!(
            "PD Region API check failed: {}",
            errors.join("; ")
        )))
    }

    async fn pd_regions_page(
        &self,
        start: &str,
        end: &str,
        limit: usize,
    ) -> io::Result<Vec<Region>> {
        let first = self.preferred_pd.load(Ordering::Relaxed);
        let mut last = io::Error::other("no PD address");
        for offset in 0..self.pd.len() {
            let index = (first + offset) % self.pd.len();
            let addr = &self.pd[index];
            match pd_regions(addr, start, end, limit, self.options.tls.cluster.as_ref()).await {
                Ok(regions) => {
                    self.preferred_pd.store(index, Ordering::Relaxed);
                    return Ok(regions);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    async fn table_regions_paged(
        &self,
        start_encoded: &[u8],
        end_encoded: &[u8],
        page_size: usize,
        max_regions: usize,
    ) -> io::Result<Vec<Region>> {
        let page_size = page_size.max(1);
        let end_escaped = keycodec::url_escape(end_encoded);
        let mut cursor = start_encoded.to_vec();
        let mut all = Vec::new();
        while all.len() < max_regions {
            let limit = page_size.min(max_regions - all.len());
            let page = self
                .pd_regions_page(&keycodec::url_escape(&cursor), &end_escaped, limit)
                .await?;
            let page_len = page.len();
            let next_cursor = page.last().map(|r| r.end.clone());
            all.extend(page);
            if page_len < limit {
                break;
            }
            match next_cursor {
                Some(next)
                    if !next.is_empty()
                        && next.as_slice() > cursor.as_slice()
                        && (end_encoded.is_empty() || next.as_slice() < end_encoded) =>
                {
                    cursor = next;
                }
                _ => break,
            }
        }
        Ok(all)
    }

    async fn table_regions(
        &self,
        start_encoded: &[u8],
        end_encoded: &[u8],
    ) -> io::Result<Vec<Region>> {
        self.table_regions_paged(
            start_encoded,
            end_encoded,
            PD_REGIONS_PAGE_SIZE,
            MAX_REGIONS_PER_PHYSICAL,
        )
        .await
    }

    async fn refresh_backends(&self) -> io::Result<()> {
        let seq_gen = self.next_topology_gen();
        let info = self.status_get("/info/all").await?;
        let mut backends = Vec::new();
        if let Some(all) = info.get("all_servers_info").and_then(Json::as_object) {
            for s in all.values() {
                let ip = s.get("ip").and_then(Json::as_str).unwrap_or("127.0.0.1");
                let host = join_host(ip);
                let port = s
                    .get("listening_port")
                    .and_then(Json::as_u64)
                    .unwrap_or(4000);
                let status = s.get("status_port").and_then(Json::as_u64).unwrap_or(10080);
                let store_id = s
                    .get("labels")
                    .and_then(|l| l.get(STORE_ID_LABEL))
                    .and_then(Json::as_str)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                backends.push(Backend {
                    sql_addr: format!("{host}:{port}"),
                    status_addr: format!("{host}:{status}"),
                    store_id,
                });
            }
        }
        backends.sort_by(|a, b| a.sql_addr.cmp(&b.sql_addr));
        if backends.is_empty() {
            return Err(io::Error::other("/info/all returned no servers"));
        }
        self.set_backends_with_gen(backends, seq_gen);
        Ok(())
    }

    /// Replaces the backend list with the servers in `/info/all` if `seq_gen` is
    /// newer than the currently published topology generation.
    #[cfg(test)]
    fn set_backends(&self, backends: Vec<Backend>) {
        let seq_gen = self.next_topology_gen();
        self.set_backends_with_gen(backends, seq_gen);
    }

    fn set_backends_with_gen(&self, backends: Vec<Backend>, seq_gen: u64) {
        let Ok(mut s) = self.state.write() else {
            return;
        };
        if seq_gen <= s.backends_gen {
            return;
        }
        let notify = s.backends.is_empty() && !backends.is_empty();
        let backend_disappeared = !backends.is_empty()
            && s.backends
                .iter()
                .any(|old| !backends.iter().any(|b| b.sql_addr == old.sql_addr));
        s.backends_gen = seq_gen;
        s.backends = backends;

        // Forget drains of servers that left `/info/all` (scaled in, or
        // stopped) once no session uses them, ONLY after winning the generation
        // check under `state.write()`. Lock order is strictly `state` -> `drains`
        // (never `drains` -> `state`).
        let gone: Vec<String> = self
            .drains
            .lock()
            .map(|d| {
                d.keys()
                    .filter(|a| !s.backends.iter().any(|b| &b.sql_addr == *a))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let idle: Vec<String> = gone
            .into_iter()
            .filter(|a| self.conn_count(a) == 0)
            .collect();
        if !idle.is_empty()
            && let Ok(mut d) = self.drains.lock()
        {
            for a in &idle {
                d.remove(a);
            }
            let n = d.values().filter(|d| d.active()).count();
            self.draining.store(n, Ordering::Release);
        }
        drop(s);

        if notify {
            self.topology_notify.send_modify(|v| *v += 1);
        }
        if backend_disappeared {
            self.drain_epoch.send_modify(|e| *e += 1);
        }
    }

    fn evict_table_if_not_newer(&self, db: &str, table: &str, seq_gen: u64) {
        if let Ok(mut state) = self.state.write() {
            let newer_exists = state
                .tables
                .get(db)
                .and_then(|ts| ts.get(table))
                .is_some_and(|r| r.generation > seq_gen);
            if newer_exists {
                return;
            }
            let removed = state
                .tables
                .get_mut(db)
                .and_then(|ts| ts.remove(table))
                .is_some();
            if removed {
                state.tables.retain(|_, ts| !ts.is_empty());
                self.counters.tables_evicted.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    #[cfg(test)]
    async fn refresh_table(&self, db: &str, table: &str) -> io::Result<()> {
        let seq_gen = self.next_table_gen();
        self.refresh_table_with_gen(db, table, seq_gen).await
    }

    async fn refresh_table_with_gen(&self, db: &str, table: &str, seq_gen: u64) -> io::Result<()> {
        let cached = self
            .state
            .read()
            .ok()
            .and_then(|s| s.tables.get(db).and_then(|t| t.get(table)).cloned());
        let existing_last_used = cached.as_ref().map(|r| Arc::clone(&r.last_used_ms));
        let (parsed, meta_at) = match cached {
            Some(r) if r.meta_at.elapsed() < TABLE_META_TTL => (
                ParsedTableMeta {
                    handle_col: r.handle_col,
                    hash_partition_col: r.hash_partition_col,
                    key_partition: r.key_partition,
                    range_columns_partition: r.range_columns_partition,
                    common_handle_prefix: r.common_handle_prefix,
                    physical_ids: r.physicals.iter().map(|p| p.id).collect(),
                },
                r.meta_at,
            ),
            _ => {
                let meta = match self.status_get(&schema_path(db, table)).await {
                    Ok(meta) => meta,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        self.evict_table_if_not_newer(db, table, seq_gen);
                        return Err(e);
                    }
                    Err(e) => return Err(e),
                };
                (parse_table_meta(&meta)?, Instant::now())
            }
        };
        let mut physicals = Vec::with_capacity(parsed.physical_ids.len());
        for id in parsed.physical_ids {
            let start =
                keycodec::encode_region_key(self.options.keyspace_id, &keycodec::table_prefix(id));
            let end =
                keycodec::encode_region_key(self.options.keyspace_id, &keycodec::table_end(id));
            physicals.push(Physical {
                id,
                regions: self.table_regions(&start, &end).await?,
            });
        }
        let mut leaders = physicals
            .iter()
            .flat_map(|p| p.regions.iter().map(|r| r.leader_store));
        let first = leaders.next().unwrap_or(0);
        let table_leader = if first != 0 && leaders.all(|l| l == first) {
            first
        } else {
            0
        };
        let route = TableRoute {
            handle_col: parsed.handle_col,
            hash_partition_col: parsed.hash_partition_col,
            key_partition: parsed.key_partition,
            range_columns_partition: parsed.range_columns_partition,
            common_handle_prefix: parsed.common_handle_prefix,
            physicals,
            table_leader,
            meta_at,
            generation: seq_gen,
            last_used_ms: existing_last_used
                .unwrap_or_else(|| Arc::new(AtomicU64::new(self.now_ms()))),
        };
        if let Ok(mut s) = self.state.write() {
            let db_tables = s.tables.entry(db.to_owned()).or_default();
            let is_stale = db_tables
                .get(table)
                .is_some_and(|existing| seq_gen <= existing.generation);
            if !is_stale {
                db_tables.insert(table.to_owned(), route);
            }
        }
        Ok(())
    }

    /// Renders the counters in Prometheus text format.
    #[allow(clippy::too_many_lines)]
    pub fn render_metrics(&self) -> String {
        let c = &self.counters;
        let mut s = String::new();
        let mut put = |name: &str, label: &str, v: &AtomicU64| {
            let _ = writeln!(
                s,
                "tiproxy_locality_{name}{label} {}",
                v.load(Ordering::Relaxed)
            );
        };
        put("route_total", "{reason=\"point\"}", &c.route_point);
        put("route_total", "{reason=\"table\"}", &c.route_table);
        put("route_total", "{reason=\"partition\"}", &c.route_partition);
        put("route_total", "{reason=\"default\"}", &c.route_default);
        put("switch_total", "{kind=\"warm\"}", &c.switch_warm);
        put("switch_total", "{kind=\"delta\"}", &c.switch_delta);
        put("switch_total", "{kind=\"migrate\"}", &c.switch_migrate);
        put("switch_total", "{kind=\"dial\"}", &c.switch_dial);
        put("switch_total", "{kind=\"failed\"}", &c.switch_failed);
        put(
            "switch_skipped_total",
            "{reason=\"unmigratable\"}",
            &c.switch_pinned,
        );
        put(
            "switch_skipped_total",
            "{reason=\"prev_dependent\"}",
            &c.switch_prev_dependent,
        );
        put(
            "switch_skipped_total",
            "{reason=\"backoff\"}",
            &c.switch_backoff,
        );
        put("lazy_prepare_total", "", &c.lazy_prepare);
        put(
            "switch_skipped_total",
            "{reason=\"prepare_context_unknown\"}",
            &c.switch_prepare_unknown,
        );
        put(
            "switch_skipped_total",
            "{reason=\"draining\"}",
            &c.switch_draining,
        );
        put(
            "switch_skipped_total",
            "{reason=\"handoff_ineligible\"}",
            &c.switch_handoff_ineligible,
        );
        put(
            "prepare_restore_total",
            "{result=\"ok\"}",
            &c.prepare_restore_ok,
        );
        put(
            "prepare_restore_total",
            "{result=\"failed\"}",
            &c.prepare_restore_failed,
        );
        put("switch_round_trips_total", "", &c.switch_round_trips);
        put("state_changed_total", "", &c.state_changed);
        put("kill_rewritten_total", "", &c.kill_rewritten);
        put("verify_total", "{result=\"ok\"}", &c.verify_ok);
        put("verify_total", "{result=\"mismatch\"}", &c.verify_mismatch);
        put("txn_candidate_total", "", &c.txn_candidate);
        put("txn_routed_total", "", &c.txn_routed);
        put(
            "txn_executed_total",
            "{outcome=\"switched\"}",
            &c.txn_exec_switched,
        );
        put(
            "txn_executed_total",
            "{outcome=\"already_local\"}",
            &c.txn_exec_local,
        );
        put(
            "txn_executed_total",
            "{outcome=\"fallback\"}",
            &c.txn_exec_fallback,
        );
        put(
            "txn_executed_total",
            "{outcome=\"unrouted\"}",
            &c.txn_exec_unrouted,
        );
        put("txn_handoff_total", "{result=\"ok\"}", &c.txn_handoff);
        put(
            "txn_handoff_skipped_total",
            "{reason=\"multiple_results\"}",
            &c.handoff_multi_result,
        );
        put(
            "txn_handoff_total",
            "{result=\"failed\"}",
            &c.txn_handoff_failed,
        );
        put("connections_total", "", &c.connections);
        put(
            "handshake_backend_failed_total",
            "",
            &c.handshake_backend_failed,
        );
        put("handshake_failed_total", "", &c.handshake_failed);
        put("session_errors_total", "", &c.session_errors);
        put("drain_moved_total", "", &c.drain_moved);
        put("accept_errors_total", "", &c.accept_errors);
        put("stale_conns_total", "", &c.stale_conns);
        put("tables_evicted_total", "", &c.tables_evicted);
        let _ = writeln!(
            s,
            "tiproxy_locality_backend_conns {}",
            c.backend_conns.load(Ordering::Relaxed)
        );
        for (i, kind) in SWITCH_KINDS.iter().enumerate() {
            c.switch_seconds[i].render(
                &mut s,
                "tiproxy_locality_switch_seconds",
                &format!("kind=\"{kind}\""),
            );
        }
        self.render_topology_metrics(&mut s);
        s
    }

    fn render_topology_metrics(&self, s: &mut String) {
        if let Ok(st) = self.state.read() {
            for b in &st.backends {
                let _ = writeln!(
                    s,
                    "tiproxy_locality_backend{{addr=\"{}\",store_id=\"{}\"}} 1",
                    prom_escape(&b.sql_addr),
                    b.store_id
                );
            }
        }
        if let Ok(c) = self.conns.lock() {
            for (a, n) in c.iter() {
                let _ = writeln!(
                    s,
                    "tiproxy_locality_backend_connections{{addr=\"{}\"}} {}",
                    prom_escape(a),
                    n.load(Ordering::Relaxed)
                );
            }
        }
        if let Ok(d) = self.drains.lock() {
            for (a, d) in d.iter().filter(|(_, d)| d.active()) {
                let _ = writeln!(
                    s,
                    "tiproxy_locality_backend_draining{{addr=\"{}\",requested=\"{}\"}} 1",
                    prom_escape(a),
                    d.api
                );
            }
        }
        if let Ok(st) = self.state.read() {
            let cached_count: usize = st.tables.values().map(HashMap::len).sum();
            let _ = writeln!(s, "tiproxy_locality_tables_cached {cached_count}");
            for (db, ts) in &st.tables {
                let db_esc = prom_escape(db);
                for (t, r) in ts {
                    let _ = writeln!(
                        s,
                        "tiproxy_locality_table_leader{{db=\"{db_esc}\",table=\"{}\"}} {}",
                        prom_escape(t),
                        r.table_leader
                    );
                }
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
struct ParsedTableMeta {
    handle_col: Option<ColRef>,
    hash_partition_col: Option<ColRef>,
    key_partition: Option<KeyPartition>,
    range_columns_partition: Option<RangeColumnsPartition>,
    common_handle_prefix: Option<KeyPartition>,
    physical_ids: Vec<i64>,
}

fn raw_col_offset(col: &Json, fallback: usize) -> usize {
    col.get("offset")
        .and_then(Json::as_u64)
        .and_then(|o| usize::try_from(o).ok())
        .unwrap_or(fallback)
}

/// Whether a `/schema/{db}/{table}` column is public (`state == 5`, or absent in
/// minimal test fixtures) and visible (`hidden != true`), matching `TiDB`'s
/// `VisibleCols()` used for positional `INSERT INTO t VALUES (...)`.
fn is_visible_public_col(col: &Json) -> bool {
    col.get("state")
        .and_then(Json::as_u64)
        .is_none_or(|s| s == 5)
        && col.get("hidden").and_then(Json::as_bool) != Some(true)
}

/// Returns the 0-based position of `cols[target_idx]` within `TiDB`'s
/// `VisibleCols()` order (sorted by `offset`, skipping hidden and non-public
/// columns).
fn visible_col_offset(cols: &[Json], target_idx: usize) -> Option<usize> {
    let target = cols.get(target_idx)?;
    if !is_visible_public_col(target) {
        return None;
    }
    let target_key = (raw_col_offset(target, target_idx), target_idx);
    let pos = cols
        .iter()
        .enumerate()
        .filter(|(_, c)| is_visible_public_col(c))
        .filter(|&(i, c)| (raw_col_offset(c, i), i) < target_key)
        .count();
    Some(pos)
}

fn parse_col_kind(ty: &Json) -> Option<(KeyColKind, usize)> {
    if ty.get("Array").and_then(Json::as_bool) == Some(true) {
        return None;
    }
    let tp = ty.get("Tp")?.as_u64()?;
    let flag = ty.get("Flag").and_then(Json::as_u64).unwrap_or(0);
    let unsigned = flag & 32 != 0;
    let signed_or = |min, max, umax| {
        if unsigned {
            KeyColKind::UnsignedInt { max: umax }
        } else {
            KeyColKind::SignedInt { min, max }
        }
    };
    match tp {
        // mysql.TypeVarchar == 15 (covers VARCHAR and VARBINARY).
        15 => {
            let charset = ty.get("Charset")?.as_str()?;
            let collate = ty.get("Collate")?.as_str()?;
            let flen = usize::try_from(ty.get("Flen")?.as_u64()?).ok()?;
            let kind = match (charset, collate) {
                ("ascii", "ascii_bin") | ("latin1", "latin1_bin") => KeyColKind::AsciiBinPad,
                ("utf8" | "utf8mb3", "utf8_bin" | "utf8mb3_bin") => KeyColKind::Utf8BinPad,
                ("utf8mb4", "utf8mb4_bin") => KeyColKind::Utf8mb4BinPad,
                ("utf8mb4", "utf8mb4_0900_bin") => KeyColKind::Utf8mb40900Bin,
                ("binary", "binary") => KeyColKind::Binary,
                _ => return None,
            };
            Some((kind, flen))
        }
        1 => Some((
            signed_or(i64::from(i8::MIN), i64::from(i8::MAX), u64::from(u8::MAX)),
            0,
        )),
        2 => Some((
            signed_or(
                i64::from(i16::MIN),
                i64::from(i16::MAX),
                u64::from(u16::MAX),
            ),
            0,
        )),
        9 => Some((signed_or(-8_388_608, 8_388_607, 16_777_215), 0)),
        3 => Some((
            signed_or(
                i64::from(i32::MIN),
                i64::from(i32::MAX),
                u64::from(u32::MAX),
            ),
            0,
        )),
        8 => Some((signed_or(i64::MIN, i64::MAX, u64::MAX), 0)),
        _ => None,
    }
}

fn find_col_spec(meta: &Json, column: &str) -> Option<KeyPartition> {
    let cols = meta.get("cols")?.as_array()?;
    let (idx, col) = cols.iter().enumerate().find(|(_, c)| {
        is_visible_public_col(c)
            && c.get("name")
                .and_then(|n| n.get("L"))
                .and_then(Json::as_str)
                == Some(column)
    })?;
    if col.get("changing_type").is_some_and(|v| !v.is_null()) {
        return None;
    }
    let (kind, max_len) = parse_col_kind(col.get("type")?)?;
    Some(KeyPartition {
        column: column.to_owned(),
        col_offset: visible_col_offset(cols, idx)?,
        kind,
        max_len,
    })
}

fn partition_ddl_in_flight(p: &Json) -> bool {
    if p.get("ddl_state")
        .and_then(Json::as_u64)
        .is_some_and(|v| v != 0)
        || p.get("ddl_action")
            .and_then(Json::as_u64)
            .is_some_and(|v| v != 0)
    {
        return true;
    }
    [
        "adding_definitions",
        "dropping_definitions",
        "new_partition_ids",
    ]
    .iter()
    .any(|name| {
        p.get(*name)
            .is_some_and(|v| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty))
    })
}

fn key_partition(meta: &Json, p: &Json, num_defs: usize) -> Option<KeyPartition> {
    // TiDB model.PartitionTypeKey == 4. Do not route while partition DDL is
    // changing the set/order, or when the DDL specifies multiple key columns.
    if p.get("type")?.as_u64()? != 4
        || usize::try_from(p.get("num")?.as_u64()?).ok()? != num_defs
        || p.get("definitions")?.as_array()?.len() != num_defs
        || partition_ddl_in_flight(p)
    {
        return None;
    }
    let [key] = p.get("columns")?.as_array()?.as_slice() else {
        return None;
    };
    let column = key.get("L")?.as_str()?;
    find_col_spec(meta, column)
}

fn range_columns_partition(
    meta: &Json,
    p: &Json,
    num_defs: usize,
) -> Option<RangeColumnsPartition> {
    // TiDB model.PartitionTypeRange == 1 with single-column `columns`.
    if p.get("type")?.as_u64()? != 1 || num_defs < 2 || partition_ddl_in_flight(p) {
        return None;
    }
    let defs = p.get("definitions")?.as_array()?;
    if defs.len() != num_defs {
        return None;
    }
    let [key] = p.get("columns")?.as_array()?.as_slice() else {
        return None;
    };
    let column = key.get("L")?.as_str()?;
    let col = find_col_spec(meta, column)?;
    let bounds = match col.kind {
        k if k.is_bytes() => {
            let mut out: Vec<Option<Vec<u8>>> = Vec::with_capacity(defs.len());
            for (i, d) in defs.iter().enumerate() {
                let [expr] = d.get("less_than")?.as_array()?.as_slice() else {
                    return None;
                };
                let s = expr.as_str()?.trim();
                if s.eq_ignore_ascii_case("maxvalue") {
                    if i + 1 != defs.len() {
                        return None;
                    }
                    out.push(None);
                    continue;
                }
                if s.len() < 2 || !s.starts_with('\'') || !s.ends_with('\'') {
                    return None;
                }
                let raw = &s.as_bytes()[1..s.len() - 1];
                if raw.contains(&b'\\') || raw.contains(&b'\'') {
                    return None;
                }
                col.validate_bytes(RouteVal::Bytes(raw))?;
                if col.kind.is_pad_space() && raw.iter().any(|&c| c < b' ') {
                    return None;
                }
                if let Some(p_bytes) = out.last().and_then(Option::as_deref)
                    && raw <= p_bytes
                {
                    return None;
                }
                out.push(Some(raw.to_vec()));
            }
            RangeBounds::Bytes(out)
        }
        KeyColKind::SignedInt { min, max } => {
            let mut out: Vec<Option<i64>> = Vec::with_capacity(defs.len());
            let mut prev: Option<i64> = None;
            for (i, d) in defs.iter().enumerate() {
                let [expr] = d.get("less_than")?.as_array()?.as_slice() else {
                    return None;
                };
                let s = expr.as_str()?.trim();
                if s.eq_ignore_ascii_case("maxvalue") {
                    if i + 1 != defs.len() {
                        return None;
                    }
                    out.push(None);
                    continue;
                }
                let v = s.parse::<i64>().ok()?;
                if v < min || v > max || prev.is_some_and(|p_v| v <= p_v) {
                    return None;
                }
                out.push(Some(v));
                prev = Some(v);
            }
            RangeBounds::SignedInt(out)
        }
        KeyColKind::UnsignedInt { max } => {
            let mut out: Vec<Option<u64>> = Vec::with_capacity(defs.len());
            let mut prev: Option<u64> = None;
            for (i, d) in defs.iter().enumerate() {
                let [expr] = d.get("less_than")?.as_array()?.as_slice() else {
                    return None;
                };
                let s = expr.as_str()?.trim();
                if s.eq_ignore_ascii_case("maxvalue") {
                    if i + 1 != defs.len() {
                        return None;
                    }
                    out.push(None);
                    continue;
                }
                let u = s.parse::<u64>().ok()?;
                if u > max || prev.is_some_and(|p_u| u <= p_u) {
                    return None;
                }
                out.push(Some(u));
                prev = Some(u);
            }
            RangeBounds::UnsignedInt(out)
        }
        _ => return None,
    };
    Some(RangeColumnsPartition { col, bounds })
}

fn common_handle_prefix(meta: &Json) -> Option<KeyPartition> {
    if meta.get("is_common_handle").and_then(Json::as_bool) != Some(true)
        || meta.get("pk_is_handle").and_then(Json::as_bool) == Some(true)
    {
        return None;
    }
    let pk = meta.get("index_info")?.as_array()?.iter().find(|idx| {
        idx.get("is_primary").and_then(Json::as_bool) == Some(true)
            && idx
                .get("state")
                .and_then(Json::as_u64)
                .is_none_or(|s| s == 5)
    })?;
    let first = pk.get("idx_cols")?.as_array()?.first()?;
    if first.get("length").and_then(Json::as_i64) != Some(-1)
        || first.get("using_changing_type").and_then(Json::as_bool) == Some(true)
    {
        return None;
    }
    let col_name = first.get("name")?.get("L")?.as_str()?;
    let spec = find_col_spec(meta, col_name)?;
    spec.kind.is_bytes().then_some(spec)
}

fn hash_partition_col(meta: &Json, p: &Json, num_defs: usize) -> Option<ColRef> {
    // model.PartitionTypeHash == 2; the expression is a bare public column.
    let num_ok = p
        .get("num")
        .and_then(Json::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .is_none_or(|n| n == num_defs);
    if p.get("type").and_then(Json::as_u64) != Some(2)
        || partition_ddl_in_flight(p)
        || !num_ok
        || p.get("definitions").and_then(Json::as_array).map(Vec::len) != Some(num_defs)
    {
        return None;
    }
    let name = p
        .get("expr")
        .and_then(Json::as_str)
        .map(|e| e.trim_matches('`').to_lowercase())
        .filter(|e| !e.is_empty() && e.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))?;
    let cols = meta.get("cols")?.as_array()?;
    let (idx, c) = cols.iter().enumerate().find(|(_, c)| {
        is_visible_public_col(c)
            && c.get("name")
                .and_then(|n| n.get("L"))
                .and_then(Json::as_str)
                == Some(name.as_str())
    })?;
    let offset = visible_col_offset(cols, idx)?;
    let unsigned = c
        .get("type")
        .and_then(|t| t.get("Flag"))
        .and_then(Json::as_u64)
        .is_some_and(|f| f & 32 != 0);
    Some(ColRef {
        name,
        offset,
        unsigned,
    })
}

fn parse_table_meta(meta: &Json) -> io::Result<ParsedTableMeta> {
    let id = meta
        .get("id")
        .and_then(Json::as_i64)
        .ok_or_else(|| io::Error::other("table id missing"))?;
    let mut handle = None;
    if meta.get("pk_is_handle").and_then(Json::as_bool) == Some(true)
        && let Some(cols) = meta.get("cols").and_then(Json::as_array)
    {
        for (idx, c) in cols.iter().enumerate() {
            if !is_visible_public_col(c) {
                continue;
            }
            let flag = c
                .get("type")
                .and_then(|t| t.get("Flag"))
                .and_then(Json::as_u64)
                .unwrap_or(0);
            if flag & 2 != 0
                && let Some(name) = c
                    .get("name")
                    .and_then(|n| n.get("L"))
                    .and_then(Json::as_str)
                && let Some(offset) = visible_col_offset(cols, idx)
            {
                handle = Some(ColRef {
                    name: name.to_owned(),
                    offset,
                    unsigned: flag & 32 != 0,
                });
                break;
            }
        }
    }
    let mut ids = vec![id];
    let mut hash_col = None;
    let mut kp = None;
    let mut rcp = None;
    if let Some(p) = meta
        .get("partition")
        .filter(|p| !p.is_null() && p.get("enable").and_then(Json::as_bool) != Some(false))
    {
        let defs: Vec<i64> = p
            .get("definitions")
            .and_then(Json::as_array)
            .map(|d| {
                d.iter()
                    .filter_map(|x| x.get("id").and_then(Json::as_i64))
                    .collect()
            })
            .unwrap_or_default();
        if !defs.is_empty() {
            ids = defs;
        }
        kp = key_partition(meta, p, ids.len());
        rcp = range_columns_partition(meta, p, ids.len());
        hash_col = hash_partition_col(meta, p, ids.len());
    }
    let ch_prefix = common_handle_prefix(meta);
    Ok(ParsedTableMeta {
        handle_col: handle,
        hash_partition_col: hash_col,
        key_partition: kp,
        range_columns_partition: rcp,
        common_handle_prefix: ch_prefix,
        physical_ids: ids,
    })
}

/// Both startup and table refreshes use PD's read-only range scan, including
/// the same cluster identity and response validation.
async fn pd_regions(
    addr: &str,
    start: &str,
    end: &str,
    limit: usize,
    tls: Option<&Arc<rustls::ClientConfig>>,
) -> io::Result<Vec<Region>> {
    let path = format!("/pd/api/v1/regions/key?key={start}&end_key={end}&limit={limit}");
    http_get_json(addr, &path, tls)
        .await
        .and_then(|v| parse_regions(&v, limit))
        .map_err(|e| io::Error::new(e.kind(), format!("PD {addr}: {e}")))
}

fn parse_regions(v: &Json, limit: usize) -> io::Result<Vec<Region>> {
    let regions = v
        .get("regions")
        .and_then(Json::as_array)
        .ok_or_else(|| io::Error::other("expected a regions array"))?;
    if v.get("count").and_then(Json::as_u64) != Some(regions.len() as u64) || regions.len() > limit
    {
        return Err(io::Error::other("invalid Region count"));
    }
    let mut out = Vec::with_capacity(regions.len());
    for r in regions {
        if r.get("id").and_then(Json::as_u64).unwrap_or(0) == 0 {
            return Err(io::Error::other("invalid Region ID"));
        }
        let key = |name: &str| {
            r.get(name)
                .and_then(Json::as_str)
                .and_then(keycodec::from_hex)
                .ok_or_else(|| io::Error::other(format!("invalid Region {name}")))
        };
        let start = key("start_key")?;
        let end = key("end_key")?;
        if !end.is_empty() && start >= end {
            return Err(io::Error::other("invalid Region range"));
        }
        // PD may report no leader during an election.
        let leader_store = match r.get("leader") {
            None | Some(Json::Null) => 0,
            Some(Json::Object(peer)) => match peer.get("store_id") {
                None => 0,
                Some(id) => id
                    .as_u64()
                    .ok_or_else(|| io::Error::other("invalid leader store ID"))?,
            },
            _ => return Err(io::Error::other("invalid Region leader")),
        };
        out.push(Region {
            start,
            end,
            leader_store,
        });
    }
    out.sort_by(|a, b| a.start.cmp(&b.start));
    Ok(out)
}

/// Minimal HTTP/1.1 GET returning a JSON body (handles chunked encoding).
async fn http_get_json(
    addr: &str,
    path: &str,
    tls: Option<&Arc<rustls::ClientConfig>>,
) -> io::Result<Json> {
    let body = timeout(HTTP_TIMEOUT, http_get(addr, path, tls))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "GET timed out"))??;
    serde_json::from_slice(&body).map_err(|e| {
        io::Error::other(format!(
            "invalid JSON at line {} column {}",
            e.line(),
            e.column()
        ))
    })
}

const MAX_HTTP_RESPONSE_BYTES: usize = 64 << 20;

fn join_host(ip: &str) -> String {
    if ip.contains(':') && !ip.starts_with('[') {
        format!("[{ip}]")
    } else {
        ip.to_owned()
    }
}

async fn http_get(
    addr: &str,
    path: &str,
    tls: Option<&Arc<rustls::ClientConfig>>,
) -> io::Result<Vec<u8>> {
    // A space or control character would end the request line early and
    // let the rest of `path` become headers or a second request.
    if path.bytes().any(|c| c <= b' ' || c == 0x7f) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing HTTP path {path:?}"),
        ));
    }
    let socket = TcpStream::connect(addr).await?;
    let mut s = match tls {
        Some(config) => Stream::connect(socket, addr, config).await?,
        None => Stream::Plain(socket),
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await?;
    s.flush().await?;
    let mut buf = Vec::new();
    (&mut s)
        .take(MAX_HTTP_RESPONSE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .await?;
    if buf.len() > MAX_HTTP_RESPONSE_BYTES {
        return Err(io::Error::other("HTTP response exceeded size limit"));
    }
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| io::Error::other("bad HTTP response"))?;
    let head = String::from_utf8_lossy(&buf[..split]).to_lowercase();
    let body = &buf[split + 4..];
    let code = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::other("invalid HTTP status"))?;
    if code != 200 {
        let missing_schema = code == 404
            || (code == 400 && path.starts_with("/schema/") && {
                let text = String::from_utf8_lossy(body);
                text.contains("doesn't exist")
                    || text.contains("schema:1146")
                    || text.contains("schema:1049")
            });
        if missing_schema {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("HTTP {code}"),
            ));
        }
        return Err(io::Error::other(format!("HTTP {code}")));
    }
    if head.contains("transfer-encoding: chunked") {
        let mut out = Vec::new();
        let mut rest = body;
        loop {
            let Some(eol) = rest.windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let size_txt = String::from_utf8_lossy(&rest[..eol]);
            let size = usize::from_str_radix(size_txt.split(';').next().unwrap_or("0").trim(), 16)
                .unwrap_or(0);
            rest = &rest[eol + 2..];
            if size == 0 || rest.len() < size {
                break;
            }
            out.extend_from_slice(&rest[..size]);
            rest = rest.get(size + 2..).unwrap_or(&[]);
        }
        Ok(out)
    } else {
        Ok(body.to_vec())
    }
}

#[cfg(test)]
#[allow(clippy::too_many_lines, clippy::if_not_else)]
mod tests {
    use super::*;

    #[test]
    fn table_meta_parsing() {
        let meta: Json = serde_json::from_str(
            r#"{"id":112,"pk_is_handle":true,"cols":[{"name":{"O":"id","L":"id"},"offset":0,"type":{"Tp":3,"Flag":4099}},{"name":{"O":"k","L":"k"},"offset":1,"type":{"Tp":3,"Flag":1}}],"partition":null}"#,
        )
        .unwrap_or_default();
        let parsed = parse_table_meta(&meta).unwrap_or_default();
        assert_eq!(
            parsed.handle_col.as_ref().map(|h| h.name.as_str()),
            Some("id")
        );
        assert_eq!(parsed.handle_col.as_ref().map(|h| h.offset), Some(0));
        assert!(parsed.hash_partition_col.is_none());
        assert_eq!(parsed.physical_ids, vec![112]);
    }

    #[test]
    fn locate_by_ascii_key_partition() -> io::Result<()> {
        let meta = serde_json::json!({
            "id": 99,
            "cols": [{"name":{"L":"ycsb_key"}, "offset":0, "type":{
                "Tp":15,"Charset":"ascii","Collate":"ascii_bin","Flen":64
            }}],
            "partition": {"type":4,"num":4,"columns":[{"L":"ycsb_key"}],
                "definitions":[{"id":100},{"id":200},{"id":300},{"id":400}]}
        });
        let parsed = parse_table_meta(&meta)?;
        assert!(parsed.key_partition.is_some());
        let r = Router::new(vec![], vec![]);
        r.set_backends(
            (1..=4)
                .map(|store_id| Backend {
                    sql_addr: format!("s{store_id}:4000"),
                    status_addr: format!("s{store_id}:10080"),
                    store_id,
                })
                .collect(),
        );
        r.state
            .write()
            .map_err(|_| io::Error::other("router state"))?
            .tables
            .entry("ycsb".into())
            .or_default()
            .insert(
                "usertable".into(),
                TableRoute {
                    handle_col: None,
                    hash_partition_col: None,
                    key_partition: parsed.key_partition,
                    range_columns_partition: None,
                    common_handle_prefix: None,
                    table_leader: 0,
                    physicals: parsed
                        .physical_ids
                        .into_iter()
                        .zip(1..=4)
                        .map(|(id, leader_store)| Physical {
                            id,
                            regions: vec![Region {
                                start: vec![],
                                end: vec![],
                                leader_store,
                            }],
                        })
                        .collect(),
                    meta_at: Instant::now(),
                    generation: 0,
                    last_used_ms: Arc::new(AtomicU64::new(0)),
                },
            );
        // TiDB v8.5.8 EXPLAIN put this value in p23 with 64 partitions. On
        // four partitions the same IEEE CRC32 selects p3.
        assert_eq!(
            r.locate_ascii_key("ycsb", "usertable", "ycsb_key", b"user500000743993771668")
                .as_deref(),
            Some("s4:4000")
        );
        for key in [b"v ".as_slice(), &[0xff], &[b'1'; 65]] {
            assert!(
                r.locate_ascii_key("ycsb", "usertable", "ycsb_key", key)
                    .is_none()
            );
        }
        assert!(
            r.locate_ascii_key("ycsb", "usertable", "field0", b"user500000743993771668")
                .is_none()
        );
        let mut unsupported = meta;
        unsupported["cols"][0]["type"]["Collate"] = "ascii_general_ci".into();
        assert!(parse_table_meta(&unsupported)?.key_partition.is_none());
        Ok(())
    }

    #[test]
    fn route_statement_key_utf8mb4_0900_bin_and_positional() -> io::Result<()> {
        let meta = serde_json::json!({
            "id": 500,
            "is_common_handle": true,
            "cols": [
                {"name":{"L":"user_id"},"offset":0,"type":{"Tp":15,"Charset":"utf8mb4","Collate":"utf8mb4_0900_bin","Flen":255}},
                {"name":{"L":"gasha_id"},"offset":1,"type":{"Tp":8,"Flag":1}}
            ],
            "partition": {
                "type": 4,
                "num": 4,
                "columns": [{"L":"user_id"}],
                "definitions": [{"id":501},{"id":502},{"id":503},{"id":504}]
            }
        });
        let r = Router::new(vec![], vec![]);
        r.seed_table_for_test(
            &[
                ("s1:4000", 1),
                ("s2:4000", 2),
                ("s3:4000", 3),
                ("s4:4000", 4),
            ],
            "gasha",
            "user_gasha_entry",
            &meta,
            &[1, 2, 3, 4],
        )?;

        // Named INSERT (user_id, gasha_id) with trailing-space NO PAD and UTF-8 bytes.
        for key in [b"u-123456789".as_slice(), b"u-001 ", "ユーザ-1".as_bytes()] {
            let expected_store = (crc32fast::hash(key) as usize % 4) + 1;
            let expected_addr = format!("s{expected_store}:4000");
            assert_eq!(
                r.route_statement(
                    Some("gasha"),
                    (None, "user_gasha_entry"),
                    &[],
                    &[
                        ("user_id", RouteVal::Bytes(key)),
                        ("gasha_id", RouteVal::Int(1001)),
                    ],
                    &[],
                ),
                (Some(expected_addr.clone()), Reason::Partition)
            );
            // Positional INSERT INTO user_gasha_entry VALUES (?, 1001, ...).
            assert_eq!(
                r.route_statement(
                    Some("gasha"),
                    (None, "user_gasha_entry"),
                    &[],
                    &[],
                    &[(0, RouteVal::Bytes(key)), (1, RouteVal::Int(1001))],
                ),
                (Some(expected_addr), Reason::Partition)
            );
        }

        // Invalid UTF-8 or over-length value falls back to Default ONCE (not per extra column).
        let before = r.counters.route_default.load(Ordering::Relaxed);
        assert_eq!(
            r.route_statement(
                Some("gasha"),
                (None, "user_gasha_entry"),
                &[],
                &[
                    ("user_id", RouteVal::Bytes(&[0xff, 0xfe])),
                    ("gasha_id", RouteVal::Int(1001)),
                    ("draw_count", RouteVal::Int(1)),
                ],
                &[],
            ),
            (None, Reason::Default)
        );
        assert_eq!(r.counters.route_default.load(Ordering::Relaxed), before + 1);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn route_statement_key_int_and_binary_and_utf8_pad() -> io::Result<()> {
        let make_router = |meta: &Json| -> io::Result<Arc<Router>> {
            let r = Router::new(vec![], vec![]);
            r.seed_table_for_test(
                &[
                    ("s1:4000", 1),
                    ("s2:4000", 2),
                    ("s3:4000", 3),
                    ("s4:4000", 4),
                ],
                "db",
                "t",
                meta,
                &[1, 2, 3, 4],
            )?;
            Ok(r)
        };

        // Signed BIGINT KEY(k).
        let signed_meta = serde_json::json!({
            "id": 10,
            "cols": [{"name":{"L":"k"},"offset":0,"type":{"Tp":8,"Flag":1}}],
            "partition": {"type":4,"num":4,"columns":[{"L":"k"}],
                "definitions":[{"id":11},{"id":12},{"id":13},{"id":14}]}
        });
        let r = make_router(&signed_meta)?;
        for v in [-42i64, 0, 999_999] {
            let expected = format!(
                "s{}:4000",
                (crc32fast::hash(v.to_string().as_bytes()) as usize % 4) + 1
            );
            assert_eq!(
                r.route_statement(
                    Some("db"),
                    (None, "t"),
                    &[],
                    &[("k", RouteVal::Int(v))],
                    &[]
                ),
                (Some(expected), Reason::Partition)
            );
        }

        // Unsigned BIGINT KEY(k) including u64 > i64::MAX.
        let unsigned_meta = serde_json::json!({
            "id": 20,
            "cols": [{"name":{"L":"k"},"offset":0,"type":{"Tp":8,"Flag":33}}],
            "partition": {"type":4,"num":4,"columns":[{"L":"k"}],
                "definitions":[{"id":21},{"id":22},{"id":23},{"id":24}]}
        });
        let r = make_router(&unsigned_meta)?;
        let expected = format!(
            "s{}:4000",
            (crc32fast::hash(u64::MAX.to_string().as_bytes()) as usize % 4) + 1
        );
        assert_eq!(
            r.route_statement(
                Some("db"),
                (None, "t"),
                &[],
                &[("k", RouteVal::Uint(u64::MAX))],
                &[]
            ),
            (Some(expected), Reason::Partition)
        );
        assert_eq!(
            r.route_statement(
                Some("db"),
                (None, "t"),
                &[],
                &[("k", RouteVal::Int(-1))],
                &[]
            ),
            (None, Reason::Default)
        );

        // VARBINARY KEY(k) accepts arbitrary raw bytes including trailing space and 0xff.
        let bin_meta = serde_json::json!({
            "id": 30,
            "cols": [{"name":{"L":"k"},"offset":0,"type":{"Tp":15,"Charset":"binary","Collate":"binary","Flen":16}}],
            "partition": {"type":4,"num":4,"columns":[{"L":"k"}],
                "definitions":[{"id":31},{"id":32},{"id":33},{"id":34}]}
        });
        let r = make_router(&bin_meta)?;
        let raw = &[0xffu8, 0x00, b' '];
        let expected = format!("s{}:4000", (crc32fast::hash(raw) as usize % 4) + 1);
        assert_eq!(
            r.route_statement(
                Some("db"),
                (None, "t"),
                &[],
                &[("k", RouteVal::Bytes(raw))],
                &[]
            ),
            (Some(expected), Reason::Partition)
        );

        // utf8mb4_bin (PAD SPACE): accepts non-ASCII without trailing space, declines trailing space.
        let pad_meta = serde_json::json!({
            "id": 40,
            "cols": [{"name":{"L":"k"},"offset":0,"type":{"Tp":15,"Charset":"utf8mb4","Collate":"utf8mb4_bin","Flen":16}}],
            "partition": {"type":4,"num":4,"columns":[{"L":"k"}],
                "definitions":[{"id":41},{"id":42},{"id":43},{"id":44}]}
        });
        let r = make_router(&pad_meta)?;
        let utf8 = "ユーザ".as_bytes();
        let expected = format!("s{}:4000", (crc32fast::hash(utf8) as usize % 4) + 1);
        assert_eq!(
            r.route_statement(
                Some("db"),
                (None, "t"),
                &[],
                &[("k", RouteVal::Bytes(utf8))],
                &[]
            ),
            (Some(expected), Reason::Partition)
        );
        assert_eq!(
            r.route_statement(
                Some("db"),
                (None, "t"),
                &[],
                &[("k", RouteVal::Bytes(b"abc "))],
                &[]
            ),
            (None, Reason::Default)
        );
        Ok(())
    }

    #[test]
    fn route_statement_range_columns() -> io::Result<()> {
        let range_meta = serde_json::json!({
            "id": 600,
            "cols": [{"name":{"L":"user_id"},"offset":0,"type":{"Tp":15,"Charset":"utf8mb4","Collate":"utf8mb4_0900_bin","Flen":255}}],
            "partition": {
                "type": 1,
                "num": 3,
                "columns": [{"L":"user_id"}],
                "definitions": [
                    {"id":601,"less_than":["'u-33'"]},
                    {"id":602,"less_than":["'u-66'"]},
                    {"id":603,"less_than":["MAXVALUE"]}
                ]
            }
        });
        let r = Router::new(vec![], vec![]);
        r.seed_table_for_test(
            &[("s1:4000", 1), ("s2:4000", 2), ("s3:4000", 3)],
            "db",
            "r_tbl",
            &range_meta,
            &[1, 2, 3],
        )?;
        assert_eq!(
            r.route_statement(
                Some("db"),
                (None, "r_tbl"),
                &[],
                &[("user_id", RouteVal::Bytes(b"u-12"))],
                &[]
            ),
            (Some("s1:4000".into()), Reason::Partition)
        );
        assert_eq!(
            r.route_statement(
                Some("db"),
                (None, "r_tbl"),
                &[],
                &[("user_id", RouteVal::Bytes(b"u-33"))],
                &[]
            ),
            (Some("s2:4000".into()), Reason::Partition)
        );
        assert_eq!(
            r.route_statement(
                Some("db"),
                (None, "r_tbl"),
                &[],
                &[("user_id", RouteVal::Bytes(b"u-99"))],
                &[]
            ),
            (Some("s3:4000".into()), Reason::Partition)
        );
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn route_statement_common_handle_prefix() -> io::Result<()> {
        let ch_meta = serde_json::json!({
            "id": 642,
            "pk_is_handle": false,
            "is_common_handle": true,
            "cols": [
                {"name":{"L":"user_id"},"offset":0,"type":{"Tp":15,"Charset":"utf8mb4","Collate":"utf8mb4_0900_bin","Flen":255}},
                {"name":{"L":"gasha_id"},"offset":1,"type":{"Tp":8,"Flag":1}}
            ],
            "index_info": [{
                "is_primary": true,
                "state": 5,
                "idx_cols": [{"name":{"L":"user_id"},"offset":0,"length":-1},{"name":{"L":"gasha_id"},"offset":1,"length":-1}]
            }],
            "partition": null
        });
        let ch_parsed = parse_table_meta(&ch_meta)?;
        assert!(ch_parsed.common_handle_prefix.is_some());
        let split_33 = keycodec::from_hex(
            "7480000000000002FF825F7201752D3333FF00000000FB038000FF0000000000000000FD",
        )
        .unwrap_or_default();
        let split_66 = keycodec::from_hex(
            "7480000000000002FF825F7201752D3636FF00000000FB038000FF0000000000000000FD",
        )
        .unwrap_or_default();
        let r = Router::new(vec![], vec![]);
        r.set_backends(
            (1..=3)
                .map(|store_id| Backend {
                    sql_addr: format!("s{store_id}:4000"),
                    status_addr: String::new(),
                    store_id,
                })
                .collect(),
        );
        r.state
            .write()
            .map_err(|_| io::Error::other("router state"))?
            .tables
            .entry("db".into())
            .or_default()
            .insert(
                "ch_tbl".into(),
                TableRoute {
                    handle_col: None,
                    hash_partition_col: None,
                    key_partition: None,
                    range_columns_partition: None,
                    common_handle_prefix: ch_parsed.common_handle_prefix,
                    table_leader: 0,
                    physicals: vec![Physical {
                        id: 642,
                        regions: vec![
                            Region {
                                start: vec![],
                                end: split_33.clone(),
                                leader_store: 1,
                            },
                            Region {
                                start: split_33,
                                end: split_66.clone(),
                                leader_store: 2,
                            },
                            Region {
                                start: split_66,
                                end: vec![],
                                leader_store: 3,
                            },
                        ],
                    }],
                    meta_at: Instant::now(),
                    generation: 0,
                    last_used_ms: Arc::new(AtomicU64::new(0)),
                },
            );
        assert_eq!(
            r.route_statement(
                Some("db"),
                (None, "ch_tbl"),
                &[],
                &[("user_id", RouteVal::Bytes(b"u-123456789"))],
                &[]
            ),
            (Some("s1:4000".into()), Reason::Point)
        );
        assert_eq!(
            r.route_statement(
                Some("db"),
                (None, "ch_tbl"),
                &[],
                &[("user_id", RouteVal::Bytes(b"u-436829758"))],
                &[]
            ),
            (Some("s2:4000".into()), Reason::Point)
        );
        assert_eq!(
            r.route_statement(
                Some("db"),
                (None, "ch_tbl"),
                &[],
                &[("user_id", RouteVal::Bytes(b"u-839846963"))],
                &[]
            ),
            (Some("s3:4000".into()), Reason::Point)
        );
        // Straddling prefix 'u-33' conservatively falls back to Default.
        assert_eq!(
            r.route_statement(
                Some("db"),
                (None, "ch_tbl"),
                &[],
                &[("user_id", RouteVal::Bytes(b"u-33"))],
                &[]
            ),
            (None, Reason::Default)
        );
        Ok(())
    }

    #[test]
    fn schema_ddl_hidden_cols_and_cross_db_joins() -> io::Result<()> {
        // 1. Preceding hidden expression-index column and non-public column must
        //    not shift VisibleCols() positional offset or overwrite handle_col.
        let meta = serde_json::json!({
            "id": 800,
            "pk_is_handle": true,
            "cols": [
                {"name":{"L":"a"},"offset":0,"state":5,"hidden":false,"type":{"Tp":8,"Flag":3}},
                {"name":{"L":"_v$_idx_0"},"offset":1,"state":5,"hidden":true,"type":{"Tp":8,"Flag":1}},
                {"name":{"L":"_col$_a_0"},"offset":2,"state":3,"hidden":false,"type":{"Tp":8,"Flag":3}},
                {"name":{"L":"user_id"},"offset":3,"state":5,"hidden":false,"type":{"Tp":15,"Charset":"utf8mb4","Collate":"utf8mb4_0900_bin","Flen":64}}
            ],
            "partition": {
                "enable": true,
                "type": 4,
                "num": 2,
                "columns": [{"L":"user_id"}],
                "definitions": [{"id":801},{"id":802}]
            }
        });
        let parsed = parse_table_meta(&meta)?;
        assert_eq!(
            parsed.handle_col.as_ref().map(|h| h.name.as_str()),
            Some("a")
        );
        assert_eq!(parsed.handle_col.as_ref().map(|h| h.offset), Some(0));
        // Visible columns are ["a" (0), "user_id" (1)].
        assert_eq!(parsed.key_partition.as_ref().map(|k| k.col_offset), Some(1));

        // 2. partition.enable == false falls back to table ID and disables partition routing.
        let mut disabled = meta.clone();
        disabled["partition"]["enable"] = false.into();
        let dp = parse_table_meta(&disabled)?;
        assert_eq!(dp.physical_ids, vec![800]);
        assert!(dp.key_partition.is_none());

        // 3. ddl_state / ddl_action / new_partition_ids block partition routing for KEY & HASH.
        for field in ["ddl_state", "ddl_action"] {
            let mut in_ddl = meta.clone();
            in_ddl["partition"][field] = 1.into();
            assert!(parse_table_meta(&in_ddl)?.key_partition.is_none());
        }
        let mut trunc = meta.clone();
        trunc["partition"]["new_partition_ids"] = serde_json::json!([901]);
        assert!(parse_table_meta(&trunc)?.key_partition.is_none());

        let hash_ddl = serde_json::json!({
            "id": 810,
            "cols": [{"name":{"L":"w_id"},"offset":0,"state":5,"type":{"Tp":8,"Flag":1}}],
            "partition": {"enable":true,"type":2,"num":2,"expr":"`w_id`","ddl_state":2,"definitions":[{"id":811},{"id":812}]}
        });
        assert!(parse_table_meta(&hash_ddl)?.hash_partition_col.is_none());

        // 4. Cross-DB comma join resolves unqualified join table against session default_db.
        let r = Router::new(vec![], vec![]);
        let hash_meta = serde_json::json!({
            "id": 820,
            "cols": [{"name":{"L":"w_id"},"offset":0,"state":5,"type":{"Tp":8,"Flag":1}}],
            "partition": {"enable":true,"type":2,"num":2,"expr":"`w_id`","definitions":[{"id":821},{"id":822}]}
        });
        r.seed_table_for_test(
            &[("s1:4000", 1), ("s2:4000", 2)],
            "app_db",
            "t2",
            &hash_meta,
            &[1, 2],
        )?;
        assert_eq!(
            r.route_statement(
                Some("app_db"),
                (Some("other_db"), "t1"),
                &[(None, "t2")],
                &[("w_id", RouteVal::Int(1))],
                &[],
            ),
            (Some("s2:4000".into()), Reason::Partition)
        );
        // With no session default_db, unqualified join table does NOT inherit other_db.
        assert_eq!(
            r.route_statement(
                None,
                (Some("other_db"), "t1"),
                &[(None, "t2")],
                &[("w_id", RouteVal::Int(1))],
                &[],
            ),
            (None, Reason::Default)
        );
        Ok(())
    }

    #[test]
    fn locate_by_hash_partition() {
        let r = Router::new(vec![], vec![]);
        let one = |leader| Region {
            start: vec![],
            end: vec![],
            leader_store: leader,
        };
        if let Ok(mut s) = r.state.write() {
            s.backends = (1..=3)
                .map(|i| Backend {
                    sql_addr: format!("s{i}:1"),
                    status_addr: String::new(),
                    store_id: i,
                })
                .collect();
            // 3 partitions; partition 2 spans two Regions with different leaders.
            s.tables.entry("tpcc".into()).or_default().insert(
                "district".into(),
                TableRoute {
                    handle_col: None,
                    hash_partition_col: Some(ColRef {
                        name: "d_w_id".into(),
                        offset: 1,
                        unsigned: false,
                    }),
                    key_partition: None,
                    range_columns_partition: None,
                    common_handle_prefix: None,
                    physicals: vec![
                        Physical {
                            id: 100,
                            regions: vec![one(1)],
                        },
                        Physical {
                            id: 101,
                            regions: vec![one(2)],
                        },
                        Physical {
                            id: 102,
                            regions: vec![one(3), one(1)],
                        },
                    ],
                    table_leader: 0,
                    meta_at: Instant::now(),
                    generation: 0,
                    last_used_ms: Arc::new(AtomicU64::new(0)),
                },
            );
        }
        assert_eq!(
            r.locate_partition("tpcc", "district", "d_w_id", 3),
            Some("s1:1".into())
        );
        assert_eq!(
            r.locate_partition("tpcc", "district", "d_w_id", 4),
            Some("s2:1".into())
        );
        assert_eq!(r.locate_partition("tpcc", "district", "d_w_id", 5), None);
        assert_eq!(r.locate_partition("tpcc", "district", "d_id", 3), None);
        assert_eq!(r.locate_partition("tpcc", "missing", "d_w_id", 3), None);
        // INSERT via route_statement also routes on HASH partition column.
        assert_eq!(
            r.route_statement(
                Some("tpcc"),
                (None, "district"),
                &[],
                &[("d_w_id", RouteVal::Int(3))],
                &[]
            ),
            (Some("s1:1".into()), Reason::Partition)
        );
        r.drain("s2:1");
        assert_eq!(r.locate_partition("tpcc", "district", "d_w_id", 4), None);
        assert_eq!(r.counters.route_partition.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn locate_by_point_and_table() {
        let r = Router::new(vec![], vec![]);
        let split = keycodec::encode_bytes(&keycodec::record_key(10, 1000));
        if let Ok(mut s) = r.state.write() {
            s.backends = vec![
                Backend {
                    sql_addr: "a:1".into(),
                    status_addr: String::new(),
                    store_id: 1,
                },
                Backend {
                    sql_addr: "b:1".into(),
                    status_addr: String::new(),
                    store_id: 2,
                },
            ];
            s.tables.entry("test".into()).or_default().insert(
                "t".into(),
                TableRoute {
                    handle_col: Some(ColRef {
                        name: "id".into(),
                        offset: 0,
                        unsigned: false,
                    }),
                    hash_partition_col: None,
                    key_partition: None,
                    range_columns_partition: None,
                    common_handle_prefix: None,
                    physicals: vec![Physical {
                        id: 10,
                        regions: vec![
                            Region {
                                start: vec![],
                                end: split.clone(),
                                leader_store: 1,
                            },
                            Region {
                                start: split,
                                end: vec![],
                                leader_store: 2,
                            },
                        ],
                    }],
                    table_leader: 0,
                    meta_at: Instant::now(),
                    generation: 0,
                    last_used_ms: Arc::new(AtomicU64::new(0)),
                },
            );
        }
        assert_eq!(
            r.locate("test", "t", Some(("id", 5))),
            (Some("a:1".into()), Reason::Point)
        );
        assert_eq!(
            r.locate("test", "t", Some(("id", 5000))),
            (Some("b:1".into()), Reason::Point)
        );
        assert_eq!(r.locate("test", "t", None), (None, Reason::Default));
        assert_eq!(r.locate("test", "missing", None), (None, Reason::Default));

        // A draining backend gets no transactions; its rows fall back to the
        // current backend.
        r.drain("b:1");
        assert_eq!(
            r.locate("test", "t", Some(("id", 5000))),
            (None, Reason::Default)
        );
        r.resume("b:1");
        assert_eq!(
            r.locate("test", "t", Some(("id", 5000))),
            (Some("b:1".into()), Reason::Point)
        );
    }

    fn two_backends() -> Arc<Router> {
        let r = Router::new(vec![], vec![]);
        if let Ok(mut s) = r.state.write() {
            s.backends = ["a:1", "b:1"]
                .iter()
                .map(|a| Backend {
                    sql_addr: (*a).into(),
                    status_addr: String::new(),
                    store_id: 0,
                })
                .collect();
        }
        r
    }

    #[test]
    fn drain_and_resume() {
        let r = two_backends();
        let mut rx = r.subscribe_drain();
        assert!(!r.any_draining());
        r.drain("a:1");
        assert!(rx.has_changed().unwrap_or(false));
        rx.mark_unchanged();
        assert!(r.any_draining() && r.is_draining("a:1") && !r.is_draining("b:1"));
        for _ in 0..4 {
            assert_eq!(r.pick_open().as_deref(), Some("b:1"));
        }
        // Draining again changes nothing.
        r.drain("a:1");
        assert!(!rx.has_changed().unwrap_or(true));
        // With every backend draining, new sessions still get one, but no
        // session moves to a draining backend.
        r.drain("b:1");
        assert!(r.pick_default().is_some());
        assert_eq!(r.pick_open(), None);
        r.resume("a:1");
        r.resume("b:1");
        assert!(!r.any_draining() && !r.is_draining("a:1"));
        assert!(rx.has_changed().unwrap_or(false));
        // An address that left /info/all counts as draining.
        assert!(r.is_draining("gone:1"));
    }

    #[test]
    fn failed_probes_drain() {
        let r = two_backends();
        let fail = |d: &mut Drain| {
            d.failures += 1;
            if d.failures >= PROBE_FAILURES {
                d.unhealthy = true;
            }
        };
        r.update_drain("a:1", fail);
        assert!(!r.is_draining("a:1"), "one failed probe is not enough");
        r.update_drain("a:1", fail);
        assert!(r.is_draining("a:1"));
        // An operator's resume does not open an unhealthy backend.
        r.resume("a:1");
        assert!(r.is_draining("a:1"));
        r.update_drain("a:1", |d| {
            d.failures = 0;
            d.unhealthy = false;
        });
        assert!(!r.is_draining("a:1"));
    }

    #[test]
    fn drain_of_removed_backend_is_forgotten() {
        let r = two_backends();
        r.drain("a:1");
        let conns = r.conn_counter("a:1");
        conns.fetch_add(1, Ordering::Relaxed);
        let only_b = || {
            vec![Backend {
                sql_addr: "b:1".into(),
                status_addr: String::new(),
                store_id: 0,
            }]
        };
        // Scaled in, but a session still uses it: it stays listed.
        r.set_backends(only_b());
        assert!(r.any_draining());
        assert_eq!(r.backends_json().as_array().map(Vec::len), Some(2));
        // Its last session is gone: the drain is dropped.
        conns.fetch_sub(1, Ordering::Relaxed);
        r.set_backends(only_b());
        assert!(!r.any_draining());
        assert_eq!(r.backends_json().as_array().map(Vec::len), Some(1));
        // Sessions still never go to a server outside `/info/all`.
        assert!(r.is_draining("a:1"));
    }

    const EMPTY_REGIONS: &str = r#"{"count":0,"regions":[]}"#;
    const ONE_REGION: &str =
        r#"{"count":1,"regions":[{"id":1,"start_key":"","end_key":"","leader":{"store_id":8}}]}"#;

    #[test]
    fn pd_requires_a_well_formed_region_scan() -> io::Result<()> {
        for bad in [
            json!({}),
            json!({"count":0, "regions":null}),
            json!({"count":1, "regions":[]}),
            json!({"count":1, "regions":[{}]}),
            json!({"count":1, "regions":[{"id":1, "start_key":"zz", "end_key":""}]}),
            json!({"count":1, "regions":[{"id":1, "start_key":"", "end_key":"", "leader":false}]}),
        ] {
            assert!(parse_regions(&bad, 1).is_err());
        }
        let electing =
            json!({"count":1, "regions":[{"id":1, "start_key":"", "end_key":"FF", "leader":{}}]});
        assert_eq!(parse_regions(&electing, 1)?[0].leader_store, 0);
        Ok(())
    }

    async fn reply_pd(
        listener: &tokio::net::TcpListener,
        status: u16,
        body: &str,
    ) -> io::Result<()> {
        let (mut socket, _) = timeout(HTTP_TIMEOUT, listener.accept()).await??;
        let mut buf = [0; 512];
        let n = socket.read(&mut buf).await?;
        assert!(buf[..n].starts_with(b"GET /pd/api/v1/regions/key?"));
        let reply = format!(
            "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(reply.as_bytes()).await
    }

    #[tokio::test]
    async fn pd_retries_during_bootstrap() -> io::Result<()> {
        let pd = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let r = Router::new(vec![], vec![pd.local_addr()?.to_string()]);
        tokio::try_join!(r.check_pd(), async {
            reply_pd(&pd, 500, "not bootstrapped").await?;
            reply_pd(&pd, 200, EMPTY_REGIONS).await
        })?;
        Ok(())
    }

    #[tokio::test]
    async fn pd_reports_each_invalid_endpoint_without_its_body() -> io::Result<()> {
        let a = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let b = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let c = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let r = Router::new(
            vec![],
            vec![
                a.local_addr()?.to_string(),
                b.local_addr()?.to_string(),
                c.local_addr()?.to_string(),
            ],
        );
        let (result, ra, rb, rc) = tokio::join!(
            r.check_pd_once(),
            reply_pd(&a, 200, "private-response"),
            reply_pd(&b, 200, r#"{"message":"private-response"}"#),
            reply_pd(&c, 403, "private-response"),
        );
        ra?;
        rb?;
        rc?;
        let error = result
            .err()
            .ok_or_else(|| io::Error::other("accepted invalid PD"))?
            .to_string();
        for addr in &r.pd {
            assert!(error.contains(addr));
        }
        assert!(error.contains("invalid JSON"));
        assert!(error.contains("regions array"));
        assert!(error.contains("HTTP 403"));
        assert!(!error.contains("private-response"));
        Ok(())
    }

    #[tokio::test]
    async fn pd_startup_skips_stalled_endpoint() -> io::Result<()> {
        let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let healthy = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let r = Router::new(
            vec![],
            vec![
                stalled.local_addr()?.to_string(),
                healthy.local_addr()?.to_string(),
            ],
        );
        timeout(Duration::from_secs(2), async {
            tokio::try_join!(r.check_pd(), reply_pd(&healthy, 200, EMPTY_REGIONS))
        })
        .await??;
        assert_eq!(r.preferred_pd.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn pd_refresh_fails_over_on_wrong_json_structure() -> io::Result<()> {
        let wrong = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let healthy = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let r = Router::new(
            vec![],
            vec![
                wrong.local_addr()?.to_string(),
                healthy.local_addr()?.to_string(),
            ],
        );
        let (regions, (), ()) = tokio::try_join!(
            r.table_regions(b"a", b"b"),
            reply_pd(&wrong, 200, "{}"),
            reply_pd(&healthy, 200, ONE_REGION),
        )?;
        assert_eq!(regions[0].leader_store, 8);
        assert_eq!(r.preferred_pd.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn pd_rejects_wrong_server_identity() -> io::Result<()> {
        let tls = crate::tls::test_config("other.example", true)?;
        let server = tls
            .frontend
            .clone()
            .ok_or_else(|| io::Error::other("missing TLS server"))?;
        let pd = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = pd.local_addr()?.to_string();
        let r = Router::with_options(
            vec![],
            vec![addr.clone()],
            SessionOptions {
                tls,
                ..SessionOptions::default()
            },
        );
        let (result, handshake) = tokio::join!(r.check_pd_once(), async {
            let (socket, _) = pd.accept().await?;
            Stream::accept(socket, Vec::new(), &server).await
        });
        assert!(handshake.is_err());
        let error = result
            .err()
            .ok_or_else(|| io::Error::other("accepted wrong PD identity"))?
            .to_string();
        assert!(error.contains(&addr));
        assert!(error.contains("TLS"));
        Ok(())
    }

    #[tokio::test]
    async fn discovery_pd_and_probes_use_mutual_tls() -> io::Result<()> {
        let tls = crate::tls::test_config("127.0.0.1", true)?;
        let server = tls
            .frontend
            .clone()
            .ok_or_else(|| io::Error::other("missing TLS server"))?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let info = json!({"all_servers_info": {"one": {
            "ip": "127.0.0.1", "listening_port": 4000, "status_port": addr.port()
        }}})
        .to_string();
        let endpoint = tokio::spawn(async move {
            for (path, body) in [
                ("/info/all", info.as_str()),
                ("/status", "{}"),
                (
                    "/pd/api/v1/regions/key?key=&end_key=&limit=1",
                    EMPTY_REGIONS,
                ),
            ] {
                let (socket, _) = listener.accept().await?;
                let mut stream = Stream::accept(socket, Vec::new(), &server).await?;
                let mut buf = [0; 512];
                let n = stream.read(&mut buf).await?;
                assert!(buf[..n].starts_with(format!("GET {path} HTTP/1.1").as_bytes()));
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).await?;
                stream.shutdown().await?;
            }
            Ok::<_, io::Error>(())
        });
        let r = Router::with_options(
            vec![addr.to_string()],
            vec![addr.to_string()],
            SessionOptions {
                tls,
                ..SessionOptions::default()
            },
        );
        r.refresh_backends().await?;
        r.probe_backends().await;
        r.check_pd().await?;
        endpoint.await.map_err(io::Error::other)??;
        Ok(())
    }

    #[tokio::test]
    async fn discovery_brackets_bare_ipv6_hosts_from_info_all() -> io::Result<()> {
        assert_eq!(join_host("127.0.0.1"), "127.0.0.1");
        assert_eq!(join_host("sql-0.tidb"), "sql-0.tidb");
        assert_eq!(join_host("::1"), "[::1]");
        assert_eq!(join_host("[::1]"), "[::1]");

        let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
            return Ok(());
        };
        let tls = crate::tls::test_config("::1", true)?;
        let server = tls
            .frontend
            .clone()
            .ok_or_else(|| io::Error::other("missing TLS server"))?;
        let addr = listener.local_addr()?;
        let info = json!({"all_servers_info": {"one": {
            "ip": "::1", "listening_port": 4000, "status_port": addr.port()
        }}})
        .to_string();
        let endpoint = tokio::spawn(async move {
            for (path, body) in [("/info/all", info.as_str()), ("/status", "{}")] {
                let (socket, _) = listener.accept().await?;
                let mut stream = Stream::accept(socket, Vec::new(), &server).await?;
                let mut buf = [0; 512];
                let n = stream.read(&mut buf).await?;
                assert!(buf[..n].starts_with(format!("GET {path} HTTP/1.1").as_bytes()));
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).await?;
                stream.shutdown().await?;
            }
            Ok::<_, io::Error>(())
        });
        let r = Router::with_options(
            vec![addr.to_string()],
            vec![],
            SessionOptions {
                tls,
                ..SessionOptions::default()
            },
        );
        r.refresh_backends().await?;
        assert_eq!(r.backends()[0].sql_addr, "[::1]:4000");
        assert_eq!(
            r.backends()[0].status_addr,
            format!("[::1]:{}", addr.port())
        );
        r.probe_backends().await;
        assert!(!r.is_draining("[::1]:4000"));
        endpoint.await.map_err(io::Error::other)??;
        Ok(())
    }

    #[tokio::test]
    async fn restart_ends_requested_drain() -> io::Result<()> {
        // A status endpoint that can be switched between down and up.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let status = listener.local_addr()?.to_string();
        let up = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let up2 = Arc::clone(&up);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let resp: &[u8] = if up2.load(Ordering::Relaxed) {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                } else {
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = s.write_all(resp).await;
            }
        });
        let r = two_backends();
        if let Ok(mut s) = r.state.write() {
            s.backends.truncate(1);
            s.backends[0].status_addr = status;
        }
        r.drain("a:1");
        r.probe_backends().await;
        r.probe_backends().await;
        assert!(r.is_draining("a:1"));
        // The server restarted: healthy again, and the drain is over.
        up.store(true, Ordering::Relaxed);
        r.probe_backends().await;
        assert!(
            !r.is_draining("a:1"),
            "the requested drain ended with the restart"
        );
        Ok(())
    }

    #[test]
    fn backends_json_counts_connections() {
        let r = two_backends();
        let c = r.conn_counter("a:1");
        c.fetch_add(3, Ordering::Relaxed);
        r.drain("a:1");
        let j = r.backends_json();
        let a = &j[0];
        assert_eq!(a["addr"], "a:1");
        assert_eq!(a["connections"], 3);
        assert_eq!(a["draining"], true);
        assert_eq!(a["drain_requested"], true);
        assert_eq!(j[1]["connections"], 0);
    }

    #[test]
    fn schema_path_escapes_names() {
        assert_eq!(schema_path("db1", "t_1"), "/schema/db1/t_1");
        assert_eq!(
            schema_path("数据", "a b/c?d#e"),
            "/schema/%E6%95%B0%E6%8D%AE/a%20b%2Fc%3Fd%23e"
        );
    }

    #[tokio::test]
    async fn schema_lookup_cannot_inject_http_requests() -> io::Result<()> {
        // A status port that records the raw bytes it receives.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let status = listener.local_addr()?.to_string();
        let seen = Arc::new(Mutex::new(Vec::<u8>::new()));
        let seen2 = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut chunk = [0u8; 4096];
                // Collect everything the client sends, pipelined or not.
                while let Ok(Ok(n)) = timeout(Duration::from_millis(100), s.read(&mut chunk)).await
                {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut g) = seen2.lock() {
                        g.extend_from_slice(&chunk[..n]);
                    }
                }
                let _ = s
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        let r = Router::new(vec![status.clone()], vec![]);
        // A backtick-quoted table name may hold CR LF: it used to end the
        // request line and smuggle a second request to the status port.
        let res = r
            .refresh_table(
                "d b",
                "t HTTP/1.1\r\nHost: x\r\n\r\nPOST /settings?log_level=debug",
            )
            .await;
        assert!(res.is_err(), "the mock answers 404");
        let request = seen
            .lock()
            .map(|g| String::from_utf8_lossy(&g).into_owned())
            .unwrap_or_default();
        assert!(
            request.starts_with(
                "GET /schema/d%20b/t%20HTTP%2F1.1%0D%0AHost%3A%20x%0D%0A%0D%0APOST%20%2Fsettings%3Flog_level%3Ddebug HTTP/1.1\r\n"
            ),
            "{request:?}"
        );
        assert_eq!(request.matches("HTTP/1.1").count(), 1, "{request:?}");
        assert!(!request.contains("\r\nPOST"), "{request:?}");

        // Unescaped paths are refused before anything is sent.
        let err = http_get(&status, "/schema/a b/c", None).await.err();
        assert_eq!(err.map(|e| e.kind()), Some(io::ErrorKind::InvalidInput));
        Ok(())
    }

    #[test]
    fn wanted_tables_are_capped() {
        let r = Router::new(vec![], vec![]);
        for i in 0..MAX_WANTED + 100 {
            let _ = r.locate("d", &format!("missing{i}"), None);
        }
        assert_eq!(r.wanted.read().map(|w| w.len()).unwrap_or(0), MAX_WANTED);
    }

    #[test]
    fn render_metrics_escapes_quoted_identifiers() -> io::Result<()> {
        let r = Router::new(vec![], vec![]);
        let meta = serde_json::json!({ "id": 42 });
        r.seed_table_for_test(
            &[("127.0.0.1:4000", 1)],
            "d\"b\\1",
            "t\"1\nx 9",
            &meta,
            &[1],
        )?;
        let rendered = r.render_metrics();
        assert!(
            rendered
                .lines()
                .any(|l| l == r#"tiproxy_locality_table_leader{db="d\"b\\1",table="t\"1\nx 9"} 1"#),
            "{rendered}"
        );
        assert!(
            !rendered.lines().any(|l| l.starts_with("x 9")),
            "{rendered}"
        );
        Ok(())
    }

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(s, "{b:02X}");
        }
        s
    }

    async fn mock_http_server(
        handler: Arc<dyn Fn(&str) -> String + Send + Sync>,
    ) -> io::Result<String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?.to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let body = handler(path);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        Ok(addr)
    }

    #[tokio::test]
    async fn table_regions_paginates_past_page_limit() -> io::Result<()> {
        let tid = 700;
        let boundaries: Vec<Vec<u8>> = (1..=5)
            .map(|h| keycodec::encode_bytes(&keycodec::record_key(tid, h * 100)))
            .collect();
        let all_regions: Vec<(u64, Vec<u8>, Vec<u8>, u64)> = vec![
            (1, vec![], boundaries[0].clone(), 10),
            (2, boundaries[0].clone(), boundaries[1].clone(), 20),
            (3, boundaries[1].clone(), boundaries[2].clone(), 30),
            (4, boundaries[2].clone(), boundaries[3].clone(), 10),
            (5, boundaries[3].clone(), boundaries[4].clone(), 20),
            (6, boundaries[4].clone(), vec![], 30),
        ];
        let pages_served = Arc::new(AtomicUsize::new(0));
        let pages_served_srv = Arc::clone(&pages_served);
        let pd_addr = mock_http_server(Arc::new(move |path| {
            pages_served_srv.fetch_add(1, Ordering::Relaxed);
            let query = path.split_once('?').map_or("", |(_, q)| q);
            let mut key_raw = Vec::new();
            let mut limit = 2usize;
            for kv in query.split('&') {
                if let Some(v) = kv.strip_prefix("key=") {
                    key_raw = percent_decode(v);
                } else if let Some(v) = kv.strip_prefix("limit=") {
                    limit = v.parse().unwrap_or(2);
                }
            }
            let matched: Vec<Json> = all_regions
                .iter()
                .filter(|(_, _, end, _)| end.is_empty() || end.as_slice() > key_raw.as_slice())
                .take(limit)
                .map(|(id, start, end, leader)| {
                    json!({
                        "id": id,
                        "start_key": to_hex(start),
                        "end_key": to_hex(end),
                        "leader": { "store_id": leader }
                    })
                })
                .collect();
            json!({ "count": matched.len(), "regions": matched }).to_string()
        }))
        .await?;

        let r = Router::new(vec![], vec![pd_addr]);
        let start = keycodec::encode_bytes(&keycodec::table_prefix(tid));
        let end = keycodec::encode_bytes(&keycodec::table_end(tid));
        let got = r.table_regions_paged(&start, &end, 2, 100).await?;
        assert_eq!(got.len(), 6);
        assert!(pages_served.load(Ordering::Relaxed) >= 3);
        assert_eq!(got[0].leader_store, 10);
        assert_eq!(got[5].leader_store, 30);
        Ok(())
    }

    fn percent_decode(s: &str) -> Vec<u8> {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(b) = u8::from_str_radix(hex, 16)
            {
                out.push(b);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        out
    }

    #[test]
    fn evict_idle_tables_enforces_lru_and_ttl() -> io::Result<()> {
        let opts = SessionOptions {
            max_cached_tables: 2,
            table_idle_ttl: Duration::from_millis(50),
            ..SessionOptions::default()
        };
        let r = Router::with_options(vec![], vec![], opts);
        let meta = json!({ "id": 100 });
        for i in 0..4 {
            r.seed_table_for_test(&[("a:1", 1)], "db", &format!("t{i}"), &meta, &[1])?;
        }
        // Set explicit last_used timestamps: t0=1, t1=2, t2=50000, t3=60000.
        if let Ok(st) = r.state.read()
            && let Some(ts) = st.tables.get("db")
        {
            ts["t0"].last_used_ms.store(1, Ordering::Relaxed);
            ts["t1"].last_used_ms.store(2, Ordering::Relaxed);
            ts["t2"].last_used_ms.store(u64::MAX - 2, Ordering::Relaxed);
            ts["t3"].last_used_ms.store(u64::MAX - 1, Ordering::Relaxed);
        }
        let evicted = r.evict_idle_tables();
        assert_eq!(evicted, 2);
        assert_eq!(r.counters.tables_evicted.load(Ordering::Relaxed), 2);
        let remaining: Vec<String> = r
            .state
            .read()
            .map(|s| {
                let mut v: Vec<String> = s.tables["db"].keys().cloned().collect();
                v.sort();
                v
            })
            .unwrap_or_default();
        assert_eq!(remaining, vec!["t2".to_owned(), "t3".to_owned()]);
        Ok(())
    }

    #[tokio::test]
    async fn api_v2_keyspace_routes_point_and_table_queries() -> io::Result<()> {
        let tid = 88i64;
        let ks = Some(42u32);
        let split = keycodec::encode_region_key(ks, &keycodec::record_key(tid, 100));
        let split_hex = to_hex(&split);

        let tidb_addr = mock_http_server(Arc::new(move |path| {
            if path == "/info/all" {
                json!({
                    "all_servers_info": {
                        "n1": { "ip": "10.0.0.1", "listening_port": 4000, "status_port": 10080, "labels": { "tidb_one_store_id": "1" } },
                        "n2": { "ip": "10.0.0.2", "listening_port": 4000, "status_port": 10080, "labels": { "tidb_one_store_id": "2" } }
                    }
                })
                .to_string()
            } else {
                json!({
                    "id": tid,
                    "pk_is_handle": true,
                    "cols": [{ "name": { "L": "id" }, "offset": 0, "state": 5, "type": { "Flag": 2 } }]
                })
                .to_string()
            }
        }))
        .await?;

        let pd_addr = mock_http_server(Arc::new(move |path| {
            // Confirm API v2 keyspace prefix ('x' + 0x00002A) was sent in key query.
            assert!(
                path.contains("key=x%00%00%2A"),
                "unexpected PD path: {path}"
            );
            json!({
                "count": 2,
                "regions": [
                    { "id": 1, "start_key": "", "end_key": split_hex, "leader": { "store_id": 1 } },
                    { "id": 2, "start_key": split_hex, "end_key": "", "leader": { "store_id": 2 } }
                ]
            })
            .to_string()
        }))
        .await?;

        let opts = SessionOptions {
            keyspace_id: ks,
            ..SessionOptions::default()
        };
        let r = Router::with_options(vec![tidb_addr], vec![pd_addr], opts);
        r.refresh_backends().await?;
        r.refresh_table("app", "users").await?;

        assert_eq!(
            r.locate("app", "users", Some(("id", 50))),
            (Some("10.0.0.1:4000".into()), Reason::Point)
        );
        assert_eq!(
            r.locate("app", "users", Some(("id", 150))),
            (Some("10.0.0.2:4000".into()), Reason::Point)
        );
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_batch_refresh_handles_many_tables() -> io::Result<()> {
        let tidb_addr = mock_http_server(Arc::new(|path| {
            let id = path
                .rsplit('/')
                .next()
                .and_then(|t| t.strip_prefix('t'))
                .and_then(|n| n.parse::<i64>().ok())
                .unwrap_or(1);
            json!({ "id": 1000 + id }).to_string()
        }))
        .await?;
        let pd_addr = mock_http_server(Arc::new(|_| {
            json!({
                "count": 1,
                "regions": [{ "id": 1, "start_key": "", "end_key": "", "leader": { "store_id": 1 } }]
            })
            .to_string()
        }))
        .await?;

        let opts = SessionOptions {
            refresh_concurrency: 4,
            max_tables_per_refresh: 6,
            ..SessionOptions::default()
        };
        let r = Router::with_options(vec![tidb_addr], vec![pd_addr], opts);
        let keys: Vec<(String, String)> = (0..12).map(|i| ("db".into(), format!("t{i}"))).collect();
        r.refresh_tables_batch(keys).await;
        let cached: usize = r
            .state
            .read()
            .map(|s| s.tables.values().map(HashMap::len).sum())
            .unwrap_or(0);
        assert_eq!(cached, 12);
        // Round-robin batching selects at most max_tables_per_refresh cached tables per tick.
        let batch1 = r.select_refresh_keys();
        let batch2 = r.select_refresh_keys();
        assert_eq!(batch1.len(), 6);
        assert_eq!(batch2.len(), 6);
        assert_ne!(batch1, batch2);
        Ok(())
    }

    #[tokio::test]
    async fn refresh_table_evicts_dropped_table_on_schema_not_found() -> io::Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let tidb_addr = listener.local_addr()?.to_string();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let body = "[schema:1146]Table 'test.dropped' doesn't exist";
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let r = Router::new(vec![tidb_addr, "127.0.0.1:1".to_owned()], vec![]);
        let meta = json!({ "id": 100 });
        r.seed_table_for_test(&[("a:1", 1)], "test", "dropped", &meta, &[1])?;
        // Force meta_at past TABLE_META_TTL so refresh_table re-queries /schema/test/dropped.
        if let Ok(mut st) = r.state.write()
            && let Some(route) = st
                .tables
                .get_mut("test")
                .and_then(|ts| ts.get_mut("dropped"))
        {
            route.meta_at = Instant::now()
                .checked_sub(TABLE_META_TTL + Duration::from_secs(1))
                .unwrap_or_else(Instant::now);
        }
        let Err(err) = r.refresh_table("test", "dropped").await else {
            return Err(io::Error::other("dropped table should report NotFound"));
        };
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        let still_cached = r
            .state
            .read()
            .map(|s| {
                s.tables
                    .get("test")
                    .and_then(|ts| ts.get("dropped"))
                    .is_some()
            })
            .unwrap_or(true);
        assert!(
            !still_cached,
            "dropped table should be evicted on HTTP 400 schema:1146"
        );
        assert_eq!(r.counters.tables_evicted.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn blocked_pd_table_refresh_never_delays_health_probes_or_backend_isolation()
    -> io::Result<()> {
        // Backend 1 (`dead_tidb`): `/status` returns 500 immediately.
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let dead_status = dead_listener.local_addr()?;
        tokio::spawn(async move {
            while let Ok((mut s, _)) = dead_listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });

        // Backend 2 (`live_tidb`): `/status` returns 200, `/info/all` reports both
        // servers, and `/schema/d/t_slow` returns valid table metadata.
        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let live_status = live_listener.local_addr()?;
        let info_body = serde_json::json!({
            "all_servers_info": {
                "s1": {
                    "ip": "127.0.0.1",
                    "listening_port": 14001,
                    "status_port": dead_status.port(),
                    "labels": { STORE_ID_LABEL: "1" }
                },
                "s2": {
                    "ip": "127.0.0.1",
                    "listening_port": 14002,
                    "status_port": live_status.port(),
                    "labels": { STORE_ID_LABEL: "2" }
                }
            }
        })
        .to_string();
        let schema_body = serde_json::json!({ "id": 501 }).to_string();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = live_listener.accept().await {
                let info_body = info_body.clone();
                let schema_body = schema_body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.starts_with("GET /info/all ") {
                        info_body
                    } else if req.starts_with("GET /schema/") {
                        schema_body
                    } else {
                        "{}".to_owned()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        // PD endpoint deliberately stalls for 3 seconds on every Region scan!
        let pd_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let pd_addr = pd_listener.local_addr()?.to_string();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = pd_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    let body = r#"{"count":1,"regions":[{"id":1,"start_key":"","end_key":"","leader":{"store_id":2}}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let r = Router::new(vec![live_status.to_string()], vec![pd_addr]);
        // Enqueue 32 wanted tables so `table_loop` is immediately saturated by stalled PD calls.
        if let Ok(mut w) = r.wanted.write() {
            for idx in 0..32 {
                w.insert(("d".to_owned(), format!("t_slow_{idx}")));
            }
        }
        let probe_every = Duration::from_millis(60);
        let loop_handle = tokio::spawn(Arc::clone(&r).refresh_loop(probe_every));
        let started = Instant::now();
        let max_rto = probe_every * 2 + PROBE_TIMEOUT;
        while !r.is_draining("127.0.0.1:14001") && started.elapsed() < max_rto {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let elapsed = started.elapsed();
        loop_handle.abort();

        assert!(
            r.is_draining("127.0.0.1:14001"),
            "dead backend was not marked unhealthy while PD blocked ({elapsed:?})"
        );
        assert!(
            elapsed <= max_rto,
            "probe isolation took {elapsed:?} > {max_rto:?}"
        );
        assert!(!r.is_draining("127.0.0.1:14002"));
        Ok(())
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn stale_or_timed_out_table_refresh_never_overwrites_newer_route_generation()
    -> io::Result<()> {
        let tidb_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let tidb_addr = tidb_listener.local_addr()?.to_string();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tidb_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let body = r#"{"id":777}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        // Request #1 to PD stalls until released and returns stale leader store 1;
        // Request #2 returns immediately with newer leader store 2!
        let pd_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let pd_addr = pd_listener.local_addr()?.to_string();
        let req_num = Arc::new(AtomicUsize::new(0));
        let release_old = Arc::new(tokio::sync::Notify::new());
        let old_entered = Arc::new(tokio::sync::Notify::new());
        let req_num_srv = Arc::clone(&req_num);
        let release_srv = Arc::clone(&release_old);
        let entered_srv = Arc::clone(&old_entered);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = pd_listener.accept().await {
                let n = req_num_srv.fetch_add(1, Ordering::SeqCst);
                let release = Arc::clone(&release_srv);
                let entered = Arc::clone(&entered_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let store = if n == 0 {
                        entered.notify_one();
                        release.notified().await;
                        1u64
                    } else {
                        2u64
                    };
                    let body = serde_json::json!({
                        "count": 1,
                        "regions": [{
                            "id": 1,
                            "start_key": "",
                            "end_key": "",
                            "leader": { "store_id": store }
                        }]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let r = Router::new(vec![tidb_addr], vec![pd_addr]);
        if let Ok(mut st) = r.state.write() {
            st.backends = vec![
                Backend {
                    sql_addr: "s1:4000".to_owned(),
                    status_addr: String::new(),
                    store_id: 1,
                },
                Backend {
                    sql_addr: "s2:4000".to_owned(),
                    status_addr: String::new(),
                    store_id: 2,
                },
            ];
        }

        // Launch older refresh (seq_gen 1) first and wait until it enters PD.
        let gen_old = r.next_table_gen();
        let r_old = Arc::clone(&r);
        let old_task =
            tokio::spawn(async move { r_old.refresh_table_with_gen("d", "t_gen", gen_old).await });
        old_entered.notified().await;

        // Now run newer refresh (seq_gen 2), which finishes first and publishes store 2 (`s2:4000`).
        let gen_new = r.next_table_gen();
        assert!(gen_new > gen_old);
        r.refresh_table_with_gen("d", "t_gen", gen_new).await?;
        assert_eq!(
            r.route_statement(Some("d"), (None, "t_gen"), &[], &[], &[])
                .0,
            Some("s2:4000".to_owned())
        );

        // Release older refresh (seq_gen 1 -> store 1): it MUST be discarded!
        release_old.notify_one();
        old_task.await.map_err(io::Error::other)??;
        assert_eq!(
            r.route_statement(Some("d"), (None, "t_gen"), &[], &[], &[])
                .0,
            Some("s2:4000".to_owned()),
            "older generation refresh overwrote newer route snapshot!"
        );

        // Also verify stale NotFound (e.g. gen_old < gen_new) cannot evict a newer route,
        // and bounded batch timeout drops timed-out table refreshes cleanly.
        r.evict_table_if_not_newer("d", "t_gen", gen_old);
        assert_eq!(
            r.route_statement(Some("d"), (None, "t_gen"), &[], &[], &[])
                .0,
            Some("s2:4000".to_owned()),
            "stale generation NotFound must not evict newer route!"
        );
        Ok(())
    }

    #[test]
    fn stale_topology_generation_cannot_prune_newer_drains_and_removal_bumps_drain_epoch() {
        let r = Router::new(vec![], vec![]);
        let mut drain_rx = r.subscribe_drain();
        let gen1 = r.next_topology_gen();
        let gen2 = r.next_topology_gen();
        assert!(gen2 > gen1);

        let b = |addr: &str, store_id: u64| Backend {
            sql_addr: addr.to_owned(),
            status_addr: String::new(),
            store_id,
        };

        // Newer generation (gen2) publishes `[a:1, b:2, c:3]`, and `c:3` is drained.
        r.set_backends_with_gen(vec![b("a:1", 1), b("b:2", 2), b("c:3", 3)], gen2);
        r.drain("c:3");
        assert!(r.is_draining("c:3"));
        assert!(r.any_draining());
        let epoch_before = *drain_rx.borrow_and_update();

        // Stale generation (gen1) only knows `[a:1, b:2]` (missing `c:3`): it MUST
        // be rejected under `state.write()` without pruning the drain on `c:3`.
        r.set_backends_with_gen(vec![b("a:1", 1), b("b:2", 2)], gen1);
        assert_eq!(r.backends().len(), 3);
        assert!(
            r.is_draining("c:3"),
            "stale topology generation pruned drain of newer backend"
        );
        assert!(r.any_draining());
        assert_eq!(*drain_rx.borrow(), epoch_before);

        // Newer generation (gen3) genuinely removes `b:2`: `drain_epoch` MUST bump
        // so idle sessions parked on `b:2` wake up and leave it.
        let gen3 = r.next_topology_gen();
        r.set_backends_with_gen(vec![b("a:1", 1), b("c:3", 3)], gen3);
        assert!(r.is_draining("b:2"));
        assert!(
            *drain_rx.borrow() > epoch_before,
            "removing a known backend from /info/all must bump drain_epoch"
        );
    }

    #[tokio::test]
    async fn probe_backends_rotates_cursor_and_records_round_timeout_failures() -> io::Result<()> {
        // Two stalled backends (`s0`, `s1`) hang past `round_timeout`; two tail
        // backends (`s2` healthy 200, `s3` unhealthy 500) sit behind `max_concurrency = 2`.
        let spawn_status = |behavior: &str| {
            let mode = behavior.to_owned();
            async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let addr = listener.local_addr()?.to_string();
                let hits = Arc::new(AtomicUsize::new(0));
                let hits_srv = Arc::clone(&hits);
                tokio::spawn(async move {
                    while let Ok((mut s, _)) = listener.accept().await {
                        let hits_srv = Arc::clone(&hits_srv);
                        let mode = mode.clone();
                        tokio::spawn(async move {
                            let mut buf = [0u8; 256];
                            let _ = s.read(&mut buf).await;
                            hits_srv.fetch_add(1, Ordering::Relaxed);
                            match mode.as_str() {
                                "stall" => {
                                    std::future::pending::<()>().await;
                                }
                                "ok" => {
                                    let _ = s
                                        .write_all(
                                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                                        )
                                        .await;
                                }
                                _ => {
                                    let _ = s
                                        .write_all(
                                            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                        )
                                        .await;
                                }
                            }
                        });
                    }
                });
                Ok::<_, io::Error>((addr, hits))
            }
        };

        let (st0, _h0) = spawn_status("stall").await?;
        let (st1, _h1) = spawn_status("stall").await?;
        let (st2, h2) = spawn_status("ok").await?;
        let (st3, h3) = spawn_status("err").await?;

        let r = Router::new(vec![], vec![]);
        r.set_backends(vec![
            Backend {
                sql_addr: "s0:4000".to_owned(),
                status_addr: st0,
                store_id: 1,
            },
            Backend {
                sql_addr: "s1:4000".to_owned(),
                status_addr: st1,
                store_id: 2,
            },
            Backend {
                sql_addr: "s2:4000".to_owned(),
                status_addr: st2,
                store_id: 3,
            },
            Backend {
                sql_addr: "s3:4000".to_owned(),
                status_addr: st3,
                store_id: 4,
            },
        ]);

        // Round 1 starts at cursor 0 (`s0`, `s1` occupy both concurrency slots and
        // exhaust `probe_timeout = 40ms`, leaving `< 40ms` before `round_timeout = 75ms`).
        // Both `s0` and `s1` record 1 timeout failure and the round stops before `s2`/`s3`.
        r.probe_backends_bounded(Duration::from_millis(40), Duration::from_millis(75), 2)
            .await;
        assert!(!r.is_draining("s0:4000"));
        assert!(!r.is_draining("s1:4000"));
        assert_eq!(h2.load(Ordering::Relaxed), 0);
        assert_eq!(h3.load(Ordering::Relaxed), 0);

        // Round 2 rotates cursor to index 2 (`s2`, `s3` run FIRST in ~1ms, leaving
        // full `probe_timeout` budget for `s0`, `s1` to exhaust `probe_timeout` a second time).
        r.probe_backends_bounded(Duration::from_millis(40), Duration::from_millis(75), 2)
            .await;
        assert!(
            h2.load(Ordering::Relaxed) >= 1 && h3.load(Ordering::Relaxed) >= 1,
            "tail backends were starved: h2={}, h3={}",
            h2.load(Ordering::Relaxed),
            h3.load(Ordering::Relaxed)
        );
        assert!(
            r.is_draining("s0:4000") && r.is_draining("s1:4000"),
            "stalled backends were not isolated after two full probe timeouts"
        );
        assert!(!r.is_draining("s2:4000"));
        assert!(!r.is_draining("s3:4000"));

        // Additional rotated rounds probe `s3` a second time -> `s3` drains!
        r.probe_backends_bounded(Duration::from_millis(40), Duration::from_millis(75), 2)
            .await;
        r.probe_backends_bounded(Duration::from_millis(40), Duration::from_millis(75), 2)
            .await;
        assert!(
            r.is_draining("s3:4000"),
            "failing tail backend s3 was not isolated across rotated rounds"
        );
        assert!(!r.is_draining("s2:4000"));
        Ok(())
    }

    #[tokio::test]
    async fn probe_rounds_reach_recovered_tail_behind_hung_backends() -> io::Result<()> {
        // 96 backends whose status port accepts and never answers, plus a
        // recovered tail. With the production limits (32 slots, 1s probe, 3s
        // round) one round reaches about 96 addresses, so the tail must be
        // probed and reopened by the second round, well inside the 15s target.
        let r = Router::new(vec![], vec![]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let hung = listener.local_addr()?.to_string();
        let holder = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        let tail_calls = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&tail_calls);
        let tail = mock_http_server(Arc::new(move |_| {
            seen.fetch_add(1, Ordering::Relaxed);
            "{}".to_owned()
        }))
        .await?;
        let mut nodes: Vec<Backend> = (0..96)
            .map(|n| Backend {
                sql_addr: format!("node{n:03}:1"),
                status_addr: hung.clone(),
                store_id: n,
            })
            .collect();
        nodes.push(Backend {
            sql_addr: "tail:1".to_owned(),
            status_addr: tail,
            store_id: 97,
        });
        r.set_backends(nodes);
        r.apply_probe_outcome("tail:1", false);
        r.apply_probe_outcome("tail:1", false);
        assert!(r.is_draining("tail:1"));
        let began = Instant::now();
        let mut rounds = 0;
        while r.is_draining("tail:1") && rounds < 5 {
            r.probe_backends().await;
            rounds += 1;
        }
        holder.abort();
        assert!(
            !r.is_draining("tail:1"),
            "recovered tail still isolated after {rounds} rounds ({:?}), tail_calls={}",
            began.elapsed(),
            tail_calls.load(Ordering::Relaxed)
        );
        assert!(rounds <= 2, "tail reopened only after {rounds} rounds");
        assert!(began.elapsed() < Duration::from_secs(15));
        Ok(())
    }

    #[tokio::test]
    async fn probe_round_cut_by_deadline_resumes_at_first_unreached_backend() -> io::Result<()> {
        // 40 hung backends, 2 slots, 20ms probes, 200ms round: several batches
        // run before the deadline. The next round must start after the last
        // backend actually probed, not just one batch further.
        let r = Router::new(vec![], vec![]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let hung = listener.local_addr()?.to_string();
        let holder = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        r.set_backends(
            (0..40)
                .map(|n| Backend {
                    sql_addr: format!("h{n:02}:1"),
                    status_addr: hung.clone(),
                    store_id: n,
                })
                .collect(),
        );
        r.probe_backends_bounded(Duration::from_millis(20), Duration::from_millis(200), 2)
            .await;
        let after_one = r.probe_cursor.load(Ordering::Relaxed);
        holder.abort();
        assert!(
            after_one >= 4,
            "cursor advanced by {after_one}, less than two batches of probes"
        );
        Ok(())
    }

    #[tokio::test]
    async fn probe_round_deadline_does_not_falsely_isolate_or_starve_healthy_tail() -> io::Result<()>
    {
        // Non-uniform latency layout (`max_concurrency = 2`, `probe_timeout = 200ms`,
        // `round_timeout = 350ms`):
        // - `b0`, `b1`: hung forever
        // - `b2`: healthy `200 OK` in `140ms`
        // - `b3`: hung forever
        // - `b4`: healthy `200 OK` in `30ms`
        // Starting a probe when `< probe_timeout` remains before `round_deadline`
        // or charging aborted in-flight probes as failures would kill `b4` after
        // `~10ms` and trap `probe_cursor` at `0`, falsely isolating a healthy `30ms`
        // backend.
        let spawn_delayed_status = |delay: Option<Duration>| async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?.to_string();
            let completed = Arc::new(AtomicUsize::new(0));
            let completed_srv = Arc::clone(&completed);
            let task = tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((mut s, _)) = listener.accept().await {
                    match delay {
                        None => held.push(s),
                        Some(d) => {
                            let completed_srv = Arc::clone(&completed_srv);
                            tokio::spawn(async move {
                                let mut buf = [0u8; 256];
                                let _ = s.read(&mut buf).await;
                                tokio::time::sleep(d).await;
                                if s.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                                )
                                .await
                                .is_ok()
                                {
                                    completed_srv.fetch_add(1, Ordering::Relaxed);
                                }
                            });
                        }
                    }
                }
            });
            Ok::<_, io::Error>((addr, completed, task))
        };

        let (st0, _, t0) = spawn_delayed_status(None).await?;
        let (st1, _, t1) = spawn_delayed_status(None).await?;
        let (st2, c2, t2) = spawn_delayed_status(Some(Duration::from_millis(140))).await?;
        let (st3, _, t3) = spawn_delayed_status(None).await?;
        let (st4, c4, t4) = spawn_delayed_status(Some(Duration::from_millis(30))).await?;

        let r = Router::new(vec![], vec![]);
        r.set_backends(
            [
                ("b0:4000", st0, 1),
                ("b1:4000", st1, 2),
                ("b2:4000", st2, 3),
                ("b3:4000", st3, 4),
                ("b4:4000", st4, 5),
            ]
            .into_iter()
            .map(|(sql, status_addr, store_id)| Backend {
                sql_addr: sql.to_owned(),
                status_addr,
                store_id,
            })
            .collect(),
        );

        // Seed `b4` with one prior transient failure (`failures = 1 < PROBE_FAILURES`)
        // so even a single false deadline failure would immediately mark `b4` draining,
        // and confirming `b4` healthy must reset `failures` back to `0`.
        r.apply_probe_outcome("b4:4000", false);
        assert!(!r.is_draining("b4:4000"));

        for round in 1..=4 {
            r.probe_backends_bounded(Duration::from_millis(200), Duration::from_millis(350), 2)
                .await;
            assert!(
                !r.is_draining("b4:4000"),
                "healthy 30ms tail backend b4 was falsely isolated in round {round}"
            );
            assert!(
                !r.is_draining("b2:4000"),
                "healthy 140ms backend b2 was falsely isolated in round {round}"
            );
        }

        assert!(
            c2.load(Ordering::Relaxed) >= 1 && c4.load(Ordering::Relaxed) >= 1,
            "healthy backends were starved: b2_ok={}, b4_ok={}",
            c2.load(Ordering::Relaxed),
            c4.load(Ordering::Relaxed)
        );
        assert!(
            r.is_draining("b0:4000") && r.is_draining("b1:4000") && r.is_draining("b3:4000"),
            "hung backends should be isolated after 4 rounds"
        );
        // Because `b4` was probed and confirmed healthy, its failure streak was reset to 0:
        // one subsequent failure must NOT push it over `PROBE_FAILURES`.
        r.apply_probe_outcome("b4:4000", false);
        assert!(
            !r.is_draining("b4:4000"),
            "b4 failure counter was not reset by a confirmed healthy probe"
        );
        // Even if a caller configures `round_timeout < probe_timeout`, an aborted
        // in-flight probe that did not receive its `probe_timeout` budget must not
        // record a false failure.
        r.probe_backends_bounded(Duration::from_millis(200), Duration::from_millis(10), 5)
            .await;
        assert!(
            !r.is_draining("b4:4000"),
            "aborted sub-probe_timeout round recorded a false failure on b4"
        );

        for task in [t0, t1, t2, t3, t4] {
            task.abort();
        }
        Ok(())
    }
}
