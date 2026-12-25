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
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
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
/// How long an operator drain outlives its server's absence from `/info/all`.
/// A server missing from one or a few snapshots keeps its drain intent when it
/// returns with the same boot identity; a server gone this long with no open
/// connection counts as decommissioned and its drain is forgotten.
const DRAIN_INTENT_RETENTION: Duration = Duration::from_secs(600);
/// Maximum number of unregistered, zero-connection entries kept in
/// `drain_state.drains` at once, bounding memory and Prometheus cardinality.
const MAX_UNREGISTERED_DRAINS: usize = 256;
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

/// Extracts a canonical non-empty instance boot identity from `TiDB` `/info/all`,
/// `/info`, or `/status` JSON: `ddl_id@start_timestamp` (requiring both fields so
/// `/status` and `/info` / `/info/all` always produce the same format) or an
/// explicit `instance_id` / `boot_id`. Returns `None` when no canonical boot
/// identity is present (for example `{}`, partial fields, or `server_id` alone).
fn extract_instance_identity(v: &Json) -> Option<String> {
    let obj = v.as_object()?;
    let non_empty_str = |key: &str| {
        obj.get(key)
            .and_then(Json::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let positive_num_or_str = |key: &str| match obj.get(key)? {
        Json::Number(n) => n
            .as_i64()
            .filter(|&x| x > 0)
            .map(|x| x.to_string())
            .or_else(|| n.as_u64().filter(|&x| x > 0).map(|x| x.to_string())),
        Json::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty() && trimmed != "0").then(|| trimmed.to_owned())
        }
        _ => None,
    };

    if let (Some(id), Some(ts)) = (
        non_empty_str("ddl_id"),
        positive_num_or_str("start_timestamp"),
    ) {
        return Some(format!("{id}@{ts}"));
    }
    non_empty_str("instance_id")
        .or_else(|| non_empty_str("boot_id"))
        .map(str::to_owned)
}

/// Instance binding for an active administrative (`api`) drain.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DrainTarget {
    /// Unguarded `drain(addr)` requested while healthy before any canonical
    /// instance identity was observed; the next healthy probe while still
    /// continuously healthy latches the current instance identity.
    PendingCurrent,
    /// Bound to a specific canonical instance identity; auto-clears only when a
    /// healthy probe confirms a distinct canonical instance identity.
    Instance(String),
    /// Manual-only drain (requested while unhealthy, or after recovering from an
    /// unhealthy outage while `PendingCurrent`); cleared only by `resume()`.
    ManualOnly,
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
    /// Instance binding for an active `api` drain (`None` when `!api`).
    target: Option<DrainTarget>,
    /// True when an explicit `manual_only` drain superseded an active
    /// `DrainTarget::Instance(_)` drain, pinning operator manual intent so
    /// subsequent `preStop` retries carrying `instance=` cannot downgrade it
    /// until an explicit `resume`.
    manual_pinned: bool,
    /// Since when an `api` drain's server has been missing from `/info/all`.
    absent_since: Option<Instant>,
    /// Monotonic generation stamped on every administrative (`api`) drain
    /// activation or update so async cross-instance resume/rebind checks and
    /// stale in-flight health probes never clear or regress a newer drain.
    generation: u64,
}

/// Outcome of an instance-guarded or unconditional administrative drain call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainResult {
    /// Backend is now administratively draining.
    Drained,
    /// `expected_instance` did not match the observed or bound boot (or was empty).
    Conflict,
    /// Too many unregistered zero-connection drain entries are already active.
    CapacityExceeded,
}

/// Captured active drain target and generation verified under `drain_state.lock()`
/// after an unconditional live direct `/info` probe on a drain rebind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RebindGuard {
    expected_target: Option<DrainTarget>,
    expected_drain_gen: u64,
}

/// Decision produced by inspecting drain state before executing an HTTP
/// instance-scoped drain (`POST /api/backends/drain?addr=...&instance=...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InstanceDrainPlan {
    /// Resolved synchronously under lock (`Drained`, `CapacityExceeded`, or
    /// immediate `Conflict` e.g. empty `want`, pinned `ManualOnly`, or
    /// unregistered conflict).
    Done(DrainResult),
    /// Active operator drain exists with a different target (`ManualOnly`
    /// unpinned, `PendingCurrent`, `None`, or `Instance(other != want)`), or
    /// cached `instances` disagrees with `want`: unconditionally probe live
    /// direct `/info` and re-check `(expected_target, expected_drain_gen,
    /// !manual_pinned)` under `drain_state.lock()` before rebinding.
    VerifyRebind(RebindGuard),
    /// No active operator drain (`!d.api`), cached instance disagrees with
    /// `want`, and `status_addr` is known: probe live direct `/info`, verify
    /// `direct_inst == want` and that no conflicting `d.api` drain appeared
    /// while probing, then apply the drain.
    VerifyOpenConflict,
    /// No active operator drain (`!d.api`), no cached instance, and backend is
    /// registered with a non-empty `status_addr`: best-effort probe live direct
    /// `/info` (reject `Conflict` if live `/info` reports a different boot;
    /// record `want` bumping `obs_gen` if live `/info` confirms `want`; still
    /// verify no conflicting `d.api` drain appeared while probing before
    /// applying the drain).
    BestEffortVerifyOpenUnknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeDrainSnap {
    /// Async health probe snapshotted `cur_api_gen` before issuing network I/O.
    AtStart(Option<u64>),
    /// Synchronous in-memory test helper executed atomically under one lock.
    #[cfg(test)]
    Atomic,
}

impl ProbeDrainSnap {
    fn changed_from(self, cur_api_gen: Option<u64>) -> bool {
        match self {
            Self::AtStart(snap_api_gen) => cur_api_gen != snap_api_gen,
            #[cfg(test)]
            Self::Atomic => false,
        }
    }
}

struct InflightProbe {
    addr: String,
    spawned_at: TokioInstant,
    status_ok: Arc<AtomicBool>,
    obs_gen: u64,
    snap_api_gen: Option<u64>,
}

/// Decision produced by inspecting drain state before executing an HTTP
/// startup-scoped resume (`X-TiDBOne-Resume-Scope: startup`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StartupResumePlan {
    /// No active operator drain and cached identity matches (or is unknown):
    /// idempotent `200 OK`.
    AlreadyOpen,
    /// No active operator drain, but cached identity disagrees with `want_id`:
    /// refresh direct `/info` once to confirm whether `want_id` is now running.
    VerifyOpenInstance,
    /// Same-boot, `ManualOnly`, `PendingCurrent`, or malformed request:
    /// immediate `409 Conflict` without probing `/info`.
    Conflict,
    /// Active operator drain is bound to a distinct boot `bound != want_id`:
    /// unconditionally verify direct `/info` and re-check `drain_gen` under
    /// `drain_state.lock()` before clearing.
    VerifyCrossInstanceClear { bound: String, drain_gen: u64 },
}

/// How long a direct `/status` or `/info` instance observation shields against
/// a conflicting `/info/all` etcd snapshot (including across transient non-empty
/// topology omissions, covering `TiDB`'s 45 s etcd lease TTL with margin).
const DIRECT_INSTANCE_GUARD_TTL: Duration = Duration::from_secs(60);

/// Maximum number of absent, idle, undrained SQL addresses whose fresh (`< 60s`)
/// direct `/status` or `/info` observation and route metadata are retained
/// across transient `/info/all` omissions.
const MAX_ABSENT_DIRECT_INSTANCE_GUARDS: usize = 1024;

/// Parses the trailing positive decimal `@<u64>` `start_timestamp` from a
/// `ddl_id@start_timestamp` canonical instance identity.
fn parse_instance_start_ts(id: &str) -> Option<u64> {
    let (_, ts) = id.rsplit_once('@')?;
    if ts.is_empty() || !ts.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    ts.parse::<u64>().ok().filter(|&x| x > 0)
}

fn extract_json_start_ts(v: &Json, inst: Option<&str>) -> Option<u64> {
    if let Some(ts) = v.get("start_timestamp").and_then(|raw| match raw {
        Json::Number(n) => n.as_u64().filter(|&x| x > 0).or_else(|| {
            n.as_i64()
                .and_then(|x| u64::try_from(x).ok())
                .filter(|&x| x > 0)
        }),
        Json::String(s) => s.trim().parse::<u64>().ok().filter(|&x| x > 0),
        _ => None,
    }) {
        return Some(ts);
    }
    inst.and_then(parse_instance_start_ts)
}

#[derive(Debug, Clone)]
struct DirectInfoObs {
    id: String,
    store_id: Option<u64>,
}

struct ProbeJobResult {
    offset: usize,
    addr: String,
    ok: bool,
    obs: Option<DirectInfoObs>,
    obs_gen: u64,
    snap_api_gen: Option<u64>,
}

fn extract_info_store_id(v: &Json) -> Option<u64> {
    let labels = v.get("labels")?.as_object()?;
    match labels.get(STORE_ID_LABEL) {
        Some(Json::String(s)) => Some(s.trim().parse::<u64>().unwrap_or(0)),
        Some(Json::Number(n)) => Some(n.as_u64().unwrap_or(0)),
        _ => Some(0),
    }
}

fn backend_known_meta(b: &Backend) -> (Option<&str>, Option<u64>) {
    if !b.status_addr.is_empty() {
        (Some(b.status_addr.as_str()), Some(b.store_id))
    } else if b.store_id != 0 {
        (None, Some(b.store_id))
    } else {
        (None, None)
    }
}

#[derive(Debug, Clone)]
struct InstanceRecord {
    id: String,
    obs_gen: u64,
    from_direct: bool,
    direct_at: Instant,
    status_addr: String,
    store_id: Option<u64>,
}

impl InstanceRecord {
    fn is_direct_fresh(&self, now: Instant) -> bool {
        self.from_direct
            && now.saturating_duration_since(self.direct_at) < DIRECT_INSTANCE_GUARD_TTL
    }

    fn record_backend_meta(&mut self, b: &Backend) {
        if !b.status_addr.is_empty() {
            self.status_addr.clone_from(&b.status_addr);
            self.store_id = Some(b.store_id);
        } else if b.store_id != 0 {
            self.store_id = Some(b.store_id);
        }
    }
}

/// Drain records and latest observed instance identities unified under one lock
/// so `drain_if_instance`, `apply_probe_outcome`, and topology updates have zero
/// lock-gap TOCTOU windows.
#[derive(Debug, Default)]
struct DrainState {
    drains: HashMap<String, Drain>,
    /// Latest observed instance record per SQL address.
    instances: HashMap<String, InstanceRecord>,
    /// Monotonic per-address observation floor retained across temporary
    /// omissions / instance evictions so an in-flight probe started before
    /// omission can never be accepted as fresh afterward.
    obs_floors: HashMap<String, (u64, Instant)>,
    /// Monotonic counter for `Drain::generation`, preventing remove+reinsert ABA.
    next_drain_gen: u64,
}

impl DrainState {
    fn alloc_drain_gen(&mut self) -> u64 {
        self.next_drain_gen = self.next_drain_gen.wrapping_add(1);
        if self.next_drain_gen == 0 {
            self.next_drain_gen = 1;
        }
        self.next_drain_gen
    }

    fn record_obs_floor(&mut self, addr: &str, floor: u64, now: Instant) {
        if floor == 0 {
            return;
        }
        self.obs_floors
            .entry(addr.to_owned())
            .and_modify(|(cur, at)| {
                if floor > *cur {
                    *cur = floor;
                }
                *at = now;
            })
            .or_insert((floor, now));
        if self.obs_floors.len() > MAX_ABSENT_DIRECT_INSTANCE_GUARDS {
            self.obs_floors.retain(|_, &mut (_, at)| {
                now.saturating_duration_since(at) < DIRECT_INSTANCE_GUARD_TTL
            });
            if self.obs_floors.len() > MAX_ABSENT_DIRECT_INSTANCE_GUARDS {
                let mut entries: Vec<(Instant, u64, String)> = self
                    .obs_floors
                    .iter()
                    .map(|(a, &(g, at))| (at, g, a.clone()))
                    .collect();
                entries.sort_unstable();
                let evict = entries.len() - MAX_ABSENT_DIRECT_INSTANCE_GUARDS;
                for (_, _, a) in entries.into_iter().take(evict) {
                    self.obs_floors.remove(&a);
                }
            }
        }
    }
    /// Updates the observed instance identity for `addr`. Direct `/status` or
    /// `/info` observations (`from_info_all == false`) require `obs_gen >= cur.obs_gen`
    /// and stamp `from_direct = true`. `/info/all` snapshots (`from_info_all == true`)
    /// require `obs_gen > cur.obs_gen` and cannot overwrite any distinct fresh (`< 60s`)
    /// direct probe observation—even when re-verification fails or lacks identity and a
    /// stale overlapping lease carries a higher wall-clock `start_timestamp`—preserving
    /// `cur.direct_at` and verified `(status_addr, store_id)` metadata across transient
    /// omissions until either a positive direct observation or `DIRECT_INSTANCE_GUARD_TTL`
    /// expiry.
    #[cfg(test)]
    fn update_instance(
        &mut self,
        addr: &str,
        inst: &str,
        obs_gen: u64,
        from_info_all: bool,
    ) -> bool {
        self.update_instance_at(addr, inst, obs_gen, from_info_all, Instant::now())
    }

    fn update_instance_at(
        &mut self,
        addr: &str,
        inst: &str,
        obs_gen: u64,
        from_info_all: bool,
        now: Instant,
    ) -> bool {
        self.update_instance_with_meta_at(addr, inst, obs_gen, from_info_all, None, None, now)
    }

    fn update_instance_with_meta(
        &mut self,
        addr: &str,
        inst: &str,
        obs_gen: u64,
        from_info_all: bool,
        known_status: Option<&str>,
        known_store: Option<u64>,
    ) -> bool {
        self.update_instance_with_meta_at(
            addr,
            inst,
            obs_gen,
            from_info_all,
            known_status,
            known_store,
            Instant::now(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn update_instance_with_meta_at(
        &mut self,
        addr: &str,
        inst: &str,
        obs_gen: u64,
        from_info_all: bool,
        known_status: Option<&str>,
        known_store: Option<u64>,
        now: Instant,
    ) -> bool {
        let inst = inst.trim();
        if inst.is_empty() {
            return false;
        }
        let known_status = known_status.filter(|s| !s.is_empty());
        if !from_info_all {
            if self
                .obs_floors
                .get(addr)
                .is_some_and(|&(floor, _)| obs_gen < floor)
            {
                return false;
            }
            let (status_addr, store_id) = match self.instances.get(addr) {
                Some(cur) if obs_gen < cur.obs_gen => return false,
                Some(cur) => {
                    let st = known_status.unwrap_or(&cur.status_addr).to_owned();
                    let sid = if cur.id == inst {
                        known_store.or(cur.store_id)
                    } else {
                        known_store
                    };
                    (st, sid)
                }
                None => (known_status.unwrap_or("").to_owned(), known_store),
            };
            self.instances.insert(
                addr.to_owned(),
                InstanceRecord {
                    id: inst.to_owned(),
                    obs_gen,
                    from_direct: true,
                    direct_at: now,
                    status_addr,
                    store_id,
                },
            );
            self.obs_floors.remove(addr);
            return true;
        }

        if self
            .obs_floors
            .get(addr)
            .is_some_and(|&(floor, _)| obs_gen <= floor)
        {
            return false;
        }
        let mut keep_direct_at = None;
        let mut prev_meta: Option<(String, Option<u64>)> = None;
        let new_ts = parse_instance_start_ts(inst);
        let active_drain = self.drains.get(addr).filter(|d| d.api);
        if let Some(d) = active_drain
            && let Some(DrainTarget::Instance(bound)) = &d.target
            && inst != bound
            && let (Some(bound_ts), Some(nts)) = (parse_instance_start_ts(bound), new_ts)
            && nts < bound_ts
        {
            return false;
        }
        if let Some(cur) = self.instances.get(addr) {
            if obs_gen <= cur.obs_gen {
                return false;
            }
            if cur.is_direct_fresh(now) {
                if inst != cur.id {
                    return false;
                }
                keep_direct_at = Some(cur.direct_at);
            }
            if active_drain.is_some()
                && inst != cur.id
                && let (Some(cur_ts), Some(nts)) = (parse_instance_start_ts(&cur.id), new_ts)
                && nts < cur_ts
            {
                return false;
            }
            if cur.id == inst {
                prev_meta = Some((cur.status_addr.clone(), cur.store_id));
            }
        }
        let (prev_status, prev_store) = prev_meta.unwrap_or_default();
        let status_addr = known_status.unwrap_or(&prev_status).to_owned();
        let store_id = known_store.or(prev_store);
        self.instances.insert(
            addr.to_owned(),
            InstanceRecord {
                id: inst.to_owned(),
                obs_gen,
                from_direct: keep_direct_at.is_some(),
                direct_at: keep_direct_at.unwrap_or(now),
                status_addr,
                store_id,
            },
        );
        self.obs_floors.remove(addr);
        true
    }

    fn retain_instances(
        &mut self,
        present_addrs: &HashSet<String>,
        idle: &HashSet<String>,
        floor_gen: u64,
        now: Instant,
    ) {
        let mut removed_floors: Vec<(String, u64)> = Vec::new();
        {
            let drains = &self.drains;
            self.instances.retain(|a, rec| {
                let keep = present_addrs.contains(a)
                    || !idle.contains(a)
                    || drains.contains_key(a)
                    || rec.is_direct_fresh(now);
                if !keep {
                    removed_floors.push((a.clone(), rec.obs_gen.max(floor_gen)));
                }
                keep
            });
        }
        let mut absent_guards: Vec<(Instant, u64, String)> = self
            .instances
            .iter()
            .filter(|(a, _)| {
                !present_addrs.contains(*a) && idle.contains(*a) && !self.drains.contains_key(*a)
            })
            .map(|(a, rec)| (rec.direct_at, rec.obs_gen, a.clone()))
            .collect();
        if absent_guards.len() > MAX_ABSENT_DIRECT_INSTANCE_GUARDS {
            absent_guards.sort_unstable();
            let evict_count = absent_guards.len() - MAX_ABSENT_DIRECT_INSTANCE_GUARDS;
            for (_, obs_gen, addr) in absent_guards.into_iter().take(evict_count) {
                self.instances.remove(&addr);
                removed_floors.push((addr, obs_gen.max(floor_gen)));
            }
        }
        self.obs_floors.retain(|_, &mut (_, at)| {
            now.saturating_duration_since(at) < DIRECT_INSTANCE_GUARD_TTL
        });
        for (addr, floor) in removed_floors {
            self.record_obs_floor(&addr, floor, now);
        }
    }

    /// Checks `MAX_UNREGISTERED_DRAINS`, lazily pruning expired entries first.
    /// Returns `(still_at_capacity, pruned_any_active_drain)`.
    fn enforce_unregistered_cap(
        &mut self,
        sql_addr: &str,
        registered: &HashSet<&str>,
        active_conns: &HashSet<String>,
    ) -> (bool, bool) {
        let count_unreg = |drains: &HashMap<String, Drain>| {
            drains
                .keys()
                .filter(|a| !registered.contains(a.as_str()) && !active_conns.contains(*a))
                .count()
        };
        if count_unreg(&self.drains) < MAX_UNREGISTERED_DRAINS {
            return (false, false);
        }
        let now = Instant::now();
        let mut pruned_active = false;
        let mut pruned = Vec::new();
        self.drains.retain(|a, d| {
            if registered.contains(a.as_str()) || active_conns.contains(a) {
                return true;
            }
            let keep = d.api
                && d.absent_since
                    .is_none_or(|since| now.duration_since(since) < DRAIN_INTENT_RETENTION);
            if !keep {
                if d.active() {
                    pruned_active = true;
                }
                pruned.push(a.clone());
            }
            keep
        });
        for a in pruned {
            if a != sql_addr
                && !self
                    .instances
                    .get(&a)
                    .is_some_and(|rec| rec.is_direct_fresh(now))
                && let Some(rec) = self.instances.remove(&a)
            {
                self.record_obs_floor(&a, rec.obs_gen, now);
            }
        }
        (
            count_unreg(&self.drains) >= MAX_UNREGISTERED_DRAINS,
            pruned_active,
        )
    }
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
    /// Shared monotonic generation counter sampled before `/info/all`,
    /// `/status`+`/info`, and on-demand `/info` observations.
    instance_gen: AtomicU64,
    /// Notifies the probe loop immediately when initial backend discovery completes.
    topology_notify: watch::Sender<u64>,
    /// Drain state and observed instance identities by SQL address.
    drain_state: Mutex<DrainState>,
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
            instance_gen: AtomicU64::new(0),
            topology_notify: watch::channel(0).0,
            drain_state: Mutex::new(DrainState::default()),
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

    fn next_instance_gen(&self) -> u64 {
        self.instance_gen.fetch_add(1, Ordering::Relaxed) + 1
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
    /// that are not draining; when all are draining, prefers health-draining
    /// backends without an operator drain before falling back to
    /// operator-drained backends).
    pub fn pick_default(&self) -> Option<String> {
        let mut backends = self.backends();
        if backends.is_empty() {
            return None;
        }
        if self.any_draining()
            && let Ok(ds) = self.drain_state.lock()
        {
            let open: Vec<Backend> = backends
                .iter()
                .filter(|b| !ds.drains.get(&b.sql_addr).is_some_and(Drain::active))
                .cloned()
                .collect();
            if open.is_empty() {
                let non_admin: Vec<Backend> = backends
                    .iter()
                    .filter(|b| !ds.drains.get(&b.sql_addr).is_some_and(|d| d.api))
                    .cloned()
                    .collect();
                if !non_admin.is_empty() {
                    backends = non_admin;
                }
            } else {
                backends = open;
            }
        }
        let i = self.rr.fetch_add(1, Ordering::Relaxed) % backends.len();
        Some(backends[i].sql_addr.clone())
    }

    /// Fallback dial priority for `sql_addr` when establishing a new session:
    /// `0` = open, `1` = health-draining without an operator `api` drain (or
    /// removed from `/info/all` without `api`), `2` = operator `api`-drained.
    #[must_use]
    pub fn dial_priority(&self, sql_addr: &str) -> u8 {
        if self.any_draining()
            && let Ok(ds) = self.drain_state.lock()
            && let Some(d) = ds.drains.get(sql_addr)
        {
            if d.api {
                return 2;
            }
            if d.unhealthy {
                return 1;
            }
        }
        if self.state.read().is_ok_and(|s| {
            !s.backends.is_empty() && !s.backends.iter().any(|b| b.sql_addr == sql_addr)
        }) {
            return 1;
        }
        0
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
                .drain_state
                .lock()
                .is_ok_and(|ds| ds.drains.get(sql_addr).is_some_and(Drain::active))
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

    #[cfg(test)]
    fn update_drain(&self, sql_addr: &str, f: impl FnOnce(&mut Drain)) {
        let Ok(mut ds) = self.drain_state.lock() else {
            return;
        };
        let d = ds.drains.entry(sql_addr.to_owned()).or_default();
        let was = d.active();
        f(d);
        self.settle_drain(ds, sql_addr, was);
    }

    /// Finishes a change to the drain record of `sql_addr` made under `ds`:
    /// stamps or clears `since`, forgets a record with nothing left in it,
    /// republishes the draining count and, after releasing the lock, announces
    /// a transition.
    fn settle_drain(&self, mut ds: MutexGuard<'_, DrainState>, sql_addr: &str, was: bool) {
        let now = ds.drains.get(sql_addr).is_some_and(Drain::active);
        let mut forget = false;
        if let Some(d) = ds.drains.get_mut(sql_addr) {
            if now && !was {
                d.since = Some(Instant::now());
            } else if !now {
                d.since = None;
            }
            forget = !now && d.failures == 0;
        }
        if forget {
            ds.drains.remove(sql_addr);
        }
        let n = ds.drains.values().filter(|d| d.active()).count();
        self.draining.store(n, Ordering::Release);
        drop(ds);
        if now != was {
            eprintln!(
                "locality-router: backend {sql_addr} {}",
                if now { "draining" } else { "open" }
            );
            self.drain_epoch.send_modify(|e| *e += 1);
        }
    }

    /// Returns the latest observed non-empty instance identity for `sql_addr`.
    #[must_use]
    pub fn observed_instance(&self, sql_addr: &str) -> Option<String> {
        self.drain_state
            .lock()
            .ok()
            .and_then(|ds| ds.instances.get(sql_addr).map(|rec| rec.id.clone()))
    }

    #[cfg(test)]
    pub(crate) fn record_observed_instance(&self, sql_addr: &str, instance_id: &str) {
        let known = self.backends().into_iter().find(|b| b.sql_addr == sql_addr);
        let (ks, ksid) = known.as_ref().map_or((None, None), backend_known_meta);
        let obs_gen = self.next_instance_gen();
        if let Ok(mut ds) = self.drain_state.lock() {
            ds.update_instance_with_meta(sql_addr, instance_id, obs_gen, false, ks, ksid);
        }
    }

    fn known_status_addr(&self, sql_addr: &str) -> Option<String> {
        self.backends()
            .into_iter()
            .find(|b| b.sql_addr == sql_addr && !b.status_addr.is_empty())
            .map(|b| b.status_addr)
            .or_else(|| {
                self.drain_state
                    .lock()
                    .ok()
                    .and_then(|ds| ds.instances.get(sql_addr).map(|r| r.status_addr.clone()))
                    .filter(|a| !a.is_empty())
            })
    }

    async fn fetch_direct_info(&self, sql_addr: &str) -> Option<(String, DirectInfoObs, u64)> {
        let status_addr = self.known_status_addr(sql_addr)?;
        let obs_gen = self.next_instance_gen();
        let tls = self.options.tls.cluster.clone();
        let obs = timeout(
            PROBE_TIMEOUT,
            fetch_info_details(&status_addr, tls.as_ref()),
        )
        .await
        .ok()??;
        if obs.id.trim().is_empty() {
            return None;
        }
        Some((status_addr, obs, obs_gen))
    }

    fn record_direct_info_locked(
        s: &mut State,
        ds: &mut DrainState,
        sql_addr: &str,
        status_addr: &str,
        obs: &DirectInfoObs,
        obs_gen: u64,
    ) -> bool {
        let trimmed = obs.id.trim();
        let prev_inst_id = ds.instances.get(sql_addr).map(|r| r.id.clone());
        let (ks, backend_sid) = s
            .backends
            .iter()
            .find(|b| b.sql_addr == sql_addr)
            .map_or((None, None), backend_known_meta);
        let effective_store = obs.store_id.or_else(|| match prev_inst_id.as_deref() {
            None => backend_sid,
            Some(cur_id) if cur_id == trimmed => backend_sid,
            Some(_) => None,
        });
        let accepted = ds.update_instance_with_meta(
            sql_addr,
            trimmed,
            obs_gen,
            false,
            ks.or(Some(status_addr)),
            effective_store,
        );
        if accepted {
            let rec_store = ds.instances.get(sql_addr).and_then(|r| r.store_id);
            if let Some(b) = s.backends.iter_mut().find(|b| b.sql_addr == sql_addr) {
                if let Some(sid) = rec_store {
                    b.store_id = sid;
                } else if prev_inst_id.as_deref().is_some_and(|old| old != trimmed) {
                    b.store_id = 0;
                }
            }
        }
        accepted
    }

    /// Runs one bounded `/info` probe against the registered backend's known
    /// `status_addr` (or retained direct-guard `status_addr` during a transient
    /// omission, never a caller-supplied address) to resolve discovery lag
    /// after an instance-guarded `409 Conflict`. Returns `true` if a newer
    /// identity was recorded.
    pub(crate) async fn refresh_observed_instance(&self, sql_addr: &str) -> bool {
        let Some((status_addr, obs, obs_gen)) = self.fetch_direct_info(sql_addr).await else {
            return false;
        };
        let Ok(mut s) = self.state.write() else {
            return false;
        };
        let Ok(mut ds) = self.drain_state.lock() else {
            return false;
        };
        Self::record_direct_info_locked(&mut s, &mut ds, sql_addr, &status_addr, &obs, obs_gen)
    }

    fn snapshot_probe_start(&self, sql_addr: &str) -> (bool, Option<u64>, u64) {
        if let Ok(ds) = self.drain_state.lock() {
            let snap_api_gen = ds
                .drains
                .get(sql_addr)
                .filter(|d| d.api)
                .map(|d| d.generation);
            let obs_gen = self.next_instance_gen();
            (snap_api_gen.is_some(), snap_api_gen, obs_gen)
        } else {
            (false, None, self.next_instance_gen())
        }
    }

    fn check_unregistered_cap_locked(
        ds: &mut DrainState,
        sql_addr: &str,
        backends: &[Backend],
        active_conns: &HashSet<String>,
    ) -> Result<bool, bool> {
        if ds.drains.contains_key(sql_addr) || active_conns.contains(sql_addr) {
            return Ok(false);
        }
        let registered: HashSet<&str> = backends.iter().map(|b| b.sql_addr.as_str()).collect();
        if registered.contains(sql_addr) {
            return Ok(false);
        }
        let (still_full, pruned_active) =
            ds.enforce_unregistered_cap(sql_addr, &registered, active_conns);
        if still_full {
            Err(pruned_active)
        } else {
            Ok(pruned_active)
        }
    }

    fn apply_new_instance_drain_locked<G: std::ops::Deref<Target = State>>(
        &self,
        mut ds: MutexGuard<'_, DrainState>,
        state_guard: G,
        sql_addr: &str,
        active_conns: &HashSet<String>,
        want_id: &str,
    ) -> DrainResult {
        let pruned_active = match Self::check_unregistered_cap_locked(
            &mut ds,
            sql_addr,
            &state_guard.backends,
            active_conns,
        ) {
            Ok(pruned) => pruned,
            Err(pruned) => {
                let n = ds.drains.values().filter(|d| d.active()).count();
                self.draining.store(n, Ordering::Release);
                drop(ds);
                drop(state_guard);
                if pruned {
                    self.drain_epoch.send_modify(|e| *e += 1);
                }
                return DrainResult::CapacityExceeded;
            }
        };
        let new_drain_gen = ds.alloc_drain_gen();
        let d = ds.drains.entry(sql_addr.to_owned()).or_default();
        let was = d.active();
        d.api = true;
        d.absent_since = None;
        d.generation = new_drain_gen;
        d.target = Some(DrainTarget::Instance(want_id.to_owned()));
        d.manual_pinned = false;
        let now_active = d.active();
        drop(state_guard);
        self.settle_drain(ds, sql_addr, was);
        if pruned_active && now_active == was {
            self.drain_epoch.send_modify(|e| *e += 1);
        }
        DrainResult::Drained
    }

    fn active_conn_addrs(&self) -> HashSet<String> {
        self.conns
            .lock()
            .map(|c| {
                c.iter()
                    .filter(|(_, n)| n.load(Ordering::Relaxed) > 0)
                    .map(|(a, _)| a.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Starts draining `sql_addr` on an operator's request.
    pub fn drain(&self, sql_addr: &str) {
        let _ = self.drain_if_instance(sql_addr, None);
    }

    /// Starts draining `sql_addr` on an operator's request. When
    /// `expected_instance` is `Some(target_id)` and `sql_addr` is already known
    /// to run a different instance identity, the stale drain request is ignored
    /// and `false` is returned atomically under `drain_state` so an old pre-stop
    /// retry cannot drain a newly replaced instance. Present-but-empty
    /// `expected_instance` is also rejected (`false`) without draining.
    pub fn drain_if_instance(&self, sql_addr: &str, expected_instance: Option<&str>) -> bool {
        self.drain_if_instance_checked(sql_addr, expected_instance) == DrainResult::Drained
    }

    /// Like [`Router::drain_if_instance`], distinguishing an instance conflict
    /// from hitting the unregistered zero-connection drain capacity cap
    /// (`MAX_UNREGISTERED_DRAINS`).
    pub fn drain_if_instance_checked(
        &self,
        sql_addr: &str,
        expected_instance: Option<&str>,
    ) -> DrainResult {
        self.drain_if_instance_with_manual(sql_addr, expected_instance, false)
    }

    /// Like [`Router::drain_if_instance_checked`], with an optional `manual_only`
    /// hold for unscoped drains when the caller cannot prove its own boot
    /// identity.
    ///
    /// When `manual_only` is `true`, combining it with `expected_instance.is_some()`
    /// returns [`DrainResult::Conflict`]; otherwise the drain is explicitly bound
    /// to [`DrainTarget::ManualOnly`] without latching a possibly stale cached
    /// instance identity, so neither subsequent healthy probes nor startup-scoped
    /// resumes can auto-clear it until an explicit manual `resume`.
    pub fn drain_if_instance_with_manual(
        &self,
        sql_addr: &str,
        expected_instance: Option<&str>,
        manual_only: bool,
    ) -> DrainResult {
        if manual_only && expected_instance.is_some() {
            return DrainResult::Conflict;
        }
        let want = match expected_instance {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return DrainResult::Conflict;
                }
                Some(trimmed.to_owned())
            }
            None => None,
        };
        // Hold `state.read()` across `active_conn_addrs` and `drain_state.lock()`
        // so `registered` cannot race a concurrent topology update, matching the
        // global lock hierarchy `state` -> `conns` / `drain_state`.
        let Ok(state_guard) = self.state.read() else {
            return DrainResult::Conflict;
        };
        let active_conns = self.active_conn_addrs();
        let Ok(mut ds) = self.drain_state.lock() else {
            return DrainResult::Conflict;
        };
        if let Some(ref want_id) = want {
            if let Some(d) = ds.drains.get(sql_addr)
                && d.api
                && d.target == Some(DrainTarget::ManualOnly)
            {
                return DrainResult::Conflict;
            }
            if Self::names_other_instance(&ds, sql_addr, want_id) {
                return DrainResult::Conflict;
            }
        }
        let pruned_active = match Self::check_unregistered_cap_locked(
            &mut ds,
            sql_addr,
            &state_guard.backends,
            &active_conns,
        ) {
            Ok(pruned) => pruned,
            Err(pruned) => {
                let n = ds.drains.values().filter(|d| d.active()).count();
                self.draining.store(n, Ordering::Release);
                drop(ds);
                drop(state_guard);
                if pruned {
                    self.drain_epoch.send_modify(|e| *e += 1);
                }
                return DrainResult::CapacityExceeded;
            }
        };
        let current_obs = ds.instances.get(sql_addr).map(|rec| rec.id.clone());
        let new_drain_gen = ds.alloc_drain_gen();
        let d = ds.drains.entry(sql_addr.to_owned()).or_default();
        let was = d.active();
        let had_instance_drain = d.api && matches!(d.target, Some(DrainTarget::Instance(_)));
        let was_manual_pinned = d.api && d.manual_pinned;
        d.api = true;
        d.absent_since = None;
        d.generation = new_drain_gen;
        if manual_only {
            d.target = Some(DrainTarget::ManualOnly);
            d.manual_pinned = had_instance_drain || was_manual_pinned;
        } else if let Some(want_id) = want {
            d.target = Some(DrainTarget::Instance(want_id));
            d.manual_pinned = false;
        } else {
            Self::update_unscoped_drain_target(d, current_obs);
        }
        let now_active = d.active();
        drop(state_guard);
        self.settle_drain(ds, sql_addr, was);
        if pruned_active && now_active == was {
            self.drain_epoch.send_modify(|e| *e += 1);
        }
        DrainResult::Drained
    }

    fn update_unscoped_drain_target(d: &mut Drain, current_obs: Option<String>) {
        if d.unhealthy {
            // When no operator drain is bound yet and an instance identity is
            // already known, bind to that boot so a replacement pod auto-clears
            // the drain even if `preStop` fell back to an unscoped drain while
            // `/status` was already unhealthy. An active `ManualOnly` drain is
            // never downgraded to a cached instance. If an unhealthy drain is
            // already bound to an older boot while a newer boot has been
            // observed, rebind to `ManualOnly` so the next healthy probe for
            // the new boot cannot clear this fresh operator drain.
            match (&d.target, current_obs) {
                (None, Some(obs)) => {
                    d.target = Some(DrainTarget::Instance(obs));
                    d.manual_pinned = false;
                }
                (Some(DrainTarget::ManualOnly), _) | (Some(DrainTarget::Instance(_)), None) => {}
                (Some(DrainTarget::Instance(bound)), Some(ref obs)) if bound == obs => {}
                _ => {
                    d.target = Some(DrainTarget::ManualOnly);
                    d.manual_pinned = false;
                }
            }
        } else {
            // A drain still bound to a replaced boot is rebound to the
            // observed current boot, or the next probe would clear it. An
            // active `ManualOnly` drain is never downgraded to a cached boot.
            match (&d.target, current_obs) {
                (Some(DrainTarget::ManualOnly), _) | (Some(DrainTarget::Instance(_)), None) => {}
                (Some(DrainTarget::Instance(bound)), Some(ref obs)) if bound == obs => {}
                (_, Some(obs)) => {
                    d.target = Some(DrainTarget::Instance(obs));
                    d.manual_pinned = false;
                }
                (_, None) => {
                    d.target = Some(DrainTarget::PendingCurrent);
                    d.manual_pinned = false;
                }
            }
        }
    }

    /// Inspects drain and instance state under `state.read()` -> `drain_state.lock()`
    /// to plan an HTTP instance-scoped drain (`POST /api/backends/drain?addr=...&instance=...`).
    pub(crate) fn plan_instance_drain(&self, sql_addr: &str, want: &str) -> InstanceDrainPlan {
        let want = want.trim();
        if want.is_empty() {
            return InstanceDrainPlan::Done(DrainResult::Conflict);
        }
        let Ok(state_guard) = self.state.read() else {
            return InstanceDrainPlan::Done(DrainResult::Conflict);
        };
        let active_conns = self.active_conn_addrs();
        let Ok(mut ds) = self.drain_state.lock() else {
            return InstanceDrainPlan::Done(DrainResult::Conflict);
        };
        if let Some(d) = ds.drains.get(sql_addr)
            && d.api
        {
            if d.target == Some(DrainTarget::ManualOnly) && d.manual_pinned {
                return InstanceDrainPlan::Done(DrainResult::Conflict);
            }
            if matches!(&d.target, Some(DrainTarget::Instance(bound)) if bound == want)
                && !Self::names_other_instance(&ds, sql_addr, want)
            {
                let new_drain_gen = ds.alloc_drain_gen();
                if let Some(d) = ds.drains.get_mut(sql_addr) {
                    let was = d.active();
                    d.absent_since = None;
                    d.generation = new_drain_gen;
                    drop(state_guard);
                    self.settle_drain(ds, sql_addr, was);
                    return InstanceDrainPlan::Done(DrainResult::Drained);
                }
                return InstanceDrainPlan::Done(DrainResult::Conflict);
            }
            return InstanceDrainPlan::VerifyRebind(RebindGuard {
                expected_target: d.target.clone(),
                expected_drain_gen: d.generation,
            });
        }
        match ds.instances.get(sql_addr) {
            Some(rec) if rec.id == want => {
                let outcome = self.apply_new_instance_drain_locked(
                    ds,
                    state_guard,
                    sql_addr,
                    &active_conns,
                    want,
                );
                InstanceDrainPlan::Done(outcome)
            }
            Some(rec) => {
                let has_status = !rec.status_addr.is_empty()
                    || state_guard
                        .backends
                        .iter()
                        .any(|b| b.sql_addr == sql_addr && !b.status_addr.is_empty());
                if has_status {
                    InstanceDrainPlan::VerifyOpenConflict
                } else {
                    InstanceDrainPlan::Done(DrainResult::Conflict)
                }
            }
            None => {
                let has_status = state_guard
                    .backends
                    .iter()
                    .any(|b| b.sql_addr == sql_addr && !b.status_addr.is_empty());
                if has_status {
                    InstanceDrainPlan::BestEffortVerifyOpenUnknown
                } else {
                    let outcome = self.apply_new_instance_drain_locked(
                        ds,
                        state_guard,
                        sql_addr,
                        &active_conns,
                        want,
                    );
                    InstanceDrainPlan::Done(outcome)
                }
            }
        }
    }

    /// Unconditionally probes live direct `/info` against `sql_addr`'s known
    /// `status_addr` before rebinding an active operator drain (`ManualOnly`,
    /// `PendingCurrent`, `None`, or another `Instance`) to `Instance(want)`,
    /// re-checking `(d.api, !d.manual_pinned, d.target, d.generation)` under
    /// `drain_state.lock()` and failing closed with `Conflict` on any mismatch,
    /// `/info` error, missing `status_addr`, or concurrent drain mutation.
    pub(crate) async fn verify_and_rebind_instance_drain(
        &self,
        sql_addr: &str,
        want: &str,
        guard: RebindGuard,
    ) -> DrainResult {
        let want = want.trim();
        if want.is_empty() {
            return DrainResult::Conflict;
        }
        let Some((status_addr, obs, obs_gen)) = self.fetch_direct_info(sql_addr).await else {
            return DrainResult::Conflict;
        };
        let direct_id = obs.id.trim().to_owned();
        let Ok(mut s) = self.state.write() else {
            return DrainResult::Conflict;
        };
        let Ok(mut ds) = self.drain_state.lock() else {
            return DrainResult::Conflict;
        };
        let _ =
            Self::record_direct_info_locked(&mut s, &mut ds, sql_addr, &status_addr, &obs, obs_gen);
        drop(s);
        if direct_id != want
            || !ds
                .instances
                .get(sql_addr)
                .is_some_and(|rec| rec.id == want && rec.from_direct)
        {
            return DrainResult::Conflict;
        }
        let unchanged = ds.drains.get(sql_addr).is_some_and(|d| {
            d.api
                && !d.manual_pinned
                && d.target == guard.expected_target
                && d.generation == guard.expected_drain_gen
        });
        if !unchanged {
            return DrainResult::Conflict;
        }
        let new_drain_gen = ds.alloc_drain_gen();
        let Some(d) = ds.drains.get_mut(sql_addr) else {
            return DrainResult::Conflict;
        };
        let was = d.active();
        d.api = true;
        d.absent_since = None;
        d.generation = new_drain_gen;
        d.target = Some(DrainTarget::Instance(want.to_owned()));
        d.manual_pinned = false;
        self.settle_drain(ds, sql_addr, was);
        DrainResult::Drained
    }

    /// Probes live direct `/info` after a cache conflict on an undrained
    /// backend, re-checking under lock that no conflicting operator drain
    /// appeared while probing before applying `Instance(want)`.
    pub(crate) async fn verify_and_drain_open_conflict(
        &self,
        sql_addr: &str,
        want: &str,
    ) -> DrainResult {
        let want = want.trim();
        if want.is_empty() {
            return DrainResult::Conflict;
        }
        let Some((status_addr, obs, obs_gen)) = self.fetch_direct_info(sql_addr).await else {
            return DrainResult::Conflict;
        };
        let direct_id = obs.id.trim().to_owned();
        let Ok(mut s) = self.state.write() else {
            return DrainResult::Conflict;
        };
        let active_conns = self.active_conn_addrs();
        let Ok(mut ds) = self.drain_state.lock() else {
            return DrainResult::Conflict;
        };
        let _ =
            Self::record_direct_info_locked(&mut s, &mut ds, sql_addr, &status_addr, &obs, obs_gen);
        if direct_id != want
            || !ds
                .instances
                .get(sql_addr)
                .is_some_and(|rec| rec.id == want && rec.from_direct)
        {
            return DrainResult::Conflict;
        }
        if let Some(d) = ds.drains.get(sql_addr)
            && d.api
            && d.target.as_ref() != Some(&DrainTarget::Instance(want.to_owned()))
        {
            return DrainResult::Conflict;
        }
        self.apply_new_instance_drain_locked(ds, s, sql_addr, &active_conns, want)
    }

    /// Best-effort probes live direct `/info` for an undrained registered
    /// backend whose cached instance is unknown: rejects `Conflict` if live
    /// `/info` proves a different boot, records `want` (bumping `obs_gen`) if
    /// live `/info` confirms `want`, and always re-checks under lock that no
    /// conflicting concurrent operator drain appeared while probing.
    pub(crate) async fn best_effort_verify_and_drain_open_unknown(
        &self,
        sql_addr: &str,
        want: &str,
    ) -> DrainResult {
        let want = want.trim();
        if want.is_empty() {
            return DrainResult::Conflict;
        }
        let direct = self.fetch_direct_info(sql_addr).await;
        let Ok(mut s) = self.state.write() else {
            return DrainResult::Conflict;
        };
        let active_conns = self.active_conn_addrs();
        let Ok(mut ds) = self.drain_state.lock() else {
            return DrainResult::Conflict;
        };
        if let Some((status_addr, obs, obs_gen)) = direct {
            let direct_id = obs.id.trim().to_owned();
            let _ = Self::record_direct_info_locked(
                &mut s,
                &mut ds,
                sql_addr,
                &status_addr,
                &obs,
                obs_gen,
            );
            if direct_id != want {
                return DrainResult::Conflict;
            }
        }
        if Self::names_other_instance(&ds, sql_addr, want) {
            return DrainResult::Conflict;
        }
        if let Some(d) = ds.drains.get(sql_addr)
            && d.api
            && d.target.as_ref() != Some(&DrainTarget::Instance(want.to_owned()))
        {
            return DrainResult::Conflict;
        }
        self.apply_new_instance_drain_locked(ds, s, sql_addr, &active_conns, want)
    }

    /// Whether `want` is stale for `sql_addr`: the address is known to run a
    /// different instance or, with no observed instance, its drain is bound
    /// to a different instance. A drain still bound to a replaced boot does
    /// not make a request for the observed current boot stale.
    fn names_other_instance(ds: &DrainState, sql_addr: &str, want: &str) -> bool {
        match ds.instances.get(sql_addr) {
            Some(rec) => rec.id != want,
            None => ds.drains.get(sql_addr).is_some_and(
                |d| matches!(&d.target, Some(DrainTarget::Instance(bound)) if bound != want),
            ),
        }
    }

    /// Ends an operator's drain of `sql_addr`. A backend whose probe fails
    /// keeps draining until it is healthy again. An administrative drain also
    /// ends when probes confirm a distinct non-empty instance identity replaced
    /// the drained instance; transient health recovery on the same or unknown
    /// instance never clears `d.api`.
    pub fn resume(&self, sql_addr: &str) {
        let _ = self.resume_if_instance(sql_addr, None);
    }

    /// Ends an operator's drain of `sql_addr` like [`Router::resume`]. When
    /// `expected_instance` is `Some(id)` and `sql_addr` is known to run, or its
    /// drain is bound to, a different instance identity, the stale request is
    /// ignored and `false` is returned, so a resume meant for an old boot
    /// cannot reopen its replacement. A present-but-empty `expected_instance`
    /// is rejected the same way.
    pub fn resume_if_instance(&self, sql_addr: &str, expected_instance: Option<&str>) -> bool {
        self.resume_if_instance_for_startup(sql_addr, expected_instance, false)
    }

    /// Ends an operator's drain of `sql_addr` like [`Router::resume_if_instance`],
    /// with an optional `startup_only` guard for `postStart` startup hooks.
    ///
    /// When `startup_only` is `true`, a non-empty `expected_instance` is
    /// required (returning `false` fail-closed otherwise), and an active
    /// operator drain (`d.api`) is cleared only when it is bound to a distinct
    /// prior boot (`DrainTarget::Instance(bound)` with `bound != want_id`).
    /// A same-instance drain (`bound == want_id`), an unscoped or pending drain
    /// (`PendingCurrent` / `None`), or a `ManualOnly` drain is kept intact and
    /// `false` is returned so a delayed `postStart` resume cannot reopen a boot
    /// after its own `preStop` has already drained it. If the backend has no
    /// active operator drain (`!d.api`), returns `true` as an idempotent no-op
    /// after verifying `expected_instance` does not name another observed boot.
    pub fn resume_if_instance_for_startup(
        &self,
        sql_addr: &str,
        expected_instance: Option<&str>,
        startup_only: bool,
    ) -> bool {
        let want = match expected_instance.map(str::trim) {
            Some("") => return false,
            None if startup_only => return false,
            other => other,
        };
        let Ok(mut ds) = self.drain_state.lock() else {
            return false;
        };
        if let Some(want_id) = want
            && Self::names_other_instance(&ds, sql_addr, want_id)
        {
            return false;
        }
        if startup_only {
            let Some(want_id) = want else {
                return false;
            };
            if let Some(d) = ds.drains.get(sql_addr)
                && d.api
            {
                let Some(DrainTarget::Instance(bound)) = &d.target else {
                    return false;
                };
                if bound == want_id {
                    return false;
                }
                if !ds
                    .instances
                    .get(sql_addr)
                    .is_some_and(|rec| rec.id == want_id && rec.from_direct)
                {
                    return false;
                }
                if let (Some(bound_ts), Some(want_ts)) = (
                    parse_instance_start_ts(bound),
                    parse_instance_start_ts(want_id),
                ) && want_ts < bound_ts
                {
                    return false;
                }
            } else {
                return true;
            }
        }
        let Some(d) = ds.drains.get_mut(sql_addr) else {
            return true;
        };
        let was = d.active();
        d.api = false;
        d.target = None;
        d.manual_pinned = false;
        d.absent_since = None;
        self.settle_drain(ds, sql_addr, was);
        true
    }

    /// Inspects `sql_addr`'s drain state under `drain_state.lock()` to plan an
    /// HTTP startup-scoped resume (`X-TiDBOne-Resume-Scope: startup`).
    pub(crate) fn inspect_startup_resume_target(
        &self,
        sql_addr: &str,
        want_id: &str,
    ) -> StartupResumePlan {
        let want_id = want_id.trim();
        if want_id.is_empty() {
            return StartupResumePlan::Conflict;
        }
        let Ok(ds) = self.drain_state.lock() else {
            return StartupResumePlan::Conflict;
        };
        if let Some(d) = ds.drains.get(sql_addr)
            && d.api
        {
            return match &d.target {
                Some(DrainTarget::Instance(bound)) if bound != want_id => {
                    StartupResumePlan::VerifyCrossInstanceClear {
                        bound: bound.clone(),
                        drain_gen: d.generation,
                    }
                }
                _ => StartupResumePlan::Conflict,
            };
        }
        if Self::names_other_instance(&ds, sql_addr, want_id) {
            StartupResumePlan::VerifyOpenInstance
        } else {
            StartupResumePlan::AlreadyOpen
        }
    }

    /// Performs an unconditional direct `/info` probe against `sql_addr`'s
    /// known `status_addr`, records the fresh direct observation, and clears
    /// the prior-boot operator drain only if the live backend reports
    /// `want_id` and the drain record (`expected_bound`, `expected_drain_gen`)
    /// is unchanged under `drain_state.lock()`.
    pub(crate) async fn verify_and_clear_prior_boot_drain(
        &self,
        sql_addr: &str,
        want_id: &str,
        expected_bound: &str,
        expected_drain_gen: u64,
    ) -> bool {
        let Some((status_addr, obs, obs_gen)) = self.fetch_direct_info(sql_addr).await else {
            return false;
        };
        let direct_id = obs.id.trim().to_owned();
        let Ok(mut s) = self.state.write() else {
            return false;
        };
        let Ok(mut ds) = self.drain_state.lock() else {
            return false;
        };
        let _ =
            Self::record_direct_info_locked(&mut s, &mut ds, sql_addr, &status_addr, &obs, obs_gen);
        drop(s);
        if direct_id != want_id {
            return false;
        }
        self.clear_prior_boot_drain_locked(
            ds,
            sql_addr,
            want_id,
            expected_bound,
            expected_drain_gen,
        )
    }

    fn clear_prior_boot_drain_locked(
        &self,
        mut ds: MutexGuard<'_, DrainState>,
        sql_addr: &str,
        want_id: &str,
        expected_bound: &str,
        expected_drain_gen: u64,
    ) -> bool {
        if !ds
            .instances
            .get(sql_addr)
            .is_some_and(|rec| rec.id == want_id && rec.from_direct)
        {
            return false;
        }
        let Some(d) = ds.drains.get_mut(sql_addr) else {
            return true;
        };
        if !d.api {
            return true;
        }
        if d.generation != expected_drain_gen {
            return false;
        }
        if !matches!(&d.target, Some(DrainTarget::Instance(bound)) if bound == expected_bound && bound != want_id)
        {
            return false;
        }
        let was = d.active();
        d.api = false;
        d.target = None;
        d.manual_pinned = false;
        d.absent_since = None;
        self.settle_drain(ds, sql_addr, was);
        true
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
        let has_backends = !backends.is_empty();
        let backend_map: HashMap<&str, &Backend> =
            backends.iter().map(|b| (b.sql_addr.as_str(), b)).collect();
        let (drains, instances) = self
            .drain_state
            .lock()
            .map(|ds| (ds.drains.clone(), ds.instances.clone()))
            .unwrap_or_default();
        let conn_counts: HashMap<String, i64> = self
            .conns
            .lock()
            .map(|c| {
                c.iter()
                    .map(|(a, n)| (a.clone(), n.load(Ordering::Relaxed)))
                    .collect()
            })
            .unwrap_or_default();
        let mut addr_set: HashSet<String> = backends.iter().map(|b| b.sql_addr.clone()).collect();
        addr_set.extend(drains.keys().cloned());
        for (a, &n) in &conn_counts {
            if n > 0 {
                addr_set.insert(a.clone());
            }
        }
        let mut addrs: Vec<String> = addr_set.into_iter().collect();
        addrs.sort();
        let list: Vec<Json> = addrs
            .iter()
            .map(|a| {
                let b = backend_map.get(a.as_str()).copied();
                let d = drains.get(a).cloned().unwrap_or_default();
                let draining = d.active() || (has_backends && b.is_none());
                json!({
                    "addr": a,
                    "status_addr": b.map(|b| b.status_addr.clone()),
                    "store_id": b.map_or(0, |b| b.store_id),
                    "instance_id": instances.get(a).map(|rec| rec.id.clone()),
                    "registered": b.is_some(),
                    "draining": draining,
                    "drain_requested": d.api,
                    "drain_instance": match &d.target {
                        Some(DrainTarget::Instance(id)) => Some(id.clone()),
                        _ => None,
                    },
                    "healthy": !d.unhealthy,
                    "draining_seconds": d.since.map(|t| t.elapsed().as_secs_f64()),
                    "connections": conn_counts.get(a).copied().unwrap_or(0),
                })
            })
            .collect();
        Json::Array(list)
    }

    #[cfg(test)]
    fn apply_probe_outcome(&self, addr: &str, ok: bool, probe_instance: Option<&str>) {
        let obs_gen = self.next_instance_gen();
        let _ = self.apply_probe_outcome_with_gen_and_store(
            addr,
            ok,
            probe_instance,
            None,
            obs_gen,
            ProbeDrainSnap::Atomic,
        );
    }

    #[cfg(test)]
    fn apply_probe_outcome_with_gen(
        &self,
        addr: &str,
        ok: bool,
        probe_instance: Option<&str>,
        obs_gen: u64,
    ) {
        let _ = self.apply_probe_outcome_with_gen_and_store(
            addr,
            ok,
            probe_instance,
            None,
            obs_gen,
            ProbeDrainSnap::Atomic,
        );
    }

    fn apply_probe_outcome_with_gen_and_store(
        &self,
        addr: &str,
        ok: bool,
        probe_instance: Option<&str>,
        probe_store: Option<u64>,
        obs_gen: u64,
        drain_snap: ProbeDrainSnap,
    ) -> bool {
        let probe_inst = probe_instance.map(str::trim).filter(|s| !s.is_empty());
        // Acquire `state.write()` before `drain_state.lock()` ONLY when a healthy
        // probe carries an instance identity, so steady-state `/status` probes
        // avoid `state.write()` while boot transitions update `s.backends`
        // atomically before `settle_drain` opens a replaced backend.
        let mut state_guard = if ok && probe_inst.is_some() {
            let Ok(g) = self.state.write() else {
                return false;
            };
            Some(g)
        } else {
            None
        };
        let Ok(mut ds) = self.drain_state.lock() else {
            return false;
        };
        let cur_api_gen = ds.drains.get(addr).filter(|d| d.api).map(|d| d.generation);
        if drain_snap.changed_from(cur_api_gen) {
            // Drain state changed while this probe was in flight: discard any
            // stale identity so it can neither regress `ds.instances` nor clear
            // or latch a newer drain. Request an immediate bounded re-probe
            // when an active drain is now in force.
            return cur_api_gen.is_some();
        }
        // Only treat the probe identity as fresh when its observation generation
        // wins against `ds.instances` and `ds.obs_floors`; a delayed older probe
        // cannot regress `ds.instances` or clear a newer boot's drain.
        let fresh_inst = if ok {
            probe_inst.filter(|id| {
                let prev_inst_id = ds.instances.get(addr).map(|r| r.id.clone());
                let (ks, backend_sid) = state_guard
                    .as_ref()
                    .and_then(|s| s.backends.iter().find(|b| b.sql_addr == addr))
                    .map_or((None, None), backend_known_meta);
                let effective_store = probe_store.or_else(|| match prev_inst_id.as_deref() {
                    None => backend_sid,
                    Some(cur_id) if cur_id == *id => backend_sid,
                    Some(_) => None,
                });
                let accepted =
                    ds.update_instance_with_meta(addr, id, obs_gen, false, ks, effective_store);
                if accepted && let Some(ref mut s) = state_guard {
                    let rec_store = ds.instances.get(addr).and_then(|r| r.store_id);
                    if let Some(b) = s.backends.iter_mut().find(|b| b.sql_addr == addr) {
                        if let Some(sid) = rec_store {
                            b.store_id = sid;
                        } else if prev_inst_id.as_deref().is_some_and(|old| old != *id) {
                            b.store_id = 0;
                        }
                    }
                }
                accepted
            })
        } else {
            None
        };
        drop(state_guard);
        let mut bump_gen = false;
        let d = ds.drains.entry(addr.to_owned()).or_default();
        let was = d.active();
        let was_unhealthy = d.unhealthy;
        if ok {
            // Only clear an operator-requested administrative drain when
            // bound to `DrainTarget::Instance(old_id)` AND the healthy backend
            // now serves a distinct canonical identity. If `PendingCurrent`
            // recovers after an unhealthy outage, lock into `ManualOnly` so
            // subsequent probes never latch the post-outage instance.
            if d.api {
                match (&d.target, fresh_inst) {
                    (Some(DrainTarget::Instance(old_id)), Some(new_id)) if old_id != new_id => {
                        d.api = false;
                        d.target = None;
                        d.manual_pinned = false;
                        d.absent_since = None;
                    }
                    (Some(DrainTarget::PendingCurrent), _) if was_unhealthy => {
                        d.target = Some(DrainTarget::ManualOnly);
                        d.manual_pinned = false;
                        bump_gen = true;
                    }
                    (Some(DrainTarget::PendingCurrent), Some(cur_id)) => {
                        d.target = Some(DrainTarget::Instance(cur_id.to_owned()));
                        d.manual_pinned = false;
                        bump_gen = true;
                    }
                    (Some(DrainTarget::ManualOnly | DrainTarget::Instance(_)) | None, _)
                    | (Some(DrainTarget::PendingCurrent), None) => {}
                }
            }
            d.failures = 0;
            d.unhealthy = false;
        } else {
            d.failures += 1;
            if d.failures >= PROBE_FAILURES {
                d.unhealthy = true;
            }
        }
        if bump_gen {
            let next_gen = ds.alloc_drain_gen();
            if let Some(d) = ds.drains.get_mut(addr) {
                d.generation = next_gen;
            }
        }
        self.settle_drain(ds, addr, was);
        false
    }

    /// Probes `/status` of every backend once with bounded concurrency and a
    /// bounded round deadline. Once less than `probe_timeout` remains before
    /// the round deadline, no additional probes are started, and the next round
    /// resumes at the first backend whose probe did not complete so no tail
    /// slice starves or suffers false deadline failures. `/status` and the
    /// `/info` identity fallback share one `PROBE_TIMEOUT`.
    pub(crate) async fn probe_backends(&self) {
        self.probe_backends_bounded(PROBE_TIMEOUT, PROBE_ROUND_TIMEOUT, MAX_PROBE_CONCURRENCY)
            .await;
    }

    #[allow(clippy::too_many_lines)]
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
        let mut reprobed = vec![false; n];
        let mut inflight: HashMap<usize, InflightProbe> = HashMap::new();
        let _ = timeout_at(round_deadline, async {
            let mut probes: tokio::task::JoinSet<ProbeJobResult> = tokio::task::JoinSet::new();
            for offset in 0..n {
                while probes.len() >= max_conc {
                    if let Some(Ok(done)) = probes.join_next().await {
                        self.handle_probe_completion(
                            done,
                            &mut probes,
                            &mut inflight,
                            &mut completed,
                            &mut reprobed,
                            probe_timeout,
                            round_deadline,
                        );
                    }
                }
                if offset >= max_conc && TokioInstant::now() + probe_timeout > round_deadline {
                    break;
                }
                let b = &probeable[(start + offset) % n];
                let addr = b.sql_addr.clone();
                let status_addr = b.status_addr.clone();
                let tls = self.options.tls.cluster.clone();
                let (need_info_fallback, snap_api_gen, obs_gen) = self.snapshot_probe_start(&addr);
                let status_ok = Arc::new(AtomicBool::new(false));
                inflight.insert(
                    offset,
                    InflightProbe {
                        addr: addr.clone(),
                        spawned_at: TokioInstant::now(),
                        status_ok: Arc::clone(&status_ok),
                        obs_gen,
                        snap_api_gen,
                    },
                );
                probes.spawn(run_one_status_probe(
                    offset,
                    addr,
                    status_addr,
                    tls,
                    need_info_fallback,
                    obs_gen,
                    snap_api_gen,
                    probe_timeout,
                    round_deadline,
                    status_ok,
                ));
            }
            while let Some(res) = probes.join_next().await {
                if let Ok(done) = res {
                    self.handle_probe_completion(
                        done,
                        &mut probes,
                        &mut inflight,
                        &mut completed,
                        &mut reprobed,
                        probe_timeout,
                        round_deadline,
                    );
                }
            }
        })
        .await;
        let ended_at = TokioInstant::now();
        for (off, job) in inflight {
            if job.status_ok.load(Ordering::Acquire) {
                completed[off] = true;
                let _ = self.apply_probe_outcome_with_gen_and_store(
                    &job.addr,
                    true,
                    None,
                    None,
                    job.obs_gen,
                    ProbeDrainSnap::AtStart(job.snap_api_gen),
                );
            } else if ended_at.saturating_duration_since(job.spawned_at) >= probe_timeout {
                completed[off] = true;
                let _ = self.apply_probe_outcome_with_gen_and_store(
                    &job.addr,
                    false,
                    None,
                    None,
                    job.obs_gen,
                    ProbeDrainSnap::AtStart(job.snap_api_gen),
                );
            }
        }
        let advance = completed.iter().position(|&done| !done).unwrap_or(n);
        self.probe_cursor
            .store((start + advance) % n, Ordering::Relaxed);
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_probe_completion(
        &self,
        done: ProbeJobResult,
        probes: &mut tokio::task::JoinSet<ProbeJobResult>,
        inflight: &mut HashMap<usize, InflightProbe>,
        completed: &mut [bool],
        reprobed: &mut [bool],
        probe_timeout: Duration,
        round_deadline: TokioInstant,
    ) {
        inflight.remove(&done.offset);
        let (inst, sid) = match done.obs {
            Some(ref o) => (Some(o.id.as_str()), o.store_id),
            None => (None, None),
        };
        let needs_reprobe = self.apply_probe_outcome_with_gen_and_store(
            &done.addr,
            done.ok,
            inst,
            sid,
            done.obs_gen,
            ProbeDrainSnap::AtStart(done.snap_api_gen),
        );
        if needs_reprobe
            && !reprobed[done.offset]
            && TokioInstant::now() < round_deadline
            && let Some(status_addr) = self
                .backends()
                .into_iter()
                .find(|b| b.sql_addr == done.addr && !b.status_addr.is_empty())
                .map(|b| b.status_addr)
        {
            reprobed[done.offset] = true;
            let (need_info_fallback, snap_api_gen, obs_gen) = self.snapshot_probe_start(&done.addr);
            let status_ok = Arc::new(AtomicBool::new(false));
            inflight.insert(
                done.offset,
                InflightProbe {
                    addr: done.addr.clone(),
                    spawned_at: TokioInstant::now(),
                    status_ok: Arc::clone(&status_ok),
                    obs_gen,
                    snap_api_gen,
                },
            );
            probes.spawn(run_one_status_probe(
                done.offset,
                done.addr,
                status_addr,
                self.options.tls.cluster.clone(),
                need_info_fallback,
                obs_gen,
                snap_api_gen,
                probe_timeout,
                round_deadline,
                status_ok,
            ));
        } else {
            completed[done.offset] = true;
        }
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
        self.drain_state
            .lock()
            .ok()
            .and_then(|ds| ds.drains.get(sql_addr).map(|st| st.unhealthy))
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

    fn parse_info_all_servers(&self, info: &Json) -> (Vec<Backend>, Vec<(String, String)>) {
        struct InfoAllEntry {
            backend: Backend,
            inst: Option<String>,
            start_ts: Option<u64>,
            ddl_id: String,
        }

        let now = Instant::now();
        let direct_instances: HashMap<String, String> = self
            .drain_state
            .lock()
            .map(|ds| {
                ds.instances
                    .iter()
                    .filter(|(_, rec)| rec.is_direct_fresh(now))
                    .map(|(a, rec)| (a.clone(), rec.id.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let mut by_addr: HashMap<String, InfoAllEntry> = HashMap::new();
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
                let sql_addr = format!("{host}:{port}");
                let inst = extract_instance_identity(s);
                let start_ts = extract_json_start_ts(s, inst.as_deref());
                let ddl_id = s
                    .get("ddl_id")
                    .and_then(Json::as_str)
                    .map(str::trim)
                    .filter(|d| !d.is_empty())
                    .map(str::to_owned)
                    .or_else(|| inst.clone())
                    .unwrap_or_default();
                let cand = InfoAllEntry {
                    backend: Backend {
                        sql_addr: sql_addr.clone(),
                        status_addr: format!("{host}:{status}"),
                        store_id,
                    },
                    inst,
                    start_ts,
                    ddl_id,
                };
                let direct_id = direct_instances.get(&sql_addr).map(String::as_str);
                let cand_key = (
                    direct_id.is_some() && cand.inst.as_deref() == direct_id,
                    cand.start_ts,
                    cand.inst.is_some(),
                    cand.ddl_id.as_str(),
                    cand.backend.status_addr.as_str(),
                    cand.backend.store_id,
                );
                match by_addr.get_mut(&sql_addr) {
                    Some(existing) => {
                        let cur_key = (
                            direct_id.is_some() && existing.inst.as_deref() == direct_id,
                            existing.start_ts,
                            existing.inst.is_some(),
                            existing.ddl_id.as_str(),
                            existing.backend.status_addr.as_str(),
                            existing.backend.store_id,
                        );
                        if cand_key > cur_key {
                            *existing = cand;
                        }
                    }
                    None => {
                        by_addr.insert(sql_addr, cand);
                    }
                }
            }
        }
        let mut entries: Vec<InfoAllEntry> = by_addr.into_values().collect();
        entries.sort_by(|a, b| a.backend.sql_addr.cmp(&b.backend.sql_addr));
        let mut backends = Vec::with_capacity(entries.len());
        let mut instances = Vec::with_capacity(entries.len());
        for entry in entries {
            if let Some(inst) = entry.inst {
                instances.push((entry.backend.sql_addr.clone(), inst));
            }
            backends.push(entry.backend);
        }
        (backends, instances)
    }

    fn collect_reverify_targets(&self, now: Instant) -> HashMap<String, (String, String)> {
        self.drain_state
            .lock()
            .map(|ds| {
                let mut map: HashMap<String, (String, String)> = ds
                    .instances
                    .iter()
                    .filter(|(_, rec)| rec.is_direct_fresh(now))
                    .map(|(a, rec)| (a.clone(), (rec.id.clone(), rec.status_addr.clone())))
                    .collect();
                for (a, d) in &ds.drains {
                    if d.api
                        && let Some(DrainTarget::Instance(bound)) = &d.target
                    {
                        map.entry(a.clone()).or_insert_with(|| {
                            let saved_status = ds
                                .instances
                                .get(a)
                                .map(|r| r.status_addr.clone())
                                .unwrap_or_default();
                            (bound.clone(), saved_status)
                        });
                    }
                }
                map
            })
            .unwrap_or_default()
    }

    /// When `/info/all` reports an instance identity for `sql_addr` that disagrees
    /// with (or omits) a fresh (`< 60s`) direct observation or an active
    /// instance-bound operator drain, re-probes the backend's known `status_addr`
    /// (from `s.backends` or retained on `InstanceRecord` across a transient
    /// omission) once before deduplicating and applying the snapshot.
    /// This both shields a live negative-skewed boot against a lagging `/info/all`
    /// peer and immediately adopts a genuine replacement boot during `TiDB`'s 45 s
    /// etcd lease overlap or upon reappearance after a transient omission.
    async fn reverify_conflicting_direct_instances(&self, info: &Json) {
        let Some(all) = info.get("all_servers_info").and_then(Json::as_object) else {
            return;
        };
        let guarded_instances = self.collect_reverify_targets(Instant::now());
        if guarded_instances.is_empty() {
            return;
        }
        let known_status: HashMap<String, String> = self
            .backends()
            .into_iter()
            .filter(|b| !b.status_addr.is_empty())
            .map(|b| (b.sql_addr, b.status_addr))
            .collect();

        let mut to_probe: HashMap<String, (String, u64)> = HashMap::new();
        for s in all.values() {
            let ip = s.get("ip").and_then(Json::as_str).unwrap_or("127.0.0.1");
            let host = join_host(ip);
            let port = s
                .get("listening_port")
                .and_then(Json::as_u64)
                .unwrap_or(4000);
            let sql_addr = format!("{host}:{port}");
            if to_probe.contains_key(&sql_addr) {
                continue;
            }
            let Some((expected_id, saved_status_addr)) = guarded_instances.get(&sql_addr) else {
                continue;
            };
            let status_addr = known_status
                .get(&sql_addr)
                .filter(|a| !a.is_empty())
                .or_else(|| (!saved_status_addr.is_empty()).then_some(saved_status_addr));
            let Some(status_addr) = status_addr else {
                continue;
            };
            if extract_instance_identity(s).as_deref() != Some(expected_id.as_str()) {
                to_probe.insert(sql_addr, (status_addr.clone(), self.next_instance_gen()));
            }
        }
        if to_probe.is_empty() {
            return;
        }

        let tls = self.options.tls.cluster.clone();
        let mut probes: tokio::task::JoinSet<(String, String, Option<DirectInfoObs>, u64)> =
            tokio::task::JoinSet::new();
        for (sql_addr, (status_addr, probe_gen)) in to_probe {
            let tls = tls.clone();
            probes.spawn(async move {
                let found = timeout(
                    PROBE_TIMEOUT,
                    fetch_info_details(&status_addr, tls.as_ref()),
                )
                .await
                .ok()
                .flatten();
                (sql_addr, status_addr, found, probe_gen)
            });
        }
        let mut verified: Vec<(String, String, DirectInfoObs, u64)> = Vec::new();
        while let Some(res) = probes.join_next().await {
            if let Ok((sql_addr, status_addr, Some(obs), probe_gen)) = res {
                verified.push((sql_addr, status_addr, obs, probe_gen));
            }
        }
        if !verified.is_empty()
            && let Ok(mut ds) = self.drain_state.lock()
        {
            for (sql_addr, status_addr, obs, probe_gen) in verified {
                ds.update_instance_with_meta(
                    &sql_addr,
                    &obs.id,
                    probe_gen,
                    false,
                    Some(&status_addr),
                    obs.store_id,
                );
            }
        }
    }

    async fn refresh_backends(&self) -> io::Result<()> {
        let seq_gen = self.next_topology_gen();
        let inst_gen = self.next_instance_gen();
        let info = self.status_get("/info/all").await?;
        self.reverify_conflicting_direct_instances(&info).await;
        let (backends, instances) = self.parse_info_all_servers(&info);
        if backends.is_empty() {
            return Err(io::Error::other("/info/all returned no servers"));
        }
        self.set_backends_inner(backends, &instances, seq_gen, inst_gen, true);
        Ok(())
    }

    /// Replaces the backend list with the servers in `/info/all` if `seq_gen` is
    /// newer than the currently published topology generation.
    #[cfg(test)]
    pub(crate) fn set_backends(&self, backends: Vec<Backend>) {
        let seq_gen = self.next_topology_gen();
        let inst_gen = self.next_instance_gen();
        self.set_backends_inner(backends, &[], seq_gen, inst_gen, false);
    }

    #[cfg(test)]
    fn set_backends_with_gen(
        &self,
        backends: Vec<Backend>,
        instances: &[(String, String)],
        seq_gen: u64,
    ) {
        let inst_gen = self.next_instance_gen();
        self.set_backends_with_gen_and_inst(backends, instances, seq_gen, inst_gen);
    }

    #[cfg(test)]
    fn set_backends_with_gen_and_inst(
        &self,
        backends: Vec<Backend>,
        instances: &[(String, String)],
        seq_gen: u64,
        inst_gen: u64,
    ) {
        self.set_backends_inner(backends, instances, seq_gen, inst_gen, false);
    }

    #[allow(clippy::too_many_lines)]
    fn set_backends_inner(
        &self,
        backends: Vec<Backend>,
        instances: &[(String, String)],
        seq_gen: u64,
        inst_gen: u64,
        guard_missing_inst: bool,
    ) {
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
        let prev_by_addr: HashMap<String, Backend> = s
            .backends
            .iter()
            .map(|b| (b.sql_addr.clone(), b.clone()))
            .collect();
        s.backends_gen = seq_gen;
        s.backends = backends;

        // Forget health state and unguarded instance observations of servers
        // that left `/info/all` once no session uses them, while retaining
        // fresh (`< 60s`) direct observations (bounded by
        // `MAX_ABSENT_DIRECT_INSTANCE_GUARDS`) and active operator drains
        // (`< DRAIN_INTENT_RETENTION`). Newly discovered instance identities
        // are recorded ONLY after winning the generation check under
        // `state.write()`. Lock order is strictly `state` -> `drain_state`.
        let present_addrs: HashSet<String> =
            s.backends.iter().map(|b| b.sql_addr.clone()).collect();
        let gone: HashSet<String> = self
            .drain_state
            .lock()
            .map(|ds| {
                ds.drains
                    .keys()
                    .chain(ds.instances.keys())
                    .filter(|a| !present_addrs.contains(*a))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let idle: HashSet<String> = gone
            .into_iter()
            .filter(|a| self.conn_count(a) == 0)
            .collect();
        if let Ok(mut ds) = self.drain_state.lock() {
            let now = Instant::now();
            for (addr, prev) in &prev_by_addr {
                if let Some(rec) = ds.instances.get_mut(addr)
                    && rec.status_addr.is_empty()
                    && !prev.status_addr.is_empty()
                {
                    rec.status_addr.clone_from(&prev.status_addr);
                }
                if !present_addrs.contains(addr) {
                    ds.record_obs_floor(addr, inst_gen, now);
                }
            }
            ds.drains.retain(|a, d| {
                if present_addrs.contains(a) {
                    d.absent_since = None;
                    return true;
                }
                if !idle.contains(a) {
                    return true;
                }
                if !d.api {
                    return false;
                }
                let since = *d.absent_since.get_or_insert(now);
                now.duration_since(since) < DRAIN_INTENT_RETENTION
            });
            let mut incoming_inst_by_addr: HashMap<&str, &str> =
                HashMap::with_capacity(instances.len());
            let mut guarded_addrs: HashSet<String> = HashSet::new();
            for (addr, inst) in instances {
                let trimmed = inst.trim();
                incoming_inst_by_addr.insert(addr.as_str(), trimmed);
                if !ds.update_instance_at(addr, trimmed, inst_gen, true, now)
                    && ds
                        .instances
                        .get(addr.as_str())
                        .is_some_and(|cur| cur.id != trimmed)
                {
                    guarded_addrs.insert(addr.clone());
                }
            }
            if guard_missing_inst {
                for b in &s.backends {
                    if !incoming_inst_by_addr.contains_key(b.sql_addr.as_str())
                        && ds
                            .instances
                            .get(&b.sql_addr)
                            .is_some_and(|cur| cur.is_direct_fresh(now))
                    {
                        guarded_addrs.insert(b.sql_addr.clone());
                    }
                }
            }
            for b in &mut s.backends {
                if guarded_addrs.contains(&b.sql_addr) {
                    let prev = prev_by_addr.get(&b.sql_addr);
                    let rec = ds.instances.get(&b.sql_addr);
                    if let Some(r) = rec.filter(|r| !r.status_addr.is_empty()) {
                        b.status_addr.clone_from(&r.status_addr);
                    } else if let Some(p) = prev.filter(|p| !p.status_addr.is_empty()) {
                        b.status_addr.clone_from(&p.status_addr);
                    }
                    b.store_id = rec.and_then(|r| r.store_id).unwrap_or(0);
                } else if let Some(&inst) = incoming_inst_by_addr.get(b.sql_addr.as_str())
                    && let Some(rec) = ds.instances.get_mut(&b.sql_addr)
                    && rec.id == inst
                {
                    rec.record_backend_meta(b);
                }
            }
            ds.retain_instances(&present_addrs, &idle, inst_gen, now);
            let n = ds.drains.values().filter(|d| d.active()).count();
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
        if let Ok(ds) = self.drain_state.lock() {
            for (a, d) in ds.drains.iter().filter(|(_, d)| d.active()) {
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

#[allow(clippy::too_many_arguments)]
async fn run_one_status_probe(
    offset: usize,
    addr: String,
    status_addr: String,
    tls: Option<Arc<rustls::ClientConfig>>,
    need_info_fallback: bool,
    obs_gen: u64,
    snap_api_gen: Option<u64>,
    probe_timeout: Duration,
    round_deadline: TokioInstant,
    status_ok: Arc<AtomicBool>,
) -> ProbeJobResult {
    let deadline = (TokioInstant::now() + probe_timeout).min(round_deadline);
    let status_res = timeout_at(deadline, http_get(&status_addr, "/status", tls.as_ref())).await;
    let Ok(Ok(body)) = status_res else {
        return ProbeJobResult {
            offset,
            addr,
            ok: false,
            obs: None,
            obs_gen,
            snap_api_gen,
        };
    };
    status_ok.store(true, Ordering::Release);
    let parsed_status = serde_json::from_slice::<Json>(&body).ok();
    let mut obs = parsed_status
        .as_ref()
        .and_then(extract_instance_identity)
        .map(|id| DirectInfoObs {
            id,
            store_id: parsed_status.as_ref().and_then(extract_info_store_id),
        });
    let info_deadline = deadline.min(round_deadline);
    if obs.is_none()
        && need_info_fallback
        && TokioInstant::now() < info_deadline
        && let Ok(found) = timeout_at(
            info_deadline,
            fetch_info_details(&status_addr, tls.as_ref()),
        )
        .await
    {
        obs = found;
    }
    ProbeJobResult {
        offset,
        addr,
        ok: true,
        obs,
        obs_gen,
        snap_api_gen,
    }
}

/// Fetches `/info` from `status_addr` and extracts its canonical boot identity
/// paired with `labels[STORE_ID_LABEL]` when `"labels"` is present.
async fn fetch_info_details(
    status_addr: &str,
    tls: Option<&Arc<rustls::ClientConfig>>,
) -> Option<DirectInfoObs> {
    let info = http_get_json(status_addr, "/info", tls).await.ok()?;
    let id = extract_instance_identity(&info)?;
    Some(DirectInfoObs {
        id,
        store_id: extract_info_store_id(&info),
    })
}

const MAX_HTTP_RESPONSE_BYTES: usize = 64 << 20;

pub(crate) fn join_host(ip: &str) -> String {
    let bare = ip
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(ip);
    if let Ok(ipv6) = bare.parse::<std::net::Ipv6Addr>() {
        format!("[{ipv6}]")
    } else if let Ok(ipv4) = bare.parse::<std::net::Ipv4Addr>() {
        ipv4.to_string()
    } else {
        ip.to_ascii_lowercase()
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
        // Its last session is gone: the operator drain outlives the absence
        // for `DRAIN_INTENT_RETENTION`, listed as unregistered.
        conns.fetch_sub(1, Ordering::Relaxed);
        r.set_backends(only_b());
        assert!(r.any_draining());
        let listed = r.backends_json();
        assert_eq!(listed.as_array().map(Vec::len), Some(2));
        assert_eq!(listed[0]["addr"], "a:1");
        assert_eq!(listed[0]["registered"], false);
        assert_eq!(listed[0]["drain_requested"], true);
        // Absent for the whole retention: decommissioned, the drain is dropped.
        if let Ok(mut ds) = r.drain_state.lock()
            && let Some(d) = ds.drains.get_mut("a:1")
        {
            d.absent_since = Instant::now().checked_sub(DRAIN_INTENT_RETENTION);
        }
        r.set_backends(only_b());
        assert!(!r.any_draining());
        assert_eq!(r.backends_json().as_array().map(Vec::len), Some(1));
        // Sessions still never go to a server outside `/info/all`.
        assert!(r.is_draining("a:1"));
    }

    #[test]
    fn health_drain_of_removed_backend_is_forgotten_at_once() {
        let r = two_backends();
        r.apply_probe_outcome("a:1", false, None);
        r.apply_probe_outcome("a:1", false, None);
        assert!(r.any_draining());
        r.set_backends(vec![Backend {
            sql_addr: "b:1".into(),
            status_addr: String::new(),
            store_id: 0,
        }]);
        assert!(!r.any_draining());
        assert_eq!(r.backends_json().as_array().map(Vec::len), Some(1));
    }

    #[test]
    fn admin_drain_survives_one_topology_omission_with_same_boot() {
        let r = two_backends();
        let all = r.backends();
        r.apply_probe_outcome("a:1", true, Some("boot1@100"));
        assert!(r.drain_if_instance("a:1", Some("boot1@100")));
        assert_eq!(r.conn_count("a:1"), 0);
        // One `/info/all` snapshot omits `a:1`.
        r.set_backends(vec![all[1].clone()]);
        assert!(r.is_draining("a:1"));
        assert_eq!(r.observed_instance("a:1").as_deref(), Some("boot1@100"));
        // It returns with the same boot: still drained, never picked.
        r.set_backends(all.clone());
        r.apply_probe_outcome("a:1", true, Some("boot1@100"));
        assert!(
            r.is_draining("a:1"),
            "same boot after one omission reopened"
        );
        for _ in 0..8 {
            assert_ne!(r.pick_open().as_deref(), Some("a:1"));
        }
        let listed = r.backends_json();
        assert_eq!(listed[0]["drain_requested"], true);
        assert_eq!(listed[0]["drain_instance"], "boot1@100");
        // A stale guarded drain or resume for another boot changes nothing.
        assert!(!r.drain_if_instance("a:1", Some("boot0@50")));
        assert!(!r.resume_if_instance("a:1", Some("boot0@50")));
        assert!(r.is_draining("a:1"));
        // A verified replacement ends the drain.
        r.apply_probe_outcome("a:1", true, Some("boot2@300"));
        assert!(!r.is_draining("a:1"));
        assert!(r.backends_json()[0]["drain_instance"].is_null());
    }

    #[test]
    fn guarded_requests_follow_the_observed_boot_over_a_replaced_binding() {
        let r = two_backends();
        r.apply_probe_outcome("a:1", true, Some("boot1@100"));
        assert!(r.drain_if_instance("a:1", Some("boot1@100")));
        // After `DIRECT_INSTANCE_GUARD_TTL` elapses (`t = 100 -> 200`), topology
        // reports the replacement while no probe has cleared the old binding yet.
        if let Ok(mut ds) = r.drain_state.lock()
            && let Some(rec) = ds.instances.get_mut("a:1")
            && let Some(expired) = Instant::now().checked_sub(DIRECT_INSTANCE_GUARD_TTL)
        {
            rec.direct_at = expired;
        }
        r.set_backends_with_gen(
            r.backends(),
            &[("a:1".to_owned(), "boot2@200".to_owned())],
            r.next_topology_gen(),
        );
        assert!(!r.resume_if_instance("a:1", Some("boot1@100")));
        assert!(r.drain_if_instance("a:1", Some("boot2@200")));
        assert_eq!(r.backends_json()[0]["drain_instance"], "boot2@200");
        r.apply_probe_outcome("a:1", true, Some("boot2@200"));
        assert!(
            r.is_draining("a:1"),
            "drain for the current boot was cleared"
        );
        assert!(r.resume_if_instance("a:1", Some("boot2@200")));
        assert!(!r.is_draining("a:1"));

        // An unguarded drain over a binding to a replaced boot (confirmed via
        // direct `/info` recheck before the next health probe) rebinds too.
        let r = two_backends();
        r.apply_probe_outcome("a:1", true, Some("boot1@100"));
        r.drain("a:1");
        assert_eq!(r.backends_json()[0]["drain_instance"], "boot1@100");
        r.record_observed_instance("a:1", "boot2@200");
        r.drain("a:1");
        assert_eq!(r.backends_json()[0]["drain_instance"], "boot2@200");
        r.apply_probe_outcome("a:1", true, Some("boot2@200"));
        assert!(
            r.is_draining("a:1"),
            "unguarded drain of the current boot was cleared"
        );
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
        // Mode 0: HTTP 500; Mode 1: HTTP 200 `{}` (no identity);
        // Mode 2: HTTP 200 instance 1; Mode 3: HTTP 200 instance 2 (restarted).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let status = listener.local_addr()?.to_string();
        let mode = Arc::new(AtomicUsize::new(2));
        let mode_srv = Arc::clone(&mode);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let cur = mode_srv.load(Ordering::Relaxed);
                let resp = match cur {
                    0 => b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    1 => b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec(),
                    2 => {
                        let body = r#"{"ddl_id":"boot-1","start_timestamp":1700000001}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .into_bytes()
                    }
                    _ => {
                        let body = r#"{"ddl_id":"boot-2","start_timestamp":1700000099}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .into_bytes()
                    }
                };
                let _ = s.write_all(&resp).await;
            }
        });
        let r = two_backends();
        if let Ok(mut s) = r.state.write() {
            s.backends.truncate(1);
            s.backends[0].status_addr = status;
        }
        // Observe initial instance `boot-1@1700000001`, then request admin drain.
        r.probe_backends().await;
        assert_eq!(
            r.observed_instance("a:1").as_deref(),
            Some("boot-1@1700000001")
        );
        r.drain("a:1");

        // Transient 500 -> 200 flap on the SAME instance (`boot-1`) MUST keep admin drain!
        mode.store(0, Ordering::Relaxed);
        r.probe_backends().await;
        r.probe_backends().await;
        assert!(r.is_draining("a:1"));
        assert_eq!(r.backends_json()[0]["healthy"], false);

        mode.store(2, Ordering::Relaxed);
        r.probe_backends().await;
        assert!(
            r.is_draining("a:1"),
            "500 -> 200 on unchanged instance ID must keep administrative drain"
        );
        assert_eq!(r.backends_json()[0]["healthy"], true);
        assert_eq!(r.backends_json()[0]["drain_requested"], true);

        // Transient 500 -> 200 with `{}` (absent identity) MUST ALSO keep admin drain!
        mode.store(0, Ordering::Relaxed);
        r.probe_backends().await;
        r.probe_backends().await;
        mode.store(1, Ordering::Relaxed);
        r.probe_backends().await;
        assert!(
            r.is_draining("a:1"),
            "500 -> 200 without instance identity proof must keep administrative drain"
        );
        assert_eq!(r.backends_json()[0]["healthy"], true);
        assert_eq!(r.backends_json()[0]["drain_requested"], true);

        // Genuine restart (`500 -> 200` with new `boot-2@1700000099`) clears pre-restart drain!
        mode.store(0, Ordering::Relaxed);
        r.probe_backends().await;
        r.probe_backends().await;
        mode.store(3, Ordering::Relaxed);
        r.probe_backends().await;
        assert!(
            !r.is_draining("a:1"),
            "verified instance replacement must clear pre-restart drain"
        );
        assert_eq!(r.backends_json()[0]["drain_requested"], false);
        assert_eq!(
            r.observed_instance("a:1").as_deref(),
            Some("boot-2@1700000099")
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
        r.set_backends_with_gen(vec![b("a:1", 1), b("b:2", 2), b("c:3", 3)], &[], gen2);
        r.drain("c:3");
        assert!(r.is_draining("c:3"));
        assert!(r.any_draining());
        let epoch_before = *drain_rx.borrow_and_update();

        // Stale generation (gen1) only knows `[a:1, b:2]` (missing `c:3`): it MUST
        // be rejected under `state.write()` without pruning the drain on `c:3`.
        r.set_backends_with_gen(vec![b("a:1", 1), b("b:2", 2)], &[], gen1);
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
        r.set_backends_with_gen(vec![b("a:1", 1), b("c:3", 3)], &[], gen3);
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
        r.apply_probe_outcome("tail:1", false, None);
        r.apply_probe_outcome("tail:1", false, None);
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
        r.apply_probe_outcome("b4:4000", false, None);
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
        r.apply_probe_outcome("b4:4000", false, None);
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

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn admin_drain_survives_empty_status_flap_and_verifies_tidb_info_endpoint()
    -> io::Result<()> {
        // 1. Backend that only ever serves `{}` on `/status` and 404 on `/info`:
        //    `500 -> 200` never clears `r.drain("a:1")`; only explicit `r.resume("a:1")` does.
        let empty_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let empty_status = empty_listener.local_addr()?.to_string();
        let up = Arc::new(AtomicBool::new(false));
        let up_srv = Arc::clone(&up);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = empty_listener.accept().await {
                let mut buf = [0u8; 512];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp: &[u8] = if !up_srv.load(Ordering::Relaxed) {
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else if req.starts_with("GET /info ") {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                };
                let _ = s.write_all(resp).await;
            }
        });
        let r = two_backends();
        if let Ok(mut s) = r.state.write() {
            s.backends.truncate(1);
            s.backends[0].status_addr = empty_status;
        }
        r.drain("a:1");
        r.probe_backends().await;
        r.probe_backends().await;
        assert!(r.is_draining("a:1"));
        up.store(true, Ordering::Relaxed);
        r.probe_backends().await;
        assert!(
            r.is_draining("a:1"),
            "`500 -> 200` with `{{}}` must NEVER clear administrative drain"
        );
        assert_eq!(r.backends_json()[0]["healthy"], true);
        assert_eq!(r.backends_json()[0]["drain_requested"], true);
        r.resume("a:1");
        assert!(
            !r.is_draining("a:1"),
            "explicit resume must clear admin drain"
        );

        // 2. Real TiDB layout: `/status` has `{"connections":0,"version":"8.5.0"}` (no boot ID)
        //    while `/info` has `StaticInfo` (`ddl_id`, `start_timestamp`), plus stale
        //    `drain_if_instance` protection!
        let tidb_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let tidb_status = tidb_listener.local_addr()?.to_string();
        let boot_epoch = Arc::new(AtomicU64::new(1000));
        let healthy = Arc::new(AtomicBool::new(true));
        let boot_srv = Arc::clone(&boot_epoch);
        let healthy_srv = Arc::clone(&healthy);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tidb_listener.accept().await {
                let ts = boot_srv.load(Ordering::Relaxed);
                let ok = healthy_srv.load(Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if !ok {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        return;
                    }
                    let body = if req.starts_with("GET /info ") {
                        format!(r#"{{"ddl_id":"tidb-{ts}","start_timestamp":{ts}}}"#)
                    } else {
                        r#"{"connections":0,"version":"8.0.11-TiDB"}"#.to_owned()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let r2 = two_backends();
        if let Ok(mut s) = r2.state.write() {
            s.backends.truncate(1);
            s.backends[0].status_addr = tidb_status;
        }
        // Before `drain`, steady-state probes only hit `/status` (0 `/info` calls);
        // once `drain` is requested while `a:1` is healthy, the next probe queries
        // `/info` and latches `tidb-1000@1000`!
        r2.drain("a:1");
        r2.probe_backends().await;
        assert_eq!(
            r2.observed_instance("a:1").as_deref(),
            Some("tidb-1000@1000")
        );
        assert!(r2.drain_if_instance("a:1", Some("tidb-1000@1000")));
        assert!(r2.is_draining("a:1"));

        // Flap 500 -> 200 on same `/info` (`tidb-1000@1000`): still draining!
        healthy.store(false, Ordering::Relaxed);
        r2.probe_backends().await;
        r2.probe_backends().await;
        healthy.store(true, Ordering::Relaxed);
        r2.probe_backends().await;
        assert!(r2.is_draining("a:1"));

        // Restart TiDB (`boot_epoch = 2000` -> `tidb-2000@2000`): clears pre-restart drain!
        healthy.store(false, Ordering::Relaxed);
        r2.probe_backends().await;
        r2.probe_backends().await;
        boot_epoch.store(2000, Ordering::Relaxed);
        healthy.store(true, Ordering::Relaxed);
        r2.probe_backends().await;
        assert!(!r2.is_draining("a:1"));

        // Late/retried drain targeting old instance `tidb-1000@1000` MUST NOT drain `tidb-2000@2000`!
        assert!(!r2.drain_if_instance("a:1", Some("tidb-1000@1000")));
        assert!(!r2.is_draining("a:1"));
        Ok(())
    }

    #[test]
    fn extract_instance_identity_ignores_server_id_and_partial_fields() {
        assert_eq!(extract_instance_identity(&json!({})), None);
        assert_eq!(
            extract_instance_identity(&json!({"server_id": 42})),
            None,
            "server_id-only JSON must be ignored"
        );
        assert_eq!(
            extract_instance_identity(&json!({"ddl_id": "boot-1"})),
            None,
            "ddl_id without start_timestamp must be ignored to avoid format mismatch"
        );
        assert_eq!(
            extract_instance_identity(&json!({"start_timestamp": 1_700_000_001})),
            None,
            "start_timestamp without ddl_id must be ignored to avoid format mismatch"
        );
        assert_eq!(
            extract_instance_identity(&json!({"ddl_id": "boot-1", "start_timestamp": 0})),
            None
        );
        assert_eq!(
            extract_instance_identity(
                &json!({"ddl_id": "boot-1", "start_timestamp": 1_700_000_001})
            )
            .as_deref(),
            Some("boot-1@1700000001")
        );
        assert_eq!(
            extract_instance_identity(&json!({"instance_id": "inst-explicit"})).as_deref(),
            Some("inst-explicit")
        );
        assert_eq!(
            extract_instance_identity(&json!({"boot_id": "boot-explicit"})).as_deref(),
            Some("boot-explicit")
        );
    }

    #[test]
    fn stale_info_all_generation_cannot_overwrite_newer_instance_identity() {
        let r = Router::new(vec![], vec![]);
        let gen1 = r.next_topology_gen();
        let gen2 = r.next_topology_gen();
        let b = vec![Backend {
            sql_addr: "a:1".to_owned(),
            status_addr: String::new(),
            store_id: 1,
        }];
        r.set_backends_with_gen(
            b.clone(),
            &[("a:1".to_owned(), "boot-new@2000".to_owned())],
            gen2,
        );
        assert_eq!(r.observed_instance("a:1").as_deref(), Some("boot-new@2000"));

        // Stale gen1 carrying old instance identity MUST be discarded!
        r.set_backends_with_gen(b, &[("a:1".to_owned(), "boot-old@1000".to_owned())], gen1);
        assert_eq!(
            r.observed_instance("a:1").as_deref(),
            Some("boot-new@2000"),
            "stale /info/all generation overwrote newer instance identity"
        );
        // Guarded drain with old instance MUST still be rejected!
        assert!(!r.drain_if_instance("a:1", Some("boot-old@1000")));
        assert!(!r.is_draining("a:1"));
        // Empty/whitespace expected_instance MUST be rejected without draining!
        assert!(!r.drain_if_instance("a:1", Some("")));
        assert!(!r.drain_if_instance("a:1", Some("   ")));
        assert!(!r.is_draining("a:1"));
    }

    #[test]
    fn manual_only_drain_survives_multiple_probes_and_instance_changes_after_unhealthy_recovery() {
        // Case A: Drained while healthy with no observed instance (`PendingCurrent`),
        // then goes unhealthy, then recovers across 4 healthy probes with changing instances.
        let r = two_backends();
        r.drain("a:1");
        r.apply_probe_outcome("a:1", false, None);
        r.apply_probe_outcome("a:1", false, None);
        assert!(r.is_draining("a:1"));

        // Probe 1 recovers with `inst-2` -> transitions PendingCurrent -> ManualOnly!
        r.apply_probe_outcome("a:1", true, Some("inst-2"));
        assert!(r.is_draining("a:1"));
        // Probe 2 with `inst-2` MUST NOT latch `inst-2`!
        r.apply_probe_outcome("a:1", true, Some("inst-2"));
        assert!(r.is_draining("a:1"));
        // Probe 3 with `inst-3` MUST STILL preserve ManualOnly drain!
        r.apply_probe_outcome("a:1", true, Some("inst-3"));
        assert!(
            r.is_draining("a:1"),
            "ManualOnly drain was auto-cleared on probe 3 with inst-3"
        );
        // Probe 4 with `inst-4` MUST STILL preserve ManualOnly drain!
        r.apply_probe_outcome("a:1", true, Some("inst-4"));
        assert!(r.is_draining("a:1"));
        r.resume("a:1");
        assert!(!r.is_draining("a:1"));

        // Case B: Drained while ALREADY unhealthy -> immediately ManualOnly!
        let r2 = two_backends();
        r2.apply_probe_outcome("a:1", false, None);
        r2.apply_probe_outcome("a:1", false, None);
        r2.drain("a:1");
        for inst in ["inst-2", "inst-2", "inst-3", "inst-4"] {
            r2.apply_probe_outcome("a:1", true, Some(inst));
            assert!(
                r2.is_draining("a:1"),
                "drain requested while unhealthy was cleared after probe {inst}"
            );
        }
        r2.resume("a:1");
        assert!(!r2.is_draining("a:1"));
    }

    #[test]
    fn drain_if_instance_and_apply_probe_outcome_are_atomic_under_contention() {
        // Race stale `drain_if_instance("a:1", Some("inst-1"))` against
        // `apply_probe_outcome("a:1", true, Some("inst-2"))` in a loop:
        // after BOTH complete, `a:1` MUST NEVER remain draining for `inst-2`!
        for _ in 0..200 {
            let r = two_backends();
            r.record_observed_instance("a:1", "inst-1");
            let r1 = Arc::clone(&r);
            let r2 = Arc::clone(&r);
            let t1 = std::thread::spawn(move || {
                let _ = r1.drain_if_instance("a:1", Some("inst-1"));
            });
            let t2 = std::thread::spawn(move || {
                r2.apply_probe_outcome("a:1", true, Some("inst-2"));
            });
            let _ = t1.join();
            let _ = t2.join();
            // Whichever acquired `drain_state` first:
            // - If t2 ran first: t1 saw `inst-2 != inst-1` and rejected -> not draining.
            // - If t1 ran first: t2 saw `Instance("inst-1") != "inst-2"` and cleared -> not draining.
            assert!(
                !r.is_draining("a:1"),
                "TOCTOU race stranded inst-2 in draining state"
            );
        }
    }

    #[tokio::test]
    async fn probe_fallback_uses_info_on_server_id_only_status_and_shares_single_probe_timeout()
    -> io::Result<()> {
        // 1. `/status` returns `{"server_id":42,"start_timestamp":1000}` (non-canonical),
        //    so `probe_backends` MUST fall back to `/info` (`ddl_id` + `start_timestamp`)
        //    and obtain canonical `tidb-1@1000`!
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let status_addr = listener.local_addr()?.to_string();
        let info_delay_ms = Arc::new(AtomicU64::new(0));
        let info_hits = Arc::new(AtomicUsize::new(0));
        let delay_srv = Arc::clone(&info_delay_ms);
        let hits_srv = Arc::clone(&info_hits);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let delay_srv = Arc::clone(&delay_srv);
                let hits_srv = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.starts_with("GET /info ") {
                        hits_srv.fetch_add(1, Ordering::Relaxed);
                        let d = delay_srv.load(Ordering::Relaxed);
                        if d > 0 {
                            tokio::time::sleep(Duration::from_millis(d)).await;
                        }
                        r#"{"ddl_id":"tidb-1","start_timestamp":1000}"#
                    } else {
                        tokio::time::sleep(Duration::from_millis(55)).await;
                        r#"{"server_id":42,"start_timestamp":1000}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let r = two_backends();
        if let Ok(mut s) = r.state.write() {
            s.backends.truncate(1);
            s.backends[0].status_addr = status_addr;
        }
        r.drain("a:1");
        r.probe_backends_bounded(Duration::from_millis(300), Duration::from_secs(1), 4)
            .await;
        assert_eq!(info_hits.load(Ordering::Relaxed), 1);
        assert_eq!(r.observed_instance("a:1").as_deref(), Some("tidb-1@1000"));

        // 2. Single combined `probe_timeout` across `/status` (55ms) + `/info` (80ms)
        //    with `probe_timeout = 95ms`: total probe finishes around ~95ms (NOT 135ms/190ms)!
        info_delay_ms.store(80, Ordering::Relaxed);
        let t0 = Instant::now();
        r.probe_backends_bounded(Duration::from_millis(95), Duration::from_secs(1), 4)
            .await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(130),
            "/status + /info exceeded single combined probe_timeout: {elapsed:?}"
        );
        assert!(r.is_draining("a:1"));
        assert_eq!(r.backends_json()[0]["healthy"], true);
        Ok(())
    }

    #[test]
    fn pick_default_prefers_health_draining_over_operator_drained_when_all_draining() {
        let r = two_backends();
        r.drain("a:1");
        r.apply_probe_outcome("b:1", false, None);
        r.apply_probe_outcome("b:1", false, None);
        assert!(r.is_draining("a:1") && r.is_draining("b:1"));
        assert_eq!(r.pick_open(), None);

        for _ in 0..4 {
            assert_eq!(r.pick_default().as_deref(), Some("b:1"));
        }

        r.drain("b:1");
        let mut seen = HashSet::new();
        for _ in 0..4 {
            if let Some(addr) = r.pick_default() {
                seen.insert(addr);
            }
        }
        assert_eq!(seen, HashSet::from(["a:1".to_owned(), "b:1".to_owned()]));
        assert_eq!(r.pick_open(), None);
    }

    #[test]
    fn stale_info_all_and_stale_probes_cannot_regress_observed_instance() {
        let r = two_backends();
        let all = r.backends();

        // 1. Generation guard: `/info/all` sampled BEFORE a direct probe cannot
        //    overwrite the direct probe's newer opaque identity.
        let topo_gen = r.next_topology_gen();
        let stale_info_inst_gen = r.next_instance_gen();
        let probe_gen = r.next_instance_gen();
        r.apply_probe_outcome_with_gen("a:1", true, Some("boot-new"), probe_gen);
        assert_eq!(r.observed_instance("a:1").as_deref(), Some("boot-new"));

        r.set_backends_with_gen_and_inst(
            all.clone(),
            &[("a:1".to_owned(), "boot-old".to_owned())],
            topo_gen,
            stale_info_inst_gen,
        );
        assert_eq!(
            r.observed_instance("a:1").as_deref(),
            Some("boot-new"),
            "older /info/all instance_gen must not overwrite newer direct probe"
        );

        // 2. Timestamp guard: even a LATER `/info/all` (higher instance_gen) from
        //    a lagging etcd cache with a strictly smaller `@start_timestamp` must
        //    not overwrite a newer `ddl_id@start_timestamp` direct probe.
        r.apply_probe_outcome("a:1", true, Some("ddl-2@2000"));
        assert_eq!(r.observed_instance("a:1").as_deref(), Some("ddl-2@2000"));
        let later_topo_gen = r.next_topology_gen();
        let later_info_gen = r.next_instance_gen();
        r.set_backends_with_gen_and_inst(
            all,
            &[("a:1".to_owned(), "ddl-1@1000".to_owned())],
            later_topo_gen,
            later_info_gen,
        );
        assert_eq!(
            r.observed_instance("a:1").as_deref(),
            Some("ddl-2@2000"),
            "lagging /info/all with older start_timestamp must not regress observed instance"
        );

        // 3. Delayed older probe (`obs_gen < existing_gen`) cannot regress
        //    `observed_instance` or clear a newer boot's drain.
        let old_probe_gen = r.next_instance_gen();
        let new_probe_gen = r.next_instance_gen();
        r.apply_probe_outcome_with_gen("a:1", true, Some("ddl-3@3000"), new_probe_gen);
        assert!(r.drain_if_instance("a:1", Some("ddl-3@3000")));
        assert!(r.is_draining("a:1"));
        r.apply_probe_outcome_with_gen("a:1", true, Some("ddl-2@2000"), old_probe_gen);
        assert_eq!(r.observed_instance("a:1").as_deref(), Some("ddl-3@3000"));
        assert!(
            r.is_draining("a:1"),
            "delayed older probe falsely cleared newer boot's drain"
        );
    }

    #[test]
    fn dial_priority_ranks_open_health_draining_and_operator_drained() {
        let r = Router::new(vec![], vec![]);
        r.set_backends_for_test(&["open:1", "hlth:1", "op:1", "both:1"]);
        r.apply_probe_outcome("hlth:1", false, None);
        r.apply_probe_outcome("hlth:1", false, None);
        r.drain("op:1");
        r.drain("both:1");
        r.apply_probe_outcome("both:1", false, None);
        r.apply_probe_outcome("both:1", false, None);

        assert_eq!(r.dial_priority("open:1"), 0);
        assert_eq!(r.dial_priority("hlth:1"), 1);
        assert_eq!(r.dial_priority("absent:1"), 1);
        assert_eq!(r.dial_priority("op:1"), 2);
        assert_eq!(r.dial_priority("both:1"), 2);
    }

    #[test]
    fn unguarded_drain_while_unhealthy_with_newer_obs_rebinds_manual_only_and_resets_absent_since()
    {
        let r = two_backends();
        let all = r.backends();
        r.apply_probe_outcome("a:1", true, Some("boot1@100"));
        assert!(r.drain_if_instance("a:1", Some("boot1@100")));
        // Backend goes unhealthy and misses a topology snapshot (stamping absent_since).
        r.apply_probe_outcome("a:1", false, None);
        r.apply_probe_outcome("a:1", false, None);
        r.set_backends(vec![all[1].clone()]);
        assert!(r.drain_state.lock().is_ok_and(|ds| {
            ds.drains["a:1"].unhealthy && ds.drains["a:1"].absent_since.is_some()
        }));
        // Once `DIRECT_INSTANCE_GUARD_TTL` expires (`t = 100 -> 200`), topology
        // sees `boot2@200` while `a:1` is still marked unhealthy.
        if let Ok(mut ds) = r.drain_state.lock()
            && let Some(rec) = ds.instances.get_mut("a:1")
            && let Some(expired) = Instant::now().checked_sub(DIRECT_INSTANCE_GUARD_TTL)
        {
            rec.direct_at = expired;
        }
        let tgen = r.next_topology_gen();
        let igen = r.next_instance_gen();
        r.set_backends_with_gen_and_inst(
            all.clone(),
            &[("a:1".to_owned(), "boot2@200".to_owned())],
            tgen,
            igen,
        );
        // Simulate missing snapshot again so `absent_since` is stamped, then
        // issue an unguarded `drain("a:1")` while `d.unhealthy == true`.
        r.set_backends(vec![all[1].clone()]);
        assert_eq!(
            r.drain_if_instance_checked("a:1", None),
            DrainResult::Drained
        );
        assert!(r.drain_state.lock().is_ok_and(|ds| {
            let d = &ds.drains["a:1"];
            d.absent_since.is_none() && d.target == Some(DrainTarget::ManualOnly)
        }));
        // A healthy probe for `boot2@200` must NOT clear the operator's fresh drain.
        r.set_backends(all);
        r.apply_probe_outcome("a:1", true, Some("boot2@200"));
        assert!(
            r.is_draining("a:1"),
            "healthy probe for boot2@200 cleared unguarded drain issued while unhealthy"
        );
        r.resume("a:1");
        assert!(!r.is_draining("a:1"));
    }

    #[test]
    fn unregistered_drain_cap_lazy_prunes_expired_and_never_blocks_registered_backends() {
        let r = two_backends();
        for i in 0..MAX_UNREGISTERED_DRAINS {
            let addr = format!("10.99.{}.{}:4000", i / 250, (i % 250) + 1);
            assert_eq!(
                r.drain_if_instance_checked(&addr, None),
                DrainResult::Drained,
                "failed at {i}"
            );
        }
        // Exceeding cap for a brand-new unregistered address fails with CapacityExceeded.
        assert_eq!(
            r.drain_if_instance_checked("10.100.0.1:4000", None),
            DrainResult::CapacityExceeded
        );
        // Re-draining an existing unregistered address still succeeds.
        assert_eq!(
            r.drain_if_instance_checked("10.99.0.1:4000", None),
            DrainResult::Drained
        );
        // Draining a registered backend still succeeds even when unregistered cap is full.
        assert_eq!(
            r.drain_if_instance_checked("a:1", None),
            DrainResult::Drained
        );
        // `backends_json` handles >256 entries cleanly and computes snapshot `draining`.
        let list = r.backends_json();
        let arr: &[Json] = list.as_array().map_or(&[], Vec::as_slice);
        assert_eq!(arr.len(), MAX_UNREGISTERED_DRAINS + 2);
        assert!(
            arr.iter()
                .any(|v| v["addr"] == "a:1" && v["draining"] == true && v["registered"] == true)
        );
        assert!(
            arr.iter()
                .any(|v| v["addr"] == "b:1" && v["draining"] == false && v["registered"] == true)
        );

        // Expire one unregistered entry's `absent_since`: lazy prune frees a slot.
        if let Ok(mut ds) = r.drain_state.lock()
            && let Some(d) = ds.drains.get_mut("10.99.0.1:4000")
        {
            d.absent_since =
                Instant::now().checked_sub(DRAIN_INTENT_RETENTION + Duration::from_secs(1));
        }
        assert_eq!(
            r.drain_if_instance_checked("10.100.0.1:4000", None),
            DrainResult::Drained
        );
        assert!(!r.is_marked_draining("10.99.0.1:4000"));

        // R5-P2-03: Even when lazy pruning removes 1 expired active drain out of
        // `MAX_UNREGISTERED_DRAINS + 1` unregistered drains (so `CapacityExceeded`
        // is still returned), `drain_epoch` MUST bump!
        r.set_backends_for_test(&["10.200.0.1:4000", "b:1"]);
        assert_eq!(
            r.drain_if_instance_checked("10.200.0.1:4000", None),
            DrainResult::Drained
        );
        r.set_backends_for_test(&["b:1"]);
        if let Ok(mut ds) = r.drain_state.lock()
            && let Some(d) = ds.drains.get_mut("10.200.0.1:4000")
        {
            d.absent_since =
                Instant::now().checked_sub(DRAIN_INTENT_RETENTION + Duration::from_secs(1));
        }
        let mut rx = r.subscribe_drain();
        let before_epoch = *rx.borrow_and_update();
        assert_eq!(
            r.drain_if_instance_checked("10.201.0.1:4000", None),
            DrainResult::CapacityExceeded
        );
        assert!(!r.is_marked_draining("10.200.0.1:4000"));
        assert!(
            *rx.borrow() > before_epoch,
            "lazy prune on CapacityExceeded early return must bump drain_epoch"
        );
    }

    #[tokio::test]
    async fn info_all_deduplicates_etcd_lease_overlap_and_canonicalizes_hosts() -> io::Result<()> {
        // POC_2A: During TiDB's 45s etcd lease overlap after OOM/kill -9,
        // `all_servers_info` contains both the dead lease (`aaaa-old`, sorts first!)
        // and the live lease (`zzzz-new`, higher `start_timestamp`) for the same
        // canonical `sql_addr` (even across non-canonical IPv6 spellings).
        let overlap_json = json!({
            "all_servers_info": {
                "aaaa-old": {
                    "ddl_id": "aaaa-old",
                    "ip": "FD00:0:0:0:0:0:0:1",
                    "listening_port": 4000,
                    "status_port": 10080,
                    "start_timestamp": 1000,
                    "labels": { STORE_ID_LABEL: "1" }
                },
                "zzzz-new": {
                    "ddl_id": "zzzz-new",
                    "ip": "fd00::1",
                    "listening_port": 4000,
                    "status_port": 10080,
                    "start_timestamp": 1005,
                    "labels": { STORE_ID_LABEL: "1" }
                }
            }
        });
        let body_str = overlap_json.to_string();
        let seed = mock_http_server(Arc::new(move |_| body_str.clone())).await?;
        let r = Router::new(vec![seed], vec![]);
        r.refresh_backends().await?;

        let backends = r.backends();
        assert_eq!(
            backends.len(),
            1,
            "expected 1 deduplicated backend: {backends:?}"
        );
        assert_eq!(backends[0].sql_addr, "[fd00::1]:4000");
        assert_eq!(
            r.observed_instance("[fd00::1]:4000").as_deref(),
            Some("zzzz-new@1005")
        );

        // Equal `start_timestamp` tie-breaking: prefers matching direct-probe `inst`
        // if present, else deterministic higher `ddl_id`.
        let r_tie = Router::new(vec![], vec![]);
        let same_ts_json = json!({
            "all_servers_info": {
                "aaaa-first": {
                    "ddl_id": "aaaa-first",
                    "ip": "10.0.0.1",
                    "listening_port": 4000,
                    "status_port": 10080,
                    "start_timestamp": 2000
                },
                "mmmm-second": {
                    "ddl_id": "mmmm-second",
                    "ip": "10.0.0.1",
                    "listening_port": 4000,
                    "status_port": 10080,
                    "start_timestamp": 2000
                }
            }
        });
        let (_, insts_no_direct) = r_tie.parse_info_all_servers(&same_ts_json);
        assert_eq!(
            insts_no_direct,
            vec![("10.0.0.1:4000".to_owned(), "mmmm-second@2000".to_owned())]
        );

        r_tie.record_observed_instance("10.0.0.1:4000", "aaaa-first@2000");
        let (_, insts_with_direct) = r_tie.parse_info_all_servers(&same_ts_json);
        assert_eq!(
            insts_with_direct,
            vec![("10.0.0.1:4000".to_owned(), "aaaa-first@2000".to_owned())]
        );
        Ok(())
    }

    #[test]
    fn same_second_restart_direct_probe_blocks_lagging_info_all_while_clock_skew_pod_replacement_updates()
     {
        let r = two_backends();
        let all = r.backends();

        // POC_2B: Same-second restart! Direct `/info` observes `ddl-new@1000`,
        // then a later `/info/all` from a lagging peer serves `ddl-old@1000`
        // (same `start_timestamp == 1000`, different `ddl_id`).
        r.apply_probe_outcome("a:1", true, Some("ddl-new@1000"));
        assert_eq!(r.observed_instance("a:1").as_deref(), Some("ddl-new@1000"));

        r.set_backends_with_gen_and_inst(
            all.clone(),
            &[("a:1".to_owned(), "ddl-old@1000".to_owned())],
            r.next_topology_gen(),
            r.next_instance_gen(),
        );
        assert_eq!(
            r.observed_instance("a:1").as_deref(),
            Some("ddl-new@1000"),
            "same-second lagging /info/all regressed direct /info observation"
        );

        // Even after an up-to-date `/info/all` confirms `ddl-new@1000`, a subsequent
        // lagging `/info/all` from another seed within 60s MUST STILL be rejected!
        r.set_backends_with_gen_and_inst(
            all.clone(),
            &[("a:1".to_owned(), "ddl-new@1000".to_owned())],
            r.next_topology_gen(),
            r.next_instance_gen(),
        );
        r.set_backends_with_gen_and_inst(
            all,
            &[("a:1".to_owned(), "ddl-old@1000".to_owned())],
            r.next_topology_gen(),
            r.next_instance_gen(),
        );
        assert_eq!(r.observed_instance("a:1").as_deref(), Some("ddl-new@1000"));

        // POC_2C: Negative clock-skew pod replacement (`podA@1000` -> `podB@999`)!
        // 1) Prior record came from `/info/all` (`!from_direct`): `/info/all` updates
        //    immediately to `podB@999`, so a subsequent unscoped `drain("b:1")` binds
        //    `Instance("podB@999")` and a healthy probe for `podB@999` NEVER auto-undrains!
        let r2 = two_backends();
        let all2 = r2.backends();
        r2.set_backends_with_gen_and_inst(
            all2.clone(),
            &[("b:1".to_owned(), "podA@1000".to_owned())],
            r2.next_topology_gen(),
            r2.next_instance_gen(),
        );
        assert_eq!(r2.observed_instance("b:1").as_deref(), Some("podA@1000"));

        r2.set_backends_with_gen_and_inst(
            all2,
            &[("b:1".to_owned(), "podB@999".to_owned())],
            r2.next_topology_gen(),
            r2.next_instance_gen(),
        );
        assert_eq!(
            r2.observed_instance("b:1").as_deref(),
            Some("podB@999"),
            "/info/all must accept negative clock-skew replacement podB@999"
        );
        r2.drain("b:1");
        r2.apply_probe_outcome("b:1", true, Some("podB@999"));
        assert!(
            r2.is_draining("b:1"),
            "negative clock-skew replacement podB@999 suffered false 2s auto-undrain!"
        );

        // 2) Even if `podA@1000` was originally observed via direct `/info`, once
        //    `DIRECT_INSTANCE_GUARD_TTL` (60s) elapses, `/info/all` accepts `podB@999`.
        let t0 = Instant::now();
        let mut ds = DrainState::default();
        assert!(ds.update_instance_at("x:1", "podA@1000", 1, false, t0));
        assert!(!ds.update_instance_at("x:1", "podB@999", 2, true, t0 + Duration::from_secs(10)));
        assert!(ds.update_instance_at("x:1", "podB@999", 3, true, t0 + DIRECT_INSTANCE_GUARD_TTL));
        assert_eq!(ds.instances["x:1"].id, "podB@999");
    }

    #[tokio::test]
    async fn probe_backends_bounded_slow_info_at_round_deadline_keeps_status_healthy()
    -> io::Result<()> {
        // POC_2D / R5-P2-01: `/status` returns `200 OK` (`{}`) in 5ms while `/info`
        // hangs past `round_deadline`. Even when `round_deadline` aborts the in-flight
        // probe task after `probe_timeout`, `status_ok` was already recorded so the
        // backend MUST remain `healthy == true` (`!d.unhealthy`, `failures == 0`).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let status_addr = listener.local_addr()?.to_string();
        let srv = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /info ") {
                    // Hang `/info` past both `probe_timeout` and `round_deadline`.
                    held.push(s);
                } else {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                        )
                        .await;
                }
            }
        });

        let r = Router::new(vec![], vec![]);
        r.set_backends(vec![Backend {
            sql_addr: "a:1".to_owned(),
            status_addr,
            store_id: 1,
        }]);
        // Seed 1 prior transient failure + active operator drain (so `/info` fallback runs).
        r.apply_probe_outcome("a:1", false, None);
        r.drain("a:1");

        for round in 1..=4 {
            r.probe_backends_bounded(Duration::from_millis(60), Duration::from_millis(60), 1)
                .await;
            let healthy = r.backends_json()[0]["healthy"].as_bool();
            assert_eq!(
                healthy,
                Some(true),
                "slow /info at round_deadline falsely marked /status-healthy backend unhealthy in round {round}"
            );
            assert!(
                r.drain_state
                    .lock()
                    .is_ok_and(|ds| ds.drains["a:1"].failures == 0 && !ds.drains["a:1"].unhealthy)
            );
        }
        srv.abort();
        Ok(())
    }

    #[test]
    fn unscoped_drain_while_unhealthy_with_known_boot_auto_settles_on_replacement_boot() {
        // R5-P1-10 (Scenario B): Pod-0 (`boot1@100`) goes unhealthy (`500` x2)
        // before `preStop` runs, and `preStop`'s local `:10080/info` times out so
        // it falls back to unscoped `POST /api/backends/drain?addr=a:1`.
        let r = two_backends();
        r.record_observed_instance("a:1", "boot1@100");
        r.apply_probe_outcome("a:1", false, None);
        r.apply_probe_outcome("a:1", false, None);
        assert!(r.is_draining("a:1"));

        assert_eq!(
            r.drain_if_instance_checked("a:1", None),
            DrainResult::Drained
        );
        assert!(r.drain_state.lock().is_ok_and(|ds| {
            ds.drains["a:1"].target == Some(DrainTarget::Instance("boot1@100".to_owned()))
        }));

        // Health flap on the same boot `boot1@100` (or unknown `{}`) MUST stay drained.
        r.apply_probe_outcome("a:1", true, None);
        assert!(r.is_draining("a:1"));
        r.apply_probe_outcome("a:1", true, Some("boot1@100"));
        assert!(r.is_draining("a:1"));

        // Replacement Pod-0 boots as `boot2@200`: auto-clears the drain even if
        // this TiProxy pod missed `postStart`'s `resume`!
        r.apply_probe_outcome("a:1", true, Some("boot2@200"));
        assert!(
            !r.is_draining("a:1"),
            "Scenario B unscoped drain while unhealthy failed to auto-settle on replacement boot2@200"
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn skew_plus_overlap_preserves_fresh_direct_identity_and_unscoped_drain() -> io::Result<()>
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let status_port = listener.local_addr()?.port();
        let seed_addr = format!("127.0.0.1:{status_port}");
        let status_healthy = Arc::new(AtomicBool::new(true));
        let phase = Arc::new(AtomicU64::new(0));
        let info_body = Arc::new(Mutex::new(
            json!({"ddl_id": "live", "start_timestamp": 999}).to_string(),
        ));
        let healthy_srv = Arc::clone(&status_healthy);
        let phase_srv = Arc::clone(&phase);
        let info_srv = Arc::clone(&info_body);
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let healthy_srv = Arc::clone(&healthy_srv);
                let phase_srv = Arc::clone(&phase_srv);
                let info_srv = Arc::clone(&info_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(1024);
                    let mut chunk = [0u8; 512];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 4096 {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let req = String::from_utf8_lossy(&buf);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (code, body) = match path {
                        "/status" if healthy_srv.load(Ordering::Acquire) => {
                            ("200 OK", "{}".to_owned())
                        }
                        "/info" if healthy_srv.load(Ordering::Acquire) => {
                            let b = info_srv.lock().map(|g| g.clone()).unwrap_or_default();
                            ("200 OK", b)
                        }
                        "/status" | "/info" => ("500 Internal Server Error", "down".to_owned()),
                        "/info/all" => {
                            let body = match phase_srv.load(Ordering::Acquire) {
                                0 => json!({
                                    "all_servers_info": {
                                        "live": {
                                            "ddl_id": "live", "ip": "127.0.0.1",
                                            "listening_port": 4000, "status_port": status_port,
                                            "start_timestamp": 999, "labels": { STORE_ID_LABEL: "2" }
                                        }
                                    }
                                }),
                                1 => json!({
                                    "all_servers_info": {
                                        "aaaa-old": {
                                            "ddl_id": "old", "ip": "127.0.0.1",
                                            "listening_port": 4000, "status_port": 10080,
                                            "start_timestamp": 1000, "labels": { STORE_ID_LABEL: "1" }
                                        },
                                        "zzzz-live": {
                                            "ddl_id": "live", "ip": "127.0.0.1",
                                            "listening_port": 4000, "status_port": status_port,
                                            "start_timestamp": 999, "labels": { STORE_ID_LABEL: "2" }
                                        }
                                    }
                                }),
                                _ => json!({
                                    "all_servers_info": {
                                        "aaaa-old": {
                                            "ddl_id": "old", "ip": "127.0.0.1",
                                            "listening_port": 4000, "status_port": 10080,
                                            "start_timestamp": 1000, "labels": { STORE_ID_LABEL: "1" }
                                        }
                                    }
                                }),
                            };
                            ("200 OK", body.to_string())
                        }
                        _ => ("404 Not Found", "{}".to_owned()),
                    };
                    let resp = format!(
                        "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let r = Router::new(vec![seed_addr.clone()], vec![]);
        r.refresh_backends().await?;
        r.drain("127.0.0.1:4000");
        r.probe_backends().await;
        assert_eq!(
            r.observed_instance("127.0.0.1:4000").as_deref(),
            Some("live@999")
        );
        r.resume("127.0.0.1:4000");

        // Both overlap (`old@1000` + `live@999`) and lagging single-entry (`old@1000`,
        // caught by re-verifying `known_status/info`) preserve `live@999` + `store_id = 2`.
        for ph in [1, 2] {
            phase.store(ph, Ordering::Release);
            r.refresh_backends().await?;
            let snap = &r.backends_json()[0];
            assert_eq!(snap["instance_id"].as_str(), Some("live@999"), "phase={ph}");
            assert_eq!(snap["store_id"].as_u64(), Some(2), "phase={ph}");
            assert_eq!(
                snap["status_addr"].as_str(),
                Some(seed_addr.as_str()),
                "phase={ph}"
            );
        }

        // Backend goes unhealthy (`/status` AND `/info` both 500) during overlap (`phase = 1`)
        // -> `parse_info_all_servers` still keeps `live@999` -> unscoped drain binds `live@999`
        // -> health recovery on the same boot `live@999` MUST remain drained!
        phase.store(1, Ordering::Release);
        status_healthy.store(false, Ordering::Release);
        r.probe_backends().await;
        r.probe_backends().await;
        r.refresh_backends().await?;
        r.drain("127.0.0.1:4000");
        assert_eq!(
            r.backends_json()[0]["drain_instance"].as_str(),
            Some("live@999")
        );

        status_healthy.store(true, Ordering::Release);
        r.probe_backends().await;
        let recovered = &r.backends_json()[0];
        assert_eq!(recovered["healthy"].as_bool(), Some(true));
        assert_eq!(recovered["draining"].as_bool(), Some(true));
        assert_eq!(recovered["drain_requested"].as_bool(), Some(true));
        assert_eq!(recovered["instance_id"].as_str(), Some("live@999"));

        // Genuinely replaced boot on direct `/info` (even with `-1s` clock skew) settles drain.
        if let Ok(mut g) = info_body.lock() {
            *g = json!({"ddl_id": "replacement", "start_timestamp": 998}).to_string();
        }
        r.probe_backends().await;
        assert!(!r.is_draining("127.0.0.1:4000"));
        assert_eq!(
            r.observed_instance("127.0.0.1:4000").as_deref(),
            Some("replacement@998")
        );

        // Expired direct records (`>= DIRECT_INSTANCE_GUARD_TTL`) no longer override `start_ts`.
        if let Ok(mut ds) = r.drain_state.lock()
            && let Some(rec) = ds.instances.get_mut("127.0.0.1:4000")
            && let Some(expired) = Instant::now().checked_sub(DIRECT_INSTANCE_GUARD_TTL)
        {
            rec.id = "live@999".to_owned();
            rec.direct_at = expired;
        }
        status_healthy.store(false, Ordering::Release);
        phase.store(1, Ordering::Release);
        r.refresh_backends().await?;
        assert_eq!(
            r.observed_instance("127.0.0.1:4000").as_deref(),
            Some("old@1000")
        );
        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn same_second_guard_covers_route_tuple() -> io::Result<()> {
        let meta = json!({
            "id": 77,
            "pk_is_handle": true,
            "cols": [{"name": {"L": "id"}, "offset": 0, "type": {"Tp": 8, "Flag": 2}}]
        });
        let stale_inst = Arc::new(Mutex::new(("old", 1000_u64, "1")));
        let stale_srv = Arc::clone(&stale_inst);
        let live_info = mock_http_server(Arc::new(move |path| {
            if path == "/info" {
                return json!({"ddl_id": "live", "start_timestamp": 1000}).to_string();
            }
            let (ddl, ts, sid) = stale_srv.lock().map(|g| *g).unwrap_or(("old", 1000, "1"));
            json!({
                "all_servers_info": {
                    "entry": {
                        "ddl_id": ddl, "ip": "127.0.0.1",
                        "listening_port": 4000, "status_port": 10080,
                        "start_timestamp": ts, "labels": { STORE_ID_LABEL: sid }
                    }
                }
            })
            .to_string()
        }))
        .await?;

        let r = Router::new(vec![live_info.clone()], vec![]);
        r.seed_table_for_test(&[("127.0.0.1:4000", 2)], "app", "t", &meta, &[2])?;
        r.apply_probe_outcome("127.0.0.1:4000", true, Some("live@1000"));

        // 1. Seeded table route (`status_addr == ""`, `store_id == 2`): same-second (`old@1000`)
        //    and older (`old@999`) lagging `/info/all` carrying `store_id = 1` preserve `store_id = 2`.
        for ts in [1000_u64, 999] {
            if let Ok(mut g) = stale_inst.lock() {
                *g = ("old", ts, "1");
            }
            r.refresh_backends().await?;
            let snap = &r.backends_json()[0];
            assert_eq!(snap["instance_id"].as_str(), Some("live@1000"), "ts={ts}");
            assert_eq!(snap["store_id"].as_u64(), Some(2), "ts={ts}");
            let (routed, reason) = r.route_statement(
                Some("app"),
                (None, "t"),
                &[],
                &[("id", RouteVal::Int(42))],
                &[],
            );
            assert_eq!(
                (routed.as_deref(), reason),
                (Some("127.0.0.1:4000"), Reason::Point),
                "ts={ts}"
            );
        }

        // 2. Registered live `status_addr`: even a clock-skewed `old@1005` (`store_id = 1`)
        //    is caught by re-verifying `live_info/info` and preserves `(status_addr, store_id = 2)`.
        r.set_backends_with_gen_and_inst(
            vec![Backend {
                sql_addr: "127.0.0.1:4000".to_owned(),
                status_addr: live_info.clone(),
                store_id: 2,
            }],
            &[("127.0.0.1:4000".to_owned(), "live@1000".to_owned())],
            r.next_topology_gen(),
            r.next_instance_gen(),
        );
        if let Ok(mut g) = stale_inst.lock() {
            *g = ("old", 1005, "1");
        }
        r.refresh_backends().await?;
        let snap = &r.backends_json()[0];
        assert_eq!(snap["instance_id"].as_str(), Some("live@1000"));
        assert_eq!(snap["store_id"].as_u64(), Some(2));
        assert_eq!(snap["status_addr"].as_str(), Some(live_info.as_str()));
        assert_eq!(
            r.route_statement(
                Some("app"),
                (None, "t"),
                &[],
                &[("id", RouteVal::Int(42))],
                &[],
            ),
            (Some("127.0.0.1:4000".to_owned()), Reason::Point)
        );

        // 3. Same-instance `/info/all` update (`live@1000` -> `store_id = 3`) applies cleanly,
        //    and compute-only (`store_id == 0`) backends are not polluted by stale `store_id = 1`.
        if let Ok(mut g) = stale_inst.lock() {
            *g = ("live", 1000, "3");
        }
        r.refresh_backends().await?;
        assert_eq!(r.backends_json()[0]["store_id"].as_u64(), Some(3));

        r.set_backends_with_gen_and_inst(
            vec![Backend {
                sql_addr: "127.0.0.1:4000".to_owned(),
                status_addr: live_info.clone(),
                store_id: 0,
            }],
            &[("127.0.0.1:4000".to_owned(), "live@1000".to_owned())],
            r.next_topology_gen(),
            r.next_instance_gen(),
        );
        if let Ok(mut g) = stale_inst.lock() {
            *g = ("old", 1000, "1");
        }
        r.refresh_backends().await?;
        let snap = &r.backends_json()[0];
        assert_eq!(snap["status_addr"].as_str(), Some(live_info.as_str()));
        assert_eq!(snap["store_id"].as_u64(), Some(0));
        Ok(())
    }

    #[test]
    fn stale_view_during_recheck_gap_preserves_direct_identity_and_route() {
        for (mode, ts, direct_ok, overlap) in [
            ("same-second", 999_u64, false, false),
            ("both-leases", 1000, false, true),
            ("rechecked", 1000, true, false),
            ("missing-recheck", 1000, false, false),
        ] {
            let r = Router::new(vec![], vec![]);
            let addr = "127.0.0.1:4000";
            let live = "live@999";
            r.set_backends_with_gen_and_inst(
                vec![Backend {
                    sql_addr: addr.to_owned(),
                    status_addr: "127.0.0.1:10080".to_owned(),
                    store_id: 2,
                }],
                &[(addr.to_owned(), live.to_owned())],
                r.next_topology_gen(),
                r.next_instance_gen(),
            );
            r.apply_probe_outcome(addr, true, Some(live));
            r.apply_probe_outcome(addr, false, None);
            r.apply_probe_outcome(addr, false, None);
            assert!(r.is_draining(addr));
            let mut view = json!({
                "all_servers_info": {
                    "first": {
                        "ddl_id": "old",
                        "ip": "127.0.0.1",
                        "listening_port": 4000,
                        "status_port": 10080,
                        "start_timestamp": ts,
                        "labels": { STORE_ID_LABEL: "1" }
                    }
                }
            });
            if overlap {
                view["all_servers_info"]["second"] = json!({
                    "ddl_id": "live",
                    "ip": "127.0.0.1",
                    "listening_port": 4000,
                    "status_port": 10080,
                    "start_timestamp": 999,
                    "labels": { STORE_ID_LABEL: "2" }
                });
            }
            let seq = r.next_topology_gen();
            let snap = r.next_instance_gen();
            let probe = r.next_instance_gen();
            if direct_ok && let Ok(mut ds) = r.drain_state.lock() {
                ds.update_instance(addr, live, probe, false);
            }
            let (backends, instances) = r.parse_info_all_servers(&view);
            r.set_backends_with_gen_and_inst(backends, &instances, seq, snap);
            let after = r.backends_json()[0].clone();
            assert_eq!(
                r.drain_if_instance_checked(addr, None),
                DrainResult::Drained
            );
            let bound = r.backends_json()[0]["drain_instance"].clone();
            r.apply_probe_outcome(addr, true, Some(live));
            assert!(
                after["instance_id"] == live
                    && after["store_id"] == 2
                    && bound == live
                    && r.is_draining(addr),
                "{mode}: after={after}, bound={bound}"
            );
            // Control: genuine replacement boot still auto-clears the drain.
            r.apply_probe_outcome(addr, true, Some("replacement@998"));
            assert!(!r.is_draining(addr), "{mode}");
        }
    }

    #[tokio::test]
    async fn refresh_with_missing_recheck_identity_preserves_direct_identity_and_drain()
    -> io::Result<()> {
        for confirm in [true, false] {
            let checks = Arc::new(AtomicU64::new(0));
            let c = Arc::clone(&checks);
            let srv = mock_http_server(Arc::new(move |path| {
                if path == "/info" {
                    c.fetch_add(1, Ordering::Relaxed);
                    return if confirm {
                        json!({"ddl_id": "live", "start_timestamp": 999}).to_string()
                    } else {
                        json!({}).to_string()
                    };
                }
                json!({
                    "all_servers_info": {
                        "stale": {
                            "ddl_id": "old",
                            "ip": "127.0.0.1",
                            "listening_port": 4000,
                            "status_port": 10080,
                            "start_timestamp": 1000,
                            "labels": { STORE_ID_LABEL: "1" }
                        }
                    }
                })
                .to_string()
            }))
            .await?;
            let r = Router::new(vec![srv.clone()], vec![]);
            let addr = "127.0.0.1:4000";
            r.set_backends_with_gen_and_inst(
                vec![Backend {
                    sql_addr: addr.to_owned(),
                    status_addr: srv.clone(),
                    store_id: 2,
                }],
                &[(addr.to_owned(), "live@999".to_owned())],
                r.next_topology_gen(),
                r.next_instance_gen(),
            );
            r.apply_probe_outcome(addr, true, Some("live@999"));
            for _ in 0..2 {
                r.apply_probe_outcome(addr, false, None);
            }
            r.refresh_backends().await?;
            assert_eq!(checks.load(Ordering::Relaxed), 1);
            let snap = r.backends_json()[0].clone();
            assert_eq!(
                r.drain_if_instance_checked(addr, None),
                DrainResult::Drained
            );
            let bound = r.backends_json()[0]["drain_instance"].clone();
            r.apply_probe_outcome(addr, true, Some("live@999"));
            assert!(
                snap["instance_id"] == "live@999"
                    && snap["store_id"] == 2
                    && bound == "live@999"
                    && r.is_draining(addr),
                "confirm={confirm}: snap={snap}, bound={bound}"
            );
            // Control: genuine replacement boot still auto-clears the drain.
            r.apply_probe_outcome(addr, true, Some("replacement@1005"));
            assert!(!r.is_draining(addr), "confirm={confirm}");
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    async fn check_transient_omission_case(
        omit: bool,
        already_drained: bool,
        stale: bool,
    ) -> io::Result<()> {
        let phase = Arc::new(AtomicU64::new(0));
        let phase_srv = Arc::clone(&phase);
        let checks = Arc::new(AtomicU64::new(0));
        let check = Arc::clone(&checks);
        let port = Arc::new(AtomicU64::new(0));
        let status_port = Arc::clone(&port);
        let server = mock_http_server(Arc::new(move |path| {
            if path == "/info" {
                if phase_srv.load(Ordering::Relaxed) == 0 {
                    return json!({"ddl_id": "live", "start_timestamp": 999}).to_string();
                }
                check.fetch_add(1, Ordering::Relaxed);
                return "{}".to_owned();
            }
            let p = phase_srv.load(Ordering::Relaxed);
            let mut v = json!({
                "all_servers_info": {
                    "other": {
                        "ddl_id": "peer",
                        "ip": "127.0.0.1",
                        "listening_port": 4001,
                        "status_port": 10081,
                        "start_timestamp": 998,
                        "labels": { STORE_ID_LABEL: "3" }
                    }
                }
            });
            if p != 1 {
                let (id, ts, sid) = if p == 2 && stale {
                    ("old", 1000, "1")
                } else {
                    ("live", 999, "2")
                };
                v["all_servers_info"]["local"] = json!({
                    "ddl_id": id,
                    "ip": "127.0.0.1",
                    "listening_port": 4000,
                    "status_port": status_port.load(Ordering::Relaxed),
                    "start_timestamp": ts,
                    "labels": { STORE_ID_LABEL: sid }
                });
            }
            v.to_string()
        }))
        .await?;
        let parsed_port = server
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u64>().ok())
            .unwrap_or(10080);
        port.store(parsed_port, Ordering::Relaxed);

        let addr = "127.0.0.1:4000";
        let live = "live@999";
        let r = Router::new(vec![server], vec![]);
        let meta = json!({
            "id": 77,
            "pk_is_handle": true,
            "cols": [{"name": {"L": "id"}, "offset": 0, "type": {"Tp": 8, "Flag": 2}}]
        });
        r.seed_table_for_test(&[(addr, 2)], "app", "t", &meta, &[2])?;
        r.refresh_backends().await?;
        assert!(r.refresh_observed_instance(addr).await);
        assert_eq!(r.observed_instance(addr).as_deref(), Some(live));
        if already_drained {
            assert!(r.drain_if_instance(addr, Some(live)));
        }
        if omit {
            phase.store(1, Ordering::Relaxed);
            r.refresh_backends().await?;
            assert!(!r.backends().iter().any(|b| b.sql_addr == addr));
            assert_eq!(
                r.route_statement(
                    Some("app"),
                    (None, "t"),
                    &[],
                    &[("id", RouteVal::Int(42))],
                    &[],
                ),
                (None, Reason::Default)
            );
        }
        assert_eq!(r.observed_instance(addr).as_deref(), Some(live));
        phase.store(2, Ordering::Relaxed);
        r.refresh_backends().await?;
        assert_eq!(
            checks.load(Ordering::Relaxed),
            u64::from(stale),
            "omit={omit} already_drained={already_drained} stale={stale}"
        );
        let snap = r.backends_json()[0].clone();
        assert_eq!(snap["addr"], addr);
        assert_eq!(snap["instance_id"], live);
        assert_eq!(snap["store_id"], 2);
        if !already_drained {
            r.apply_probe_outcome(addr, false, None);
            r.apply_probe_outcome(addr, false, None);
            assert_eq!(
                r.drain_if_instance_checked(addr, None),
                DrainResult::Drained
            );
        }
        assert_eq!(r.backends_json()[0]["drain_instance"], live);
        r.apply_probe_outcome(addr, true, Some(live));
        assert!(r.is_draining(addr));
        assert!(r.resume_if_instance(addr, Some(live)));
        assert_eq!(
            r.route_statement(
                Some("app"),
                (None, "t"),
                &[],
                &[("id", RouteVal::Int(42))],
                &[],
            ),
            (Some(addr.to_owned()), Reason::Point)
        );
        Ok(())
    }

    #[tokio::test]
    async fn transient_topology_omission_preserves_direct_identity_route_and_drain()
    -> io::Result<()> {
        for already_drained in [false, true] {
            for (omit, stale) in [(false, true), (true, false), (true, true)] {
                check_transient_omission_case(omit, already_drained, stale).await?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn genuine_replacement_after_transient_omission_updates_route_and_settles_drain()
    -> io::Result<()> {
        let phase = Arc::new(AtomicU64::new(0));
        let phase_srv = Arc::clone(&phase);
        let checks = Arc::new(AtomicU64::new(0));
        let check = Arc::clone(&checks);
        let port = Arc::new(AtomicU64::new(0));
        let status_port = Arc::clone(&port);
        let server = mock_http_server(Arc::new(move |path| {
            let p = phase_srv.load(Ordering::Relaxed);
            if path == "/status" {
                return "{}".to_owned();
            }
            if path == "/info" {
                if p == 0 {
                    return json!({"ddl_id": "live", "start_timestamp": 999}).to_string();
                }
                check.fetch_add(1, Ordering::Relaxed);
                return json!({"ddl_id": "new", "start_timestamp": 998}).to_string();
            }
            let mut v = json!({
                "all_servers_info": {
                    "other": {
                        "ddl_id": "peer",
                        "ip": "127.0.0.1",
                        "listening_port": 4001,
                        "status_port": 10081,
                        "start_timestamp": 997,
                        "labels": { STORE_ID_LABEL: "3" }
                    }
                }
            });
            if p == 0 {
                v["all_servers_info"]["local"] = json!({
                    "ddl_id": "live",
                    "ip": "127.0.0.1",
                    "listening_port": 4000,
                    "status_port": status_port.load(Ordering::Relaxed),
                    "start_timestamp": 999,
                    "labels": { STORE_ID_LABEL: "2" }
                });
            } else if p == 2 {
                v["all_servers_info"]["local"] = json!({
                    "ddl_id": "new",
                    "ip": "127.0.0.1",
                    "listening_port": 4000,
                    "status_port": status_port.load(Ordering::Relaxed),
                    "start_timestamp": 998,
                    "labels": { STORE_ID_LABEL: "4" }
                });
            }
            v.to_string()
        }))
        .await?;
        let parsed_port = server
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u64>().ok())
            .unwrap_or(10080);
        port.store(parsed_port, Ordering::Relaxed);

        let addr = "127.0.0.1:4000";
        let r = Router::new(vec![server], vec![]);
        let meta = json!({
            "id": 77,
            "pk_is_handle": true,
            "cols": [{"name": {"L": "id"}, "offset": 0, "type": {"Tp": 8, "Flag": 2}}]
        });
        r.seed_table_for_test(&[(addr, 2)], "app", "t", &meta, &[4])?;
        r.refresh_backends().await?;
        assert!(r.refresh_observed_instance(addr).await);
        assert!(r.drain_if_instance(addr, Some("live@999")));

        phase.store(1, Ordering::Relaxed);
        r.refresh_backends().await?;
        assert!(!r.backends().iter().any(|b| b.sql_addr == addr));

        phase.store(2, Ordering::Relaxed);
        r.refresh_backends().await?;
        assert_eq!(checks.load(Ordering::Relaxed), 1);
        assert_eq!(r.observed_instance(addr).as_deref(), Some("new@998"));
        assert_eq!(r.backends_json()[0]["store_id"], 4);

        r.probe_backends().await;
        assert!(!r.is_draining(addr));
        assert_eq!(
            r.route_statement(
                Some("app"),
                (None, "t"),
                &[],
                &[("id", RouteVal::Int(42))],
                &[],
            ),
            (Some(addr.to_owned()), Reason::Point)
        );
        Ok(())
    }

    #[test]
    fn absent_idle_direct_instance_guards_expire_at_ttl_and_enforce_capacity_cap() {
        let r = Router::new(vec![], vec![]);
        let peer = Backend {
            sql_addr: "peer:4000".to_owned(),
            status_addr: "127.0.0.1:10081".to_owned(),
            store_id: 3,
        };
        r.set_backends(vec![
            Backend {
                sql_addr: "10.0.0.1:4000".to_owned(),
                status_addr: "127.0.0.1:10080".to_owned(),
                store_id: 2,
            },
            peer.clone(),
        ]);
        r.record_observed_instance("10.0.0.1:4000", "live@999");

        // 1. Absent, idle, undrained direct guard survives transient omission while `< 60s`,
        //    then is freed once `DIRECT_INSTANCE_GUARD_TTL` elapses.
        r.set_backends(vec![peer.clone()]);
        assert_eq!(
            r.observed_instance("10.0.0.1:4000").as_deref(),
            Some("live@999")
        );
        if let Ok(mut ds) = r.drain_state.lock()
            && let Some(rec) = ds.instances.get_mut("10.0.0.1:4000")
            && let Some(expired) = Instant::now().checked_sub(DIRECT_INSTANCE_GUARD_TTL)
        {
            rec.direct_at = expired;
        }
        r.set_backends(vec![peer.clone()]);
        assert_eq!(r.observed_instance("10.0.0.1:4000"), None);

        // 2. Capacity bound `MAX_ABSENT_DIRECT_INSTANCE_GUARDS` evicts oldest absent-idle-undrained
        //    entries while never evicting registered, connected, or operator-drained addresses.
        r.record_observed_instance("peer:4000", "peer@1");
        let conn_holder = r.conn_counter("conn:4000");
        conn_holder.fetch_add(1, Ordering::Relaxed);
        r.record_observed_instance("conn:4000", "conn@1");
        r.record_observed_instance("drained:4000", "drained@1");
        assert!(r.drain_if_instance("drained:4000", Some("drained@1")));

        let base = Instant::now();
        let extra = 16_usize;
        if let Ok(mut ds) = r.drain_state.lock() {
            for i in 0..(MAX_ABSENT_DIRECT_INSTANCE_GUARDS + extra) {
                let addr = format!("10.99.{}.{}:4000", i / 256, i % 256);
                let at = base
                    .checked_sub(Duration::from_millis(
                        u64::try_from(MAX_ABSENT_DIRECT_INSTANCE_GUARDS + extra - i).unwrap_or(0),
                    ))
                    .unwrap_or(base);
                let gen_id = r.next_instance_gen();
                ds.update_instance_at(&addr, &format!("inst@{i}"), gen_id, false, at);
            }
        }
        r.set_backends(vec![peer]);
        for i in 0..extra {
            let evicted = format!("10.99.{}.{}:4000", i / 256, i % 256);
            assert_eq!(r.observed_instance(&evicted), None, "i={i}");
        }
        for i in extra..(MAX_ABSENT_DIRECT_INSTANCE_GUARDS + extra) {
            let kept_addr = format!("10.99.{}.{}:4000", i / 256, i % 256);
            assert!(r.observed_instance(&kept_addr).is_some(), "i={i}");
        }
        assert_eq!(r.observed_instance("peer:4000").as_deref(), Some("peer@1"));
        assert_eq!(r.observed_instance("conn:4000").as_deref(), Some("conn@1"));
        assert_eq!(
            r.observed_instance("drained:4000").as_deref(),
            Some("drained@1")
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn verified_replacement_updates_store_route_before_lagging_info_all_catches_up()
    -> io::Result<()> {
        for (omit, replace, lag, previous) in [
            (true, false, true, false),
            (true, true, false, false),
            (false, true, true, false),
            (true, true, true, false),
            (true, true, true, true),
        ] {
            let phase = Arc::new(AtomicU64::new(0));
            let phase_srv = Arc::clone(&phase);
            let port = Arc::new(AtomicU64::new(0));
            let port_srv = Arc::clone(&port);
            let calls = Arc::new(AtomicU64::new(0));
            let direct = Arc::clone(&calls);
            let srv = mock_http_server(Arc::new(move |path| {
                let ph = phase_srv.load(Ordering::SeqCst);
                let row = |id: &str, ts: u64, sid: &str| {
                    json!({
                        "ip": "127.0.0.1",
                        "listening_port": 4000,
                        "status_port": port_srv.load(Ordering::SeqCst),
                        "ddl_id": id,
                        "start_timestamp": ts,
                        "labels": { STORE_ID_LABEL: sid }
                    })
                };
                let live = if replace && ph >= 2 {
                    row("next", 998, "4")
                } else {
                    row("live", 999, "2")
                };
                match path {
                    "/info" => {
                        direct.fetch_add(1, Ordering::SeqCst);
                        live.to_string()
                    }
                    "/status" => json!({"connections": 0, "status": {}}).to_string(),
                    _ => {
                        let mut all = json!({"all_servers_info": {}});
                        if ph == 1 {
                            all["all_servers_info"]["peer"] = json!({
                                "ip": "127.0.0.1",
                                "listening_port": 4001,
                                "status_port": 10081,
                                "ddl_id": "peer",
                                "start_timestamp": 997,
                                "labels": { STORE_ID_LABEL: "3" }
                            });
                        } else if ph == 2 && lag {
                            all["all_servers_info"]["old"] = if previous {
                                row("live", 999, "2")
                            } else {
                                row("old", 1000, "1")
                            };
                        } else {
                            all["all_servers_info"]["local"] = live;
                        }
                        all.to_string()
                    }
                }
            }))
            .await?;
            let parsed_port = srv
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u64>().ok())
                .unwrap_or(10080);
            port.store(parsed_port, Ordering::SeqCst);

            let addr = "127.0.0.1:4000";
            let r = Router::new(vec![srv], vec![]);
            let expected = if replace { 4 } else { 2 };
            for (name, leader) in [
                ("current", expected),
                ("stale", if previous { 2 } else { 1 }),
            ] {
                let meta = json!({
                    "id": 77 + leader,
                    "pk_is_handle": true,
                    "cols": [{"name": {"L": "id"}, "offset": 0, "type": {"Tp": 8, "Flag": 2}}]
                });
                r.seed_table_for_test(&[(addr, 2)], "app", name, &meta, &[leader])?;
            }
            r.refresh_backends().await?;
            assert!(r.drain_if_instance(addr, Some("live@999")));
            r.probe_backends().await;
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            if omit {
                phase.store(1, Ordering::SeqCst);
                r.refresh_backends().await?;
                assert!(!r.backends().iter().any(|b| b.sql_addr == addr));
            }
            phase.store(2, Ordering::SeqCst);
            r.refresh_backends().await?;
            if previous {
                assert_eq!(calls.load(Ordering::SeqCst), 1);
                r.probe_backends().await;
                assert_eq!(calls.load(Ordering::SeqCst), 2);
                assert!(!r.is_draining(addr));
                // Even BEFORE the next `/info/all` refresh, `probe_backends` already
                // updated `store_id` to `4` so `stale` (`store 2`) never misroutes!
                assert_eq!(r.backends_json()[0]["store_id"], 4);
                assert_eq!(
                    r.route_statement(
                        Some("app"),
                        (None, "stale"),
                        &[],
                        &[("id", RouteVal::Int(42))],
                        &[],
                    ),
                    (None, Reason::Default)
                );
                r.refresh_backends().await?;
            }
            assert_eq!(calls.load(Ordering::SeqCst), if previous { 3 } else { 2 });
            let id = if replace { "next@998" } else { "live@999" };
            assert_eq!(r.observed_instance(addr).as_deref(), Some(id));
            r.probe_backends().await;
            assert_eq!(r.is_draining(addr), !replace);
            if !replace {
                assert!(r.resume_if_instance(addr, Some(id)));
            }
            assert_eq!(r.backends_json()[0]["store_id"], expected);
            assert_eq!(
                r.route_statement(
                    Some("app"),
                    (None, "current"),
                    &[],
                    &[("id", RouteVal::Int(42))],
                    &[],
                ),
                (Some(addr.to_owned()), Reason::Point)
            );
            assert_eq!(
                r.route_statement(
                    Some("app"),
                    (None, "stale"),
                    &[],
                    &[("id", RouteVal::Int(42))],
                    &[],
                ),
                (None, Reason::Default)
            );
            phase.store(3, Ordering::SeqCst);
            r.refresh_backends().await?;
            assert_eq!(
                r.route_statement(
                    Some("app"),
                    (None, "current"),
                    &[],
                    &[("id", RouteVal::Int(42))],
                    &[],
                ),
                (Some(addr.to_owned()), Reason::Point)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn verified_replacement_without_info_labels_clears_stale_store_route_until_convergence()
    -> io::Result<()> {
        let phase = Arc::new(AtomicU64::new(0));
        let phase_srv = Arc::clone(&phase);
        let port = Arc::new(AtomicU64::new(0));
        let port_srv = Arc::clone(&port);
        let srv = mock_http_server(Arc::new(move |path| {
            let ph = phase_srv.load(Ordering::SeqCst);
            match path {
                "/status" => "{}".to_owned(),
                "/info" if ph == 0 => json!({"ddl_id": "live", "start_timestamp": 999}).to_string(),
                "/info" => json!({"ddl_id": "next", "start_timestamp": 998}).to_string(),
                _ => {
                    let (id, ts, sid) = match ph {
                        0 | 1 => ("live", 999_u64, "2"),
                        2 => ("old", 1000, "1"),
                        _ => ("next", 998, "4"),
                    };
                    json!({
                        "all_servers_info": {
                            "local": {
                                "ip": "127.0.0.1",
                                "listening_port": 4000,
                                "status_port": port_srv.load(Ordering::SeqCst),
                                "ddl_id": id,
                                "start_timestamp": ts,
                                "labels": { STORE_ID_LABEL: sid }
                            }
                        }
                    })
                    .to_string()
                }
            }
        }))
        .await?;
        let parsed_port = srv
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u64>().ok())
            .unwrap_or(10080);
        port.store(parsed_port, Ordering::SeqCst);

        let addr = "127.0.0.1:4000";
        let r = Router::new(vec![srv], vec![]);
        for (name, leader) in [("s1", 1_u64), ("s2", 2), ("s4", 4)] {
            let meta = json!({
                "id": 90 + leader,
                "pk_is_handle": true,
                "cols": [{"name": {"L": "id"}, "offset": 0, "type": {"Tp": 8, "Flag": 2}}]
            });
            r.seed_table_for_test(&[(addr, 2)], "app", name, &meta, &[leader])?;
        }
        r.refresh_backends().await?;
        assert!(r.drain_if_instance(addr, Some("live@999")));
        r.probe_backends().await;

        // Replacement `next@998` has no `"labels"` on `/info`: `probe_backends` clears
        // drain AND disables `store_id = 2` (`store_id -> 0`), and lagging `old@1000`
        // (`store_id = 1`) also stays `0` until `/info/all` converges to `next@998`.
        phase.store(1, Ordering::SeqCst);
        r.probe_backends().await;
        assert!(!r.is_draining(addr));
        assert_eq!(r.backends_json()[0]["store_id"], 0);
        for tbl in ["s1", "s2", "s4"] {
            assert_eq!(
                r.route_statement(
                    Some("app"),
                    (None, tbl),
                    &[],
                    &[("id", RouteVal::Int(42))],
                    &[],
                ),
                (None, Reason::Default),
                "tbl={tbl}"
            );
        }

        phase.store(2, Ordering::SeqCst);
        r.refresh_backends().await?;
        assert_eq!(r.backends_json()[0]["store_id"], 0);

        phase.store(3, Ordering::SeqCst);
        r.refresh_backends().await?;
        assert_eq!(r.backends_json()[0]["store_id"], 4);
        assert_eq!(
            r.route_statement(
                Some("app"),
                (None, "s4"),
                &[],
                &[("id", RouteVal::Int(42))],
                &[],
            ),
            (Some(addr.to_owned()), Reason::Point)
        );
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn startup_scoped_resume_rejects_same_boot_and_unscoped_drains_and_clears_prior_boot() {
        let r = Router::new(vec![], vec![]);
        r.set_backends(vec![Backend {
            sql_addr: "a:1".to_owned(),
            status_addr: String::new(),
            store_id: 1,
        }]);
        r.record_observed_instance("a:1", "boot@42");

        // Fail-closed when `expected_instance` is missing or empty, even when not drained.
        assert!(!r.resume_if_instance_for_startup("a:1", None, true));
        assert!(!r.resume_if_instance_for_startup("a:1", Some(""), true));
        assert!(!r.resume_if_instance_for_startup("a:1", Some("   "), true));

        // Idempotent no-op when backend is not operator-drained and instance matches.
        assert!(r.resume_if_instance_for_startup("a:1", Some("boot@42"), true));
        // Still rejects a stale boot identity even when not drained.
        assert!(!r.resume_if_instance_for_startup("a:1", Some("boot@11"), true));

        // Health-only drain (`!d.api && d.unhealthy`): startup resume is an idempotent no-op
        // that does NOT clear `d.unhealthy`.
        r.update_drain("a:1", |d| {
            d.unhealthy = true;
            d.failures = PROBE_FAILURES;
        });
        assert!(r.resume_if_instance_for_startup("a:1", Some("boot@42"), true));
        assert!(r.is_draining("a:1"));
        assert_eq!(r.backends_json()[0]["drain_requested"], false);
        assert_eq!(r.backends_json()[0]["healthy"], false);
        r.update_drain("a:1", |d| {
            d.unhealthy = false;
            d.failures = 0;
        });
        assert!(!r.is_draining("a:1"));

        // 1. Same-instance `preStop` drain (`boot@42`) + delayed `postStart` startup resume
        //    (`boot@42`) MUST NOT reopen `a:1`.
        assert!(r.drain_if_instance("a:1", Some("boot@42")));
        assert!(!r.resume_if_instance_for_startup("a:1", Some("boot@42"), true));
        assert!(r.is_draining("a:1"));
        let entry = &r.backends_json()[0];
        assert_eq!(entry["draining"], true);
        assert_eq!(entry["drain_requested"], true);
        assert_eq!(entry["drain_instance"], "boot@42");
        // Manual resume (`startup_only = false`) for `boot@42` STILL clears it.
        assert!(r.resume_if_instance("a:1", Some("boot@42")));
        assert!(!r.is_draining("a:1"));

        // 2. Unscoped `PendingCurrent` drain MUST NOT be cleared by startup resume.
        let r_pending = Router::new(vec![], vec![]);
        r_pending.set_backends(vec![Backend {
            sql_addr: "a:1".to_owned(),
            status_addr: String::new(),
            store_id: 1,
        }]);
        r_pending.drain("a:1");
        r_pending.record_observed_instance("a:1", "boot@42");
        assert!(!r_pending.resume_if_instance_for_startup("a:1", Some("boot@42"), true));
        assert!(r_pending.is_draining("a:1"));
        assert_eq!(r_pending.backends_json()[0]["drain_requested"], true);
        assert!(r_pending.resume_if_instance("a:1", Some("boot@42")));
        assert!(!r_pending.is_draining("a:1"));

        // 3. Unscoped `ManualOnly` drain MUST NOT be cleared by startup resume.
        let r_manual = Router::new(vec![], vec![]);
        r_manual.set_backends(vec![Backend {
            sql_addr: "a:1".to_owned(),
            status_addr: String::new(),
            store_id: 1,
        }]);
        r_manual.update_drain("a:1", |d| {
            d.unhealthy = true;
            d.failures = PROBE_FAILURES;
        });
        r_manual.drain("a:1");
        r_manual.update_drain("a:1", |d| {
            d.unhealthy = false;
            d.failures = 0;
        });
        r_manual.record_observed_instance("a:1", "boot@42");
        assert!(!r_manual.resume_if_instance_for_startup("a:1", Some("boot@42"), true));
        assert!(r_manual.is_draining("a:1"));
        assert_eq!(r_manual.backends_json()[0]["drain_requested"], true);
        assert!(r_manual.resume_if_instance("a:1", Some("boot@42")));
        assert!(!r_manual.is_draining("a:1"));

        // 4. Prior-boot drain (`boot@11`):
        //    - Rejected before replacement `boot@42` is observed.
        //    - Cleared once replacement `boot@42` is observed.
        let r_prior = Router::new(vec![], vec![]);
        r_prior.set_backends(vec![Backend {
            sql_addr: "a:1".to_owned(),
            status_addr: String::new(),
            store_id: 1,
        }]);
        assert!(r_prior.drain_if_instance("a:1", Some("boot@11")));
        assert!(!r_prior.resume_if_instance_for_startup("a:1", Some("boot@42"), true));
        assert!(r_prior.is_draining("a:1"));
        r_prior.record_observed_instance("a:1", "boot@11");
        assert!(!r_prior.resume_if_instance_for_startup("a:1", Some("boot@42"), true));
        assert!(r_prior.is_draining("a:1"));
        r_prior.record_observed_instance("a:1", "boot@42");
        assert!(r_prior.resume_if_instance_for_startup("a:1", Some("boot@42"), true));
        assert!(!r_prior.is_draining("a:1"));
        assert_eq!(r_prior.backends_json()[0]["drain_requested"], false);
        assert_eq!(r_prior.backends_json()[0]["draining"], false);
    }

    #[test]
    fn manual_only_drain_via_with_manual_ignores_cached_boot_survives_probes_and_rejects_startup_resume()
     {
        let r = two_backends();
        r.record_observed_instance("a:1", "boot@11");

        // Combining `manual_only = true` with `expected_instance.is_some()` is rejected cleanly.
        assert_eq!(
            r.drain_if_instance_with_manual("a:1", Some("boot@11"), true),
            DrainResult::Conflict
        );
        assert!(!r.is_draining("a:1"));

        // Explicit manual-hold drain MUST NOT latch cached `boot@11` and bumps `generation`.
        assert_eq!(
            r.drain_if_instance_with_manual("a:1", None, true),
            DrainResult::Drained
        );
        assert!(r.drain_state.lock().is_ok_and(|ds| {
            let d = &ds.drains["a:1"];
            d.api && d.target == Some(DrainTarget::ManualOnly) && d.generation == 1
        }));
        let entry = &r.backends_json()[0];
        assert_eq!(entry["addr"], "a:1");
        assert_eq!(entry["draining"], true);
        assert_eq!(entry["drain_requested"], true);
        assert!(entry["drain_instance"].is_null());

        // 5 consecutive healthy probes after `/info` switches from `boot@11` to `boot@42`
        // (and even another boot `boot@99`) MUST NEVER auto-clear `ManualOnly`.
        for round in 0..5 {
            r.apply_probe_outcome("a:1", true, Some("boot@42"));
            assert!(
                r.is_draining("a:1"),
                "ManualOnly drain cleared on healthy probe round {round}"
            );
            let snap = &r.backends_json()[0];
            assert_eq!(snap["healthy"], true);
            assert_eq!(snap["draining"], true);
            assert_eq!(snap["drain_requested"], true);
            assert!(snap["drain_instance"].is_null());
            assert_eq!(snap["instance_id"], "boot@42");
        }
        r.apply_probe_outcome("a:1", true, Some("boot@99"));
        assert!(r.is_draining("a:1"));

        // Startup-scoped resume MUST reject `ManualOnly`, while manual resume clears it.
        assert!(!r.resume_if_instance_for_startup("a:1", Some("boot@99"), true));
        assert!(r.is_draining("a:1"));
        assert!(r.resume_if_instance("a:1", Some("boot@99")));
        assert!(!r.is_draining("a:1"));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn stale_info_all_cannot_regress_active_drain_and_startup_resume_rejects_older_boot()
    -> io::Result<()> {
        assert_eq!(parse_instance_start_ts("boot@42"), Some(42));
        assert_eq!(
            parse_instance_start_ts("uuid@1798051345"),
            Some(1_798_051_345)
        );
        assert_eq!(parse_instance_start_ts("a@b@99"), Some(99));
        assert_eq!(parse_instance_start_ts("boot@0"), None);
        assert_eq!(parse_instance_start_ts("boot@+42"), None);
        assert_eq!(parse_instance_start_ts("no-timestamp"), None);

        // Reproduce H2 (`live-lag-1.log`): `/info/all` first reports `boot@42` while
        // direct `/info` is 503, `boot@42` is drained, then stale `/info/all` reports
        // `boot@11`. Indirect discovery MUST NOT regress `ds.instances` back to `boot@11`.
        let phase = Arc::new(AtomicU64::new(0));
        let phase_srv = Arc::clone(&phase);
        let port = Arc::new(AtomicU64::new(0));
        let port_srv = Arc::clone(&port);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let srv_addr = listener.local_addr()?.to_string();
        port.store(u64::from(listener.local_addr()?.port()), Ordering::SeqCst);
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let phase_srv = Arc::clone(&phase_srv);
                let port_srv = Arc::clone(&port_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (code, body) = if path == "/info" {
                        ("503 Service Unavailable", "unavailable".to_owned())
                    } else {
                        let (ts, sid) = if phase_srv.load(Ordering::SeqCst) == 0 {
                            (42_u64, "2")
                        } else {
                            (11_u64, "1")
                        };
                        (
                            "200 OK",
                            json!({
                                "all_servers_info": {
                                    "local": {
                                        "ddl_id": "boot",
                                        "ip": "127.0.0.1",
                                        "listening_port": 4000,
                                        "status_port": port_srv.load(Ordering::SeqCst),
                                        "start_timestamp": ts,
                                        "labels": { STORE_ID_LABEL: sid }
                                    }
                                }
                            })
                            .to_string(),
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let addr = "127.0.0.1:4000";
        let r = Router::new(vec![srv_addr], vec![]);
        r.refresh_backends().await?;
        assert_eq!(r.observed_instance(addr).as_deref(), Some("boot@42"));
        assert!(r.drain_if_instance(addr, Some("boot@42")));

        phase.store(1, Ordering::SeqCst);
        r.refresh_backends().await?;
        let snap = &r.backends_json()[0];
        assert_eq!(
            snap["instance_id"].as_str(),
            Some("boot@42"),
            "stale /info/all regressed active drain's observed instance: {snap}"
        );
        assert_eq!(snap["drain_instance"].as_str(), Some("boot@42"));
        assert_eq!(snap["store_id"].as_u64(), Some(2));
        assert!(r.is_draining(addr));

        // Direct Rust `resume_if_instance_for_startup` rejects older timestamps AND
        // unverified (`/info/all`-only, `!from_direct`) newer timestamps.
        assert!(!r.resume_if_instance_for_startup(addr, Some("boot@11"), true));
        let tgen = r.next_topology_gen();
        let igen = r.next_instance_gen();
        r.set_backends_with_gen_and_inst(
            r.backends(),
            &[(addr.to_owned(), "boot@99".to_owned())],
            tgen,
            igen,
        );
        assert_eq!(r.observed_instance(addr).as_deref(), Some("boot@99"));
        assert!(
            !r.resume_if_instance_for_startup(addr, Some("boot@99"), true),
            "unverified /info/all identity must not clear prior-boot drain via startup resume"
        );
        assert!(r.is_draining(addr));

        // Even if a direct observation somehow carries an older timestamp (`11 < 42`),
        // sync `resume_if_instance_for_startup` rejects the older boot.
        r.record_observed_instance(addr, "boot@11");
        assert!(!r.resume_if_instance_for_startup(addr, Some("boot@11"), true));
        assert!(r.is_draining(addr));

        // Direct observation of genuine replacement `boot@99` clears `boot@42`.
        r.record_observed_instance(addr, "boot@99");
        assert!(r.resume_if_instance_for_startup(addr, Some("boot@99"), true));
        assert!(!r.is_draining(addr));

        srv.abort();
        Ok(())
    }

    async fn run_probe_across_barrier<G, FutG>(
        label: &str,
        entered_probe: &tokio::sync::Notify,
        release_probe: &tokio::sync::Notify,
        probe_fut: impl Future<Output = ()> + Send + 'static,
        while_paused: G,
    ) -> io::Result<()>
    where
        G: FnOnce() -> FutG,
        FutG: Future<Output = io::Result<()>>,
    {
        struct Guard<'a> {
            release: &'a tokio::sync::Notify,
            handle: Option<tokio::task::JoinHandle<()>>,
        }
        impl Drop for Guard<'_> {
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

        let mut guard = Guard {
            release: release_probe,
            handle: Some(tokio::spawn(probe_fut)),
        };

        let entered = timeout(PHASE_TIMEOUT, async {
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
                guard.handle = None;
                release_probe.notify_waiters();
                early.map_err(io::Error::other)?;
                return Err(io::Error::other(format!(
                    "{label}: probe task finished early before reaching /info barrier"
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
                    format!("{label}: timed out waiting for /info barrier"),
                ));
            }
        }

        let mid = timeout(PHASE_TIMEOUT, while_paused()).await;
        release_probe.notify_waiters();
        match mid {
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
                    format!("{label}: timed out during paused action"),
                ));
            }
        }

        let Some(mut handle) = guard.handle.take() else {
            unreachable!("handle still present");
        };
        match timeout(PHASE_TIMEOUT, &mut handle).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(io::Error::other(format!("{label}: probe join error: {e}"))),
            Err(_) => {
                release_probe.notify_waiters();
                handle.abort();
                let _ = handle.await;
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{label}: timed out waiting for probe completion"),
                ))
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn stale_inflight_health_probe_never_clears_newer_drain_or_regresses_instance_id()
    -> io::Result<()> {
        // I1: Reproduces all three stale in-flight health probe interleavings:
        // (a) resume + topology omission + new `boot@42` drain,
        // (b) `ManualOnly` -> `boot@42` rebind without resume,
        // (c) initial discovery without identity -> resume -> new `boot@42` drain,
        // plus (d) genuine replacement probe under the SAME drain_gen still auto-clears,
        // and (e) monotonic `obs_floors` prevents pre-omission probe from polluting `ds.instances`.
        let info_boot = Arc::new(Mutex::new(("boot".to_owned(), 11_u64)));
        let next_boot_after_first = Arc::new(Mutex::new(("boot".to_owned(), 42_u64)));
        let pause_first_info = Arc::new(AtomicBool::new(false));
        let info_hits = Arc::new(AtomicU64::new(0));
        let entered_probe = Arc::new(tokio::sync::Notify::new());
        let release_probe = Arc::new(tokio::sync::Notify::new());

        let boot_srv = Arc::clone(&info_boot);
        let next_srv = Arc::clone(&next_boot_after_first);
        let pause_srv = Arc::clone(&pause_first_info);
        let hits_srv = Arc::clone(&info_hits);
        let entered_srv = Arc::clone(&entered_probe);
        let release_srv = Arc::clone(&release_probe);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let status_addr = listener.local_addr()?.to_string();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let boot = Arc::clone(&boot_srv);
                let next_boot = Arc::clone(&next_srv);
                let pause = Arc::clone(&pause_srv);
                let hits = Arc::clone(&hits_srv);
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
                    let body = if path == "/info" {
                        hits.fetch_add(1, Ordering::SeqCst);
                        if pause.swap(false, Ordering::SeqCst) {
                            let (ddl, ts) = boot
                                .lock()
                                .map_or_else(|_| ("boot".to_owned(), 11), |g| g.clone());
                            let released = release.notified();
                            tokio::pin!(released);
                            released.as_mut().enable();
                            entered.notify_one();
                            released.await;
                            format!(r#"{{"ddl_id":"{ddl}","start_timestamp":{ts}}}"#)
                        } else {
                            let (ddl, ts) = next_boot
                                .lock()
                                .map_or_else(|_| ("boot".to_owned(), 42), |g| g.clone());
                            format!(r#"{{"ddl_id":"{ddl}","start_timestamp":{ts}}}"#)
                        }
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

        let addr = "127.0.0.1:4000";
        let peer = Backend {
            sql_addr: "127.0.0.1:4001".to_owned(),
            status_addr: String::new(),
            store_id: 2,
        };
        let target_backend = Backend {
            sql_addr: addr.to_owned(),
            status_addr: status_addr.clone(),
            store_id: 1,
        };

        // Case (a): resume + topology omission + new `boot@42` drain while old `boot@11` probe in flight.
        let r = Router::new(vec![], vec![]);
        r.set_backends_with_gen(
            vec![target_backend.clone(), peer.clone()],
            &[(addr.to_owned(), "boot@11".to_owned())],
            r.next_topology_gen(),
        );
        r.drain(addr);
        pause_first_info.store(true, Ordering::SeqCst);
        let r_probe = Arc::clone(&r);
        run_probe_across_barrier(
            "I1 case (a) omission",
            &entered_probe,
            &release_probe,
            async move { r_probe.probe_backends().await },
            || async {
                r.resume(addr);
                // Omission drops `addr` from topology and clears its non-direct `ds.instances` entry.
                r.set_backends(vec![peer.clone()]);
                assert_eq!(r.observed_instance(addr), None);
                assert!(r.drain_if_instance(addr, Some("boot@42")));
                Ok(())
            },
        )
        .await?;
        assert!(
            r.is_draining(addr),
            "stale boot@11 probe after omission cleared boot@42 drain"
        );
        assert_eq!(
            r.observed_instance(addr),
            None,
            "stale boot@11 probe polluted omitted backend's observed_instance"
        );
        r.set_backends_with_gen(
            vec![target_backend.clone(), peer.clone()],
            &[(addr.to_owned(), "boot@42".to_owned())],
            r.next_topology_gen(),
        );
        let snap = r
            .backends_json()
            .as_array()
            .and_then(|arr| arr.iter().find(|v| v["addr"] == addr))
            .cloned()
            .unwrap_or_default();
        assert_eq!(snap["registered"], true);
        assert_eq!(snap["healthy"], true);
        assert_eq!(snap["draining"], true);
        assert_eq!(snap["drain_requested"], true);
        assert_eq!(snap["drain_instance"], "boot@42");
        assert_eq!(snap["instance_id"], "boot@42");

        // Case (b): `ManualOnly` -> `boot@42` rebind WITHOUT any `resume`, initial discovery had no identity.
        let r_b = Router::new(vec![], vec![]);
        r_b.set_backends(vec![target_backend.clone()]);
        assert_eq!(r_b.observed_instance(addr), None);
        assert_eq!(
            r_b.drain_if_instance_with_manual(addr, None, true),
            DrainResult::Drained
        );
        let hits_before_b = info_hits.load(Ordering::SeqCst);
        pause_first_info.store(true, Ordering::SeqCst);
        let r_probe = Arc::clone(&r_b);
        run_probe_across_barrier(
            "I1 case (b) ManualOnly->Instance without resume",
            &entered_probe,
            &release_probe,
            async move { r_probe.probe_backends().await },
            || async {
                let plan = r_b.plan_instance_drain(addr, "boot@42");
                let InstanceDrainPlan::VerifyRebind(guard) = plan else {
                    return Err(io::Error::other(format!(
                        "expected VerifyRebind, got {plan:?}"
                    )));
                };
                assert_eq!(
                    r_b.verify_and_rebind_instance_drain(addr, "boot@42", guard)
                        .await,
                    DrainResult::Drained
                );
                Ok(())
            },
        )
        .await?;
        assert!(r_b.is_draining(addr), "stale boot@11 probe cleared boot@42");
        assert_eq!(r_b.observed_instance(addr).as_deref(), Some("boot@42"));
        assert_eq!(r_b.backends_json()[0]["drain_instance"], "boot@42");
        assert!(
            info_hits.load(Ordering::SeqCst) >= hits_before_b + 3,
            "expected stale probe + direct rebind + immediate bounded re-probe"
        );

        // Case (c): initial discovery without identity -> resume -> direct `boot@42` drain
        //           WITHOUT updating `ds.instances` (simulating transient `/info` unavailability
        //           during drain); stale `boot@11` probe MUST NOT clear `boot@42` or set `boot@11`,
        //           AND immediate bounded re-probe converges `instance_id` to `boot@42`!
        let r_c = Router::new(vec![], vec![]);
        r_c.set_backends(vec![target_backend.clone()]);
        r_c.drain(addr);
        let hits_before_c = info_hits.load(Ordering::SeqCst);
        pause_first_info.store(true, Ordering::SeqCst);
        let r_probe = Arc::clone(&r_c);
        run_probe_across_barrier(
            "I1 case (c) empty discovery + immediate re-probe",
            &entered_probe,
            &release_probe,
            async move { r_probe.probe_backends().await },
            || async {
                r_c.resume(addr);
                assert!(r_c.drain_if_instance(addr, Some("boot@42")));
                assert_eq!(r_c.observed_instance(addr), None);
                Ok(())
            },
        )
        .await?;
        assert!(
            r_c.is_draining(addr),
            "stale boot@11 probe cleared boot@42 drain"
        );
        assert_eq!(
            r_c.observed_instance(addr).as_deref(),
            Some("boot@42"),
            "immediate bounded re-probe did not converge instance_id to boot@42"
        );
        assert_eq!(r_c.backends_json()[0]["drain_instance"], "boot@42");
        assert_eq!(
            info_hits.load(Ordering::SeqCst),
            hits_before_c + 2,
            "expected 1 stale probe + 1 immediate bounded re-probe"
        );

        // Case (d): genuine replacement probe started under the SAME `drain_gen` STILL auto-clears!
        if let Ok(mut g) = next_boot_after_first.lock() {
            *g = ("boot".to_owned(), 99);
        }
        r_c.probe_backends().await;
        assert!(
            !r_c.is_draining(addr),
            "genuine replacement boot@99 started under same drain_gen failed to auto-clear boot@42"
        );
        assert_eq!(r_c.observed_instance(addr).as_deref(), Some("boot@99"));

        // Case (e): monotonic `obs_floors` blocks a pre-omission probe (`obs_gen < omission_gen`)
        //           even when NO drain was active (`snap_api_gen == cur_api_gen == None`)!
        let r_e = Router::new(vec![], vec![]);
        r_e.set_backends_with_gen(
            vec![target_backend.clone(), peer.clone()],
            &[(addr.to_owned(), "boot@11".to_owned())],
            r_e.next_topology_gen(),
        );
        let (_, snap_gen, stale_obs_gen) = r_e.snapshot_probe_start(addr);
        assert_eq!(snap_gen, None);
        // Omission bumps per-address floor and removes non-direct `boot@11`.
        r_e.set_backends(vec![peer]);
        assert_eq!(r_e.observed_instance(addr), None);
        // Pre-omission probe result MUST be rejected by `obs_floors`.
        let _ = r_e.apply_probe_outcome_with_gen_and_store(
            addr,
            true,
            Some("boot@11"),
            None,
            stale_obs_gen,
            ProbeDrainSnap::AtStart(snap_gen),
        );
        assert_eq!(
            r_e.observed_instance(addr),
            None,
            "pre-omission probe regressed ds.instances after omission"
        );

        srv.abort();
        Ok(())
    }
}
