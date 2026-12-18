// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Binary statement migration. The target must parse the client's original
//! bytes in the environment that existed at PREPARE, even after USE or SET.

use super::{
    Arc, HashMap, Json, Ordering, PacketKind, Session, cmd, io, other, query_packet, status, wire,
};

/// Inputs of `TiDB`'s `ParseSQL`, `GetParseParams` and `BuildParserConfig`.
const PARSER_VARS: [&str; 8] = [
    "sql_mode",
    "character_set_client",
    "character_set_connection",
    "collation_connection",
    "tidb_enable_window_function",
    "tidb_enable_strict_double_type_check",
    // COM_INIT_DB also updates these two.
    "character_set_database",
    "collation_database",
];

#[derive(Debug, Eq, PartialEq, Hash)]
pub(super) struct PrepareContext {
    pub(super) db: String,
    vars: [String; PARSER_VARS.len()],
}

impl PrepareContext {
    pub(super) fn read(states: &Json) -> Option<Self> {
        let vars = states.get("sys-vars")?;
        let mut values = std::array::from_fn(|_| String::new());
        for (name, dst) in PARSER_VARS.iter().zip(&mut values) {
            let value = vars.get(name)?.as_str()?;
            // Only server-returned mode names, charset/collation identifiers
            // and boolean flags can be assigned; never interpolate client SQL.
            if !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_, ".contains(&b))
            {
                return None;
            }
            value.clone_into(dst);
        }
        Some(Self {
            db: states
                .get("current-db")
                .map_or(Some(""), Json::as_str)?
                .to_owned(),
            vars: values,
        })
    }

    fn assignments(&self) -> Vec<u8> {
        let sets = PARSER_VARS
            .iter()
            .zip(&self.vars)
            .map(|(name, value)| format!("SESSION {name}='{value}'"))
            .collect::<Vec<_>>()
            .join(",");
        query_packet(format!("SET {sets}").as_bytes())
    }
}

pub(super) fn has_named(states: &Json) -> bool {
    states
        .get("prepared-stmts")
        .and_then(Json::as_object)
        .is_some_and(|ps| {
            ps.values()
                .any(|p| p["name"].as_str().is_some_and(|n| !n.is_empty()))
        })
}

impl Session {
    /// Cache only effective values, never the token or the full session state.
    /// SHOW is forbidden in a transaction or when a cursor/long data is live.
    pub(super) async fn prepare_context(
        &mut self,
        i: usize,
    ) -> io::Result<Option<Arc<PrepareContext>>> {
        if let Some(ctx) = &self.backends[i].parse_context {
            return Ok(Some(Arc::clone(ctx)));
        }
        if self.backends[i].in_trans() || (i == self.cur && (self.blocked || self.is_sticky())) {
            return Ok(None);
        }
        let (raw, _) = self.show_session_states(i).await?;
        let Ok(mut states) = serde_json::from_str::<Json>(&raw) else {
            return Ok(None);
        };
        let ctx = PrepareContext::read(&states).map(Arc::new);
        if i == self.cur {
            self.maybe_named = has_named(&states);
            self.restore_probe_results(&mut states).await?;
        } else {
            self.router
                .counters
                .switch_round_trips
                .fetch_add(1, Ordering::Relaxed);
        }
        self.backends[i].parse_context.clone_from(&ctx);
        Ok(ctx)
    }

    /// SHOW returns one row, replacing the client's `FOUND_ROWS()`. Replay
    /// only the statement metadata and fields `DecodeSessionStates` assigns
    /// unconditionally. Reapplying variables, bindings or live statements
    /// would change the very session we are trying to inspect.
    async fn restore_probe_results(&mut self, states: &mut Json) -> io::Result<()> {
        let Some(obj) = states.as_object_mut() else {
            return Ok(());
        };
        // Status zero (e.g. AUTOCOMMIT=0) is omitted from the JSON.
        if obj.get("found-rows").and_then(Json::as_u64) == Some(1) {
            return Ok(());
        }
        let no_escapes = obj.get("status").and_then(Json::as_u64).unwrap_or_default()
            & u64::from(status::NO_BACKSLASH_ESCAPES)
            != 0;
        obj.retain(|key, _| {
            matches!(
                key.as_str(),
                "prepared-stmt-id"
                    | "status"
                    | "current-db"
                    | "txn-info"
                    | "query-info"
                    | "ddl-info"
                    | "found-rows"
                    | "in-plan-cache"
                    | "in-binding"
                    | "seq-values"
                    | "affected-rows"
                    | "last-insert-id"
                    | "warnings"
                    | "rs-group"
                    | "hypo-indexes"
                    | "hypo-tiflash-replicas"
            )
        });
        let packet = if no_escapes {
            let text = states.to_string().replace('\'', "''");
            query_packet(format!("SET SESSION_STATES '{text}'").as_bytes())
        } else {
            super::set_states_packet(&states.to_string())
        };
        let b = &mut self.backends[self.cur].conn;
        b.reset_seq();
        b.send(&packet).await?;
        let reply = b.read().await?;
        if wire::kind(&reply) != PacketKind::Ok {
            return Err(other(
                "unable to restore results after PREPARE context probe",
            ));
        }
        Ok(())
    }

    /// A cold handoff would have to end the transaction to see the snapshot.
    /// Never do that for a handle we already know we cannot reconstruct.
    pub(super) fn can_restore_prepared(&self) -> bool {
        !self.maybe_named && self.stmts.values().all(|s| s.context.is_some())
    }

    pub(super) fn skip_prepare_move(&self) {
        self.router
            .counters
            .switch_prepare_unknown
            .fetch_add(1, Ordering::Relaxed);
    }

    async fn set_parse_context(&mut self, i: usize, want: &PrepareContext) -> io::Result<()> {
        let actual = self
            .prepare_context(i)
            .await?
            .ok_or_else(|| other("missing target parser state"))?;
        if *actual == *want {
            return Ok(());
        }
        let b = &mut self.backends[i];
        let mut changes = Vec::new();
        if actual.db != want.db {
            if want.db.is_empty() {
                return Err(other("cannot deselect a database on the target"));
            }
            let mut packet = vec![cmd::INIT_DB];
            packet.extend_from_slice(want.db.as_bytes());
            changes.push(packet);
        }
        if actual.vars != want.vars || actual.db != want.db {
            changes.push(want.assignments());
        }
        b.parse_context = None;
        for packet in changes {
            b.conn.reset_seq();
            b.conn.send(&packet).await?;
            let reply = b.conn.read().await?;
            if wire::kind(&reply) != PacketKind::Ok
                || wire::ok_status(&reply)
                    .is_none_or(|s| s & (status::IN_TRANS | status::MORE_RESULTS) != 0)
            {
                return Err(other("target refused prepared statement context"));
            }
            self.router
                .counters
                .switch_round_trips
                .fetch_add(1, Ordering::Relaxed);
        }
        if self.prepare_context(i).await?.as_deref() != Some(want) {
            return Err(other("target prepared statement context differs"));
        }
        Ok(())
    }

    /// The caller retires a partial target on *any* failure. Never send a
    /// user EXECUTE there before every statement and the current state agree.
    pub(super) async fn restore_prepared(
        &mut self,
        i: usize,
        current: &PrepareContext,
    ) -> io::Result<()> {
        let mut groups: HashMap<Arc<PrepareContext>, Vec<u32>> = HashMap::new();
        for (&id, st) in &self.stmts {
            let ctx = st
                .context
                .as_ref()
                .ok_or_else(|| other("missing PREPARE context"))?;
            groups.entry(Arc::clone(ctx)).or_default().push(id);
        }
        // Finish in the current environment when possible.
        let last = groups.remove(current);
        for (ctx, ids) in groups {
            self.set_parse_context(i, &ctx).await?;
            self.reprepare_group(i, ids).await?;
        }
        self.set_parse_context(i, current).await?;
        if let Some(ids) = last {
            self.reprepare_group(i, ids).await?;
        }
        Ok(())
    }

    async fn reprepare_group(&mut self, i: usize, mut ids: Vec<u32>) -> io::Result<()> {
        ids.sort_unstable();
        self.router
            .counters
            .switch_round_trips
            .fetch_add(1, Ordering::Relaxed);
        if !self.prepare_on(i, &ids).await? {
            return Err(other("failed to restore binary prepared statements"));
        }
        Ok(())
    }
}
