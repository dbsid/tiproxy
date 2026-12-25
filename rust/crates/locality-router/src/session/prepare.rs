// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Binary statement migration. The target must parse the client's original
//! bytes in the environment that existed at PREPARE, even after USE or SET.

use super::{
    Arc, HashMap, Json, Ordering, PacketKind, Session, cmd, internal_deadline, io, other,
    query_packet, read_internal_at, send_internal_at, status, wire,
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
        let mut states = serde_json::from_str::<Json>(&raw)
            .map_err(|e| other(format!("bad session states after prepare probe: {e}")))?;
        let ctx = PrepareContext::read(&states).map(Arc::new);
        if i == self.cur {
            self.maybe_named = has_named(&states);
            if self.found_rows.is_none() {
                self.found_rows =
                    Some(states.get("found-rows").and_then(Json::as_u64).unwrap_or(0));
            }
        } else {
            self.router
                .counters
                .switch_round_trips
                .fetch_add(1, Ordering::Relaxed);
        }
        self.restore_probe_results_on(i, &mut states).await?;
        self.backends[i].parse_context.clone_from(&ctx);
        Ok(ctx)
    }

    /// SHOW returns one row, replacing the backend's `FOUND_ROWS()`. Replay
    /// only the statement metadata and fields `DecodeSessionStates` assigns
    /// unconditionally. Reapplying variables, bindings or live statements
    /// would change the very session we are trying to inspect.
    pub(super) async fn restore_probe_results_on(
        &mut self,
        i: usize,
        states: &mut Json,
    ) -> io::Result<()> {
        let obj = states
            .as_object()
            .ok_or_else(|| other("invalid session state object"))?;
        let pre_fr = obj.get("found-rows").and_then(Json::as_u64).unwrap_or(0);
        let has_warnings = obj
            .get("warnings")
            .and_then(Json::as_array)
            .is_some_and(|w| !w.is_empty());
        let in_plan_cache = obj
            .get("in-plan-cache")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        let in_binding = obj
            .get("in-binding")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        // Status zero (e.g. AUTOCOMMIT=0) is omitted from the JSON.
        if pre_fr == 1
            && obj.get("affected-rows").and_then(Json::as_i64).unwrap_or(0) == 0
            && !has_warnings
            && !in_plan_cache
            && !in_binding
        {
            self.backends[i].found_rows = Some(1);
            return Ok(());
        }
        let packet = metadata_only_states_packet(states, false)
            .ok_or_else(|| other("missing session metadata"))?;
        self.apply_found_rows(i, &packet, pre_fr).await
    }

    /// Update the cached count only once the complete, out-of-transaction
    /// response has arrived. A failed source restore must stop client traffic.
    async fn apply_found_rows(&mut self, i: usize, packet: &[u8], want: u64) -> io::Result<()> {
        let b = &mut self.backends[i];
        let deadline = internal_deadline(&b.addr);
        b.conn.reset_seq();
        send_internal_at(
            &mut b.conn,
            &b.addr,
            "result metadata restore",
            packet,
            deadline,
        )
        .await?;
        let reply =
            read_internal_at(&mut b.conn, &b.addr, "result metadata restore", deadline).await?;
        b.status = super::idle_ok_status(&reply)
            .ok_or_else(|| other(format!("unable to restore result metadata on {}", b.addr)))?;
        b.found_rows = Some(want);
        Ok(())
    }

    /// Reads target `i`'s authoritative `prepared-stmt-id` handle counter and
    /// applies the full previous-statement result metadata captured from the
    /// draining source LAST, confirming an idle `OK` reply.
    pub(super) async fn apply_drain_result_metadata(
        &mut self,
        i: usize,
        effective_meta: &Json,
        effective_fr: u64,
        effective_lii: u64,
    ) -> io::Result<Vec<u8>> {
        let (target_raw, _) = self.show_session_states(i).await?;
        self.router
            .counters
            .switch_round_trips
            .fetch_add(1, Ordering::Relaxed);
        let target_states: Json = serde_json::from_str(&target_raw)
            .map_err(|e| other(format!("bad target session states: {e}")))?;
        let target_stmt_id = target_states
            .get("prepared-stmt-id")
            .and_then(Json::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let pkt = drain_result_metadata_packet(effective_meta, target_stmt_id, &target_states)
            .ok_or_else(|| other("missing drain result metadata"))?;
        self.router
            .counters
            .switch_round_trips
            .fetch_add(1, Ordering::Relaxed);
        self.apply_found_rows(i, &pkt, effective_fr).await?;
        self.backends[i].lii = Some(effective_lii);
        Ok(pkt)
    }

    pub(super) async fn reapply_drain_metadata_packet(
        &mut self,
        i: usize,
        pkt: &[u8],
        effective_fr: u64,
        effective_lii: u64,
    ) -> io::Result<()> {
        self.apply_found_rows(i, pkt, effective_fr).await?;
        self.backends[i].lii = Some(effective_lii);
        Ok(())
    }

    /// Synchronize an idle backend before it can receive client traffic.
    /// A legacy server needs its own metadata so the SET preserves handles.
    pub(super) async fn sync_backend_found_rows(&mut self, i: usize, want: u64) -> io::Result<()> {
        self.router
            .counters
            .switch_round_trips
            .fetch_add(1, Ordering::Relaxed);
        if self.backends[i].found_rows_var {
            let sql = format!("SET SESSION tidb_one_found_rows = {want}");
            return self
                .apply_found_rows(i, &query_packet(sql.as_bytes()), want)
                .await;
        }
        let (raw, _) = self.show_session_states(i).await?;
        let mut states: Json =
            serde_json::from_str(&raw).map_err(|e| other(format!("bad result metadata: {e}")))?;
        let obj = states
            .as_object_mut()
            .ok_or_else(|| other("invalid result metadata"))?;
        if want == 0 {
            obj.remove("found-rows");
        } else {
            obj.insert("found-rows".to_owned(), Json::from(want));
        }
        let packet = metadata_only_states_packet(&mut states, false)
            .ok_or_else(|| other("missing result metadata"))?;
        self.router
            .counters
            .switch_round_trips
            .fetch_add(1, Ordering::Relaxed);
        self.apply_found_rows(i, &packet, want).await
    }

    async fn deselect_db_packet(&mut self, i: usize) -> io::Result<(Vec<u8>, u64)> {
        let (raw, _) = self.show_session_states(i).await?;
        self.router
            .counters
            .switch_round_trips
            .fetch_add(1, Ordering::Relaxed);
        let mut states: Json = serde_json::from_str(&raw)
            .map_err(|e| other(format!("bad target session states: {e}")))?;
        let pre_fr = states.get("found-rows").and_then(Json::as_u64).unwrap_or(0);
        let pkt = metadata_only_states_packet(&mut states, true)
            .ok_or_else(|| other("bad target session state object"))?;
        Ok((pkt, pre_fr))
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
        let mut restored_fr = None;
        let mut changes = Vec::new();
        if actual.db != want.db {
            if want.db.is_empty() {
                let (pkt, pre_fr) = self.deselect_db_packet(i).await?;
                changes.push(pkt);
                restored_fr = Some(pre_fr);
            } else {
                let mut packet = vec![cmd::INIT_DB];
                packet.extend_from_slice(want.db.as_bytes());
                changes.push(packet);
            }
        }
        if actual.vars != want.vars || actual.db != want.db {
            changes.push(want.assignments());
        }
        let b = &mut self.backends[i];
        let deadline = internal_deadline(&b.addr);
        b.parse_context = None;
        for packet in changes {
            b.conn.reset_seq();
            send_internal_at(
                &mut b.conn,
                &b.addr,
                "prepared statement context",
                &packet,
                deadline,
            )
            .await?;
            let reply =
                read_internal_at(&mut b.conn, &b.addr, "prepared statement context", deadline)
                    .await?;
            if wire::kind(&reply) != PacketKind::Ok
                || wire::ok_status_strict(&reply)
                    .is_none_or(|s| s & (status::IN_TRANS | status::MORE_RESULTS) != 0)
            {
                return Err(other("target refused prepared statement context"));
            }
            self.router
                .counters
                .switch_round_trips
                .fetch_add(1, Ordering::Relaxed);
        }
        if let Some(fr) = restored_fr {
            self.backends[i].found_rows = Some(fr);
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
        // Finish in the current environment when possible. Order empty-db
        // groups first so a reset/no-db target avoids an extra deselect step.
        let last = groups.remove(current);
        let mut ordered: Vec<_> = groups.into_iter().collect();
        ordered.sort_by_key(|(ctx, _)| !ctx.db.is_empty());
        for (ctx, ids) in ordered {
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
        let trips = ids.len().div_ceil(super::PREPARE_BATCH_LIMIT) as u64;
        self.router
            .counters
            .switch_round_trips
            .fetch_add(trips, Ordering::Relaxed);
        if !self.prepare_on(i, &ids).await? {
            return Err(other("failed to restore binary prepared statements"));
        }
        Ok(())
    }
}

fn drain_result_metadata_packet(
    source_states: &Json,
    target_prepared_stmt_id: u32,
    target_states: &Json,
) -> Option<Vec<u8>> {
    let mut merged = source_states.clone();
    let obj = merged.as_object_mut()?;
    obj.insert(
        "prepared-stmt-id".to_owned(),
        Json::from(target_prepared_stmt_id),
    );
    if !obj.contains_key("current-db") {
        obj.insert("current-db".to_owned(), Json::String(String::new()));
    }
    // In TiDB `SessionVars.DecodeSessionStates`, `LastQueryInfo` and
    // `LastDDLInfo` are pointer fields only overwritten when non-nil; zero-fill
    // them if omitted on the source while non-empty on a warm target.
    if !obj.contains_key("query-info") && target_states.get("query-info").is_some() {
        obj.insert(
            "query-info".to_owned(),
            serde_json::json!({
                "txn_scope": "",
                "start_ts": 0,
                "for_update_ts": 0,
                "ru_consumption": 0,
                "ru_v2_consumption": 0
            }),
        );
    }
    if !obj.contains_key("ddl-info") && target_states.get("ddl-info").is_some() {
        obj.insert(
            "ddl-info".to_owned(),
            serde_json::json!({
                "query": "",
                "seq_num": 0
            }),
        );
    }
    metadata_only_states_packet(&mut merged, false)
}

fn metadata_only_states_packet(states: &mut Json, clear_db: bool) -> Option<Vec<u8>> {
    let obj = states.as_object_mut()?;
    obj.entry("prepared-stmt-id".to_owned())
        .or_insert_with(|| Json::from(0u32));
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
    if clear_db {
        obj.insert("current-db".to_owned(), Json::String(String::new()));
    }
    Some(if no_escapes {
        let text = states.to_string().replace('\'', "''");
        query_packet(format!("SET SESSION_STATES '{text}'").as_bytes())
    } else {
        super::set_states_packet(&states.to_string())
    })
}
