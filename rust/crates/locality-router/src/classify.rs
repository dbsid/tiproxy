// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

//! A small SQL classifier: finds the first table of a statement, an equality
//! on a column that may be the integer primary key, and whether the statement
//! can change session state. It never rejects SQL; anything it does not
//! understand is `Other` and keeps the current backend.

/// Statement kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `BEGIN` / `START TRANSACTION`.
    Begin,
    /// `COMMIT`.
    Commit,
    /// `ROLLBACK` (without `TO SAVEPOINT`).
    Rollback,
    /// `SELECT` / `WITH`.
    Select,
    /// `INSERT` / `REPLACE`.
    Insert,
    /// `UPDATE`.
    Update,
    /// `DELETE`.
    Delete,
    /// `USE db`.
    Use,
    /// `KILL [TIDB] [CONNECTION | QUERY] id`.
    Kill,
    /// Anything else.
    Other,
}

/// Where the value of a point equality comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// A signed 64-bit integer literal in the SQL text.
    Literal(i64),
    /// An unsigned 64-bit integer literal exceeding `i64::MAX`.
    Uint(u64),
    /// An unescaped single-quoted UTF-8 string literal.
    Bytes(Vec<u8>),
    /// The n-th `?` placeholder (0-based).
    Param(usize),
}

/// A `column = value` equality that may select one row by primary key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Point {
    /// Lower-cased column name.
    pub column: String,
    /// Value source.
    pub value: Value,
}

/// Classification of one statement.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // Orthogonal SQL classification properties.
pub struct Classified {
    /// Statement kind.
    pub kind: Kind,
    /// First table as (database, table), lower-cased.
    pub table: Option<(Option<String>, String)>,
    /// Point equality on the first table, if any.
    pub point: Option<Point>,
    /// Every `column = value` equality of the WHERE clause (for SELECT / UPDATE
    /// / DELETE) or first row / SET clause (for INSERT / REPLACE), in order.
    pub points: Vec<Point>,
    /// Positional `(column_offset, value)` pairs for `INSERT INTO t VALUES (...)`
    /// without an explicit column list.
    pub positional_points: Vec<(usize, Value)>,
    /// Highest 0-based `?` placeholder index referenced by `point`, `points`,
    /// or `positional_points`, so `COM_STMT_EXECUTE` parameter decoding can
    /// stop early on wide multi-row statements.
    pub max_param: Option<usize>,
    /// The other tables of a comma join in FROM (`FROM a, b`), after `table`.
    pub join_tables: Vec<(Option<String>, String)>,
    /// Whether the SQL payload contains more than one statement separated by `;`.
    pub multi: bool,
    /// Whether executing the statement may change session state that a
    /// session migration must carry (variables, prepared statements, ...).
    pub dirty: bool,
    /// Whether the statement or batch may alter parser-affecting session
    /// context (`sql_mode`, connection/database charsets or collations,
    /// `current-db`) or disable `tidb_one_session_track`.
    pub may_change_parse_context: bool,
    /// May create or change named prepared statements on this connection.
    pub may_prepare: bool,
    /// The last unambiguous `USE db`, applied only if the entire command succeeds.
    pub use_db: Option<String>,
    /// For `DROP {DATABASE | SCHEMA} [IF EXISTS] db`: the dropped database.
    pub drop_db: Option<String>,
    /// The statement may read values that describe the previous statement
    /// (`ROW_COUNT()`, `FOUND_ROWS()`, warnings), so it must run on the
    /// connection that ran the previous statement.
    pub prev_dependent: bool,
    /// The statement arms a one-shot transaction setting (`SET TRANSACTION ...`,
    /// `tx_read_ts`, or `tx_isolation_one_shot`) that must pin the next
    /// transaction to the current connection even when session tracking is off.
    pub one_shot_txn: bool,
    /// Without session tracking: executing the statement to completion outside
    /// an open transaction consumes or clears any pending one-shot transaction
    /// setting (`tx_read_ts` or `tx_isolation_one_shot`).
    pub consumes_one_shot: bool,
    /// For `KILL`.
    pub kill: Option<Kill>,
    /// For a `BEGIN` whose transaction may move to another server with its
    /// start TS (tidb-one transaction handoff): the statement that starts
    /// the same kind of transaction there. `None` for other `BEGIN` forms
    /// (`READ ONLY`, `AS OF`, `WORK`, comments in the statement), which keep
    /// the transaction where it started.
    pub handoff_begin: Option<&'static str>,
}

/// A parsed `KILL` statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kill {
    /// `KILL QUERY` (otherwise the connection is killed).
    pub query: bool,
    /// The `TIDB` keyword was present.
    pub tidb: bool,
    /// Target connection ID.
    pub id: u64,
}

impl Kill {
    /// Renders the statement for connection `id`.
    #[must_use]
    pub fn sql(&self, id: u64) -> String {
        format!(
            "KILL {}{} {id}",
            if self.tidb { "TIDB " } else { "" },
            if self.query { "QUERY" } else { "CONNECTION" }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Word(String),    // bare identifier or keyword, lower-cased
    Quoted(String),  // `quoted` identifier
    DQuoted(String), // simple UTF-8 "..." (non-empty, <= 255 bytes, no escapes), lower-cased
    DQuotedComplex,  // closed "..." with escapes, > 255 bytes, or invalid UTF-8
    Uint(u64),
    Str,
    StrBytes(Vec<u8>),
    Param,
    Punct(u8),
    Var(String), // @name or @@name, lower-cased
}

#[derive(Default)]
struct Scan {
    /// Token offset of the first `MySQL` or `TiDB` executable comment, if any.
    first_exec: Option<usize>,
    /// We cannot prove statement boundaries or previous-result dependencies.
    uncertain: bool,
}

#[allow(clippy::too_many_lines)]
fn tokenize(sql: &[u8], limit: usize) -> (Vec<Tok>, Scan) {
    let mut out = Vec::new();
    let mut scan = Scan::default();
    let mut i = 0;
    while i < sql.len() && out.len() < limit {
        let c = sql[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'#'
            || (c == b'-'
                && sql.get(i + 1) == Some(&b'-')
                && sql.get(i + 2).is_none_or(u8::is_ascii_whitespace))
        {
            while i < sql.len() && sql[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && sql.get(i + 1) == Some(&b'*') {
            if sql.get(i + 2) == Some(&b'!')
                || (matches!(sql.get(i + 2), Some(b'T' | b't')) && sql.get(i + 3) == Some(&b'!'))
            {
                scan.first_exec.get_or_insert(out.len());
                scan.uncertain = true;
            }
            i += 2;
            while i + 1 < sql.len() && !(sql[i] == b'*' && sql[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
        } else if c == b'`' {
            i += 1;
            let start = i;
            let mut buf: Option<Vec<u8>> = None;
            let mut closed = false;
            while i < sql.len() {
                if sql[i] == b'`' {
                    if sql.get(i + 1) == Some(&b'`') {
                        scan.uncertain = true;
                        let out_buf = buf.get_or_insert_with(|| sql[start..i].to_vec());
                        out_buf.push(b'`');
                        i += 2;
                        continue;
                    }
                    closed = true;
                    break;
                }
                if let Some(out_buf) = &mut buf {
                    out_buf.push(sql[i]);
                }
                i += 1;
            }
            if !closed {
                scan.uncertain = true;
            }
            let raw = buf.as_deref().unwrap_or(&sql[start..i]);
            out.push(Tok::Quoted(String::from_utf8_lossy(raw).to_lowercase()));
            if closed {
                i += 1;
            }
        } else if c == b'\'' || c == b'"' {
            i += 1;
            let start = i;
            let mut simple = true;
            let mut closed = false;
            while i < sql.len() {
                if sql[i] == b'\\' {
                    // In NO_BACKSLASH_ESCAPES the quote ends the literal and
                    // the apparent remainder may actually be another statement.
                    scan.uncertain |= sql.get(i + 1) == Some(&c);
                    simple = false;
                    i = (i + 2).min(sql.len());
                    continue;
                }
                if sql[i] == c {
                    if sql.get(i + 1) == Some(&c) {
                        simple = false;
                        i += 2;
                        continue;
                    }
                    closed = true;
                    break;
                }
                i += 1;
            }
            scan.uncertain |= !closed;
            if closed && i == start {
                out.push(Tok::StrBytes(Vec::new()));
            } else if c == b'\'' {
                if closed
                    && simple
                    && i - start <= 255
                    && std::str::from_utf8(&sql[start..i]).is_ok()
                {
                    out.push(Tok::StrBytes(sql[start..i].to_vec()));
                } else {
                    out.push(Tok::Str);
                }
            } else if closed {
                if simple
                    && i - start <= 255
                    && let Ok(s) = std::str::from_utf8(&sql[start..i])
                {
                    out.push(Tok::DQuoted(s.to_lowercase()));
                } else {
                    out.push(Tok::DQuotedComplex);
                }
            } else {
                out.push(Tok::Str);
            }
            if closed {
                i += 1;
            }
        } else if c.is_ascii_digit() {
            let start = i;
            while i < sql.len() && (sql[i].is_ascii_alphanumeric() || sql[i] == b'.') {
                i += 1;
            }
            let text = std::str::from_utf8(&sql[start..i]).unwrap_or("");
            match text.parse::<u64>() {
                Ok(v) => out.push(Tok::Uint(v)),
                Err(_) => out.push(Tok::Str),
            }
        } else if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 || c == b'$' {
            let start = i;
            while i < sql.len()
                && (sql[i].is_ascii_alphanumeric()
                    || sql[i] == b'_'
                    || sql[i] >= 0x80
                    || sql[i] == b'$')
            {
                i += 1;
            }
            out.push(Tok::Word(
                String::from_utf8_lossy(&sql[start..i]).to_lowercase(),
            ));
        } else if c == b'?' {
            out.push(Tok::Param);
            i += 1;
        } else if c == b'@' {
            let start = i;
            while i < sql.len()
                && (sql[i] == b'@'
                    || sql[i].is_ascii_alphanumeric()
                    || sql[i] == b'_'
                    || sql[i] == b'.')
            {
                i += 1;
            }
            let mut name = String::from_utf8_lossy(&sql[start..i]).to_lowercase();
            // `TiDB`'s lexer (`startWithAt`) reads `@@[global.|session.|local.]`
            // or `@` followed by a backquoted, single- or double-quoted name as
            // one variable: `@@session.`warning_count``, `@@'error_count'`.
            if matches!(sql.get(i), Some(b'`' | b'\'' | b'"'))
                && (name == "@" || name == "@@" || (name.starts_with("@@") && name.ends_with('.')))
            {
                let q = sql[i];
                let body = i + 1;
                let mut j = body;
                let mut escaped = false;
                while j < sql.len() {
                    if q != b'`' && sql[j] == b'\\' {
                        escaped = true;
                        scan.uncertain = true;
                        j = (j + 2).min(sql.len());
                        continue;
                    }
                    if sql[j] == q {
                        if sql.get(j + 1) == Some(&q) {
                            escaped = true;
                            scan.uncertain = true;
                            j += 2;
                            continue;
                        }
                        break;
                    }
                    j += 1;
                }
                if j < sql.len() {
                    if !escaped {
                        name.push_str(&String::from_utf8_lossy(&sql[body..j]).to_lowercase());
                    }
                    i = j + 1;
                    if sql.get(i) == Some(&q) {
                        scan.uncertain = true;
                    }
                } else {
                    scan.uncertain = true;
                    i = sql.len();
                }
            }
            out.push(Tok::Var(name));
        } else {
            out.push(Tok::Punct(c));
            i += 1;
        }
    }
    scan.uncertain |= i < sql.len();
    if !scan.uncertain {
        let has_set = out.iter().any(|t| matches!(t, Tok::Word(w) if w == "set"));
        for (idx, tok) in out.iter().enumerate() {
            if *tok == Tok::DQuotedComplex {
                let followed_by_paren = out.get(idx + 1) == Some(&Tok::Punct(b'('));
                let preceded_by_var_or_dot =
                    idx > 0 && matches!(out.get(idx - 1), Some(Tok::Punct(b'.') | Tok::Var(_)));
                let set_lhs = has_set && out.get(idx + 1) == Some(&Tok::Punct(b'='));
                if followed_by_paren || preceded_by_var_or_dot || set_lhs {
                    scan.uncertain = true;
                    break;
                }
            }
        }
    }
    (out, scan)
}

fn word(t: Option<&Tok>) -> Option<&str> {
    match t {
        Some(Tok::Word(w)) => Some(w),
        _ => None,
    }
}

fn ident(t: Option<&Tok>) -> Option<&str> {
    match t {
        Some(Tok::Word(w) | Tok::Quoted(w)) => Some(w),
        _ => None,
    }
}

fn ident_or_dquoted(t: Option<&Tok>) -> Option<&str> {
    match t {
        Some(Tok::Word(w) | Tok::Quoted(w) | Tok::DQuoted(w)) => Some(w),
        _ => None,
    }
}

/// Matches a bare or backtick-quoted identifier anywhere, or a simple
/// double-quoted identifier when called as a function (`"fn"(...)` under
/// `ANSI_QUOTES`) so string literals in `WHERE col = "row_count"` stay clean.
fn fn_or_ident(toks: &[Tok], idx: usize) -> Option<&str> {
    match toks.get(idx) {
        Some(Tok::Word(w) | Tok::Quoted(w)) => Some(w),
        Some(Tok::DQuoted(w)) if toks.get(idx + 1) == Some(&Tok::Punct(b'(')) => Some(w),
        _ => None,
    }
}

fn any_sysvar_ident(t: Option<&Tok>) -> Option<std::borrow::Cow<'_, str>> {
    match t {
        Some(Tok::Word(w) | Tok::Quoted(w) | Tok::DQuoted(w)) => {
            Some(std::borrow::Cow::Borrowed(w.as_str()))
        }
        Some(Tok::StrBytes(b)) => std::str::from_utf8(b)
            .ok()
            .map(|s| std::borrow::Cow::Owned(s.to_lowercase())),
        _ => None,
    }
}

fn sysvar_at(toks: &[Tok], idx: usize) -> Option<std::borrow::Cow<'_, str>> {
    let Some(Tok::Var(v)) = toks.get(idx) else {
        return None;
    };
    if !v.starts_with("@@") {
        return None;
    }
    if toks.get(idx + 1) == Some(&Tok::Punct(b'.')) {
        return any_sysvar_ident(toks.get(idx + 2));
    }
    if v == "@@" || v.ends_with('.') {
        if v == "@@" && toks.get(idx + 2) == Some(&Tok::Punct(b'.')) {
            return any_sysvar_ident(toks.get(idx + 3));
        }
        return any_sysvar_ident(toks.get(idx + 1));
    }
    Some(std::borrow::Cow::Borrowed(var_name(v)))
}

/// Reads `[db.]table` at `*i`.
fn table_ref(toks: &[Tok], i: &mut usize) -> Option<(Option<String>, String)> {
    let first = ident(toks.get(*i))?;
    if matches!(toks.get(*i), Some(Tok::Word(w)) if is_reserved(w)) {
        return None;
    }
    let first = first.to_owned();
    *i += 1;
    if toks.get(*i) == Some(&Tok::Punct(b'.')) {
        let second = ident(toks.get(*i + 1))?.to_owned();
        *i += 2;
        return Some((Some(first), second));
    }
    Some((None, first))
}

fn is_reserved(w: &str) -> bool {
    matches!(
        w,
        "select" | "where" | "set" | "values" | "value" | "(" | "dual" | "lateral"
    )
}

/// Tables after the first one in a comma join: `FROM a [x], b [y], ...`.
/// Stops at the first token that is not part of the table list.
fn comma_join_tables(toks: &[Tok], mut i: usize) -> Vec<(Option<String>, String)> {
    let mut out = Vec::new();
    loop {
        // Optional alias: `a x` or `a AS x`.
        if word(toks.get(i)) == Some("as") {
            i += 2;
        } else if matches!(toks.get(i), Some(Tok::Word(w)) if !is_clause_word(w)) {
            i += 1;
        }
        if toks.get(i) != Some(&Tok::Punct(b',')) {
            return out;
        }
        i += 1;
        match table_ref(toks, &mut i) {
            Some(t) => out.push(t),
            None => return out,
        }
    }
}

fn is_clause_word(w: &str) -> bool {
    matches!(
        w,
        "where"
            | "join"
            | "inner"
            | "left"
            | "right"
            | "cross"
            | "straight_join"
            | "on"
            | "using"
            | "group"
            | "order"
            | "limit"
            | "for"
            | "lock"
            | "union"
            | "having"
            | "window"
            | "set"
            | "natural"
            | "partition"
            | "use"
            | "force"
            | "ignore"
    )
}

fn uint_to_value(u: u64, negate: bool) -> Option<Value> {
    if negate {
        if u == 1u64 << 63 {
            Some(Value::Literal(i64::MIN))
        } else {
            i64::try_from(u).ok()?.checked_neg().map(Value::Literal)
        }
    } else {
        Some(i64::try_from(u).map_or(Value::Uint(u), Value::Literal))
    }
}

/// Every `col = value` after `WHERE`, in order, counting placeholders, stopping
/// at `;` (end of statement in a multi-statement query).
fn where_points(toks: &[Tok], from: usize) -> Vec<Point> {
    let mut out = Vec::new();
    let mut params_before = toks[..from].iter().filter(|t| **t == Tok::Param).count();
    let mut i = from;
    while i < toks.len() && toks[i] != Tok::Punct(b';') && word(toks.get(i)) != Some("where") {
        if toks[i] == Tok::Param {
            params_before += 1;
        }
        i += 1;
    }
    while i < toks.len() && toks[i] != Tok::Punct(b';') {
        if i + 2 < toks.len()
            && let (Some(col), Tok::Punct(b'='), v) =
                (ident(toks.get(i)), &toks[i + 1], &toks[i + 2])
        {
            let value = match v {
                Tok::Uint(n) if where_equality_end(toks.get(i + 3)) => uint_to_value(*n, false),
                Tok::Punct(b'-') if where_equality_end(toks.get(i + 4)) => match toks.get(i + 3) {
                    Some(Tok::Uint(n)) => uint_to_value(*n, true),
                    _ => None,
                },
                Tok::StrBytes(s) if where_equality_end(toks.get(i + 3)) => {
                    Some(Value::Bytes(s.clone()))
                }
                Tok::Param if where_equality_end(toks.get(i + 3)) => {
                    Some(Value::Param(params_before))
                }
                _ => None,
            };
            if let Some(value) = value {
                out.push(Point {
                    column: col.to_owned(),
                    value,
                });
            }
        }
        if toks[i] == Tok::Param {
            params_before += 1;
        }
        i += 1;
    }
    out
}

fn where_equality_end(tok: Option<&Tok>) -> bool {
    matches!(tok, None | Some(Tok::Punct(b')' | b';')))
        || matches!(
            word(tok),
            Some("and" | "order" | "group" | "having" | "limit" | "for" | "lock" | "union")
        )
}

/// Skips an optional `PARTITION (...)` clause after the table name.
fn skip_partition_clause(toks: &[Tok], mut i: usize) -> usize {
    if word(toks.get(i)) == Some("partition") && toks.get(i + 1) == Some(&Tok::Punct(b'(')) {
        i += 2;
        let mut depth = 1usize;
        while i < toks.len() && depth > 0 {
            match toks[i] {
                Tok::Punct(b'(') => depth += 1,
                Tok::Punct(b')') => depth -= 1,
                _ => {}
            }
            i += 1;
        }
    }
    i
}

/// Parses the first tuple `(v1, v2, ...)` after `VALUES`/`VALUE`, returning
/// `(col_index, value)` for each simple scalar/placeholder expression.
fn parse_values_row(toks: &[Tok], values_kw: usize) -> Vec<(usize, Value)> {
    let mut out = Vec::new();
    if toks.get(values_kw + 1) != Some(&Tok::Punct(b'(')) {
        return out;
    }
    let mut params = toks[..values_kw]
        .iter()
        .filter(|t| **t == Tok::Param)
        .count();
    let mut i = values_kw + 2;
    let mut col = 0usize;
    let mut depth = 0usize;
    let mut simple = true;
    let mut negate = false;
    let mut value: Option<Value> = None;
    while let Some(t) = toks.get(i) {
        match t {
            Tok::Punct(b'(') => {
                depth += 1;
                simple = false;
            }
            Tok::Punct(b')') if depth == 0 => {
                if simple
                    && !negate
                    && let Some(v) = value.take()
                {
                    out.push((col, v));
                }
                break;
            }
            Tok::Punct(b')') => depth -= 1,
            Tok::Punct(b',') if depth == 0 => {
                if simple
                    && !negate
                    && let Some(v) = value.take()
                {
                    out.push((col, v));
                }
                col += 1;
                simple = true;
                negate = false;
                value = None;
            }
            Tok::Punct(b'-') if depth == 0 && value.is_none() && simple && !negate => {
                negate = true;
            }
            Tok::Param => {
                if value.is_none() && simple && !negate {
                    value = Some(Value::Param(params));
                } else {
                    simple = false;
                }
                params += 1;
            }
            Tok::Uint(n) => {
                if value.is_none() && simple {
                    let was_neg = negate;
                    negate = false;
                    match uint_to_value(*n, was_neg) {
                        Some(v) => value = Some(v),
                        None => simple = false,
                    }
                } else {
                    simple = false;
                }
            }
            Tok::StrBytes(s) => {
                if value.is_none() && simple && !negate {
                    value = Some(Value::Bytes(s.clone()));
                } else {
                    simple = false;
                }
            }
            _ => simple = false,
        }
        i += 1;
    }
    out
}

/// Parses comma-separated top-level `[table.]col = simple_val` assignments in
/// `INSERT INTO t SET ... [ON DUPLICATE KEY UPDATE ...]`, rejecting compound
/// expressions, chained `=`, and `CASE WHEN` clauses.
fn parse_set_assignments(toks: &[Tok], set_kw: usize) -> Vec<Point> {
    let mut out = Vec::new();
    let mut params = toks[..set_kw].iter().filter(|t| **t == Tok::Param).count();
    let mut j = set_kw + 1;
    while j < toks.len() && toks[j] != Tok::Punct(b';') && word(toks.get(j)) != Some("on") {
        let start = j;
        let mut depth = 0usize;
        while j < toks.len() && toks[j] != Tok::Punct(b';') {
            if depth == 0 && (toks[j] == Tok::Punct(b',') || word(toks.get(j)) == Some("on")) {
                break;
            }
            match toks[j] {
                Tok::Punct(b'(') => depth += 1,
                Tok::Punct(b')') => depth = depth.saturating_sub(1),
                _ => {}
            }
            j += 1;
        }
        let item = &toks[start..j];
        let item_params = item.iter().filter(|t| **t == Tok::Param).count();
        // Match `[table.]col = <simple value>` with nothing trailing.
        let mut k = 0usize;
        let col = if ident(item.first()).is_some()
            && item.get(1) == Some(&Tok::Punct(b'.'))
            && let Some(c) = ident(item.get(2))
        {
            k = 3;
            Some(c)
        } else if let Some(c) = ident(item.first()) {
            k = 1;
            Some(c)
        } else {
            None
        };
        if let Some(col) = col
            && item.get(k) == Some(&Tok::Punct(b'='))
        {
            let rhs = &item[k + 1..];
            let val = match rhs {
                [Tok::Uint(n)] => uint_to_value(*n, false),
                [Tok::Punct(b'-'), Tok::Uint(n)] => uint_to_value(*n, true),
                [Tok::StrBytes(s)] => Some(Value::Bytes(s.clone())),
                [Tok::Param] => Some(Value::Param(params)),
                _ => None,
            };
            if let Some(value) = val {
                out.push(Point {
                    column: col.to_owned(),
                    value,
                });
            }
        }
        params += item_params;
        if toks.get(j) == Some(&Tok::Punct(b',')) {
            j += 1;
        }
    }
    out
}

/// Parses `INSERT`/`REPLACE` column-value pairs for the first row (or `SET`
/// clause), handling optional `PARTITION (...)` and `ON DUPLICATE KEY UPDATE`.
/// Returns `(named_points, positional_points)`.
fn insert_points(toks: &[Tok], after_table: usize) -> (Vec<Point>, Vec<(usize, Value)>) {
    let i = skip_partition_clause(toks, after_table);
    // Form 1: INSERT INTO t SET c1 = v1, c2 = v2 [ON DUPLICATE KEY UPDATE ...]
    if word(toks.get(i)) == Some("set") {
        return (parse_set_assignments(toks, i), Vec::new());
    }
    // Form 2: INSERT INTO t VALUES|VALUE (...) [ON DUPLICATE KEY UPDATE ...] (no column list)
    if matches!(word(toks.get(i)), Some("values" | "value")) {
        return (Vec::new(), parse_values_row(toks, i));
    }
    // Form 3: INSERT INTO t (c1, c2, ...) VALUES|VALUE (...) [ON DUPLICATE KEY UPDATE ...]
    if toks.get(i) != Some(&Tok::Punct(b'(')) {
        return (Vec::new(), Vec::new());
    }
    let mut cols = Vec::new();
    let mut j = i + 1;
    while let Some(t) = toks.get(j) {
        match t {
            Tok::Punct(b')') => break,
            Tok::Punct(b',') => {}
            _ => cols.push(ident(Some(t)).unwrap_or("").to_owned()),
        }
        j += 1;
    }
    j += 1;
    if !matches!(word(toks.get(j)), Some("values" | "value")) {
        return (Vec::new(), Vec::new());
    }
    let named = parse_values_row(toks, j)
        .into_iter()
        .filter_map(|(idx, value)| {
            let col = cols.get(idx)?;
            if col.is_empty() {
                None
            } else {
                Some(Point {
                    column: col.clone(),
                    value,
                })
            }
        })
        .collect();
    (named, Vec::new())
}

/// If a multi-statement query starts with `BEGIN [PESSIMISTIC|OPTIMISTIC|WORK];`
/// or `START TRANSACTION;`, returns the slice starting at the next statement so
/// the first DML statement inside the transaction can be routed.
fn skip_leading_begin(toks: &[Tok]) -> &[Tok] {
    let after = match word(toks.first()) {
        Some("begin") => {
            if toks.get(1) == Some(&Tok::Punct(b';')) {
                2
            } else if matches!(
                word(toks.get(1)),
                Some("pessimistic" | "optimistic" | "work")
            ) && toks.get(2) == Some(&Tok::Punct(b';'))
            {
                3
            } else {
                return toks;
            }
        }
        Some("start")
            if word(toks.get(1)) == Some("transaction")
                && toks.get(2) == Some(&Tok::Punct(b';')) =>
        {
            3
        }
        _ => return toks,
    };
    if after < toks.len() {
        &toks[after..]
    } else {
        toks
    }
}

fn max_param_index(c: &Classified) -> Option<usize> {
    let mut max: Option<usize> = None;
    let mut observe = |v: &Value| {
        if let Value::Param(i) = *v {
            max = Some(max.map_or(i, |m| m.max(i)));
        }
    };
    if let Some(p) = &c.point {
        observe(&p.value);
    }
    for p in &c.points {
        observe(&p.value);
    }
    for (_, v) in &c.positional_points {
        observe(v);
    }
    max
}

fn is_one_shot_sysvar(name: &str) -> bool {
    matches!(name, "tx_read_ts" | "tx_isolation_one_shot")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OneShotEffect {
    Neutral,
    Arm,
    Consume,
}

fn skip_balanced_parens(toks: &[Tok], i: &mut usize) -> bool {
    if toks.get(*i) != Some(&Tok::Punct(b'(')) {
        return false;
    }
    let mut depth = 0usize;
    while let Some(t) = toks.get(*i) {
        match t {
            Tok::Punct(b'(') => depth += 1,
            Tok::Punct(b')') => {
                depth -= 1;
                if depth == 0 {
                    *i += 1;
                    return true;
                }
            }
            _ => {}
        }
        *i += 1;
    }
    false
}

/// Collects CTE names from a leading `WITH [RECURSIVE] name [(cols)] AS (...)`
/// prefix of `toks`, returning `(cte_names, main_query_offset)`.
fn collect_cte_names(toks: &[Tok]) -> (Vec<&str>, usize) {
    if word(toks.first()) != Some("with") {
        return (Vec::new(), 0);
    }
    let mut i = 1;
    if word(toks.get(i)) == Some("recursive") {
        i += 1;
    }
    let mut names = Vec::new();
    loop {
        let Some(name) = ident(toks.get(i)) else {
            break;
        };
        names.push(name);
        i += 1;
        if toks.get(i) == Some(&Tok::Punct(b'(')) && !skip_balanced_parens(toks, &mut i) {
            break;
        }
        if word(toks.get(i)) != Some("as") {
            break;
        }
        i += 1;
        if word(toks.get(i)) == Some("not") {
            i += 1;
        }
        if word(toks.get(i)) == Some("materialized") {
            i += 1;
        }
        if !skip_balanced_parens(toks, &mut i) {
            break;
        }
        if toks.get(i) == Some(&Tok::Punct(b',')) {
            i += 1;
        } else {
            break;
        }
    }
    (names, i)
}

/// Finds the top-level `FROM` of a `SELECT` slice (at parenthesis depth 0),
/// ignoring `FROM` inside function calls such as `EXTRACT(YEAR FROM NOW())`.
fn top_level_from_pos(toks: &[Tok]) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, t) in toks.iter().enumerate() {
        match t {
            Tok::Punct(b'(') => depth += 1,
            Tok::Punct(b')') => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
            }
            Tok::Word(w) if depth == 0 && w == "from" => return Some(idx),
            Tok::Word(w)
                if depth == 0 && matches!(w.as_str(), "union" | "intersect" | "except") =>
            {
                return None;
            }
            _ => {}
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParenScope {
    Expr,
    SelectHead,
    SelectFrom,
}

fn ends_select_from_clause(w: &str) -> bool {
    matches!(
        w,
        "where"
            | "group"
            | "having"
            | "window"
            | "order"
            | "limit"
            | "union"
            | "intersect"
            | "except"
            | "for"
            | "lock"
            | "into"
    )
}

/// Whether `toks` contains any `SELECT ... FROM <table_ref>` (or `TABLE <table_ref>`)
/// that resolves a real table rather than `DUAL` or a CTE defined in `WITH`.
/// `FROM` inside scalar expressions (`EXTRACT(YEAR FROM NOW())`, `TRIM(... FROM ...)`,
/// `SUBSTRING(... FROM ...)`) runs in `ParenScope::Expr` and is ignored.
fn select_reads_real_table(toks: &[Tok], outer_ctes: &[&str]) -> bool {
    let mut ctes: Vec<&str> = outer_ctes.to_vec();
    // Also record any nested `WITH` CTE names introduced inside subqueries.
    for (idx, t) in toks.iter().enumerate() {
        if word(Some(t)) == Some("with") && idx > 0 {
            let (inner, _) = collect_cte_names(&toks[idx..]);
            ctes.extend(inner);
        }
    }
    let is_real_table = |mut pos: usize| -> bool {
        while toks.get(pos) == Some(&Tok::Punct(b'(')) {
            pos += 1;
        }
        table_ref(toks, &mut pos)
            .is_some_and(|(db, tbl)| !(db.is_none() && ctes.contains(&tbl.as_str())))
    };
    let mut scopes = vec![ParenScope::Expr];
    let mut i = 0;
    while i < toks.len() {
        let cur_scope = *scopes.last().unwrap_or(&ParenScope::Expr);
        match &toks[i] {
            Tok::Punct(b'(') => {
                // Keep `SelectFrom` inside parenthesized table references
                // (`FROM (t2)`, `FROM (cte JOIN t2 ON ...)`); derived subqueries
                // (`FROM (SELECT ...)`) immediately overwrite the pushed scope
                // with `SelectHead`, while `ON (...)` / `USING (...)` push `Expr`.
                let prev_starts_table_ref = i > 0
                    && cur_scope == ParenScope::SelectFrom
                    && (matches!(toks.get(i - 1), Some(Tok::Punct(b',' | b'(')))
                        || matches!(
                            word(toks.get(i - 1)),
                            Some("from" | "join" | "straight_join")
                        ));
                scopes.push(if prev_starts_table_ref {
                    ParenScope::SelectFrom
                } else {
                    ParenScope::Expr
                });
            }
            Tok::Punct(b')') => {
                if scopes.len() > 1 {
                    scopes.pop();
                }
            }
            Tok::Word(w) if w == "select" => {
                if let Some(last) = scopes.last_mut() {
                    *last = ParenScope::SelectHead;
                }
            }
            Tok::Word(w)
                if w == "table"
                    && cur_scope == ParenScope::Expr
                    && (i == 0
                        || toks.get(i - 1) == Some(&Tok::Punct(b'('))
                        || matches!(
                            word(toks.get(i - 1)),
                            Some("union" | "intersect" | "except" | "all" | "distinct")
                        )) =>
            {
                if is_real_table(i + 1) {
                    return true;
                }
            }
            Tok::Word(w) if w == "from" && cur_scope == ParenScope::SelectHead => {
                if let Some(last) = scopes.last_mut() {
                    *last = ParenScope::SelectFrom;
                }
                if is_real_table(i + 1) {
                    return true;
                }
            }
            Tok::Word(w)
                if matches!(w.as_str(), "join" | "straight_join")
                    && cur_scope == ParenScope::SelectFrom =>
            {
                if is_real_table(i + 1) {
                    return true;
                }
            }
            Tok::Punct(b',') if cur_scope == ParenScope::SelectFrom => {
                if is_real_table(i + 1) {
                    return true;
                }
            }
            Tok::Word(w) if cur_scope == ParenScope::SelectFrom && ends_select_from_clause(w) => {
                if let Some(last) = scopes.last_mut() {
                    *last = ParenScope::Expr;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn is_clear_rhs(rhs: &[Tok]) -> bool {
    matches!(rhs, [Tok::StrBytes(b)] if b.is_empty())
        || matches!(rhs, [Tok::Word(w)] if matches!(w.as_str(), "null" | "default"))
}

fn set_stmt_one_shot_effect(stmt: &[Tok]) -> OneShotEffect {
    if word(stmt.get(1)) == Some("transaction") {
        return OneShotEffect::Arm;
    }
    if word(stmt.get(1)) == Some("session")
        && word(stmt.get(2)) == Some("transaction")
        && stmt.iter().any(|t| word(Some(t)) == Some("as"))
    {
        return OneShotEffect::Arm;
    }
    let mut effect = OneShotEffect::Neutral;
    let body = &stmt[1..];
    let mut start = 0usize;
    let mut depth = 0usize;
    for idx in 0..=body.len() {
        let at_end = idx == body.len();
        if !at_end {
            match body[idx] {
                Tok::Punct(b'(') => depth += 1,
                Tok::Punct(b')') => depth = depth.saturating_sub(1),
                Tok::Punct(b',') if depth == 0 => {}
                _ => continue,
            }
            if body[idx] != Tok::Punct(b',') || depth != 0 {
                continue;
            }
        }
        let assign = &body[start..idx];
        start = idx + 1;
        if assign.is_empty() {
            continue;
        }
        let Some(eq) = assign.iter().position(|t| *t == Tok::Punct(b'=')) else {
            continue;
        };
        let lhs = &assign[..eq];
        let rhs = &assign[eq + 1..];
        let global_scope = matches!(
            word(lhs.first()),
            Some("global" | "persist" | "persist_only")
        );
        let sysvar = if global_scope {
            None
        } else if matches!(word(lhs.first()), Some("session" | "local")) {
            ident_or_dquoted(lhs.get(1))
        } else if let Some(Tok::Var(v)) = lhs.first() {
            v.strip_prefix("@@").and_then(|rest| {
                (!rest.starts_with("global.") && !rest.starts_with("persist.")).then(|| {
                    rest.strip_prefix("session.")
                        .or_else(|| rest.strip_prefix("local."))
                        .unwrap_or(rest)
                })
            })
        } else {
            ident_or_dquoted(lhs.first())
        };
        if let Some(name) = sysvar
            && is_one_shot_sysvar(name)
        {
            effect = if is_clear_rhs(rhs) {
                OneShotEffect::Consume
            } else {
                OneShotEffect::Arm
            };
            continue;
        }
        if sysvar == Some("tidb_snapshot") && !rhs.is_empty() && !is_clear_rhs(rhs) {
            // Setting a non-empty `tidb_snapshot` clears `TxnReadTS` in TiDB.
            effect = OneShotEffect::Consume;
            continue;
        }
        if select_reads_real_table(rhs, &[]) {
            effect = OneShotEffect::Consume;
        }
    }
    effect
}

fn stmt_one_shot_effect(stmt: &[Tok]) -> OneShotEffect {
    if stmt.is_empty() {
        return OneShotEffect::Neutral;
    }
    let mut lead = 0usize;
    while stmt.get(lead) == Some(&Tok::Punct(b'(')) {
        lead += 1;
    }
    if lead == 0 {
        match word(stmt.first()) {
            Some("set") => return set_stmt_one_shot_effect(stmt),
            Some("begin")
                if stmt.len() == 1
                    || (stmt.len() == 2
                        && matches!(
                            word(stmt.get(1)),
                            Some("pessimistic" | "optimistic" | "work")
                        )) =>
            {
                return OneShotEffect::Consume;
            }
            Some("start") if word(stmt.get(1)) == Some("transaction") => {
                return OneShotEffect::Consume;
            }
            Some("insert" | "replace" | "update" | "delete") => {
                return OneShotEffect::Consume;
            }
            Some("load") if word(stmt.get(1)) == Some("data") => {
                return OneShotEffect::Consume;
            }
            Some("execute") if ident_or_dquoted(stmt.get(1)).is_some() => {
                return OneShotEffect::Consume;
            }
            Some("explain" | "do") => {
                return if select_reads_real_table(&stmt[1..], &[]) {
                    OneShotEffect::Consume
                } else {
                    OneShotEffect::Neutral
                };
            }
            _ => {}
        }
    }
    let inner = &stmt[lead..];
    if matches!(word(inner.first()), Some("select" | "with" | "table")) {
        let (ctes, main_rel) = collect_cte_names(inner);
        let mut m = main_rel;
        while inner.get(m) == Some(&Tok::Punct(b'(')) {
            m += 1;
        }
        if matches!(
            word(inner.get(m)),
            Some("insert" | "replace" | "update" | "delete")
        ) || select_reads_real_table(inner, &ctes)
        {
            return OneShotEffect::Consume;
        }
    }
    OneShotEffect::Neutral
}

fn batch_one_shot_flags(toks: &[Tok]) -> (bool, bool) {
    let mut effect = OneShotEffect::Neutral;
    for stmt in toks.split(|t| *t == Tok::Punct(b';')) {
        match stmt_one_shot_effect(stmt) {
            OneShotEffect::Neutral => {}
            next => effect = next,
        }
    }
    (
        effect == OneShotEffect::Arm,
        effect == OneShotEffect::Consume,
    )
}

/// The statement that starts the same transaction as `BEGIN` statement
/// `stmt` on another server (see `Classified::handoff_begin`), for the forms
/// whose meaning a transaction handoff preserves.
fn handoff_begin(stmt: &[Tok], uncertain: bool) -> Option<&'static str> {
    if uncertain {
        return None;
    }
    let mut words = Vec::with_capacity(stmt.len());
    for t in stmt {
        words.push(word(Some(t))?);
    }
    match words.as_slice() {
        ["begin"] => Some("BEGIN"),
        ["begin", "pessimistic"] => Some("BEGIN PESSIMISTIC"),
        ["begin", "optimistic"] => Some("BEGIN OPTIMISTIC"),
        ["start", "transaction"]
        | ["start", "transaction", "read", "write"]
        | ["start", "transaction", "with", "consistent", "snapshot"] => Some("START TRANSACTION"),
        _ => None,
    }
}

/// A batch is routed as a unit using the original database. For subsequent
/// commands look back from the end, stopping at anything that could have
/// cleared or replaced the database selected by an earlier USE.
fn batch_use_db(toks: &[Tok]) -> Option<String> {
    for stmt in toks.rsplit(|t| *t == Tok::Punct(b';')) {
        match (word(stmt.first()), word(stmt.get(1))) {
            (Some("use"), _) if stmt.len() == 2 => return ident(stmt.get(1)).map(str::to_owned),
            (Some("use"), _)
            | (Some("drop"), Some("database" | "schema"))
            | (Some("set"), Some("session_states")) => return None,
            _ => {}
        }
    }
    None
}

/// Name of a variable token without `@`/`@@` and an optional
/// `global.`/`session.`/`local.` scope, lower-cased.
fn var_name(v: &str) -> &str {
    let rest = v.trim_start_matches('@');
    ["global.", "session.", "local."]
        .iter()
        .find_map(|scope| rest.strip_prefix(scope))
        .unwrap_or(rest)
}

/// Read-only session variables describing the previous statement on this
/// connection (`TiDB` `sysvar.go`): warnings, errors, plan cache, binding,
/// allocator use, last query and plan replayer token.
fn reads_prev_stmt_var(name: &str) -> bool {
    matches!(name, "warning_count" | "error_count")
        || name.starts_with("last_plan_from_")
        || name.starts_with("last_sql_")
        || matches!(
            name,
            "tidb_last_query_info" | "tidb_last_plan_replayer_token"
        )
}

/// Variables that survive later statements of the same command (last
/// transaction, last DDL, the router's `FOUND_ROWS()` carrier).
fn reads_prev_txn_var(name: &str) -> bool {
    matches!(
        name,
        "tidb_last_txn_info" | "tidb_last_ddl_info" | "tidb_one_found_rows"
    ) || (name.starts_with("tidb_last_") && !reads_prev_stmt_var(name))
}

/// Classifies one SQL command.
#[allow(clippy::too_many_lines)] // One arm per statement kind.
pub fn classify(sql: &[u8]) -> Classified {
    let (toks, scan) = tokenize(sql, 4096);
    let has_var = toks.iter().any(|t| matches!(t, Tok::Var(_)));
    let mentions = |names: &[&str]| {
        toks.iter()
            .any(|t| ident(Some(t)).is_some_and(|w| names.contains(&w)))
    };
    let calls_or_mentions = |slice: &[Tok], names: &[&str]| {
        (0..slice.len()).any(|idx| fn_or_ident(slice, idx).is_some_and(|w| names.contains(&w)))
    };
    let any_sysvar = |slice: &[Tok], pred: fn(&str) -> bool| {
        (0..slice.len()).any(|idx| sysvar_at(slice, idx).is_some_and(|name| pred(&name)))
    };
    let session_fn = calls_or_mentions(
        &toks,
        &[
            "last_insert_id",
            "found_rows",
            "row_count",
            "get_lock",
            "release_lock",
            "release_all_locks",
            "nextval",
            "setval",
        ],
    );
    // A multi-statement query: only the first statement is classified, so
    // assume the others change session state.
    let separator = toks.iter().position(|t| *t == Tok::Punct(b';'));
    let multi = separator
        .is_some_and(|i| i + 1 < toks.len() || scan.first_exec.is_some_and(|offset| offset > i));
    let leading_exec = scan
        .first_exec
        .is_some_and(|offset| offset <= separator.unwrap_or(toks.len()));
    let stmt_toks = if multi && !leading_exec {
        skip_leading_begin(&toks)
    } else {
        toks.as_slice()
    };
    let skipped_begin = stmt_toks.len() < toks.len();
    let first_end = stmt_toks
        .iter()
        .position(|t| *t == Tok::Punct(b';'))
        .unwrap_or(stmt_toks.len());
    let first_stmt = &stmt_toks[..first_end];
    // `FOUND_ROWS()` is NOT overwritten by DML statements (INSERT/UPDATE/DELETE)
    // in TiDB, so check it across the entire multi-statement batch; `ROW_COUNT()`
    // and warnings/errors are reset on every statement so only `first_stmt`
    // depends on the prior command.
    // Unparsed SQL may hide a previous-result reader or a second statement.
    // Keep the whole command on this connection in either case.
    // Variables that report an earlier command's outcome (`TiDB` keeps them
    // per connection and resets most of them on every statement) are matched
    // by name after removing the `@@` scope, whatever quoting the client used.
    let sets_found_rows = toks.split(|t| *t == Tok::Punct(b';')).any(|st| {
        word(st.first()) == Some("set")
            && st
                .iter()
                .any(|t| ident_or_dquoted(Some(t)) == Some("tidb_one_found_rows"))
    });
    let prev_dependent = scan.uncertain
        || calls_or_mentions(&toks, &["found_rows", "tidb_one_found_rows"])
        || sets_found_rows
        || any_sysvar(&toks, reads_prev_txn_var)
        || calls_or_mentions(first_stmt, &["row_count"])
        || any_sysvar(first_stmt, reads_prev_stmt_var)
        || (word(first_stmt.first()) == Some("show")
            && matches!(
                word(first_stmt.get(1)),
                Some("warnings" | "errors" | "count")
            ));
    let may_change_parse_context = scan.uncertain || batch_may_change_parse_context(&toks);
    let mut c = Classified {
        kind: Kind::Other,
        table: None,
        point: None,
        points: Vec::new(),
        positional_points: Vec::new(),
        max_param: None,
        join_tables: Vec::new(),
        multi,
        dirty: true,
        may_change_parse_context,
        may_prepare: scan.uncertain || mentions(&["prepare", "session_states"]),
        use_db: if multi && !scan.uncertain {
            batch_use_db(&toks)
        } else {
            None
        },
        drop_db: None,
        prev_dependent,
        one_shot_txn: false,
        consumes_one_shot: false,
        kill: None,
        handoff_begin: None,
    };
    let finalize_one_shot = |c: &mut Classified| {
        if !multi {
            match c.kind {
                Kind::Select if c.table.is_some() => {
                    c.consumes_one_shot = true;
                    return;
                }
                Kind::Insert | Kind::Update | Kind::Delete | Kind::Begin => {
                    c.consumes_one_shot = true;
                    return;
                }
                Kind::Commit | Kind::Rollback | Kind::Use | Kind::Kill => return,
                Kind::Select | Kind::Other => {}
            }
        }
        let (arm, consume) = batch_one_shot_flags(&toks);
        c.one_shot_txn = arm;
        c.consumes_one_shot = consume;
    };
    let first = match stmt_toks.first() {
        Some(Tok::Word(w)) => w.as_str(),
        Some(Tok::Punct(b'(')) => "(",
        _ => {
            finalize_one_shot(&mut c);
            return c;
        }
    };
    match first {
        "begin"
            if !skipped_begin
                && !multi
                && (first_stmt.len() == 1
                    || matches!(
                        word(first_stmt.get(1)),
                        Some("pessimistic" | "optimistic" | "work")
                    )) =>
        {
            c.kind = Kind::Begin;
            c.handoff_begin = handoff_begin(first_stmt, scan.uncertain);
        }
        "start" if !skipped_begin && !multi && word(first_stmt.get(1)) == Some("transaction") => {
            c.kind = Kind::Begin;
            c.handoff_begin = handoff_begin(first_stmt, scan.uncertain);
        }
        "kill" if !multi && !scan.uncertain => {
            let mut i = 1;
            let tidb = word(stmt_toks.get(i)) == Some("tidb");
            if tidb {
                i += 1;
            }
            let query = word(stmt_toks.get(i)) == Some("query");
            if query || word(stmt_toks.get(i)) == Some("connection") {
                i += 1;
            }
            if let (Some(Tok::Uint(id)), true) = (stmt_toks.get(i), stmt_toks.len() == i + 1) {
                c.kind = Kind::Kill;
                c.kill = Some(Kill {
                    query,
                    tidb,
                    id: *id,
                });
            }
            return c;
        }
        "commit" if !multi => c.kind = Kind::Commit,
        "rollback" if !multi && !mentions(&["savepoint", "to"]) => {
            c.kind = Kind::Rollback;
        }
        "use" if !multi => {
            c.kind = Kind::Use;
            if !scan.uncertain && first_stmt.len() == 2 {
                c.use_db = ident(first_stmt.get(1)).map(str::to_owned);
            }
            return c;
        }
        "drop" if !multi && matches!(word(first_stmt.get(1)), Some("database" | "schema")) => {
            let db_idx = if word(first_stmt.get(2)) == Some("if")
                && word(first_stmt.get(3)) == Some("exists")
            {
                4
            } else {
                2
            };
            if first_stmt.len() == db_idx + 1 {
                c.drop_db = ident(first_stmt.get(db_idx)).map(str::to_owned);
            }
            finalize_one_shot(&mut c);
            return c;
        }
        "select" | "with" | "(" => {
            c.kind = Kind::Select;
            if first_stmt.iter().any(|t| word(Some(t)) == Some("into")) {
                finalize_one_shot(&mut c);
                return c;
            }
            let mut lead = 0usize;
            while first_stmt.get(lead) == Some(&Tok::Punct(b'(')) {
                lead += 1;
            }
            let (cte_names, main_rel) = collect_cte_names(&first_stmt[lead..]);
            let mut main_start = lead + main_rel;
            while first_stmt.get(main_start) == Some(&Tok::Punct(b'(')) {
                main_start += 1;
            }
            if let Some(rel_from) = top_level_from_pos(&first_stmt[main_start..]) {
                let mut i = main_start + rel_from + 1;
                c.table = table_ref(first_stmt, &mut i)
                    .filter(|(db, tbl)| !(db.is_none() && cte_names.contains(&tbl.as_str())));
                if c.table.is_some() {
                    c.join_tables = comma_join_tables(first_stmt, i)
                        .into_iter()
                        .filter(|(db, tbl)| !(db.is_none() && cte_names.contains(&tbl.as_str())))
                        .collect();
                    c.points = where_points(first_stmt, i);
                    c.point = c.points.first().cloned();
                }
            }
        }
        "update" => {
            c.kind = Kind::Update;
            let mut i = 1;
            while matches!(word(first_stmt.get(i)), Some("low_priority" | "ignore")) {
                i += 1;
            }
            c.table = table_ref(first_stmt, &mut i);
            if c.table.is_some() {
                c.points = where_points(first_stmt, i);
                c.point = c.points.first().cloned();
            }
        }
        "delete" => {
            c.kind = Kind::Delete;
            if let Some(pos) = first_stmt
                .iter()
                .position(|t| word(Some(t)) == Some("from"))
            {
                let mut i = pos + 1;
                c.table = table_ref(first_stmt, &mut i);
                if c.table.is_some() {
                    c.points = where_points(first_stmt, i);
                    c.point = c.points.first().cloned();
                }
            }
        }
        "insert" | "replace" => {
            c.kind = Kind::Insert;
            let mut i = 1;
            while matches!(
                word(first_stmt.get(i)),
                Some("low_priority" | "delayed" | "high_priority" | "ignore" | "into")
            ) {
                i += 1;
            }
            c.table = table_ref(first_stmt, &mut i);
            if c.table.is_some() {
                let (named, positional) = insert_points(first_stmt, i);
                c.point = named
                    .iter()
                    .find(|p| p.column == "id")
                    .or_else(|| named.first())
                    .cloned();
                c.points = named;
                c.positional_points = positional;
            }
        }
        _ => {
            finalize_one_shot(&mut c);
            return c;
        }
    }
    c.max_param = max_param_index(&c);
    c.dirty = has_var || session_fn || multi || scan.uncertain;
    finalize_one_shot(&mut c);
    c
}

/// All `column = value` candidates of an INSERT, for the router to match
/// against the real primary key name.
#[must_use]
pub fn insert_candidates(sql: &[u8]) -> Vec<(String, Value)> {
    let c = classify(sql);
    if c.kind != Kind::Insert {
        return Vec::new();
    }
    c.points.into_iter().map(|p| (p.column, p.value)).collect()
}

fn batch_may_change_parse_context(toks: &[Tok]) -> bool {
    let mut has_stmt = false;
    for sub in toks.split(|t| *t == Tok::Punct(b';')) {
        if sub.is_empty() {
            continue;
        }
        has_stmt = true;
        let first = match sub.first() {
            Some(Tok::Word(w)) => w.as_str(),
            Some(Tok::Punct(b'(')) => "(",
            _ => return true,
        };
        match first {
            "select" | "with" | "(" => {
                if sub.iter().any(|t| word(Some(t)) == Some("into")) {
                    return true;
                }
            }
            "insert" | "replace" | "update" | "delete" | "begin" | "start" | "commit"
            | "rollback" => {}
            _ => return true,
        }
    }
    !has_stmt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::unnecessary_wraps)] // Compared with `Classified::table`.
    fn t(db: Option<&str>, name: &str) -> Option<(Option<String>, String)> {
        Some((db.map(str::to_owned), name.to_owned()))
    }

    #[test]
    fn tpcc_first_statements() {
        let pt = |c: &str, i: usize| Point {
            column: c.into(),
            value: Value::Param(i),
        };
        // New-Order: the partition column is on the second table of the join.
        let c = classify(
            b"SELECT c_discount, c_last, c_credit, w_tax FROM customer, warehouse WHERE w_id = ? AND c_w_id = w_id AND c_d_id = ? AND c_id = ?",
        );
        assert_eq!(c.table, t(None, "customer"));
        assert_eq!(c.join_tables, vec![(None, "warehouse".to_owned())]);
        assert_eq!(
            c.points,
            vec![pt("w_id", 0), pt("c_d_id", 1), pt("c_id", 2)]
        );
        // Payment: placeholders in SET come before the WHERE ones.
        let c = classify(b"UPDATE district SET d_ytd = d_ytd + ? WHERE d_w_id = ? AND d_id = ?");
        assert_eq!(c.table, t(None, "district"));
        assert_eq!(c.points, vec![pt("d_w_id", 1), pt("d_id", 2)]);
        assert_eq!(c.point, Some(pt("d_w_id", 1)));
        // Delivery, Stock-Level, Order-Status.
        let c = classify(b"SELECT no_o_id FROM new_order WHERE no_w_id = ? AND no_d_id = ? ORDER BY no_o_id ASC LIMIT 1 FOR UPDATE");
        assert_eq!(c.points, vec![pt("no_w_id", 0), pt("no_d_id", 1)]);
        assert!(c.join_tables.is_empty());
        let c = classify(b"SELECT d_next_o_id FROM district WHERE d_w_id = ? AND d_id = ?");
        assert_eq!(c.points, vec![pt("d_w_id", 0), pt("d_id", 1)]);
        let c = classify(b"SELECT count(c_id) namecnt FROM customer WHERE c_w_id = ? AND c_d_id = ? AND c_last = ?");
        assert_eq!(
            c.points,
            vec![pt("c_w_id", 0), pt("c_d_id", 1), pt("c_last", 2)]
        );
        // Aliases and a qualified second table.
        let c = classify(b"SELECT 1 FROM a x, db2.b AS y, c WHERE y.k = 3");
        assert_eq!(
            c.join_tables,
            vec![
                (Some("db2".to_owned()), "b".to_owned()),
                (None, "c".to_owned())
            ]
        );
        // An explicit JOIN is not a comma join.
        let c = classify(b"SELECT 1 FROM a JOIN b ON a.id = b.id WHERE a.id = 1");
        assert!(c.join_tables.is_empty());
    }

    #[test]
    fn sysbench_statements() {
        let c = classify(b"SELECT c FROM sbtest7 WHERE id=?");
        assert_eq!(c.kind, Kind::Select);
        assert_eq!(c.table, t(None, "sbtest7"));
        assert_eq!(
            c.point,
            Some(Point {
                column: "id".into(),
                value: Value::Param(0)
            })
        );
        assert!(!c.dirty);

        let c = classify(b"UPDATE sbtest3 SET k=k+1 WHERE id=?");
        assert_eq!(c.table, t(None, "sbtest3"));
        assert_eq!(
            c.point,
            Some(Point {
                column: "id".into(),
                value: Value::Param(0)
            })
        );

        let c = classify(b"UPDATE sbtest3 SET c=? WHERE id=?");
        assert_eq!(
            c.point,
            Some(Point {
                column: "id".into(),
                value: Value::Param(1)
            })
        );

        let c = classify(b"DELETE FROM `test`.`sbtest2` WHERE id = 42");
        assert_eq!(c.table, t(Some("test"), "sbtest2"));
        assert_eq!(
            c.point,
            Some(Point {
                column: "id".into(),
                value: Value::Literal(42)
            })
        );

        let c = classify(b"INSERT INTO sbtest9 (id, k, c, pad) VALUES (?, ?, ?, ?)");
        assert_eq!(c.kind, Kind::Insert);
        assert_eq!(c.table, t(None, "sbtest9"));
        assert_eq!(
            c.point,
            Some(Point {
                column: "id".into(),
                value: Value::Param(0)
            })
        );

        let c = classify(b"SELECT id, k, c, pad FROM sbtest1 WHERE k IN (?, ?, ?)");
        assert_eq!(c.table, t(None, "sbtest1"));
        assert_eq!(c.point, None);

        let c = classify(b"SELECT c FROM sbtest1 WHERE id BETWEEN ? AND ? ORDER BY c");
        assert_eq!(c.point, None);
    }

    #[test]
    fn transactions_and_state() {
        assert_eq!(classify(b"BEGIN").kind, Kind::Begin);
        assert_eq!(classify(b"begin pessimistic").kind, Kind::Begin);
        assert_eq!(classify(b"START TRANSACTION READ ONLY").kind, Kind::Begin);
        assert_eq!(classify(b"COMMIT").kind, Kind::Commit);
        assert_eq!(classify(b"ROLLBACK").kind, Kind::Rollback);
        assert_eq!(classify(b"ROLLBACK TO SAVEPOINT a").kind, Kind::Other);
        assert!(classify(b"SET @a = 1").dirty);
        assert!(classify(b"SELECT @a := c FROM t WHERE id = 1").dirty);
        assert!(classify(b"SELECT LAST_INSERT_ID()").dirty);
        let u = classify(b"use `test_ta`");
        assert_eq!(u.kind, Kind::Use);
        assert_eq!(u.use_db.as_deref(), Some("test_ta"));
        assert!(!classify(b"/* hint */ select 1 from t where id = 1").dirty);
        assert!(classify(b"SELECT v FROM t WHERE id = 1; SET SESSION sql_mode = ''").dirty);
        assert!(!classify(b"SELECT v FROM t WHERE id = 1;").dirty);
        assert!(classify(b"SELECT NEXTVAL(s) FROM t WHERE id = 1").dirty);
    }

    #[test]
    fn begin_forms() {
        for sql in [
            "BEGIN",
            "BEGIN;",
            "begin pessimistic",
            "BEGIN OPTIMISTIC",
            "START TRANSACTION",
            "/* comment */ START TRANSACTION;",
            "START TRANSACTION READ WRITE",
            "START TRANSACTION READ ONLY",
            "START TRANSACTION WITH CONSISTENT SNAPSHOT",
            "START TRANSACTION /*!40100 WITH CONSISTENT SNAPSHOT */",
            "START TRANSACTION READ ONLY AS OF TIMESTAMP ?",
        ] {
            let c = classify(sql.as_bytes());
            assert_eq!(c.kind, Kind::Begin, "{sql}");
            assert!(c.consumes_one_shot, "{sql}");
        }
        // An executable comment in the leading BEGIN keeps the batch whole; one in a
        // later statement does not stop the batch from routing by that statement.
        let snap_batch =
            classify(b"START TRANSACTION /*!40100 WITH CONSISTENT SNAPSHOT */; SELECT * FROM t1");
        assert_eq!(snap_batch.kind, Kind::Other);
        assert_eq!(snap_batch.table, None);
        let hint_batch = classify(b"BEGIN; SELECT /*!40001 SQL_NO_CACHE */ * FROM t1 WHERE id = 1");
        assert_eq!(hint_batch.kind, Kind::Select);
        assert_eq!(hint_batch.table, t(None, "t1"));
        let as_of =
            classify(b"START TRANSACTION READ ONLY AS OF TIMESTAMP NOW() - INTERVAL 5 SECOND");
        assert_eq!(as_of.kind, Kind::Begin);
        assert!(!as_of.dirty);
    }

    #[test]
    fn handoff_begin_forms() {
        for (sql, begin) in [
            ("BEGIN", Some("BEGIN")),
            ("begin;", Some("BEGIN")),
            ("/* c */ BEGIN PESSIMISTIC", Some("BEGIN PESSIMISTIC")),
            ("BEGIN OPTIMISTIC", Some("BEGIN OPTIMISTIC")),
            ("START TRANSACTION", Some("START TRANSACTION")),
            ("start transaction read write", Some("START TRANSACTION")),
            (
                "START TRANSACTION WITH CONSISTENT SNAPSHOT",
                Some("START TRANSACTION"),
            ),
            ("BEGIN WORK", None),
            ("START TRANSACTION READ ONLY", None),
            ("START TRANSACTION READ ONLY AS OF TIMESTAMP ?", None),
            (
                "START TRANSACTION /*!40100 WITH CONSISTENT SNAPSHOT */",
                None,
            ),
            ("BEGIN /*T! PESSIMISTIC */", None),
            ("START TRANSACTION WITH CAUSAL CONSISTENCY ONLY", None),
        ] {
            assert_eq!(classify(sql.as_bytes()).handoff_begin, begin, "{sql}");
        }
        assert_eq!(classify(b"BEGIN; SELECT 1").handoff_begin, None);
        assert_eq!(classify(b"SELECT 1").handoff_begin, None);
    }

    #[test]
    fn opaque_batches_do_not_move_after_begin() {
        for sql in [
            "BEGIN; /*!40101 UPDATE t SET v=1 */",
            "BEGIN; /*T! UPDATE t SET v=1 */",
            "BEGIN; /*!40101 UPDATE t SET v=1 */;",
        ] {
            let c = classify(sql.as_bytes());
            assert!(c.multi && c.dirty, "{sql}");
            assert_eq!(c.handoff_begin, None, "{sql}");
        }
        assert_eq!(
            classify(b"BEGIN; /* comment */").handoff_begin,
            Some("BEGIN")
        );
        assert!(!classify(b"SELECT '; /*! */' FROM t; -- comment").prev_dependent);
        // In TiDB two minus signs begin a comment only before whitespace or EOF.
        assert!(classify(b"UPDATE t SET v=v--1; COMMIT").multi);
        assert!(!classify(b"UPDATE t SET v=v -- 1; COMMIT").multi);
        assert!(classify(b"SELECT * FROM t /*! WHERE FOUND_ROWS() > 0 */").prev_dependent);
        assert!(classify(br"SELECT * FROM t WHERE a='\'; COMMIT; -- '").prev_dependent);
        let long = format!(
            "SELECT * FROM t WHERE id IN ({}1); COMMIT",
            "1,".repeat(2100)
        );
        assert!(classify(long.as_bytes()).prev_dependent);
    }

    #[test]
    fn one_shot_transaction_sets() {
        assert!(
            classify(b"SET TRANSACTION READ ONLY AS OF TIMESTAMP '2026-01-01 00:00:00'")
                .one_shot_txn
        );
        assert!(classify(b"SET TRANSACTION ISOLATION LEVEL READ COMMITTED").one_shot_txn);
        assert!(
            classify(
                b"SET SESSION TRANSACTION READ ONLY AS OF TIMESTAMP NOW() - INTERVAL 2 SECOND"
            )
            .one_shot_txn
        );
        assert!(classify(b"SET @@tx_read_ts = '2026-01-01 00:00:00'").one_shot_txn);
        assert!(classify(b"SET @@session.tx_read_ts = '2026-01-01 00:00:00'").one_shot_txn);
        assert!(classify(b"SET SESSION tx_read_ts = '2026-01-01 00:00:00'").one_shot_txn);
        assert!(classify(b"SET tx_isolation_one_shot = 'READ-COMMITTED'").one_shot_txn);
        assert!(
            classify(b"SELECT 1; SET TRANSACTION READ ONLY AS OF TIMESTAMP '2026-01-01 00:00:00'")
                .one_shot_txn
        );
        assert!(!classify(b"SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED").one_shot_txn);
        assert!(!classify(b"SET GLOBAL TRANSACTION ISOLATION LEVEL READ COMMITTED").one_shot_txn);
        assert!(!classify(b"SET @tx_read_ts = '2026-01-01 00:00:00'").one_shot_txn);
        assert!(!classify(b"SELECT tx_read_ts FROM t WHERE id = 1").one_shot_txn);
    }

    #[test]
    fn one_shot_consumption_and_from_depth() {
        // Scalar `FROM` inside function calls neither invents a table nor consumes `tx_read_ts`.
        let extract = classify(b"SELECT EXTRACT(YEAR FROM NOW())");
        assert_eq!(extract.kind, Kind::Select);
        assert_eq!(extract.table, None);
        assert!(!extract.consumes_one_shot);
        assert!(
            !classify(b"SELECT TRIM(BOTH 'x' FROM 'xxx'), SUBSTRING((SELECT 1) FROM 2)")
                .consumes_one_shot
        );

        // A real `FROM` after `EXTRACT(... FROM ...)` still routes to the physical table.
        let extract_tbl = classify(b"SELECT EXTRACT(YEAR FROM ts), v FROM t1 WHERE id = 7");
        assert_eq!(extract_tbl.table, t(None, "t1"));
        assert_eq!(
            extract_tbl.point,
            Some(Point {
                column: "id".into(),
                value: Value::Literal(7),
            })
        );
        assert!(extract_tbl.consumes_one_shot);

        // Tableless CTEs leave `tx_read_ts` armed and do not pollute `table` with CTE aliases.
        let cte_no_tbl = classify(b"WITH cte AS (SELECT 1) SELECT * FROM cte");
        assert_eq!(cte_no_tbl.table, None);
        assert!(!cte_no_tbl.consumes_one_shot);
        assert!(
            !classify(b"WITH c1 AS (SELECT 1), c2 AS (SELECT * FROM c1) SELECT * FROM c2")
                .consumes_one_shot
        );

        // CTEs, derived tables, parenthesized SELECTs, and UNIONs that touch a real table consume.
        assert!(
            classify(b"WITH cte AS (SELECT v FROM t2 WHERE id = 5) SELECT * FROM cte")
                .consumes_one_shot
        );
        assert!(
            classify(b"WITH cte AS (SELECT 1) SELECT * FROM cte JOIN t2 ON 1 = 1")
                .consumes_one_shot
        );
        assert!(
            classify(b"WITH cte AS (SELECT 1) SELECT * FROM cte STRAIGHT_JOIN t2")
                .consumes_one_shot
        );
        assert!(classify(b"SELECT * FROM (t2)").consumes_one_shot);
        assert!(
            classify(b"WITH cte AS (SELECT 1) SELECT * FROM (cte JOIN t2 ON (1 = 1))")
                .consumes_one_shot
        );
        assert!(
            !classify(
                b"WITH c1 AS (SELECT 1), c2 AS (SELECT 2) SELECT * FROM (c1 JOIN c2 ON (1, 2) = (1, 2))"
            )
            .consumes_one_shot
        );
        assert!(classify(b"SELECT v FROM (SELECT v FROM t2 WHERE id = 5) sub").consumes_one_shot);
        assert!(classify(b"(SELECT v FROM t1 WHERE id = 1)").consumes_one_shot);
        assert_eq!(
            classify(b"(SELECT v FROM t1 WHERE id = 1)").table,
            t(None, "t1")
        );
        assert!(
            classify(b"(SELECT 1) UNION ALL (SELECT v FROM t2 WHERE id = 5)").consumes_one_shot
        );

        // Text-protocol EXECUTE, explicit `tx_read_ts` clear, `tidb_snapshot`, and multi-statement batches.
        assert!(classify(b"EXECUTE s USING @id").consumes_one_shot);
        assert!(!classify(b"PREPARE s FROM 'SELECT v FROM t2 WHERE id = ?'").consumes_one_shot);
        for clear_sql in [
            &b"SET @@tx_read_ts = ''"[..],
            b"SET @@session.tx_read_ts = \"\"",
            b"SET SESSION tx_read_ts = NULL",
            b"SET tx_read_ts = DEFAULT",
            b"SET @@tidb_snapshot = '2026-01-01 00:00:00'",
        ] {
            let c = classify(clear_sql);
            assert!(!c.one_shot_txn, "{:?}", std::str::from_utf8(clear_sql));
            assert!(c.consumes_one_shot, "{:?}", std::str::from_utf8(clear_sql));
        }
        assert!(!classify(b"SET @@tidb_snapshot = ''").consumes_one_shot);

        // Bare COMMIT / ROLLBACK outside a transaction must not mark `consumes_one_shot`,
        // whereas `BEGIN; COMMIT;` and `SELECT 1; SELECT * FROM t2` consume, and
        // `SET TRANSACTION ...; SELECT * FROM t2` arms then consumes in one batch.
        assert!(!classify(b"COMMIT").consumes_one_shot);
        assert!(!classify(b"ROLLBACK").consumes_one_shot);
        assert!(classify(b"BEGIN; COMMIT;").consumes_one_shot);
        assert!(classify(b"SELECT 1; SELECT v FROM t2 WHERE id = 5").consumes_one_shot);
        let arm_then_use = classify(
            b"SET TRANSACTION READ ONLY AS OF TIMESTAMP '2026-01-01 00:00:00'; SELECT v FROM t2 WHERE id = 5",
        );
        assert!(!arm_then_use.one_shot_txn);
        assert!(arm_then_use.consumes_one_shot);
        let use_then_arm = classify(
            b"SELECT v FROM t1 WHERE id = 1; SET TRANSACTION READ ONLY AS OF TIMESTAMP '2026-01-01 00:00:00'",
        );
        assert!(use_then_arm.one_shot_txn);
        assert!(!use_then_arm.consumes_one_shot);
    }

    #[test]
    fn previous_statement_readers() {
        assert!(classify(b"SELECT ROW_COUNT()").prev_dependent);
        assert!(classify(b"INSERT INTO t2 (id, n) VALUES (1, FOUND_ROWS())").prev_dependent);
        assert!(classify(b"SELECT @@warning_count").prev_dependent);
        assert!(classify(b"SELECT @@session.error_count").prev_dependent);
        assert!(classify(b"SHOW WARNINGS").prev_dependent);
        assert!(classify(b"show count(*) errors").prev_dependent);
        assert!(!classify(b"SELECT LAST_INSERT_ID()").prev_dependent);
        assert!(!classify(b"INSERT INTO t2 (id, p) VALUES (5, LAST_INSERT_ID())").prev_dependent);
    }

    #[test]
    fn previous_statement_variables_any_spelling() {
        // Round-2 audit P0: plan flags and quoted warning variables escaped
        // the guard, so a normal move read the target's own previous result.
        for sql in [
            "UPDATE t2 SET v=@@port,ref=@@last_plan_from_cache WHERE id=1",
            "UPDATE t2 SET ref=@@SESSION.Last_Plan_From_Binding WHERE id=1",
            "UPDATE t2 SET v=@@port, ref=@@session.`warning_count` WHERE id=22000001",
            "UPDATE t2 SET v=@@port, ref=@@`warning_count` WHERE id=22000001",
            "UPDATE t2 SET ref=@@local.'error_count' WHERE id=1",
            "UPDATE t2 SET ref=@@\"last_plan_from_cache\" WHERE id=1",
            "SELECT @@global.`last_plan_from_binding`",
            "SELECT @@last_sql_use_alloc",
            "SELECT @@tidb_last_query_info",
            "SELECT @@tidb_last_plan_replayer_token",
            "SELECT @@tidb_last_txn_info",
            "SELECT 1; SELECT @@tidb_last_ddl_info",
            "SELECT 1; SELECT @@session.`tidb_last_txn_info`",
            "SELECT @@'warning_count'",
            r#"SELECT @@"last_plan_from_cache""#,
        ] {
            let (_, scan) = tokenize(sql.as_bytes(), usize::MAX);
            assert!(!scan.uncertain, "unexpected uncertainty for {sql}");
            assert!(classify(sql.as_bytes()).prev_dependent, "{sql}");
        }
        for sql in [
            // Unterminated, backslash-escaped, or doubled-quote variable names
            // cannot be proven safe across SQL modes and must stay on `cur`.
            "SELECT @@`warning_count",
            "SELECT @@'warning_count",
            r#"SELECT @@"warning_count"#,
            r"SELECT @@'w\",
            "SELECT @@`warn``ing_count`",
            "SELECT @@'warn''ing_count'",
            r#"SELECT @@"warn""ing_count""#,
            r"SELECT @@'w\arning_count'",
            r"SELECT @@session.'\warning_count'",
            r#"SELECT @@"l\ast_plan_from_cache""#,
            r"SELECT @@local.'\error_count'",
            r"UPDATE t2 SET v=@@port, msg=@'a\';\'b', ref=ROW_COUNT() WHERE id=1",
            r"UPDATE t2 SET v=@@port, msg=@'a\';\'b', ref=@@warning_count WHERE id=1",
            r"UPDATE t2 SET v=@@port, msg=@'a'';''b', ref=@@last_plan_from_cache WHERE id=1",
            r#"UPDATE t2 SET v=@@port, msg=@"a\";\"b", ref=ROW_COUNT() WHERE id=1"#,
            r#"UPDATE t2 SET v=@@port, msg=@"a"";""b", ref=@@error_count WHERE id=1"#,
        ] {
            let (_, scan) = tokenize(sql.as_bytes(), usize::MAX);
            assert!(scan.uncertain, "expected scan.uncertain for {sql}");
            assert!(classify(sql.as_bytes()).prev_dependent, "{sql}");
        }
        for sql in [
            "SELECT @@port",
            "SELECT @@session.`autocommit`",
            "SELECT @'my_var', @\"w\"",
            r"SELECT @@`back\slash`",
            "UPDATE t2 SET v=@@port WHERE id=1",
            // Later statements read the earlier statement on the same connection.
            "SELECT 1; SELECT @@warning_count",
            "SELECT 1; SELECT @@'warning_count'",
        ] {
            let (_, scan) = tokenize(sql.as_bytes(), usize::MAX);
            assert!(!scan.uncertain, "unexpected uncertainty for {sql}");
            assert!(!classify(sql.as_bytes()).prev_dependent, "{sql}");
        }
    }

    #[test]
    fn kill_statements() {
        let k = |sql: &[u8]| classify(sql).kill;
        assert_eq!(
            k(b"KILL 42"),
            Some(Kill {
                query: false,
                tidb: false,
                id: 42
            })
        );
        assert_eq!(
            k(b"kill query 42"),
            Some(Kill {
                query: true,
                tidb: false,
                id: 42
            })
        );
        assert_eq!(
            k(b"KILL CONNECTION 7"),
            Some(Kill {
                query: false,
                tidb: false,
                id: 7
            })
        );
        assert_eq!(
            k(b"KILL TIDB QUERY 9"),
            Some(Kill {
                query: true,
                tidb: true,
                id: 9
            })
        );
        assert_eq!(k(b"KILL QUERY @id"), None);
        assert_eq!(k(b"KILL 1 2"), None);
        assert_eq!(classify(b"KILL QUERY 3").kind, Kind::Kill);
        assert_eq!(
            Kill {
                query: true,
                tidb: true,
                id: 1
            }
            .sql(5),
            "KILL TIDB QUERY 5"
        );
        assert_eq!(
            Kill {
                query: false,
                tidb: false,
                id: 1
            }
            .sql(5),
            "KILL CONNECTION 5"
        );
    }

    #[test]
    fn insert_odku_and_multistmt_gasha() {
        // Exact first statement of applibot-gasha-repro Scenario 2 (pipelined COM_STMT_EXECUTE).
        let sql = b"INSERT INTO user_gasha_entry (user_id,gasha_id,gasha_entry_id,draw_count,total_draw_count,last_reset_time,last_executed_time,created_time,updated_time,lock_version) VALUES (?,1001,100101,1,1,?,?,?,?,0) ON DUPLICATE KEY UPDATE `draw_count`=IF(`lock_version`=VALUES(`lock_version`),VALUES(`draw_count`),`draw_count`),`lock_version`=IF(`lock_version`=VALUES(`lock_version`),VALUES(`lock_version`)+1,`lock_version`)";
        let c = classify(sql);
        assert_eq!(c.kind, Kind::Insert);
        assert_eq!(c.table, t(None, "user_gasha_entry"));
        assert!(!c.dirty);
        assert!(!c.prev_dependent);
        assert_eq!(
            c.points.first(),
            Some(&Point {
                column: "user_id".into(),
                value: Value::Param(0),
            })
        );
        assert_eq!(c.max_param, Some(4));

        // Multi-row INSERT ... ON DUPLICATE KEY UPDATE: only row 1 parameters needed.
        let multi_row = b"INSERT INTO user_mission_progress (user_id,mission_id,progress) VALUES (?,?,?),(?,?,?),(?,?,?) ON DUPLICATE KEY UPDATE progress=VALUES(progress)";
        let c = classify(multi_row);
        assert_eq!(c.kind, Kind::Insert);
        assert_eq!(c.table, t(None, "user_mission_progress"));
        assert_eq!(c.max_param, Some(2));
        assert_eq!(c.points[0].column, "user_id");
        assert_eq!(c.points[0].value, Value::Param(0));

        // INSERT without column list -> positional_points.
        let pos = b"INSERT INTO user_gasha_entry VALUES (?, 1001, -5) ON DUPLICATE KEY UPDATE draw_count=1";
        let c = classify(pos);
        assert_eq!(c.kind, Kind::Insert);
        assert!(c.points.is_empty());
        assert_eq!(
            c.positional_points,
            vec![
                (0, Value::Param(0)),
                (1, Value::Literal(1001)),
                (2, Value::Literal(-5)),
            ]
        );

        // INSERT ... SET ... ON DUPLICATE KEY UPDATE ...
        let set_form = b"INSERT INTO user_gasha_entry SET user_id = ?, gasha_id = 1001 ON DUPLICATE KEY UPDATE gasha_id = 2002";
        let c = classify(set_form);
        assert_eq!(c.kind, Kind::Insert);
        assert_eq!(
            c.points,
            vec![
                Point {
                    column: "user_id".into(),
                    value: Value::Param(0),
                },
                Point {
                    column: "gasha_id".into(),
                    value: Value::Literal(1001),
                },
            ]
        );

        // INSERT ... PARTITION (p0) (...) VALUES (...)
        let part_hint = b"INSERT INTO user_gasha_entry PARTITION (p0) (user_id, gasha_id) VALUES ('u-\xe6\x97\xa5\xe6\x9c\xac', 1)";
        let c = classify(part_hint);
        assert_eq!(c.points[0].column, "user_id");
        assert_eq!(
            c.points[0].value,
            Value::Bytes("u-日本".as_bytes().to_vec())
        );

        // Scenario 1 raw multi-statement: BEGIN; INSERT ... ODKU; SELECT ROW_COUNT(); COMMIT;
        let raw_tx = b"BEGIN; INSERT INTO user_gasha_entry (user_id,gasha_id) VALUES ('u-436829758',1001) ON DUPLICATE KEY UPDATE gasha_id=1001; SELECT ROW_COUNT(); COMMIT;";
        let c = classify(raw_tx);
        assert_eq!(c.kind, Kind::Insert);
        assert!(!c.prev_dependent);
        assert_eq!(c.table, t(None, "user_gasha_entry"));
        assert_eq!(
            c.points.first(),
            Some(&Point {
                column: "user_id".into(),
                value: Value::Bytes(b"u-436829758".to_vec()),
            })
        );

        // Multi-statement whose first statement after BEGIN reads ROW_COUNT() stays prev_dependent.
        let rc_tx = b"BEGIN; SELECT ROW_COUNT(); COMMIT;";
        assert!(classify(rc_tx).prev_dependent);
    }

    #[test]
    fn found_rows_and_compound_expr_edge_cases() {
        assert!(classify(b"UPDATE t2 SET ref=@@tidb_one_found_rows").prev_dependent);
        assert!(
            classify(b"UPDATE t2 SET v=1; SELECT @@SESSION.tidb_one_found_rows").prev_dependent
        );
        // FOUND_ROWS() is not overwritten by DML in TiDB, so a multi-statement
        // batch mentioning FOUND_ROWS() anywhere must stay prev_dependent.
        let fr_tx = b"BEGIN; INSERT INTO t2 (id) VALUES (2); SELECT FOUND_ROWS(); COMMIT;";
        assert!(classify(fr_tx).prev_dependent);

        // Compound expressions, chained `=`, and CASE WHEN in SET/WHERE are declined.
        let set_tricky = b"INSERT INTO t SET a = CASE WHEN id = 999 THEN 1 ELSE 0 END, flag = user_id = 'wrong', x = 100 + 5, user_id = 'right', id = -9223372036854775808, u = 18446744073709551615";
        let c = classify(set_tricky);
        assert_eq!(
            c.points,
            vec![
                Point {
                    column: "user_id".into(),
                    value: Value::Bytes(b"right".to_vec()),
                },
                Point {
                    column: "id".into(),
                    value: Value::Literal(i64::MIN),
                },
                Point {
                    column: "u".into(),
                    value: Value::Uint(u64::MAX),
                },
            ]
        );
        assert!(
            classify(b"SELECT * FROM t WHERE id = -1 + 2")
                .points
                .is_empty()
        );
        assert!(
            classify(b"SELECT * FROM t WHERE id = ? + 1")
                .points
                .is_empty()
        );
        assert!(
            classify(b"SELECT * FROM t WHERE IF(user_id = 'x', 1, 0) = 0")
                .points
                .is_empty()
        );
        assert_eq!(
            classify(b"SELECT * FROM t WHERE id = -9223372036854775808").points,
            vec![Point {
                column: "id".into(),
                value: Value::Literal(i64::MIN),
            }]
        );
        assert_eq!(classify(b"ROLLBACK WORK TO sp").kind, Kind::Other);
    }

    #[test]
    fn batch_routes_by_first_dml_but_tracks_later_session_changes() {
        for first in [
            "INSERT INTO t1 SET v=3",
            "UPDATE t1 SET v=3",
            "DELETE FROM t1",
        ] {
            let sql = format!("BEGIN; {first}; UPDATE t2 SET v=5 WHERE id=?; COMMIT; USE d2");
            let c = classify(sql.as_bytes());
            let single = classify(first.as_bytes());
            assert_eq!(c.table, t(None, "t1"), "{sql}");
            assert_eq!(c.points, single.points, "{sql}");
            assert_eq!(c.max_param, None, "{sql}");
            assert_eq!(c.use_db.as_deref(), Some("d2"), "{sql}");
        }
        for (sql, db) in [
            ("SET @x = 1; USE d1", Some("d1")),
            ("USE d1; SELECT 1; USE `D2`; SELECT 2;", Some("d2")),
            ("DROP DATABASE d1; USE d2", Some("d2")),
            ("USE d1; DROP SCHEMA IF EXISTS d1", None),
            ("USE d1; SET SESSION_STATES '{}'", None),
            ("USE d1; /*!40101 USE d2 */", None),
            ("SELECT '; USE d2'; SELECT 1", None),
        ] {
            assert_eq!(classify(sql.as_bytes()).use_db.as_deref(), db, "{sql}");
        }
        assert!(classify(b"SET @x = 1; PREPARE s FROM 'SELECT 1'").may_prepare);
        assert!(classify(b"SET SESSION_STATES '{}'").may_prepare);
        assert!(classify(b"/*!40101 PREPARE s FROM 'SELECT 1' */").may_prepare);
        assert!(!classify(b"SELECT 'prepare'; SELECT 1").may_prepare);
    }

    #[test]
    fn drop_database_and_multi_statement_flags() {
        for (sql, want) in [
            (&b"DROP DATABASE d1"[..], Some("d1")),
            (&b"DROP DATABASE `D1`;"[..], Some("d1")),
            (&b"DROP SCHEMA IF EXISTS `App_DB`"[..], Some("app_db")),
            (&b"DROP TABLE d1"[..], None),
            (&b"DROP DATABASE d1; USE d2"[..], None),
        ] {
            let c = classify(sql);
            assert_eq!(
                c.drop_db.as_deref(),
                want,
                "{:?}",
                String::from_utf8_lossy(sql)
            );
            assert!(c.dirty);
        }
        assert!(!classify(b"SELECT * FROM t WHERE id = 1;").multi);
        assert!(classify(b"SELECT * FROM t WHERE id = 1; COMMIT").multi);
    }

    #[test]
    fn pure_dml_and_select_multi_batches_preserve_parse_context() {
        for sql in [
            "SELECT FOUND_ROWS(); UPDATE rt.t1 SET v=v+7 WHERE id=1; SELECT v FROM rt.t1 WHERE id=1",
            "BEGIN; INSERT INTO t1 VALUES (1); UPDATE t2 SET v=2; DELETE FROM t3 WHERE id=1; COMMIT",
            "WITH c AS (SELECT 1) SELECT * FROM c; (SELECT 2); ROLLBACK;",
            "SELECT @@port FROM rt.t1 WHERE id=1",
        ] {
            let c = classify(sql.as_bytes());
            assert!(!c.may_change_parse_context, "{sql}");
        }
        for sql in [
            "SELECT 1; SET SESSION sql_mode = 'ANSI_QUOTES'",
            "SELECT 1; USE d2",
            "SELECT 1 INTO @x; UPDATE t1 SET v=1",
            "SELECT 1; /*!40101 SET SESSION sql_mode = '' */",
            "DROP DATABASE d1",
            "SET autocommit = 0",
        ] {
            let c = classify(sql.as_bytes());
            assert!(c.may_change_parse_context, "{sql}");
        }
    }

    #[test]
    fn backtick_quoted_session_functions_and_edge_backticks() {
        for sql in [
            "SELECT `ROW_COUNT`()",
            "UPDATE t1 SET v = `RoW_cOuNt`() WHERE id = 1",
            "SELECT `FOUND_ROWS`() FROM t1",
            "UPDATE t1 SET v = 1; SELECT `FoUnD_rOwS`()",
            "SELECT `a``b` FROM t1",
            "SELECT `a``; SELECT ROW_COUNT()` FROM t1",
            "SELECT `unterminated FROM t1",
        ] {
            let c = classify(sql.as_bytes());
            assert!(c.prev_dependent, "expected prev_dependent for {sql}");
        }
        for sql in [
            "SELECT `LAST_INSERT_ID`() FROM t1",
            "SELECT `GET_LOCK`('k', 0) FROM t1",
            "SELECT `SETVAL`(seq, 10) FROM t1",
        ] {
            let c = classify(sql.as_bytes());
            assert!(c.dirty, "expected dirty for {sql}");
        }
        // Normal backtick-quoted table and column names remain routable.
        let normal = classify(b"SELECT `id` FROM `t1` WHERE `id` = 7");
        assert!(!normal.prev_dependent);
        assert!(!normal.dirty);
        assert_eq!(normal.table, t(None, "t1"));
    }

    #[test]
    fn ansi_double_quoted_functions_sysvars_and_unterminated_quotes() {
        // 1. ANSI_QUOTES double-quoted previous-result functions and sysvars.
        for sql in [
            r#"SELECT "ROW_COUNT"()"#,
            r#"UPDATE t1 SET v = "RoW_cOuNt"() WHERE id = 1"#,
            r#"SELECT "FOUND_ROWS"() FROM t1"#,
            r#"UPDATE t1 SET v = 1; SELECT "FoUnD_rOwS"()"#,
            r#"SELECT "TIDB_ONE_FOUND_ROWS"()"#,
            r#"SET "tidb_one_found_rows" = 5"#,
            r#"SELECT @@"error_count""#,
            r#"SELECT @@"warning_count""#,
            r#"SELECT @@session."error_count""#,
            r#"SELECT @@ "error_count""#,
            r#"SELECT @@"session"."warning_count""#,
            r#"SELECT "ROW""_COUNT"()"#,
            r#"SELECT "ROW"_COUNT"()"#,
            r#"SELECT @@ "warn""ing_count""#,
        ] {
            let c = classify(sql.as_bytes());
            assert!(c.prev_dependent, "expected prev_dependent for {sql}");
            assert!(
                c.dirty || sql == r#"SELECT "TIDB_ONE_FOUND_ROWS"()"#,
                "expected dirty for {sql}"
            );
        }

        // 2. ANSI_QUOTES double-quoted stateful session functions mark dirty.
        for sql in [
            r#"SELECT "LAST_INSERT_ID"() FROM t1"#,
            r#"SELECT "LAST_INSERT_ID"(42) FROM t1"#,
            r#"SELECT "GET_LOCK"('k', 1) FROM t1"#,
            r#"SELECT "RELEASE_LOCK"('k') FROM t1"#,
            r#"SELECT "RELEASE_ALL_LOCKS"() FROM t1"#,
            r#"SELECT "NEXTVAL"(s) FROM t1"#,
            r#"SELECT "SETVAL"(s, 10) FROM t1"#,
        ] {
            let c = classify(sql.as_bytes());
            assert!(c.dirty, "expected dirty for {sql}");
            assert!(!c.prev_dependent, "unexpected prev_dependent for {sql}");
        }

        // 3. Unterminated single- and double-quoted literals MUST set scan.uncertain
        //    and fail closed (prev_dependent, dirty, may_change_parse_context, may_prepare).
        for sql in [
            "SELECT 'abc",
            r#"SELECT "abc"#,
            "SELECT * FROM t WHERE name = 'unterminated",
            r#"SELECT * FROM t WHERE name = "unterminated"#,
            r"SELECT 'abc\",
            r#"SELECT "abc\"#,
        ] {
            let (_, scan) = tokenize(sql.as_bytes(), 4096);
            assert!(scan.uncertain, "expected scan.uncertain for {sql}");
            let c = classify(sql.as_bytes());
            assert!(c.prev_dependent, "expected prev_dependent for {sql}");
            assert!(c.dirty, "expected dirty for {sql}");
            assert!(
                c.may_change_parse_context,
                "expected may_change_parse_context for {sql}"
            );
            assert!(c.may_prepare, "expected may_prepare for {sql}");
        }

        // 4. Double-quoted string literals NOT followed by `(` (including escaped
        //    `""` strings and strings matching function names like `"row_count"`)
        //    remain clean routable SELECT reads.
        for sql in [
            r#"SELECT * FROM t WHERE name = "foo""#,
            r#"SELECT * FROM t WHERE name = "row_count""#,
            r#"SELECT * FROM t WHERE name = "found_rows""#,
            r#"SELECT * FROM t WHERE name = "tidb_one_found_rows""#,
            r#"SELECT * FROM t WHERE name = "last_insert_id""#,
            r#"SELECT * FROM t WHERE name = "get_lock""#,
            r#"SELECT * FROM t WHERE name = "nextval""#,
            r#"SELECT * FROM t WHERE v = "a""b""#,
        ] {
            let (_, scan) = tokenize(sql.as_bytes(), 4096);
            assert!(!scan.uncertain, "unexpected scan.uncertain for {sql}");
            let c = classify(sql.as_bytes());
            assert_eq!(c.kind, Kind::Select, "{sql}");
            assert_eq!(c.table, t(None, "t"), "{sql}");
            assert!(!c.prev_dependent, "unexpected prev_dependent for {sql}");
            assert!(!c.may_prepare, "unexpected may_prepare for {sql}");
            assert!(!c.multi, "unexpected multi for {sql}");
            assert!(!c.dirty, "unexpected dirty for {sql}");
        }
    }
}
