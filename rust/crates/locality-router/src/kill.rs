// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Connection IDs and `KILL`.
//!
//! A routed session runs its statements on one of several backend
//! connections, and each has its own `TiDB` connection ID. The client only knows
//! the ID of the connection it authenticated on (from the greeting).
//! The registry maps every backend connection ID of every live session in
//! this router to the session, so `KILL [QUERY] id` with any of them can be
//! rewritten to the connection that runs the session right now. `TiDB`'s global
//! kill then delivers it to the right server.
//!
//! tidb-one also knows the session: every backend connection is in the
//! session group of the client's connection ID (`tidb_one_session_group`), so
//! `CONNECTION_ID()` returns that ID everywhere and tidb-one kills the whole
//! group for a `KILL` that reaches it through another router or directly.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use tokio::sync::Notify;

/// The kill-relevant view of one routed session.
#[derive(Default)]
pub struct SessionHandle {
    /// Connection ID the client saw in the initial greeting; kept in the
    /// registry for the whole session even if that initial backend connection
    /// is later closed.
    client_id: u32,
    /// Backend connection that currently runs the session: (address, ID).
    current: Mutex<(String, u32)>,
    /// Signalled when the session is killed with `KILL CONNECTION`.
    pub killed: Notify,
    /// Set to true when the session is intentionally terminated via `KILL CONNECTION`.
    killed_flag: AtomicBool,
    /// Number of live backend connections of this session per physical ID.
    ids: Mutex<HashMap<u32, usize>>,
}

static REGISTRY: LazyLock<Mutex<HashMap<u32, Weak<SessionHandle>>>> =
    LazyLock::new(Default::default);

impl SessionHandle {
    /// Creates a handle whose stable client ID and initial connection are
    /// `(addr, id)`.
    #[must_use]
    pub fn new(addr: &str, id: u32) -> Arc<Self> {
        let h = Arc::new(Self {
            client_id: id,
            current: Mutex::default(),
            killed: Notify::default(),
            killed_flag: AtomicBool::new(false),
            ids: Mutex::default(),
        });
        h.set_current(addr, id);
        if id != 0
            && let Ok(mut r) = REGISTRY.lock()
        {
            r.insert(id, Arc::downgrade(&h));
        }
        h
    }

    /// Registers a live backend connection ID of this session.
    pub fn register(self: &Arc<Self>, id: u32) {
        if id == 0 {
            return;
        }
        if let Ok(mut ids) = self.ids.lock() {
            *ids.entry(id).or_insert(0) += 1;
        }
        if let Ok(mut r) = REGISTRY.lock() {
            r.insert(id, Arc::downgrade(self));
        }
    }

    /// Retires one closed backend connection's ownership of `id`. Non-client
    /// physical IDs are removed once no live connection of this session owns
    /// them, without disturbing an entry already reused by a newer session.
    pub fn unregister(&self, id: u32) {
        if id == 0 {
            return;
        }
        let still_owned = if let Ok(mut ids) = self.ids.lock() {
            if let Some(n) = ids.get_mut(&id) {
                *n -= 1;
                if *n == 0 {
                    ids.remove(&id);
                }
            }
            ids.contains_key(&id)
        } else {
            false
        };
        if id != self.client_id
            && !still_owned
            && let Ok(mut r) = REGISTRY.lock()
            && r.get(&id)
                .is_some_and(|w| std::ptr::eq(w.as_ptr(), std::ptr::from_ref(self)))
        {
            r.remove(&id);
        }
    }

    /// Records the connection that runs the session now.
    pub fn set_current(&self, addr: &str, id: u32) {
        if let Ok(mut c) = self.current.lock()
            && (c.1 != id || c.0 != addr)
        {
            c.0.clear();
            c.0.push_str(addr);
            c.1 = id;
        }
    }

    /// The connection that runs the session now.
    pub fn current(&self) -> (String, u32) {
        self.current.lock().map(|c| c.clone()).unwrap_or_default()
    }

    /// Marks the session as intentionally killed and wakes any idle wait.
    pub fn mark_killed(&self) {
        self.killed_flag.store(true, Ordering::Release);
        self.killed.notify_one();
    }

    /// Returns whether this session was intentionally killed via `KILL CONNECTION`.
    pub fn is_killed(&self) -> bool {
        self.killed_flag.load(Ordering::Acquire)
    }
}

impl Drop for SessionHandle {
    fn drop(&mut self) {
        let mut ids: Vec<u32> = self
            .ids
            .get_mut()
            .map(|m| std::mem::take(m).into_keys().collect())
            .unwrap_or_default();
        if self.client_id != 0 {
            ids.push(self.client_id);
        }
        if let Ok(mut r) = REGISTRY.lock() {
            for id in ids {
                // Only remove entries that still point to this handle; the ID
                // may have been reused by a newer session.
                if r.get(&id)
                    .is_some_and(|w| std::ptr::eq(w.as_ptr(), std::ptr::from_ref(self)))
                {
                    r.remove(&id);
                }
            }
        }
    }
}

/// Finds the live session that owns backend connection `id`.
pub fn lookup(id: u64) -> Option<Arc<SessionHandle>> {
    let id = u32::try_from(id).ok()?;
    REGISTRY.lock().ok()?.get(&id)?.upgrade()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_follows_session_lifetime() {
        let h = SessionHandle::new("a:1", 1001);
        h.register(1001);
        h.register(2002);
        h.set_current("b:1", 2002);
        let found = lookup(1001).map(|s| s.current());
        assert_eq!(found, Some(("b:1".to_owned(), 2002)));
        assert!(lookup(2002).is_some());

        // Retiring the initial physical connection keeps the stable client ID,
        // while retiring a non-client physical ID removes it immediately.
        h.unregister(1001);
        assert!(lookup(1001).is_some());
        h.unregister(2002);
        assert!(lookup(2002).is_none());

        // An ID already reused by a newer session is not deleted when an older
        // session retires or drops its stale reference.
        h.register(3003);
        let newer = SessionHandle::new("b:1", 3003);
        h.unregister(3003);
        assert!(
            lookup(3003).is_some_and(|s| Arc::ptr_eq(&s, &newer)),
            "reused ID must stay bound to the newer session"
        );

        drop(found);
        drop(h);
        assert!(lookup(1001).is_none());
        assert!(lookup(3003).is_some_and(|s| Arc::ptr_eq(&s, &newer)));
        assert!(!newer.is_killed());
        newer.mark_killed();
        assert!(newer.is_killed());
        drop(newer);
        assert!(lookup(3003).is_none());
        assert!(lookup(u64::MAX).is_none());
    }
}
