// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

//! `TiDB` key encoding needed to find the Region of a row.

use std::fmt::Write as _;

/// Encodes an `i64` in `TiDB`'s memcomparable form (sign bit flipped, big endian).
#[must_use]
pub fn encode_i64(v: i64) -> [u8; 8] {
    (v.cast_unsigned() ^ (1u64 << 63)).to_be_bytes()
}

/// Raw record key `t{table_id}_r{handle}` for an integer handle.
#[must_use]
pub fn record_key(table_id: i64, handle: i64) -> Vec<u8> {
    let mut k = Vec::with_capacity(19);
    k.push(b't');
    k.extend_from_slice(&encode_i64(table_id));
    k.extend_from_slice(b"_r");
    k.extend_from_slice(&encode_i64(handle));
    k
}

/// Raw record-range prefix `t{table_id}_r`.
#[must_use]
pub fn record_prefix(table_id: i64) -> Vec<u8> {
    let mut k = Vec::with_capacity(11);
    k.push(b't');
    k.extend_from_slice(&encode_i64(table_id));
    k.extend_from_slice(b"_r");
    k
}

/// Maximum valid API v2 numeric keyspace ID (`uint24Max`).
pub const MAX_KEYSPACE_ID: u32 = 0x00FF_FFFF;

/// Encodes a raw `TiDB` key into PD's memcomparable Region key format.
///
/// For API v1 (`keyspace_id == None`), this is [`encode_bytes`]`(raw)`.
/// For API v2 transactional mode (`keyspace_id == Some(id)`), `TiDB` prepends
/// `['x', id>>16, id>>8, id]` before [`encode_bytes`].
#[must_use]
pub fn encode_region_key(keyspace_id: Option<u32>, raw: &[u8]) -> Vec<u8> {
    if let Some(id) = keyspace_id {
        let mut prefixed = Vec::with_capacity(4 + raw.len());
        prefixed.push(b'x');
        prefixed.push(((id >> 16) & 0xff) as u8);
        prefixed.push(((id >> 8) & 0xff) as u8);
        prefixed.push((id & 0xff) as u8);
        prefixed.extend_from_slice(raw);
        encode_bytes(&prefixed)
    } else {
        encode_bytes(raw)
    }
}

/// Memcomparable `TiKV` key range `[lo, hi)` covering every `CommonHandle`
/// record of `table_id` whose leading primary-key column encodes to `col_bytes`
/// (binary-collation `VARCHAR`/`VARBINARY`, `codec.BytesFlag = 0x01`).
///
/// Because [`encode_bytes`] terminates every encoded byte slice with a marker
/// byte in `0xf7..=0xfe`, incrementing that final byte yields a strict upper
/// bound for all multi-column handles starting with `col_bytes` without
/// overlapping any lexicographically greater prefix.
#[must_use]
pub fn common_handle_bytes_prefix_range(table_id: i64, col_bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
    common_handle_bytes_prefix_range_with_keyspace(None, table_id, col_bytes)
}

/// Like [`common_handle_bytes_prefix_range`], applying an optional API v2
/// transactional keyspace prefix before memcomparable encoding.
#[must_use]
pub fn common_handle_bytes_prefix_range_with_keyspace(
    keyspace_id: Option<u32>,
    table_id: i64,
    col_bytes: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let enc_col = encode_bytes(col_bytes);
    let mut raw = Vec::with_capacity(12 + enc_col.len());
    raw.push(b't');
    raw.extend_from_slice(&encode_i64(table_id));
    raw.extend_from_slice(b"_r");
    raw.push(0x01); // codec.BytesFlag
    raw.extend_from_slice(&enc_col);
    let lo = encode_region_key(keyspace_id, &raw);
    if let Some(last) = raw.last_mut() {
        *last = last.wrapping_add(1);
    }
    let hi = encode_region_key(keyspace_id, &raw);
    (lo, hi)
}

/// Raw key just after the record range of `table_id` (`t{table_id}_s`).
#[must_use]
pub fn record_end(table_id: i64) -> Vec<u8> {
    let mut k = Vec::with_capacity(11);
    k.push(b't');
    k.extend_from_slice(&encode_i64(table_id));
    k.extend_from_slice(b"_s");
    k
}

/// Raw key just after every key of `table_id` (`t{table_id+1}`).
#[must_use]
pub fn table_end(table_id: i64) -> Vec<u8> {
    let mut k = Vec::with_capacity(9);
    k.push(b't');
    k.extend_from_slice(&encode_i64(table_id.saturating_add(1)));
    k
}

/// Raw table prefix `t{table_id}`.
#[must_use]
pub fn table_prefix(table_id: i64) -> Vec<u8> {
    let mut k = Vec::with_capacity(9);
    k.push(b't');
    k.extend_from_slice(&encode_i64(table_id));
    k
}

/// Memcomparable bytes encoding used for `TiKV` transactional keys
/// (`codec.EncodeBytes`): 8-byte groups, each followed by `0xFF - padding`.
/// Region boundaries in PD are stored in this form.
#[must_use]
pub fn encode_bytes(raw: &[u8]) -> Vec<u8> {
    const GROUP: usize = 8;
    let mut out = Vec::with_capacity((raw.len() / GROUP + 1) * (GROUP + 1));
    let mut i = 0;
    loop {
        let remain = raw.len() - i;
        if remain >= GROUP {
            out.extend_from_slice(&raw[i..i + GROUP]);
            out.push(0xff);
            i += GROUP;
        } else {
            out.extend_from_slice(&raw[i..]);
            let pad = GROUP - remain;
            out.extend(std::iter::repeat_n(0u8, pad));
            out.push(0xff - u8::try_from(pad).unwrap_or(0));
            return out;
        }
    }
}

/// Parses an upper- or lower-case hex string.
#[must_use]
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Percent-encodes bytes for a URL query value.
#[must_use]
pub fn url_escape(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 3);
    for &c in b {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~') {
            s.push(char::from(c));
        } else {
            let _ = write!(s, "%{c:02X}");
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_bytes_matches_tidb() {
        // codec.EncodeBytes(nil, []byte("t")) in TiDB.
        assert_eq!(encode_bytes(b"t"), vec![b't', 0, 0, 0, 0, 0, 0, 0, 0xf8]);
        assert_eq!(encode_bytes(b""), vec![0, 0, 0, 0, 0, 0, 0, 0, 0xf7]);
        let e = encode_bytes(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(e.len(), 18);
        assert_eq!(e[8], 0xff);
        assert_eq!(e[17], 0xf7);
    }

    #[test]
    fn record_key_layout() {
        let k = record_key(112, 5);
        assert_eq!(k[0], b't');
        assert_eq!(&k[1..9], &[0x80, 0, 0, 0, 0, 0, 0, 112]);
        assert_eq!(&k[9..11], b"_r");
        assert_eq!(&k[11..19], &[0x80, 0, 0, 0, 0, 0, 0, 5]);
        assert!(encode_bytes(&record_key(112, -1)) < encode_bytes(&record_key(112, 0)));
    }

    #[test]
    fn hex_and_escape() {
        assert_eq!(from_hex("7480ff"), Some(vec![0x74, 0x80, 0xff]));
        assert_eq!(url_escape(&[b't', 0x80, b' ']), "t%80%20");
    }

    #[test]
    fn common_handle_bytes_prefix_range_matches_tidb() {
        // Real TiDB SPLIT TABLE t_ch (id=642) BY ('u-33', 0), ('u-66', 0) PD boundaries:
        let split_33 =
            from_hex("7480000000000002FF825F7201752D3333FF00000000FB038000FF0000000000000000FD")
                .unwrap_or_default();
        let split_66 =
            from_hex("7480000000000002FF825F7201752D3636FF00000000FB038000FF0000000000000000FD")
                .unwrap_or_default();

        // 'u-436829758' falls strictly inside [split_33, split_66).
        let (lo, hi) = common_handle_bytes_prefix_range(642, b"u-436829758");
        assert!(lo < hi);
        assert!(split_33 <= lo && hi <= split_66);

        // 'u-123456789' falls strictly before split_33.
        let (lo_12, hi_12) = common_handle_bytes_prefix_range(642, b"u-123456789");
        assert!(lo_12 < hi_12 && hi_12 <= split_33);

        // 'u-839846963' falls strictly after split_66.
        let (lo_83, hi_83) = common_handle_bytes_prefix_range(642, b"u-839846963");
        assert!(split_66 <= lo_83 && lo_83 < hi_83);

        // Exact split prefix 'u-33' straddles split_33 (('u-33', -1) < split_33 <= ('u-33', 0)),
        // so hi > split_33 and lo < split_33 (caller conservatively declines to route).
        let (lo_eq, hi_eq) = common_handle_bytes_prefix_range(642, b"u-33");
        assert!(lo_eq < split_33 && hi_eq > split_33);

        // 8-byte exact multiple (trailing marker 0xf7).
        let (lo_8, hi_8) = common_handle_bytes_prefix_range(642, b"u-444444");
        assert!(lo_8 < hi_8 && split_33 <= lo_8 && hi_8 <= split_66);
    }

    #[test]
    fn api_v2_keyspace_prefix_encoding_matches_client_go() {
        let raw = record_key(112, 5);
        assert_eq!(encode_region_key(None, &raw), encode_bytes(&raw));

        let mut expected_raw = vec![b'x', 0x00, 0x00, 42];
        expected_raw.extend_from_slice(&raw);
        let v2 = encode_region_key(Some(42), &raw);
        assert_eq!(v2, encode_bytes(&expected_raw));
        // Ordering inside the same keyspace is preserved.
        let v2_lo = encode_region_key(Some(42), &table_prefix(112));
        let v2_hi = encode_region_key(Some(42), &table_end(112));
        assert!(v2_lo < v2 && v2 < v2_hi);
        // Keyspaces do not overlap.
        let ks43_lo = encode_region_key(Some(43), &table_prefix(112));
        assert!(v2_hi < ks43_lo);

        let (ch_lo, ch_hi) = common_handle_bytes_prefix_range_with_keyspace(Some(42), 112, b"abc");
        assert!(v2_lo < ch_lo && ch_lo < ch_hi && ch_hi < v2_hi);
    }
}
