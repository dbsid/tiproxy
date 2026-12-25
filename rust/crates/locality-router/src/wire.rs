// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

//! `MySQL` packet framing and the handful of protocol messages the router reads
//! or writes itself. Everything else is relayed unchanged.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Waker};

use crate::tls::Stream;
use rustls::{ClientConfig, ServerConfig};

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    BufWriter,
};
use tokio::net::TcpStream;

/// Largest payload of one physical packet.
pub const MAX_PACKET: usize = 0x00ff_ffff;
/// Upper bound for one logical packet the router materializes.
pub const MAX_LOGICAL: usize = 256 << 20;

/// Capability flags used by the router.
pub mod cap {
    /// `CLIENT_CONNECT_WITH_DB`.
    pub const CONNECT_WITH_DB: u32 = 0x0000_0008;
    /// `CLIENT_COMPRESS`.
    pub const COMPRESS: u32 = 0x0000_0020;
    /// `CLIENT_PROTOCOL_41`.
    pub const PROTOCOL_41: u32 = 0x0000_0200;
    /// `CLIENT_SSL`.
    pub const SSL: u32 = 0x0000_0800;
    /// `CLIENT_SECURE_CONNECTION`.
    pub const SECURE_CONNECTION: u32 = 0x0000_8000;
    /// `CLIENT_PLUGIN_AUTH`.
    pub const PLUGIN_AUTH: u32 = 0x0008_0000;
    /// `CLIENT_CONNECT_ATTRS`.
    pub const CONNECT_ATTRS: u32 = 0x0010_0000;
    /// `CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA`.
    pub const PLUGIN_AUTH_LENENC: u32 = 0x0020_0000;
    /// `CLIENT_DEPRECATE_EOF`.
    pub const DEPRECATE_EOF: u32 = 0x0100_0000;
    /// `CLIENT_ZSTD_COMPRESSION_ALGORITHM`.
    pub const ZSTD: u32 = 0x0400_0000;
    /// `CLIENT_QUERY_ATTRIBUTES`.
    pub const QUERY_ATTRIBUTES: u32 = 0x0800_0000;
}

/// Server status flags used by the router.
pub mod status {
    /// `SERVER_STATUS_IN_TRANS`.
    pub const IN_TRANS: u16 = 0x0001;
    /// `SERVER_STATUS_AUTOCOMMIT`.
    pub const AUTOCOMMIT: u16 = 0x0002;
    /// `SERVER_MORE_RESULTS_EXISTS`.
    pub const MORE_RESULTS: u16 = 0x0008;
    /// `SERVER_STATUS_NO_BACKSLASH_ESCAPES`.
    pub const NO_BACKSLASH_ESCAPES: u16 = 0x0200;
    /// `SERVER_STATUS_CURSOR_EXISTS`.
    pub const CURSOR_EXISTS: u16 = 0x0040;
    /// tidb-one session tracking (`tidb_one_session_track = ON`): the session
    /// holds state that cannot migrate (temporary tables, advisory locks,
    /// `LOCK TABLES`, a pending `SET TRANSACTION`).
    pub const TIDB_ONE_UNMIGRATABLE: u16 = 0x0004;
    /// `SERVER_SESSION_STATE_CHANGED`; with tidb-one session tracking: the
    /// statement may have changed state carried by `SHOW SESSION_STATES`.
    pub const SESSION_STATE_CHANGED: u16 = 0x4000;
    /// tidb-one session tracking: the statement set `LAST_INSERT_ID()`; an OK
    /// packet carries the value in its last-insert-id field.
    pub const TIDB_ONE_LAST_INSERT_ID: u16 = 0x8000;
    /// tidb-one transaction handoff (`tidb_one_txn_handoff = ON`; the bit is
    /// `SERVER_QUERY_NO_INDEX_USED`, which `TiDB` never sets): the OK packet of
    /// `BEGIN` carries the start TS of the transaction in its last-insert-id
    /// field.
    pub const TIDB_ONE_TXN_START_TS: u16 = 0x0020;
    /// All tidb-one tracking bits, removed before packets reach the client.
    pub const TIDB_ONE_MASK: u16 = TIDB_ONE_UNMIGRATABLE
        | TIDB_ONE_TXN_START_TS
        | SESSION_STATE_CHANGED
        | TIDB_ONE_LAST_INSERT_ID;
}

/// Command bytes used by the router.
pub mod cmd {
    /// `COM_QUIT`.
    pub const QUIT: u8 = 0x01;
    /// `COM_PROCESS_KILL`.
    pub const PROCESS_KILL: u8 = 0x0c;
    /// `COM_INIT_DB`.
    pub const INIT_DB: u8 = 0x02;
    /// `COM_QUERY`.
    pub const QUERY: u8 = 0x03;
    /// `COM_FIELD_LIST`.
    pub const FIELD_LIST: u8 = 0x04;
    /// `COM_STATISTICS`.
    pub const STATISTICS: u8 = 0x09;
    /// `COM_PING`.
    pub const PING: u8 = 0x0e;
    /// `COM_CHANGE_USER`.
    pub const CHANGE_USER: u8 = 0x11;
    /// `COM_STMT_PREPARE`.
    pub const STMT_PREPARE: u8 = 0x16;
    /// `COM_STMT_EXECUTE`.
    pub const STMT_EXECUTE: u8 = 0x17;
    /// `COM_STMT_SEND_LONG_DATA`.
    pub const STMT_SEND_LONG_DATA: u8 = 0x18;
    /// `COM_STMT_CLOSE`.
    pub const STMT_CLOSE: u8 = 0x19;
    /// `COM_STMT_RESET`.
    pub const STMT_RESET: u8 = 0x1a;
    /// `COM_SET_OPTION`.
    pub const SET_OPTION: u8 = 0x1b;
    /// `COM_STMT_FETCH`.
    pub const STMT_FETCH: u8 = 0x1c;
    /// `COM_RESET_CONNECTION`.
    pub const RESET_CONNECTION: u8 = 0x1f;
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_owned())
}

/// One side of a `MySQL` connection with buffered, sequence-tracked framing.
pub struct PacketConn {
    io: BufReader<BufWriter<Stream>>,
    /// Sequence number of the next packet to write.
    pub seq: u8,
    /// Remote address, for logging.
    pub peer: String,
}

impl PacketConn {
    /// Wraps a connected socket.
    pub fn new(stream: TcpStream) -> Self {
        let peer = stream
            .peer_addr()
            .map_or_else(|_| "?".to_owned(), |a| a.to_string());
        let _ = stream.set_nodelay(true);
        Self::from_stream(Stream::Plain(stream), 0, peer)
    }

    fn from_stream(stream: Stream, seq: u8, peer: String) -> Self {
        Self {
            // Keep per-hop buffers compact (8 KiB read + 8 KiB write = 16 KiB/hop) so
            // high-concurrency workloads with thousands of idle client+backend connections
            // stay well within tight router memory limits (e.g., 512 MiB).
            io: BufReader::with_capacity(8 << 10, BufWriter::with_capacity(8 << 10, stream)),
            seq,
            peer,
        }
    }

    pub(crate) fn is_tls(&self) -> bool {
        matches!(self.io.get_ref().get_ref(), Stream::Secure(_))
    }

    /// Consume the plaintext transport, preserving any prefetched `ClientHello`.
    fn into_plain(self) -> io::Result<(TcpStream, Vec<u8>, u8, String)> {
        let prefix = self.io.buffer().to_vec();
        let writer = self.io.into_inner();
        if !writer.buffer().is_empty() {
            return Err(invalid("unflushed bytes before TLS"));
        }
        let Stream::Plain(socket) = writer.into_inner() else {
            return Err(invalid("duplicate TLS upgrade"));
        };
        Ok((socket, prefix, self.seq, self.peer))
    }

    pub(crate) async fn accept_tls(self, config: &Arc<ServerConfig>) -> io::Result<Self> {
        let (socket, prefix, seq, peer) = self.into_plain()?;
        Ok(Self::from_stream(
            Stream::accept(socket, prefix, config).await?,
            seq,
            peer,
        ))
    }

    pub(crate) async fn connect_tls(
        self,
        addr: &str,
        config: &Arc<ClientConfig>,
    ) -> io::Result<Self> {
        let (socket, prefix, seq, peer) = self.into_plain()?;
        if !prefix.is_empty() {
            return Err(invalid("unexpected bytes before backend TLS handshake"));
        }
        Ok(Self::from_stream(
            Stream::connect(socket, addr, config).await?,
            seq,
            peer,
        ))
    }

    /// Reads one logical packet and returns its payload.
    ///
    /// # Errors
    ///
    /// Read errors, or a logical packet larger than `MAX_LOGICAL`.
    pub async fn read(&mut self) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        self.read_into(&mut out).await?;
        Ok(out)
    }

    /// Reads one logical packet into `out`, reusing its allocation.
    ///
    /// # Errors
    ///
    /// Read errors, or a logical packet larger than `MAX_LOGICAL`.
    pub async fn read_into(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        out.clear();
        loop {
            let buf = self.io.fill_buf().await?;
            if buf.len() >= 4 {
                let len =
                    usize::from(buf[0]) | (usize::from(buf[1]) << 8) | (usize::from(buf[2]) << 16);
                if buf.len() >= 4 + len {
                    self.seq = buf[3].wrapping_add(1);
                    out.extend_from_slice(&buf[4..4 + len]);
                    self.io.consume(4 + len);
                    if len < MAX_PACKET {
                        return Ok(());
                    }
                    if out.len() > MAX_LOGICAL {
                        return Err(invalid("logical packet too large"));
                    }
                    continue;
                }
            }
            let len = read_physical(&mut self.io, out, &mut self.seq).await?;
            if len < MAX_PACKET {
                return Ok(());
            }
            if out.len() > MAX_LOGICAL {
                return Err(invalid("logical packet too large"));
            }
        }
    }

    /// Relays `count` logical packets unchanged from `self` to `dst`, copying
    /// directly out of `self.io`'s buffer whenever sequence numbers match
    /// and packets are contiguous in the buffer.
    ///
    /// # Errors
    ///
    /// Read or write errors, or a logical packet larger than `MAX_LOGICAL`.
    pub async fn relay_packets_raw(
        &mut self,
        mut count: u64,
        dst: &mut PacketConn,
        scratch: &mut Vec<u8>,
    ) -> io::Result<()> {
        while count > 0 {
            let mut span = 0usize;
            let mut relayed = 0u64;
            let mut next_src_seq = self.seq;
            let mut next_dst_seq = dst.seq;
            {
                let buf = self.io.fill_buf().await?;
                while relayed < count && buf.len() - span >= 4 {
                    let hdr = &buf[span..span + 4];
                    let len = usize::from(hdr[0])
                        | (usize::from(hdr[1]) << 8)
                        | (usize::from(hdr[2]) << 16);
                    if len == MAX_PACKET || hdr[3] != next_dst_seq || buf.len() - span < 4 + len {
                        break;
                    }
                    next_src_seq = hdr[3].wrapping_add(1);
                    next_dst_seq = next_dst_seq.wrapping_add(1);
                    span += 4 + len;
                    relayed += 1;
                }
                if span > 0 {
                    dst.io.write_all(&buf[..span]).await?;
                }
            }
            if relayed > 0 {
                self.io.consume(span);
                self.seq = next_src_seq;
                dst.seq = next_dst_seq;
                count -= relayed;
                continue;
            }
            self.read_into(scratch).await?;
            dst.write(scratch).await?;
            count -= 1;
        }
        Ok(())
    }

    /// Relays any buffered single-frame row packets (neither EOF `0xfe` nor
    /// ERR `0xff`) directly from `self.io` to `dst.io` when sequence
    /// numbers match, stopping before the next EOF/ERR or unbuffered frame,
    /// and returns the number of row packets relayed.
    ///
    /// # Errors
    ///
    /// Read or write errors.
    pub async fn relay_buffered_rows_raw(&mut self, dst: &mut PacketConn) -> io::Result<u64> {
        let mut total_rows = 0u64;
        loop {
            let mut span = 0usize;
            let mut batch_rows = 0u64;
            let mut next_src_seq = self.seq;
            let mut next_dst_seq = dst.seq;
            {
                let buf = self.io.fill_buf().await?;
                while buf.len() - span >= 4 {
                    let hdr = &buf[span..span + 4];
                    let len = usize::from(hdr[0])
                        | (usize::from(hdr[1]) << 8)
                        | (usize::from(hdr[2]) << 16);
                    if len == MAX_PACKET || hdr[3] != next_dst_seq || buf.len() - span < 4 + len {
                        break;
                    }
                    if len > 0 {
                        let first = buf[span + 4];
                        if first == 0xfe || first == 0xff {
                            break;
                        }
                    }
                    next_src_seq = hdr[3].wrapping_add(1);
                    next_dst_seq = next_dst_seq.wrapping_add(1);
                    span += 4 + len;
                    batch_rows += 1;
                }
                if span > 0 {
                    dst.io.write_all(&buf[..span]).await?;
                }
            }
            if span == 0 {
                return Ok(total_rows);
            }
            self.io.consume(span);
            self.seq = next_src_seq;
            dst.seq = next_dst_seq;
            total_rows += batch_rows;
        }
    }

    /// Waits until data can be read, without consuming it, and returns false
    /// at end of stream. Unlike [`PacketConn::read`] it can be cancelled (for
    /// example in `tokio::select!`) without losing data.
    ///
    /// # Errors
    ///
    /// Read errors.
    pub async fn wait_data(&mut self) -> io::Result<bool> {
        Ok(!self.io.fill_buf().await?.is_empty())
    }

    /// Returns whether an idle connection can take a new command, without
    /// waiting: nothing is left unread and the peer has neither closed it nor
    /// sent anything since the last response. A server that drops an idle
    /// connection (`wait_timeout`, a restart) sends FIN, sometimes after an
    /// error packet; writing a command there succeeds and only the read fails.
    /// Unsolicited bytes make the connection unusable.
    ///
    /// It relies on the runtime having seen the FIN, which is the case for
    /// one that arrived while the connection sat idle.
    #[must_use]
    pub fn is_idle_open(&mut self) -> bool {
        if !self.io.buffer().is_empty() {
            return false;
        }
        if let Stream::Plain(socket) = self.io.get_ref().get_ref() {
            return matches!(socket.try_read(&mut [0]), Err(e) if e.kind() == io::ErrorKind::WouldBlock);
        }
        // Poll above TLS so tickets and fragmented records neither consume
        // bytes from the raw socket nor make a healthy backend look stale.
        let mut cx = Context::from_waker(Waker::noop());
        Pin::new(&mut self.io).poll_fill_buf(&mut cx).is_pending()
    }

    /// Returns whether unread bytes are already buffered in the reader.
    #[must_use]
    pub fn has_buffered_data(&self) -> bool {
        !self.io.buffer().is_empty()
    }

    /// Returns the payload of the next complete single-frame packet already
    /// sitting in the read buffer without performing any I/O.
    #[must_use]
    pub fn peek_buffered_packet(&self) -> Option<&[u8]> {
        let buf = self.io.buffer();
        if buf.len() < 4 {
            return None;
        }
        let len = usize::from(buf[0]) | (usize::from(buf[1]) << 8) | (usize::from(buf[2]) << 16);
        if len == MAX_PACKET || buf.len() < 4 + len {
            return None;
        }
        Some(&buf[4..4 + len])
    }

    /// Queues one logical packet; call [`PacketConn::flush`] to send.
    ///
    /// # Errors
    ///
    /// Write errors.
    pub async fn write(&mut self, payload: &[u8]) -> io::Result<()> {
        let mut rest = payload;
        loop {
            let n = rest.len().min(MAX_PACKET);
            let len = u32::try_from(n).map_err(|_| invalid("packet length"))?;
            let header = [
                (len & 0xff) as u8,
                ((len >> 8) & 0xff) as u8,
                ((len >> 16) & 0xff) as u8,
                self.seq,
            ];
            self.seq = self.seq.wrapping_add(1);
            self.io.write_all(&header).await?;
            self.io.write_all(&rest[..n]).await?;
            rest = &rest[n..];
            if n < MAX_PACKET {
                return Ok(());
            }
        }
    }

    /// Flushes queued packets.
    ///
    /// # Errors
    ///
    /// Write errors.
    pub async fn flush(&mut self) -> io::Result<()> {
        self.io.flush().await
    }

    /// Writes one packet and flushes.
    ///
    /// # Errors
    ///
    /// Write errors.
    pub async fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        self.write(payload).await?;
        self.flush().await
    }

    /// Starts a new command exchange (sequence 0).
    pub fn reset_seq(&mut self) {
        self.seq = 0;
    }
}

async fn read_physical<R: AsyncRead + Unpin>(
    r: &mut R,
    out: &mut Vec<u8>,
    seq: &mut u8,
) -> io::Result<usize> {
    let mut header = [0u8; 4];
    r.read_exact(&mut header).await?;
    let len = usize::from(header[0]) | usize::from(header[1]) << 8 | usize::from(header[2]) << 16;
    // Follow the peer's sequence, like Go TiProxy: resynchronize on mismatch.
    *seq = header[3].wrapping_add(1);
    let start = out.len();
    out.resize(start + len, 0);
    r.read_exact(&mut out[start..]).await?;
    Ok(len)
}

/// Writes all bytes to an async writer (used for raw relays).
///
/// # Errors
///
/// Write errors.
pub async fn write_all<W: AsyncWrite + Unpin>(w: &mut W, b: &[u8]) -> io::Result<()> {
    w.write_all(b).await
}

/// Reads a length-encoded integer at `*pos`.
pub fn lenenc_int(b: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *b.get(*pos)?;
    *pos += 1;
    let width = match first {
        0..=0xfa => return Some(u64::from(first)),
        0xfc => 2,
        0xfd => 3,
        0xfe => 8,
        _ => return None,
    };
    let bytes = b.get(*pos..*pos + width)?;
    *pos += width;
    let mut v = 0u64;
    for (i, x) in bytes.iter().enumerate() {
        v |= u64::from(*x) << (8 * i);
    }
    Some(v)
}

/// Reads a length-encoded string at `*pos`.
pub fn lenenc_bytes<'a>(b: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let n = usize::try_from(lenenc_int(b, pos)?).ok()?;
    let s = b.get(*pos..*pos + n)?;
    *pos += n;
    Some(s)
}

/// Appends a length-encoded integer.
pub fn put_lenenc_int(out: &mut Vec<u8>, v: u64) {
    let b = v.to_le_bytes();
    if v < 251 {
        out.push(b[0]);
    } else if v < 1 << 16 {
        out.push(0xfc);
        out.extend_from_slice(&b[..2]);
    } else if v < 1 << 24 {
        out.push(0xfd);
        out.extend_from_slice(&b[..3]);
    } else {
        out.push(0xfe);
        out.extend_from_slice(&v.to_le_bytes());
    }
}

/// Reads a NUL-terminated string at `*pos`.
pub fn nul_str<'a>(b: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let rest = b.get(*pos..)?;
    let end = rest.iter().position(|&c| c == 0)?;
    *pos += end + 1;
    Some(&rest[..end])
}

/// Kind of a response packet by its first byte and length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketKind {
    /// OK packet.
    Ok,
    /// ERR packet.
    Err,
    /// EOF packet, or the OK packet that replaces it under `DEPRECATE_EOF`.
    Eof,
    /// `LOCAL INFILE` request.
    LocalInfile,
    /// Anything else (column count, column definition, row).
    Data,
}

/// Classifies a response packet.
#[must_use]
pub fn kind(p: &[u8]) -> PacketKind {
    match p.first() {
        Some(0x00) if p.len() >= 7 => PacketKind::Ok,
        Some(0xff) => PacketKind::Err,
        Some(0xfe) if p.len() < MAX_PACKET => PacketKind::Eof,
        Some(0xfb) => PacketKind::LocalInfile,
        _ => PacketKind::Data,
    }
}

/// Status flags of an OK packet (header 0x00 or 0xfe).
#[must_use]
pub fn ok_status(p: &[u8]) -> Option<u16> {
    let mut pos = 1;
    lenenc_int(p, &mut pos)?;
    lenenc_int(p, &mut pos)?;
    let s = p.get(pos..pos + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

/// Status flags of a complete Protocol 4.1 OK packet (header 0x00 or 0xfe).
/// After the two variable-width integers both the status flags and the two
/// warning-count bytes must be present. Use this for every reply that gates a
/// state change or the next business packet: a fixed minimum length cannot
/// detect a missing tail once `last-insert-id` is wider than one byte (for
/// example a 9-byte start TS). `ok_status` stays lenient for relaying.
#[must_use]
pub fn ok_status_strict(p: &[u8]) -> Option<u16> {
    if !matches!(p.first(), Some(0x00 | 0xfe)) {
        return None;
    }
    let mut pos = 1;
    lenenc_int(p, &mut pos)?;
    lenenc_int(p, &mut pos)?;
    let s = p.get(pos..pos.checked_add(4)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

/// Status flags of a terminator: classic EOF, or OK-as-EOF under `DEPRECATE_EOF`.
#[must_use]
pub fn eof_status(p: &[u8], deprecate_eof: bool) -> Option<u16> {
    if deprecate_eof {
        ok_status(p)
    } else {
        let s = p.get(3..5)?;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }
}

/// Offset of the status flags in an OK packet (header 0x00 or 0xfe).
fn ok_status_at(p: &[u8]) -> Option<usize> {
    let mut pos = 1;
    lenenc_int(p, &mut pos)?;
    lenenc_int(p, &mut pos)?;
    (pos + 2 <= p.len()).then_some(pos)
}

/// The last-insert-id field of an OK packet (header 0x00 or 0xfe).
#[must_use]
pub fn ok_last_insert_id(p: &[u8]) -> Option<u64> {
    let mut pos = 1;
    lenenc_int(p, &mut pos)?;
    lenenc_int(p, &mut pos)
}

/// Sets the last-insert-id field of an OK packet to 0, shortening the packet.
pub fn clear_ok_last_insert_id(p: &mut Vec<u8>) {
    let mut pos = 1;
    if lenenc_int(p, &mut pos).is_none() {
        return;
    }
    let start = pos;
    if lenenc_int(p, &mut pos).is_some() {
        p.splice(start..pos, [0]);
    }
}

/// Rewrites the status flags of an OK packet, or of an EOF packet when
/// `ok_form` is false, in place.
pub fn set_terminator_status(p: &mut [u8], ok_form: bool, status: u16) {
    let at = if ok_form {
        ok_status_at(p)
    } else {
        (p.len() >= 5).then_some(3)
    };
    if let Some(at) = at {
        p[at..at + 2].copy_from_slice(&status.to_le_bytes());
    }
}

/// Builds an OK packet.
#[must_use]
pub fn ok_packet(status: u16) -> Vec<u8> {
    vec![0x00, 0, 0, (status & 0xff) as u8, (status >> 8) as u8, 0, 0]
}

/// Builds an ERR packet.
#[must_use]
pub fn err_packet(code: u16, state: &[u8; 5], msg: &str) -> Vec<u8> {
    let mut p = Vec::with_capacity(9 + msg.len());
    p.push(0xff);
    p.extend_from_slice(&code.to_le_bytes());
    p.push(b'#');
    p.extend_from_slice(state);
    p.extend_from_slice(msg.as_bytes());
    p
}

/// The parsed part of a server greeting (protocol 10).
#[derive(Debug, Clone)]
pub struct Greeting {
    /// Capability flags.
    pub capabilities: u32,
    /// Auth plugin data (salt).
    pub salt: Vec<u8>,
    /// Connection ID assigned by the server.
    pub conn_id: u32,
    /// Offsets of the low and high capability words, for rewriting.
    cap_low_at: usize,
    cap_high_at: Option<usize>,
}

impl Greeting {
    /// Parses a server greeting.
    #[must_use]
    pub fn parse(p: &[u8]) -> Option<Self> {
        if *p.first()? != 10 {
            return None;
        }
        let mut pos = 1;
        nul_str(p, &mut pos)?; // server version
        let id = p.get(pos..pos + 4)?;
        let conn_id = u32::from_le_bytes([id[0], id[1], id[2], id[3]]);
        pos += 4;
        let mut salt = p.get(pos..pos + 8)?.to_vec();
        pos += 9; // salt part 1 + filler
        let cap_low_at = pos;
        let low = u32::from(u16::from_le_bytes([*p.get(pos)?, *p.get(pos + 1)?]));
        pos += 2;
        if pos >= p.len() {
            return Some(Self {
                capabilities: low,
                salt,
                conn_id,
                cap_low_at,
                cap_high_at: None,
            });
        }
        pos += 3; // charset + status
        let cap_high_at = pos;
        let high = u32::from(u16::from_le_bytes([*p.get(pos)?, *p.get(pos + 1)?]));
        pos += 2;
        let capabilities = low | high << 16;
        let auth_len = usize::from(*p.get(pos)?);
        pos += 11;
        if capabilities & cap::SECURE_CONNECTION != 0 {
            let n = auth_len.saturating_sub(8).max(13);
            if let Some(part2) = p.get(pos..pos + n) {
                let part2 = part2.strip_suffix(&[0]).unwrap_or(part2);
                salt.extend_from_slice(part2);
            }
        }
        Some(Self {
            capabilities,
            salt,
            conn_id,
            cap_low_at,
            cap_high_at: Some(cap_high_at),
        })
    }

    /// Rewrites the capability flags of the greeting packet `p` in place.
    pub fn set_capabilities(&self, p: &mut [u8], caps: u32) {
        let low = (caps & 0xffff) as u16;
        p[self.cap_low_at..self.cap_low_at + 2].copy_from_slice(&low.to_le_bytes());
        if let Some(at) = self.cap_high_at {
            let high = (caps >> 16) as u16;
            p[at..at + 2].copy_from_slice(&high.to_le_bytes());
        }
    }
}

/// The parts of a `HandshakeResponse41` the router needs.
#[derive(Debug, Clone, Default)]
pub struct HandshakeResponse {
    /// Client capability flags.
    pub capabilities: u32,
    /// Max packet size.
    pub max_packet: u32,
    /// Collation id.
    pub collation: u8,
    /// User name.
    pub user: Vec<u8>,
    /// Initial database.
    pub db: Option<Vec<u8>>,
}

impl HandshakeResponse {
    pub(crate) fn flags(p: &[u8]) -> Option<u32> {
        Some(u32::from_le_bytes(p.get(..4)?.try_into().ok()?))
    }

    /// Parses a `HandshakeResponse41`.
    pub fn parse(p: &[u8]) -> Option<Self> {
        let caps = Self::flags(p)?;
        if caps & cap::PROTOCOL_41 == 0 {
            return None;
        }
        let max_packet = u32::from_le_bytes(p.get(4..8)?.try_into().ok()?);
        let collation = *p.get(8)?;
        let mut pos = 32;
        let user = nul_str(p, &mut pos)?.to_vec();
        if caps & cap::PLUGIN_AUTH_LENENC != 0 {
            lenenc_bytes(p, &mut pos)?;
        } else if caps & cap::SECURE_CONNECTION != 0 {
            let n = usize::from(*p.get(pos)?);
            pos += 1 + n;
        } else {
            nul_str(p, &mut pos)?;
        }
        let db = if caps & cap::CONNECT_WITH_DB != 0 {
            nul_str(p, &mut pos)
                .map(<[u8]>::to_vec)
                .filter(|d| !d.is_empty())
        } else {
            None
        };
        Some(Self {
            capabilities: caps,
            max_packet,
            collation,
            user,
            db,
        })
    }

    /// Encodes a response that authenticates with `plugin` and `auth`.
    #[must_use]
    pub fn encode(&self, caps: u32, plugin: &str, auth: &[u8], db: Option<&[u8]>) -> Vec<u8> {
        let mut caps = caps
            | cap::PROTOCOL_41
            | cap::SECURE_CONNECTION
            | cap::PLUGIN_AUTH
            | cap::PLUGIN_AUTH_LENENC;
        caps &= !(cap::SSL | cap::COMPRESS | cap::ZSTD | cap::CONNECT_ATTRS);
        if db.is_some() {
            caps |= cap::CONNECT_WITH_DB;
        } else {
            caps &= !cap::CONNECT_WITH_DB;
        }
        let mut p = Vec::with_capacity(64 + auth.len());
        p.extend_from_slice(&caps.to_le_bytes());
        p.extend_from_slice(&self.max_packet.to_le_bytes());
        p.push(self.collation);
        p.extend_from_slice(&[0u8; 23]);
        p.extend_from_slice(&self.user);
        p.push(0);
        put_lenenc_int(&mut p, auth.len() as u64);
        p.extend_from_slice(auth);
        if let Some(db) = db {
            p.extend_from_slice(db);
            p.push(0);
        }
        p.extend_from_slice(plugin.as_bytes());
        p.push(0);
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lenenc_roundtrip() {
        for v in [
            0u64,
            250,
            251,
            65535,
            65536,
            (1 << 24) - 1,
            1 << 24,
            u64::MAX,
        ] {
            let mut b = Vec::new();
            put_lenenc_int(&mut b, v);
            let mut pos = 0;
            assert_eq!(lenenc_int(&b, &mut pos), Some(v));
            assert_eq!(pos, b.len());
        }
    }

    #[test]
    fn strict_ok_status_requires_warning_bytes() {
        let st = status::IN_TRANS | status::AUTOCOMMIT | status::TIDB_ONE_TXN_START_TS;
        // A 9-byte start TS in `last-insert-id` makes a packet missing its
        // warning count longer than the fixed 7-byte minimum.
        let mut p = vec![0x00, 0x00];
        put_lenenc_int(&mut p, 466_000_000_000_000_000);
        p.extend_from_slice(&st.to_le_bytes());
        assert_eq!(kind(&p), PacketKind::Ok);
        assert_eq!(ok_status(&p), Some(st), "lenient relay parser");
        assert_eq!(ok_status_strict(&p), None, "missing both warning bytes");
        p.push(0);
        assert_eq!(ok_status_strict(&p), None, "missing one warning byte");
        p.push(0);
        assert_eq!(ok_status_strict(&p), Some(st));
        p.extend_from_slice(b"info");
        assert_eq!(ok_status_strict(&p), Some(st), "trailing info is allowed");
        assert_eq!(ok_status_strict(&ok_packet(3)), Some(3));
        let deprecated_eof = [0xfe, 0, 0, 2, 0, 0, 0];
        assert_eq!(ok_status_strict(&deprecated_eof), Some(2));
        assert_eq!(ok_status_strict(&[0xfe, 0, 0, 2, 0]), None);
        assert_eq!(ok_status_strict(&[0xff, 0, 0, 2, 0, 0, 0]), None);
        assert_eq!(ok_status_strict(&[0x00, 0xfb, 0, 2, 0, 0, 0]), None);
    }

    #[test]
    fn clears_ok_last_insert_id() {
        let ts = 466_000_000_000_000_000u64;
        let mut p = vec![0x00, 0x01];
        put_lenenc_int(&mut p, ts);
        let st = status::IN_TRANS | status::AUTOCOMMIT | status::TIDB_ONE_TXN_START_TS;
        p.extend_from_slice(&st.to_le_bytes());
        p.extend_from_slice(&[0, 0, b'x']);
        assert_eq!(ok_last_insert_id(&p), Some(ts));
        clear_ok_last_insert_id(&mut p);
        assert_eq!(ok_last_insert_id(&p), Some(0));
        assert_eq!(ok_status(&p), Some(st));
        assert_eq!(p, [0x00, 0x01, 0x00, 0x23, 0x00, 0, 0, b'x']);
    }

    #[test]
    fn handshake_roundtrip() {
        let base = HandshakeResponse {
            capabilities: cap::PROTOCOL_41,
            max_packet: 1 << 24,
            collation: 45,
            user: b"root".to_vec(),
            db: None,
        };
        let p = base.encode(
            cap::PROTOCOL_41 | cap::DEPRECATE_EOF,
            "tidb_session_token",
            b"tok",
            Some(b"test"),
        );
        let parsed = HandshakeResponse::parse(&p).unwrap_or_default();
        assert_eq!(parsed.user, b"root");
        assert_eq!(parsed.db.as_deref(), Some(&b"test"[..]));
        assert_ne!(parsed.capabilities & cap::DEPRECATE_EOF, 0);
    }

    #[test]
    fn packet_kinds() {
        assert_eq!(kind(&ok_packet(status::AUTOCOMMIT)), PacketKind::Ok);
        assert_eq!(ok_status(&ok_packet(3)), Some(3));
        assert_eq!(kind(&err_packet(1105, b"HY000", "x")), PacketKind::Err);
        assert_eq!(kind(&[0xfe, 0, 0, 2, 0]), PacketKind::Eof);
        assert_eq!(eof_status(&[0xfe, 0, 0, 2, 0], false), Some(2));
    }

    async fn tcp_pair() -> io::Result<(PacketConn, PacketConn)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (c, s) = tokio::try_join!(TcpStream::connect(addr), async {
            listener.accept().await.map(|(s, _)| s)
        })?;
        Ok((PacketConn::new(c), PacketConn::new(s)))
    }

    /// Polls `f` until it returns true or about a second passes.
    async fn eventually(mut f: impl FnMut() -> bool) -> bool {
        for _ in 0..100 {
            if f() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        false
    }

    #[tokio::test]
    async fn idle_open_detects_closed_and_unsolicited() -> io::Result<()> {
        // A connection after a complete exchange is idle and open.
        let (mut idle, mut idle_peer) = tcp_pair().await?;
        idle_peer.send(b"resp").await?;
        assert_eq!(idle.read().await?, b"resp");
        assert!(idle.is_idle_open());
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(idle.is_idle_open(), "a quiet open connection stays usable");

        // The server sends something unasked (an error before closing).
        idle_peer
            .send(&err_packet(4031, b"HY000", "inactivity timeout"))
            .await?;
        assert!(eventually(|| !idle.is_idle_open()).await);

        // The server closes the connection (wait_timeout, restart).
        let (mut closed, closed_peer) = tcp_pair().await?;
        drop(closed_peer);
        assert!(eventually(|| !closed.is_idle_open()).await);

        // Unread data already buffered.
        let (mut buffered, mut buffered_peer) = tcp_pair().await?;
        buffered_peer.write(b"one").await?;
        buffered_peer.write(b"two").await?;
        buffered_peer.flush().await?;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(buffered.read().await?, b"one");
        assert!(!buffered.is_idle_open());
        Ok(())
    }

    #[tokio::test]
    async fn read_into_and_raw_relays() -> io::Result<()> {
        let (mut backend_tx, mut proxy_backend) = tcp_pair().await?;
        let (mut proxy_client, mut client_rx) = tcp_pair().await?;

        // Test sequence wraparound across 255 -> 0 -> 1 with relay_packets_raw.
        backend_tx.seq = 255;
        proxy_backend.seq = 255;
        proxy_client.seq = 255;
        client_rx.seq = 255;
        backend_tx.write(b"col-a").await?;
        backend_tx.write(b"col-b").await?;
        backend_tx.write(b"row-1").await?;
        backend_tx.write(b"row-2").await?;
        backend_tx.write(&[0xfe, 0, 0, 2, 0]).await?;
        backend_tx.flush().await?;

        let mut scratch = Vec::new();
        proxy_backend
            .relay_packets_raw(2, &mut proxy_client, &mut scratch)
            .await?;
        proxy_backend
            .relay_buffered_rows_raw(&mut proxy_client)
            .await?;
        proxy_backend.read_into(&mut scratch).await?;
        assert_eq!(kind(&scratch), PacketKind::Eof);
        proxy_client.write(&scratch).await?;
        proxy_client.flush().await?;

        let mut got = Vec::new();
        for expected in [&b"col-a"[..], b"col-b", b"row-1", b"row-2"] {
            client_rx.read_into(&mut got).await?;
            assert_eq!(got.as_slice(), expected);
        }
        client_rx.read_into(&mut got).await?;
        assert_eq!(kind(&got), PacketKind::Eof);

        // Sequence mismatch between backend and client must cleanly fall back and re-number.
        backend_tx.seq = 10;
        proxy_backend.seq = 10;
        proxy_client.seq = 20;
        client_rx.seq = 20;
        backend_tx.write(b"mismatch-col").await?;
        backend_tx.write(&[0xff, 0x10, 0x04, b'x']).await?;
        backend_tx.flush().await?;
        proxy_backend
            .relay_packets_raw(1, &mut proxy_client, &mut scratch)
            .await?;
        proxy_backend
            .relay_buffered_rows_raw(&mut proxy_client)
            .await?;
        proxy_backend.read_into(&mut scratch).await?;
        assert_eq!(kind(&scratch), PacketKind::Err);
        proxy_client.write(&scratch).await?;
        proxy_client.flush().await?;

        client_rx.read_into(&mut got).await?;
        assert_eq!(got, b"mismatch-col");
        assert_eq!(client_rx.seq, 21);
        client_rx.read_into(&mut got).await?;
        assert_eq!(kind(&got), PacketKind::Err);
        assert_eq!(client_rx.seq, 22);
        Ok(())
    }
}
