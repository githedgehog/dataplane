// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The bytes a capture copies out of a packet, in buffers that go back where they came from.

use concurrency::sync::mpsc::{self, Receiver, SyncSender};
use net::buffer::PacketBufferMut;
use net::headers::TryHeaders;
use net::packet::Packet;
use net::parse::DeParse;
use std::num::NonZeroU32;

/// A buffer holding one captured frame, and how much of a frame to keep.
///
/// A pooled buffer goes back to the pool it came from when dropped -- after the writer has written
/// it, or when a full queue drops its record -- so a capture allocates its buffers once and then
/// reuses them.
pub struct CaptureBuffer {
    bytes: Vec<u8>,
    snaplen: Option<NonZeroU32>,
    home: Option<SyncSender<Vec<u8>>>,
}

// By hand: the facade's channel ends are not `Debug` under every concurrency backend.
impl std::fmt::Debug for CaptureBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptureBuffer")
            .field("len", &self.bytes.len())
            .field("snaplen", &self.snaplen)
            .field("pooled", &self.home.is_some())
            .finish()
    }
}

impl CaptureBuffer {
    /// A buffer of its own, returned nowhere, keeping up to `snaplen` bytes of a frame (all of it if
    /// `None`).
    #[must_use]
    pub fn unpooled(snaplen: Option<NonZeroU32>) -> Self {
        CaptureBuffer {
            bytes: Vec::new(),
            snaplen,
            home: None,
        }
    }

    /// How many bytes of a frame to keep; `None` keeps all of it.
    #[must_use]
    pub fn snaplen(&self) -> Option<NonZeroU32> {
        self.snaplen
    }

    /// The captured bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Copy the first bytes of `packet` into the buffer and return the length of the whole packet
    ///
    /// We keep up to `limit` bytes, or as many as the snap length allows if that is less.  We
    /// deparse the headers into the buffer and then copy only as much of the payload as we keep.
    /// The returned length counts the headers and the full payload.  We deparse the headers on the
    /// caller's thread, so the caller should only copy packets it keeps.  If the headers fail to
    /// deparse we leave the buffer empty.
    pub fn copy_packet<Buf: PacketBufferMut>(
        &mut self,
        packet: &Packet<Buf>,
        limit: Option<usize>,
    ) -> usize {
        let headers = packet.headers();
        let payload = packet.payload().as_ref();
        let header_len = usize::from(headers.size().get());
        let original_len = header_len + payload.len();
        let snaplen = self.snaplen.map(|snaplen| snaplen.get() as usize);
        let keep = [snaplen, limit]
            .into_iter()
            .flatten()
            .fold(original_len, usize::min);
        let bytes = &mut self.bytes;
        bytes.clear();
        bytes.resize(header_len, 0);
        if headers.deparse(bytes).is_ok() {
            bytes.extend_from_slice(&payload[..keep.saturating_sub(header_len)]);
            bytes.truncate(keep);
        } else {
            bytes.clear();
        }
        original_len
    }
}

/// A copy is a buffer of its own: it goes back to no pool.
impl Clone for CaptureBuffer {
    fn clone(&self) -> Self {
        CaptureBuffer {
            bytes: self.bytes.clone(),
            snaplen: self.snaplen,
            home: None,
        }
    }
}

impl Drop for CaptureBuffer {
    fn drop(&mut self) {
        if let Some(home) = self.home.take() {
            // Fails only if the pool is gone (its capture ended), and then the buffer is simply freed.
            let _ = home.try_send(std::mem::take(&mut self.bytes));
        }
    }
}

/// The buffers one capture point uses for one capture.
///
/// One per capture point rather than one shared, so that handing out and returning buffers needs no lock
/// a worker could wait on: the writer is the only one returning buffers here, and the capture point the
/// only one taking them. Buffers are allocated as they are first needed, up to `limit`; after that a
/// capture point with none free drops the record rather than allocate or wait.
///
/// Other users of packet copies (e.g., the flow export) use the pool the same way, with one pool
/// per thread that copies packets.
pub struct BufferPool {
    returned: Receiver<Vec<u8>>,
    home: SyncSender<Vec<u8>>,
    /// The free buffers we took off `returned`, with the one that came back last on top
    free: Vec<Vec<u8>>,
    minted: usize,
    limit: usize,
    snaplen: Option<NonZeroU32>,
}

impl std::fmt::Debug for BufferPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BufferPool")
            .field("minted", &self.minted)
            .field("limit", &self.limit)
            .field("snaplen", &self.snaplen)
            .finish_non_exhaustive()
    }
}

impl BufferPool {
    /// A pool of up to `limit` buffers, each keeping up to `snaplen` bytes of a frame.
    #[must_use]
    pub fn new(limit: usize, snaplen: Option<NonZeroU32>) -> Self {
        let (home, returned) = mpsc::sync_channel(limit);
        BufferPool {
            returned,
            home,
            free: Vec::new(),
            minted: 0,
            limit,
            snaplen,
        }
    }

    /// A free buffer, or a new one if fewer than `limit` exist, or `None`.
    ///
    /// We hand out the buffer that came back last.  It is the most likely to still be in the cache,
    /// and a burst that needed many buffers does not leave us cycling through all of them.
    pub fn take(&mut self) -> Option<CaptureBuffer> {
        while let Ok(bytes) = self.returned.try_recv() {
            self.free.push(bytes);
        }
        let bytes = match self.free.pop() {
            Some(bytes) => bytes,
            None if self.minted < self.limit => {
                self.minted += 1;
                // A capture with a snap length allocates it up front, so that copying never grows it.
                Vec::with_capacity(self.snaplen.map_or(0, |n| n.get() as usize))
            }
            None => return None,
        };
        Some(CaptureBuffer {
            bytes,
            snaplen: self.snaplen,
            home: Some(self.home.clone()),
        })
    }
}
