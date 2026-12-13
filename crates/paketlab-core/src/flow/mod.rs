//! TCP akış (konuşma) tablosu, yeniden birleştirme ve Follow TCP Stream.

mod reassembly;
mod stream;
mod table;

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

pub use reassembly::{Delivery, Reassembler};
pub use stream::{
    Chunk, Marker, Stream, StreamChunkDto, StreamDetailDto, render_ascii, render_hex,
};
pub use table::{ConversationDto, FlowTable, TcpState};

/// Akış yönü.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Dir {
    Client,
    Server,
}

impl Dir {
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Client => 0,
            Self::Server => 1,
        }
    }

    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

/// Yönsüz TCP 5-tuple anahtarı (`a <= b`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowKey {
    pub a: SocketAddr,
    pub b: SocketAddr,
}

impl FlowKey {
    #[must_use]
    pub fn new(src: SocketAddr, dst: SocketAddr) -> Self {
        if src <= dst {
            Self { a: src, b: dst }
        } else {
            Self { a: dst, b: src }
        }
    }
}

pub(crate) fn u64_of(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

pub(crate) fn usize_of(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}
