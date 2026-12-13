//! Follow TCP Stream tamponu ve ASCII/Hex görüntüleyiciler.

use std::collections::VecDeque;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use super::Dir;

/// Eksik/atılan veri işareti.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Marker {
    Lost(u64),
    Dropped(u64),
}

/// Follow görünümünde tek parça (aynı yöndeki ardışık veri).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk<'a> {
    pub dir: Dir,
    pub data: &'a [u8],
    pub first_pkt: u64,
    pub marker: Option<Marker>,
}

#[derive(Debug, Clone)]
struct Stored {
    dir: Dir,
    data: Vec<u8>,
    first_pkt: u64,
    marker: Option<Marker>,
}

/// Birleştirilmiş akış parçası (WASM/JSON aktarımı).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamChunkDto {
    pub dir: Dir,
    pub first_pkt: u64,
    pub byte_len: usize,
    pub ascii: String,
    pub hex: String,
    pub marker: Option<Marker>,
}

/// Follow TCP Stream ayrıntı yanıtı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamDetailDto {
    pub stream_id: u32,
    pub client: String,
    pub server: String,
    pub client_bytes: usize,
    pub server_bytes: usize,
    pub chunks: Vec<StreamChunkDto>,
}

/// Bir TCP akışının yön değişimlerine göre parçalanmış birleşik verisi.
#[derive(Debug, Clone)]
pub struct Stream {
    id: u32,
    chunks: VecDeque<Stored>,
    stored: [usize; 2],
    dropped: [u64; 2],
    max_buffer: usize,
}

impl Stream {
    pub(crate) const fn new(id: u32, max_buffer: usize) -> Self {
        Self {
            id,
            chunks: VecDeque::new(),
            stored: [0; 2],
            dropped: [0; 2],
            max_buffer,
        }
    }

    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    pub fn chunks(&self) -> impl Iterator<Item = Chunk<'_>> {
        self.chunks.iter().map(|c| Chunk {
            dir: c.dir,
            data: &c.data,
            first_pkt: c.first_pkt,
            marker: c.marker,
        })
    }

    #[must_use]
    pub fn data(&self, dir: Dir) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.stored[dir.index()]);
        for c in self.chunks.iter().filter(|c| c.dir == dir) {
            v.extend_from_slice(&c.data);
        }
        v
    }

    #[must_use]
    pub const fn stored_bytes(&self, dir: Dir) -> usize {
        self.stored[dir.index()]
    }

    #[must_use]
    pub const fn dropped_bytes(&self, dir: Dir) -> u64 {
        self.dropped[dir.index()]
    }

    pub(crate) fn push_data(&mut self, dir: Dir, data: &[u8], pkt: u64) {
        if data.is_empty() {
            return;
        }
        let di = dir.index();
        match self.chunks.back_mut() {
            Some(c) if c.dir == dir && c.marker.is_none() => {
                c.data.extend_from_slice(data);
            }
            _ => self.chunks.push_back(Stored {
                dir,
                data: data.to_vec(),
                first_pkt: pkt,
                marker: None,
            }),
        }
        self.stored[di] += data.len();
        self.enforce(dir);
    }

    pub(crate) fn push_lost(&mut self, dir: Dir, n: u64, pkt: u64) {
        if let Some(Stored {
            dir: d,
            marker: Some(Marker::Lost(m)),
            ..
        }) = self.chunks.back_mut()
            && *d == dir
        {
            *m += n;
            return;
        }
        self.chunks.push_back(Stored {
            dir,
            data: Vec::new(),
            first_pkt: pkt,
            marker: Some(Marker::Lost(n)),
        });
    }

    fn enforce(&mut self, dir: Dir) {
        let di = dir.index();
        while self.stored[di] > self.max_buffer {
            let excess = self.stored[di] - self.max_buffer;
            let Some(i) = self
                .chunks
                .iter()
                .position(|c| c.dir == dir && !c.data.is_empty())
            else {
                break;
            };
            let Some(c) = self.chunks.get_mut(i) else {
                break;
            };
            let take = excess.min(c.data.len());
            c.data.drain(..take);
            let pkt = c.first_pkt;
            let empty = c.data.is_empty();
            self.stored[di] -= take;
            let n = super::u64_of(take);
            self.dropped[di] += n;
            if empty {
                self.chunks.remove(i);
            }
            let merged = i
                .checked_sub(1)
                .and_then(|p| self.chunks.get_mut(p))
                .and_then(|p| match (&mut p.marker, p.dir == dir) {
                    (Some(Marker::Dropped(m)), true) => Some(m),
                    _ => None,
                })
                .map(|m| *m += n)
                .is_some();
            if !merged {
                self.chunks.insert(
                    i,
                    Stored {
                        dir,
                        data: Vec::new(),
                        first_pkt: pkt,
                        marker: Some(Marker::Dropped(n)),
                    },
                );
            }
        }
    }
}

fn marker_text(m: Marker) -> String {
    match m {
        Marker::Lost(n) => format!("[{n} bayt yakalamada eksik]"),
        Marker::Dropped(n) => format!("[{n} bayt bellek sınırı nedeniyle atıldı]"),
    }
}

/// ASCII görünümü: yazdırılamayan baytlar `.` olur (`\n` ve `\t` korunur).
#[must_use]
pub fn render_ascii(chunk: &Chunk<'_>) -> String {
    if let Some(m) = chunk.marker {
        return marker_text(m);
    }
    chunk
        .data
        .iter()
        .filter(|&&b| b != b'\r')
        .map(|&b| {
            if b == b'\n' || b == b'\t' || b.is_ascii_graphic() || b == b' ' {
                char::from(b)
            } else {
                '.'
            }
        })
        .collect()
}

/// Hexdump satırları: `ofset  16 bayt hex  |ascii|`.
#[must_use]
pub fn render_hex(chunk: &Chunk<'_>) -> String {
    if let Some(m) = chunk.marker {
        return marker_text(m);
    }
    let mut s = String::new();
    for (i, line) in chunk.data.chunks(16).enumerate() {
        let _ = write!(s, "{:08x}  ", i * 16);
        for j in 0..16 {
            match line.get(j) {
                Some(b) => {
                    let _ = write!(s, "{b:02x} ");
                }
                None => s.push_str("   "),
            }
            if j == 7 {
                s.push(' ');
            }
        }
        s.push_str(" |");
        s.extend(line.iter().map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                char::from(b)
            } else {
                '.'
            }
        }));
        s.push_str("|\n");
    }
    s
}
