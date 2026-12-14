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
    start: usize,
    first_pkt: u64,
    marker: Option<Marker>,
}

impl Stored {
    fn slice(&self) -> &[u8] {
        &self.data[self.start..]
    }

    fn len(&self) -> usize {
        self.data.len() - self.start
    }

    fn is_empty(&self) -> bool {
        self.start == self.data.len()
    }

    fn trim_front(&mut self, take: usize) {
        self.start += take;
        let live = self.len();
        if live == 0 {
            self.data.clear();
            self.start = 0;
        } else if self.start >= live {
            self.data.copy_within(self.start.., 0);
            self.data.truncate(live);
            self.start = 0;
            if self.data.capacity() > live.saturating_mul(4).max(64 * 1024) {
                self.data.shrink_to(live.saturating_mul(2));
            }
        }
    }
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
            data: c.slice(),
            first_pkt: c.first_pkt,
            marker: c.marker,
        })
    }

    #[must_use]
    pub fn data(&self, dir: Dir) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.stored[dir.index()]);
        for c in self.chunks.iter().filter(|c| c.dir == dir) {
            v.extend_from_slice(c.slice());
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
                start: 0,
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
            start: 0,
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
                .position(|c| c.dir == dir && !c.is_empty())
            else {
                break;
            };
            let Some(c) = self.chunks.get_mut(i) else {
                break;
            };
            let take = excess.min(c.len());
            c.trim_front(take);
            let pkt = c.first_pkt;
            let empty = c.is_empty();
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
                        start: 0,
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

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn cap_trims_front_and_merges_dropped_markers() {
        let mut s = Stream::new(1, 10);
        s.push_data(Dir::Client, b"0123456789", 1);
        assert_eq!(s.stored_bytes(Dir::Client), 10);
        assert_eq!(s.dropped_bytes(Dir::Client), 0);

        for i in 0u8..25 {
            let b = [b'a' + (i % 26)];
            s.push_data(Dir::Client, &b, u64::from(i) + 2);
        }

        assert_eq!(s.stored_bytes(Dir::Client), 10);
        assert_eq!(s.dropped_bytes(Dir::Client), 25);
        assert_eq!(s.data(Dir::Client), b"pqrstuvwxy");

        let chunks: Vec<_> = s.chunks().collect();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].marker, Some(Marker::Dropped(25)));
        assert_eq!(chunks[0].data, b"");
        assert_eq!(chunks[1].marker, None);
        assert_eq!(chunks[1].data, b"pqrstuvwxy");
    }

    #[test]
    fn large_single_flow_is_linear_and_keeps_tail() {
        const CAP: usize = 4 << 20;
        const PKTS: usize = 40_000;
        const PAYLOAD_LEN: usize = 1_400;

        let mut s = Stream::new(0, CAP);
        let mut payload = vec![0u8; PAYLOAD_LEN];
        let start = Instant::now();
        for i in 0..PKTS {
            let tag = u32::try_from(i).unwrap_or(u32::MAX).to_be_bytes();
            payload[..4].copy_from_slice(&tag);
            payload[4..].fill(u8::try_from(i & 0xff).unwrap_or(0));
            s.push_data(Dir::Client, &payload, u64::try_from(i + 1).unwrap_or(0));
        }
        let elapsed = start.elapsed();

        let total = PKTS * PAYLOAD_LEN;
        assert_eq!(s.stored_bytes(Dir::Client), CAP);
        assert_eq!(s.dropped_bytes(Dir::Client), (total - CAP) as u64);

        let chunks: Vec<_> = s.chunks().collect();
        assert_eq!(chunks.len(), 2);
        assert_eq!(
            chunks[0].marker,
            Some(Marker::Dropped((total - CAP) as u64))
        );
        assert_eq!(chunks[1].data.len(), CAP);

        // Son paketin tam olarak tampon sonunda kaldığını doğrula.
        let last_tag = u32::try_from(PKTS - 1).unwrap_or(0).to_be_bytes();
        let last_slice = &chunks[1].data[CAP - PAYLOAD_LEN..];
        assert_eq!(&last_slice[..4], &last_tag);
        assert!(
            last_slice[4..]
                .iter()
                .all(|&b| b == u8::try_from((PKTS - 1) & 0xff).unwrap_or(0))
        );

        let limit = if cfg!(debug_assertions) {
            Duration::from_secs(5)
        } else {
            Duration::from_secs(1)
        };
        assert!(
            elapsed < limit,
            "40k paketlik büyük akış beklenenden uzun sürdü: {elapsed:?} (sınır: {limit:?})"
        );
    }
}
