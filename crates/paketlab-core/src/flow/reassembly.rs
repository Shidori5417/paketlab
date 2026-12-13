//! Tek yönlü TCP bayt akışı yeniden birleştirme (ilk gelen kazanır).

use std::collections::BTreeMap;

use super::{u64_of, usize_of};

/// Birleştiricinin teslim çıktısı.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// Ardışık yeni veri; `pkt` bu baytları ilk taşıyan 1-tabanlı paket numarası.
    Data { data: Vec<u8>, pkt: u64 },
    /// Atlanan (yakalanmamış) bayt sayısı.
    Lost(u64),
}

/// Tek yön için yeniden birleştirici.
#[derive(Debug, Clone)]
pub struct Reassembler {
    next: u64,
    pending: BTreeMap<u64, (Vec<u8>, u64)>,
    pending_bytes: usize,
    gap_threshold: usize,
}

impl Reassembler {
    #[must_use]
    pub const fn new(gap_threshold: usize) -> Self {
        Self {
            next: 0,
            pending: BTreeMap::new(),
            pending_bytes: 0,
            gap_threshold,
        }
    }

    #[must_use]
    pub const fn next_offset(&self) -> u64 {
        self.next
    }

    #[must_use]
    pub const fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    fn overlapping(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        let mut v = Vec::new();
        if let Some((&s, (d, _))) = self.pending.range(..start).next_back() {
            let e = s + u64_of(d.len());
            if e > start {
                v.push((s, e));
            }
        }
        v.extend(
            self.pending
                .range(start..end)
                .map(|(&s, (d, _))| (s, s + u64_of(d.len()))),
        );
        v
    }

    /// Segment ekler; yeni ardışık hale gelen veriyi `out`'a yazar.
    pub fn insert(&mut self, off: u64, data: &[u8], pkt: u64, out: &mut Vec<Delivery>) {
        let end = off.saturating_add(u64_of(data.len()));
        if end <= self.next || data.is_empty() {
            return;
        }
        let start = off.max(self.next);
        let mut cur = start;
        for (s, e) in self.overlapping(start, end) {
            if s > cur {
                self.put(off, data, cur, s, pkt);
            }
            cur = cur.max(e);
        }
        if cur < end {
            self.put(off, data, cur, end, pkt);
        }
        self.drain(out);
        while self.pending_bytes > self.gap_threshold {
            self.skip_gap(out);
        }
    }

    /// Kalan tüm boşlukları atlayıp bekleyenleri teslim eder.
    pub fn flush(&mut self, out: &mut Vec<Delivery>) {
        while !self.pending.is_empty() {
            self.skip_gap(out);
        }
    }

    fn put(&mut self, base: u64, data: &[u8], s: u64, e: u64, pkt: u64) {
        let a = usize_of(s - base);
        let b = usize_of(e - base).min(data.len());
        if let Some(piece) = data.get(a..b) {
            self.pending_bytes += piece.len();
            self.pending.insert(s, (piece.to_vec(), pkt));
        }
    }

    fn drain(&mut self, out: &mut Vec<Delivery>) {
        while let Some(entry) = self.pending.first_entry() {
            if *entry.key() != self.next {
                break;
            }
            let (data, pkt) = entry.remove();
            self.pending_bytes -= data.len();
            self.next += u64_of(data.len());
            out.push(Delivery::Data { data, pkt });
        }
    }

    fn skip_gap(&mut self, out: &mut Vec<Delivery>) {
        if let Some((&k, _)) = self.pending.first_key_value() {
            if k > self.next {
                out.push(Delivery::Lost(k - self.next));
                self.next = k;
            }
            self.drain(out);
        }
    }
}
