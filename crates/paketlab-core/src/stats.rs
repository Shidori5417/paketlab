//! Protokol hiyerarşisi ve en çok konuşanlar (top talkers) istatistikleri.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::dissect::Dissection;
use crate::field::FieldValue;
use crate::types::{RawPacket, Timestamp};

/// Paket + bayt sayacı.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counter {
    pub packets: u64,
    pub bytes: u64,
}

impl Counter {
    fn hit(&mut self, len: u64) {
        self.packets += 1;
        self.bytes += len;
    }
}

/// Bir IP adresinin gönderdiği / aldığı trafik.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Talker {
    pub tx: Counter,
    pub rx: Counter,
}

impl Talker {
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.tx.bytes + self.rx.bytes
    }

    #[must_use]
    pub const fn total_packets(&self) -> u64 {
        self.tx.packets + self.rx.packets
    }
}

/// Protokol hiyerarşisinde tek düğüm.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HierarchyNodeDto {
    pub path: String,
    pub depth: usize,
    pub protocol: String,
    pub packets: u64,
    pub bytes: u64,
    pub packet_pct: f64,
    pub byte_pct: f64,
}

/// En çok konuşan tek IP özeti.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TalkerDto {
    pub addr: String,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub total_packets: u64,
    pub total_bytes: u64,
}

/// En üst protokol dağılımı satırı.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProtocolShareDto {
    pub protocol: String,
    pub packets: u64,
    pub bytes: u64,
    pub packet_pct: f64,
}

/// İstatistik özeti (WASM/JSON aktarımı).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatsDto {
    pub total_packets: u64,
    pub total_bytes: u64,
    pub duration_secs: f64,
    pub avg_pps: f64,
    pub avg_bps: f64,
    pub hierarchy: Vec<HierarchyNodeDto>,
    pub top_protocols: Vec<ProtocolShareDto>,
    pub top_talkers: Vec<TalkerDto>,
}

/// Trafik istatistikleri toplayıcısı.
#[derive(Debug, Clone, Default)]
pub struct Stats {
    total: Counter,
    first: Option<Timestamp>,
    last: Option<Timestamp>,
    hierarchy: BTreeMap<String, Counter>,
    top_proto: BTreeMap<String, Counter>,
    talkers: HashMap<IpAddr, Talker>,
}

impl Stats {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_packet(&mut self, pkt: &RawPacket, d: &Dissection) {
        let len = u64::from(pkt.orig_len);
        self.total.hit(len);
        self.first = Some(self.first.map_or(pkt.ts, |f| f.min(pkt.ts)));
        self.last = Some(self.last.map_or(pkt.ts, |l| l.max(pkt.ts)));

        let mut path = String::new();
        for l in d.layers.iter().filter(|l| l.protocol != "frame") {
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(l.protocol);
            self.hierarchy.entry(path.clone()).or_default().hit(len);
        }
        self.top_proto
            .entry(d.summary.protocol.clone())
            .or_default()
            .hit(len);

        if let Some((src, dst)) = ip_endpoints(d) {
            self.talkers.entry(src).or_default().tx.hit(len);
            self.talkers.entry(dst).or_default().rx.hit(len);
        }
    }

    #[must_use]
    pub const fn total(&self) -> Counter {
        self.total
    }

    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn to_dto(&self, top_n: usize) -> StatsDto {
        let duration_secs = match (self.first, self.last) {
            (Some(f), Some(l)) => l.seconds_since(f),
            _ => 0.0,
        };
        let denom = duration_secs.max(1.0);
        let avg_pps = self.total.packets as f64 / denom;
        let avg_bps = self.total.bytes as f64 / denom;
        let total_pkts = self.total.packets.max(1) as f64;
        let total_bytes = self.total.bytes.max(1) as f64;

        let mut hierarchy: Vec<HierarchyNodeDto> = self
            .hierarchy
            .iter()
            .map(|(p, c)| {
                let parts: Vec<&str> = p.split('/').collect();
                HierarchyNodeDto {
                    path: p.clone(),
                    depth: parts.len().saturating_sub(1),
                    protocol: parts.last().map_or_else(String::new, |s| (*s).to_owned()),
                    packets: c.packets,
                    bytes: c.bytes,
                    packet_pct: (c.packets as f64 / total_pkts) * 100.0,
                    byte_pct: (c.bytes as f64 / total_bytes) * 100.0,
                }
            })
            .collect();
        hierarchy.sort_by(|a, b| a.path.split('/').cmp(b.path.split('/')));

        let mut top_protocols: Vec<ProtocolShareDto> = self
            .top_proto
            .iter()
            .map(|(p, c)| ProtocolShareDto {
                protocol: p.clone(),
                packets: c.packets,
                bytes: c.bytes,
                packet_pct: (c.packets as f64 / total_pkts) * 100.0,
            })
            .collect();
        top_protocols.sort_by_key(|a| std::cmp::Reverse((a.packets, a.bytes)));

        let mut talkers: Vec<TalkerDto> = self
            .talkers
            .iter()
            .map(|(addr, t)| TalkerDto {
                addr: addr.to_string(),
                tx_packets: t.tx.packets,
                tx_bytes: t.tx.bytes,
                rx_packets: t.rx.packets,
                rx_bytes: t.rx.bytes,
                total_packets: t.total_packets(),
                total_bytes: t.total_bytes(),
            })
            .collect();
        talkers.sort_by(|a, b| {
            (b.total_bytes, b.total_packets, &a.addr).cmp(&(
                a.total_bytes,
                a.total_packets,
                &b.addr,
            ))
        });
        talkers.truncate(top_n);

        StatsDto {
            total_packets: self.total.packets,
            total_bytes: self.total.bytes,
            duration_secs,
            avg_pps,
            avg_bps,
            hierarchy,
            top_protocols,
            top_talkers: talkers,
        }
    }
}

fn ip_endpoints(d: &Dissection) -> Option<(IpAddr, IpAddr)> {
    for l in &d.layers {
        if l.protocol == "ip" {
            let (Some(FieldValue::Ipv4(s)), Some(FieldValue::Ipv4(t))) = (
                l.find("ip.src").map(|f| &f.value),
                l.find("ip.dst").map(|f| &f.value),
            ) else {
                continue;
            };
            return Some((IpAddr::V4(*s), IpAddr::V4(*t)));
        }
        if l.protocol == "ipv6" {
            let (Some(FieldValue::Ipv6(s)), Some(FieldValue::Ipv6(t))) = (
                l.find("ipv6.src").map(|f| &f.value),
                l.find("ipv6.dst").map(|f| &f.value),
            ) else {
                continue;
            };
            return Some((IpAddr::V6(*s), IpAddr::V6(*t)));
        }
    }
    None
}
