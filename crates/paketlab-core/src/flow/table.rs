//! TCP akış (konuşma) tablosu ve Follow TCP Stream yöneticisi.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

use super::reassembly::{Delivery, Reassembler};
use super::stream::{Stream, StreamChunkDto, StreamDetailDto, render_ascii, render_hex};
use super::{Dir, FlowKey};
use crate::dissect::Dissection;
use crate::field::{FieldValue, Layer};
use crate::types::{RawPacket, Timestamp};

const FIN: u16 = 0x01;
const SYN: u16 = 0x02;
const RST: u16 = 0x04;
const ACK: u16 = 0x10;

/// Yön başına varsayılan azami akış tamponu (4 MiB).
const DEFAULT_MAX_BUFFER: usize = 4 << 20;
/// Boşluk atlama eşiği (256 KiB).
const DEFAULT_GAP_THRESHOLD: usize = 256 << 10;

/// TCP bağlantı durumu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TcpState {
    SynSent,
    Established,
    Closed,
    Reset,
}

/// TCP konuşma özeti (WASM/JSON aktarımı).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConversationDto {
    pub stream_id: u32,
    pub client: String,
    pub server: String,
    pub client_packets: u64,
    pub server_packets: u64,
    pub client_bytes: u64,
    pub server_bytes: u64,
    pub total_packets: u64,
    pub total_bytes: u64,
    pub payload_bytes: usize,
    pub duration_secs: f64,
    pub state: TcpState,
}

#[derive(Debug, Clone, Copy, Default)]
struct TcpDir {
    init: bool,
    syn: bool,
    isn: u32,
    fin: bool,
    ref_seq: u32,
    ref_off: i64,
}

impl TcpDir {
    const fn start(seq: u32, syn: bool) -> Self {
        let data_base = seq.wrapping_add(if syn { 1 } else { 0 });
        Self {
            init: true,
            syn,
            isn: seq,
            fin: false,
            ref_seq: data_base,
            ref_off: 0,
        }
    }

    fn offset(&mut self, seq: u32) -> i64 {
        let diff = i64::from(seq.wrapping_sub(self.ref_seq));
        let diff = if diff >= 1 << 31 {
            diff - (1 << 32)
        } else {
            diff
        };
        let off = self.ref_off + diff;
        if diff > 0 {
            self.ref_seq = seq;
            self.ref_off = off;
        }
        off
    }
}

#[derive(Debug, Clone)]
struct TcpFlow {
    id: u32,
    client: SocketAddr,
    server: SocketAddr,
    first: Timestamp,
    last: Timestamp,
    packets: [u64; 2],
    bytes: [u64; 2],
    dirs: [TcpDir; 2],
    reasm: [Reassembler; 2],
    state: TcpState,
    stream: Stream,
}

/// TCP akış tablosu.
#[derive(Debug, Default)]
pub struct FlowTable {
    by_key: HashMap<FlowKey, u32>,
    flows: Vec<TcpFlow>,
}

impl FlowTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.flows.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Paketi işler; TCP paketiyse akış kimliğini (`tcp.stream`) döner.
    pub fn process(&mut self, pkt_no: u64, pkt: &RawPacket, dis: &Dissection) -> Option<u32> {
        let seg = parse_tcp(pkt, dis)?;
        let key = FlowKey::new(seg.src, seg.dst);
        let id = self.lookup_or_create(key, &seg, pkt.ts);
        let flow = self.flows.get_mut(id as usize)?;

        let dir = if seg.src == flow.client {
            Dir::Client
        } else {
            Dir::Server
        };
        let di = dir.index();
        let oi = dir.opposite().index();
        flow.packets[di] += 1;
        flow.bytes[di] += u64::from(pkt.orig_len);
        if pkt.ts > flow.last {
            flow.last = pkt.ts;
        }
        if pkt.ts < flow.first {
            flow.first = pkt.ts;
        }

        let syn = seg.flags & SYN != 0;
        let fin = seg.flags & FIN != 0;
        let rst = seg.flags & RST != 0;
        let ack = seg.flags & ACK != 0;

        if syn {
            if !(flow.dirs[di].syn && flow.dirs[di].isn == seg.seq) {
                flow.dirs[di] = TcpDir::start(seg.seq, true);
            }
        } else if !flow.dirs[di].init {
            flow.dirs[di] = TcpDir::start(seg.seq, false);
        }

        let off = flow.dirs[di].offset(seg.seq) + i64::from(syn);
        let (off, payload) = if off < 0 {
            let skip = usize::try_from(-off).unwrap_or(usize::MAX);
            (0, seg.payload.get(skip..).unwrap_or(&[]))
        } else {
            (off.unsigned_abs(), seg.payload)
        };

        let mut out = Vec::new();
        flow.reasm[di].insert(off, payload, pkt_no, &mut out);
        deliver(&mut flow.stream, dir, out, pkt_no);

        if fin {
            flow.dirs[di].fin = true;
        }
        let both_fin = flow.dirs[di].fin && flow.dirs[oi].fin;
        flow.state = if rst || flow.state == TcpState::Reset {
            TcpState::Reset
        } else if both_fin || flow.state == TcpState::Closed {
            TcpState::Closed
        } else if syn && !ack {
            TcpState::SynSent
        } else {
            TcpState::Established
        };

        if matches!(flow.state, TcpState::Closed | TcpState::Reset) {
            flush_flow(flow);
        }
        Some(id)
    }

    /// Yakalama sonu: tüm akışların sıra dışı bekleyen segmentlerini teslim eder.
    pub fn flush_all(&mut self) {
        for flow in &mut self.flows {
            flush_flow(flow);
        }
    }

    /// Tüm TCP konuşmalarının özeti (akış kimliği sırasıyla).
    #[must_use]
    pub fn conversations(&self) -> Vec<ConversationDto> {
        self.flows
            .iter()
            .map(|f| ConversationDto {
                stream_id: f.id,
                client: f.client.to_string(),
                server: f.server.to_string(),
                client_packets: f.packets[0],
                server_packets: f.packets[1],
                client_bytes: f.bytes[0],
                server_bytes: f.bytes[1],
                total_packets: f.packets[0] + f.packets[1],
                total_bytes: f.bytes[0] + f.bytes[1],
                payload_bytes: f.stream.stored_bytes(Dir::Client)
                    + f.stream.stored_bytes(Dir::Server),
                duration_secs: f.last.seconds_since(f.first),
                state: f.state,
            })
            .collect()
    }

    /// Tek bir TCP akışının ham `Stream` nesnesi.
    #[must_use]
    pub fn stream(&self, id: u32) -> Option<&Stream> {
        self.flows.get(id as usize).map(|f| &f.stream)
    }

    /// Follow TCP Stream için serileştirilebilir detay.
    #[must_use]
    pub fn follow_stream(&self, id: u32) -> Option<StreamDetailDto> {
        let f = self.flows.get(id as usize)?;
        let chunks = f
            .stream
            .chunks()
            .map(|c| StreamChunkDto {
                dir: c.dir,
                first_pkt: c.first_pkt,
                byte_len: c.data.len(),
                ascii: render_ascii(&c),
                hex: render_hex(&c),
                marker: c.marker,
            })
            .collect();
        Some(StreamDetailDto {
            stream_id: f.id,
            client: f.client.to_string(),
            server: f.server.to_string(),
            client_bytes: f.stream.stored_bytes(Dir::Client),
            server_bytes: f.stream.stored_bytes(Dir::Server),
            chunks,
        })
    }

    fn lookup_or_create(&mut self, key: FlowKey, seg: &TcpSeg<'_>, ts: Timestamp) -> u32 {
        if let Some(&id) = self.by_key.get(&key)
            && let Some(f) = self.flows.get(id as usize)
        {
            let new_conn = matches!(f.state, TcpState::Closed | TcpState::Reset)
                && seg.flags & (SYN | ACK) == SYN
                && f.dirs.iter().all(|d| d.isn != seg.seq);
            if !new_conn {
                return id;
            }
        }
        let id = u32::try_from(self.flows.len()).unwrap_or(u32::MAX);
        let (client, server) = if seg.flags & (SYN | ACK) == SYN | ACK {
            (seg.dst, seg.src)
        } else {
            (seg.src, seg.dst)
        };
        let flow = TcpFlow {
            id,
            client,
            server,
            first: ts,
            last: ts,
            packets: [0; 2],
            bytes: [0; 2],
            dirs: [TcpDir::default(); 2],
            reasm: [
                Reassembler::new(DEFAULT_GAP_THRESHOLD),
                Reassembler::new(DEFAULT_GAP_THRESHOLD),
            ],
            state: TcpState::Established,
            stream: Stream::new(id, DEFAULT_MAX_BUFFER),
        };
        self.flows.push(flow);
        self.by_key.insert(key, id);
        id
    }
}

fn deliver(stream: &mut Stream, dir: Dir, out: Vec<Delivery>, pkt_no: u64) {
    for d in out {
        match d {
            Delivery::Data { data, pkt } => stream.push_data(dir, &data, pkt),
            Delivery::Lost(n) => stream.push_lost(dir, n, pkt_no),
        }
    }
}

fn flush_flow(f: &mut TcpFlow) {
    for dir in [Dir::Client, Dir::Server] {
        let mut out = Vec::new();
        f.reasm[dir.index()].flush(&mut out);
        let pkt = out
            .iter()
            .find_map(|d| match d {
                Delivery::Data { pkt, .. } => Some(*pkt),
                Delivery::Lost(_) => None,
            })
            .unwrap_or(0);
        deliver(&mut f.stream, dir, out, pkt);
    }
}

struct TcpSeg<'a> {
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    flags: u16,
    payload: &'a [u8],
}

fn ip_of(l: &Layer, name: &str) -> Option<IpAddr> {
    match l.find(name)?.value {
        FieldValue::Ipv4(a) => Some(IpAddr::V4(a)),
        FieldValue::Ipv6(a) => Some(IpAddr::V6(a)),
        _ => None,
    }
}

fn u16_of(l: &Layer, name: &str) -> Option<u16> {
    l.find(name)?
        .value
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
}

fn u32_of(l: &Layer, name: &str) -> Option<u32> {
    l.find(name)?
        .value
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
}

fn parse_tcp<'a>(pkt: &'a RawPacket, dis: &Dissection) -> Option<TcpSeg<'a>> {
    let li = dis.layers.iter().position(|l| l.protocol == "tcp")?;
    let below = dis.layers.get(..li)?;
    if below
        .iter()
        .any(|l| l.protocol == "icmp" || l.protocol == "icmpv6")
    {
        return None;
    }
    let ip = below
        .iter()
        .rev()
        .find(|l| l.protocol == "ip" || l.protocol == "ipv6")?;
    let p = if ip.protocol == "ip" { "ip" } else { "ipv6" };
    let sip = ip_of(ip, &format!("{p}.src"))?;
    let dip = ip_of(ip, &format!("{p}.dst"))?;
    let l4 = dis.layers.get(li)?;
    let sp = u16_of(l4, "tcp.srcport")?;
    let dp = u16_of(l4, "tcp.dstport")?;
    let hdr = usize::from(u16_of(l4, "tcp.hdr_len")?);
    let len = u32_of(l4, "tcp.len")?;
    let start = l4.offset + hdr;
    let end = start.saturating_add(usize::try_from(len).unwrap_or(usize::MAX));
    let data = pkt.data.as_slice();
    let payload = data.get(start.min(data.len())..end.min(data.len()))?;
    Some(TcpSeg {
        src: SocketAddr::new(sip, sp),
        dst: SocketAddr::new(dip, dp),
        seq: u32_of(l4, "tcp.seq")?,
        flags: u16_of(l4, "tcp.flags")?,
        payload,
    })
}
