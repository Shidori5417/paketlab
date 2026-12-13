//! Artımlı (akış tabanlı) PCAP ve PCAPNG ayrıştırıcısı ile saf bayt yazıcıları.
//!
//! Dosya parçaları (`&[u8]`) rastgele boyutlarda [`IncrementalParser::push`] ile
//! beslenir; 1 baytlık parçalarla bile doğru çalışır ve G/Ç bağımlılığı yoktur.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::types::{LinkType, RawPacket, Timestamp};

/// Tek paket veya blok için üst sınır (64 MiB — bozuk uzunlukla aşırı bellek ayırmayı önler).
const MAX_LEN: u32 = 64 << 20;
const SHB: u32 = 0x0A0D_0D0A;
const BOM: u32 = 0x1A2B_3C4D;

/// Yakalama dosyası biçimi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureFormat {
    Pcap,
    Pcapng,
}

/// Ayrıştırma hataları.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ParseError {
    #[error("boş yakalama dosyası")]
    Empty,
    #[error("tanınmayan dosya başlığı (magic: 0x{0:08x})")]
    UnknownMagic(u32),
    #[error("desteklenmeyen bağlantı katmanı türü: {0}")]
    UnsupportedLinkType(u32),
    #[error("bilinmeyen pcapng arayüz kimliği: {0}")]
    UnknownInterface(u32),
    #[error("dosya beklenmedik şekilde kesildi ({0})")]
    Truncated(&'static str),
    #[error("bozuk yakalama verisi (ofset {offset}): {msg}")]
    Malformed { offset: u64, msg: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    const fn u16(self, b: [u8; 2]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(b),
            Self::Big => u16::from_be_bytes(b),
        }
    }

    const fn u32(self, b: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(b),
            Self::Big => u32::from_be_bytes(b),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Iface {
    link_type: LinkType,
    snaplen: u32,
    tsresol: u8,
}

enum State {
    Detect,
    Pcap {
        endian: Endian,
        nano: bool,
        link_type: LinkType,
    },
    Pcapng {
        endian: Option<Endian>,
        ifaces: Vec<Iface>,
    },
}

/// Parça parça beslenen PCAP / PCAPNG ayrıştırıcısı.
pub struct IncrementalParser {
    state: State,
    buf: Vec<u8>,
    pos: usize,
    total_consumed: u64,
    format: Option<CaptureFormat>,
}

impl Default for IncrementalParser {
    fn default() -> Self {
        Self::new()
    }
}

impl IncrementalParser {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: State::Detect,
            buf: Vec::new(),
            pos: 0,
            total_consumed: 0,
            format: None,
        }
    }

    /// Algılanan dosya biçimi (henüz başlık okunmadıysa `None`).
    #[must_use]
    pub const fn format(&self) -> Option<CaptureFormat> {
        self.format
    }

    /// Şimdiye kadar işlenen bayt sayısı.
    #[must_use]
    pub const fn bytes_consumed(&self) -> u64 {
        self.total_consumed
    }

    fn avail(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn advance(&mut self, n: usize) {
        self.pos += n;
        self.total_consumed += n as u64;
    }

    fn compact(&mut self) {
        if self.pos == 0 {
            return;
        }
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 65_536 || self.pos * 2 >= self.buf.len() {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    /// Yeni bir bayt parçası besler; tamamlanan paketleri döner.
    ///
    /// # Errors
    /// Geçersiz magic, desteklenmeyen linktype veya bozuk kayıt/blok başlığı.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<RawPacket>, ParseError> {
        if !chunk.is_empty() {
            self.buf.extend_from_slice(chunk);
        }
        let mut out = Vec::new();
        loop {
            match &self.state {
                State::Detect => {
                    if self.avail().len() < 4 {
                        break;
                    }
                    let magic = arr4(self.avail(), 0, self.total_consumed)?;
                    match u32::from_le_bytes(magic) {
                        0xa1b2_c3d4 => self.parse_pcap_header(Endian::Little, false)?,
                        0xd4c3_b2a1 => self.parse_pcap_header(Endian::Big, false)?,
                        0xa1b2_3c4d => self.parse_pcap_header(Endian::Little, true)?,
                        0x4d3c_b2a1 => self.parse_pcap_header(Endian::Big, true)?,
                        SHB => {
                            self.format = Some(CaptureFormat::Pcapng);
                            self.state = State::Pcapng {
                                endian: None,
                                ifaces: Vec::new(),
                            };
                        }
                        _ => return Err(ParseError::UnknownMagic(u32::from_be_bytes(magic))),
                    }
                    if matches!(self.state, State::Detect) {
                        // PCAP başlığı için henüz 24 bayt yok; sonraki parçayı bekle.
                        break;
                    }
                }
                State::Pcap {
                    endian,
                    nano,
                    link_type,
                } => {
                    let (endian, nano, link_type) = (*endian, *nano, *link_type);
                    let Some(pkt) = self.try_pcap_record(endian, nano, link_type)? else {
                        break;
                    };
                    out.push(pkt);
                }
                State::Pcapng { .. } => match self.try_pcapng_block()? {
                    BlockStep::NeedMore => break,
                    BlockStep::Skipped => {}
                    BlockStep::Packet(pkt) => out.push(pkt),
                },
            }
        }
        self.compact();
        Ok(out)
    }

    /// Akış sonunu bildirir; yarım kalmış veri varsa hata döner.
    ///
    /// # Errors
    /// Dosya boşsa veya sonda eksik başlık/paket verisi kalmışsa.
    pub fn finish(&mut self) -> Result<(), ParseError> {
        let rem = self.avail().len();
        match self.state {
            State::Detect => {
                if rem == 0 && self.total_consumed == 0 {
                    Err(ParseError::Empty)
                } else {
                    Err(ParseError::Truncated("dosya başlığı"))
                }
            }
            State::Pcap { .. } => {
                if rem == 0 {
                    Ok(())
                } else {
                    Err(ParseError::Truncated("pcap paket kaydı"))
                }
            }
            State::Pcapng { .. } => {
                if rem == 0 {
                    Ok(())
                } else {
                    Err(ParseError::Truncated("pcapng bloğu"))
                }
            }
        }
    }

    fn parse_pcap_header(&mut self, endian: Endian, nano: bool) -> Result<(), ParseError> {
        if self.avail().len() < 24 {
            return Ok(());
        }
        let raw_link = endian.u32(arr4(self.avail(), 20, self.total_consumed)?) & 0xFFFF;
        let link_type = check_link_type(raw_link)?;
        self.advance(24);
        self.format = Some(CaptureFormat::Pcap);
        self.state = State::Pcap {
            endian,
            nano,
            link_type,
        };
        Ok(())
    }

    fn try_pcap_record(
        &mut self,
        endian: Endian,
        nano: bool,
        link_type: LinkType,
    ) -> Result<Option<RawPacket>, ParseError> {
        let avail = self.avail();
        if avail.len() < 16 {
            return Ok(None);
        }
        let start = self.total_consumed;
        let secs = endian.u32(arr4(avail, 0, start)?);
        let frac = endian.u32(arr4(avail, 4, start)?);
        let cap_len = endian.u32(arr4(avail, 8, start)?);
        let orig_len = endian.u32(arr4(avail, 12, start)?);
        if cap_len > MAX_LEN {
            return Err(malformed(
                start,
                format!("kayıt uzunluğu {cap_len} üst sınırı aşıyor"),
            ));
        }
        let need = 16 + cap_len as usize;
        if avail.len() < need {
            return Ok(None);
        }
        let data = avail[16..need].to_vec();
        let ts = if nano {
            Timestamp::new(u64::from(secs), frac)
        } else {
            Timestamp::from_micros(u64::from(secs), frac)
        };
        self.advance(need);
        Ok(Some(RawPacket {
            ts,
            data,
            orig_len,
            ifindex: 0,
            link_type,
        }))
    }

    fn try_pcapng_block(&mut self) -> Result<BlockStep, ParseError> {
        let start = self.total_consumed;
        let avail = self.avail();
        if avail.len() < 8 {
            return Ok(BlockStep::NeedMore);
        }
        let btype_le = u32::from_le_bytes(arr4(avail, 0, start)?);
        if btype_le == SHB {
            if avail.len() < 12 {
                return Ok(BlockStep::NeedMore);
            }
            let bom = arr4(avail, 8, start)?;
            let endian = if u32::from_le_bytes(bom) == BOM {
                Endian::Little
            } else if u32::from_be_bytes(bom) == BOM {
                Endian::Big
            } else {
                return Err(malformed(start, "SHB bayt sırası işareti geçersiz"));
            };
            let len = endian.u32(arr4(avail, 4, start)?);
            if len < 28 || !len.is_multiple_of(4) || len > MAX_LEN {
                return Err(malformed(start, format!("geçersiz SHB uzunluğu {len}")));
            }
            let total = len as usize;
            if avail.len() < total {
                return Ok(BlockStep::NeedMore);
            }
            if endian.u32(arr4(avail, total - 4, start)?) != len {
                return Err(malformed(start, "SHB sonu uzunluğu uyuşmuyor"));
            }
            self.advance(total);
            if let State::Pcapng {
                endian: ref mut e,
                ref mut ifaces,
            } = self.state
            {
                *e = Some(endian);
                ifaces.clear();
            }
            return Ok(BlockStep::Skipped);
        }

        let State::Pcapng {
            endian: Some(endian),
            ..
        } = self.state
        else {
            return Err(malformed(start, "SHB olmadan pcapng bloğu"));
        };
        let btype = endian.u32(arr4(avail, 0, start)?);
        let len = endian.u32(arr4(avail, 4, start)?);
        if len < 12 || !len.is_multiple_of(4) || len > MAX_LEN {
            return Err(malformed(start, format!("geçersiz blok uzunluğu {len}")));
        }
        let total = len as usize;
        if avail.len() < total {
            return Ok(BlockStep::NeedMore);
        }
        if endian.u32(arr4(avail, total - 4, start)?) != len {
            return Err(malformed(start, "blok sonu uzunluğu başlıkla uyuşmuyor"));
        }
        let body = avail[8..total - 4].to_vec();
        self.advance(total);

        let State::Pcapng { ref mut ifaces, .. } = self.state else {
            return Ok(BlockStep::Skipped);
        };
        Ok(
            match parse_pcapng_body(endian, btype, &body, ifaces, start)? {
                Some(pkt) => BlockStep::Packet(pkt),
                None => BlockStep::Skipped,
            },
        )
    }
}

enum BlockStep {
    NeedMore,
    Skipped,
    Packet(RawPacket),
}

fn check_link_type(raw: u32) -> Result<LinkType, ParseError> {
    let lt = LinkType::from_raw(raw);
    match lt {
        LinkType::Other(v) => Err(ParseError::UnsupportedLinkType(v)),
        supported => Ok(supported),
    }
}

fn parse_pcapng_body(
    e: Endian,
    btype: u32,
    b: &[u8],
    ifaces: &mut Vec<Iface>,
    start: u64,
) -> Result<Option<RawPacket>, ParseError> {
    match btype {
        // Interface Description Block (IDB)
        1 => {
            ifaces.push(parse_idb(e, b, start)?);
            Ok(None)
        }
        // Obsolete Packet Block (2) & Enhanced Packet Block (6)
        2 | 6 => {
            if b.len() < 20 {
                return Err(malformed(start, "EPB/OPB gövdesi beklenenden kısa"));
            }
            let id = if btype == 6 {
                e.u32(arr4(b, 0, start)?)
            } else {
                u32::from(e.u16(arr2(b, 0, start)?))
            };
            let hi = e.u32(arr4(b, 4, start)?);
            let lo = e.u32(arr4(b, 8, start)?);
            let cap_len = e.u32(arr4(b, 12, start)?);
            let orig_len = e.u32(arr4(b, 16, start)?);
            let iface = *ifaces
                .get(id as usize)
                .ok_or(ParseError::UnknownInterface(id))?;
            let end = 20usize
                .checked_add(cap_len as usize)
                .ok_or_else(|| malformed(start, "paket uzunluğu taşması"))?;
            if end > b.len() {
                return Err(malformed(start, "paket verisi blok sınırını aşıyor"));
            }
            let units = (u64::from(hi) << 32) | u64::from(lo);
            let ts = ts_from_units(units, iface.tsresol);
            Ok(Some(RawPacket {
                ts,
                data: b[20..end].to_vec(),
                orig_len,
                ifindex: id,
                link_type: iface.link_type,
            }))
        }
        // Simple Packet Block (3)
        3 => {
            if b.len() < 4 {
                return Err(malformed(start, "SPB gövdesi beklenenden kısa"));
            }
            let orig_len = e.u32(arr4(b, 0, start)?);
            let iface = *ifaces.first().ok_or(ParseError::UnknownInterface(0))?;
            let room = u32::try_from(b.len() - 4).unwrap_or(u32::MAX);
            let mut cap_len = orig_len.min(room);
            if iface.snaplen != 0 {
                cap_len = cap_len.min(iface.snaplen);
            }
            Ok(Some(RawPacket {
                ts: Timestamp::ZERO,
                data: b[4..4 + cap_len as usize].to_vec(),
                orig_len,
                ifindex: 0,
                link_type: iface.link_type,
            }))
        }
        _ => Ok(None),
    }
}

fn parse_idb(e: Endian, b: &[u8], start: u64) -> Result<Iface, ParseError> {
    if b.len() < 8 {
        return Err(malformed(start, "IDB gövdesi beklenenden kısa"));
    }
    let raw_link = u32::from(e.u16(arr2(b, 0, start)?));
    let link_type = check_link_type(raw_link)?;
    let snaplen = e.u32(arr4(b, 4, start)?);
    let mut tsresol = 6u8;
    let mut off = 8;
    while off + 4 <= b.len() {
        let code = e.u16(arr2(b, off, start)?);
        let olen = usize::from(e.u16(arr2(b, off + 2, start)?));
        if code == 0 {
            break;
        }
        let val = off + 4;
        if val + olen > b.len() {
            return Err(malformed(start, "IDB seçeneği blok sınırını aşıyor"));
        }
        if code == 9 && olen >= 1 {
            tsresol = b[val];
            let v = tsresol & 0x7f;
            if (tsresol & 0x80 == 0 && v > 19) || v > 63 {
                return Err(malformed(start, format!("geçersiz if_tsresol {tsresol}")));
            }
        }
        off = val + olen.div_ceil(4) * 4;
    }
    Ok(Iface {
        link_type,
        snaplen,
        tsresol,
    })
}

fn ts_from_units(units: u64, resol: u8) -> Timestamp {
    let v = u32::from(resol & 0x7f);
    let (secs, nanos) = if resol & 0x80 == 0 {
        let div = 10u64.pow(v);
        let rem = units % div;
        let nanos = if v <= 9 {
            rem * 10u64.pow(9 - v)
        } else {
            rem / 10u64.pow(v - 9)
        };
        (units / div, u32::try_from(nanos).unwrap_or(0))
    } else {
        let rem = if v == 0 { 0 } else { units & ((1u64 << v) - 1) };
        let nanos = (u128::from(rem) * 1_000_000_000) >> v;
        (units >> v, u32::try_from(nanos).unwrap_or(0))
    };
    Timestamp::new(secs, nanos)
}

fn malformed(offset: u64, msg: impl Into<String>) -> ParseError {
    ParseError::Malformed {
        offset,
        msg: msg.into(),
    }
}

fn arr2(b: &[u8], off: usize, at: u64) -> Result<[u8; 2], ParseError> {
    off.checked_add(2)
        .and_then(|end| b.get(off..end))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| malformed(at, "blok gövdesi beklenenden kısa"))
}

fn arr4(b: &[u8], off: usize, at: u64) -> Result<[u8; 4], ParseError> {
    off.checked_add(4)
        .and_then(|end| b.get(off..end))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| malformed(at, "blok gövdesi beklenenden kısa"))
}

/// Tüm veriyi tek seferde PCAP/PCAPNG olarak ayrıştırır.
///
/// # Errors
/// [`IncrementalParser::push`] veya [`IncrementalParser::finish`] hataları.
pub fn parse_all(data: &[u8]) -> Result<(CaptureFormat, Vec<RawPacket>), ParseError> {
    let mut parser = IncrementalParser::new();
    let packets = parser.push(data)?;
    parser.finish()?;
    let format = parser.format().ok_or(ParseError::Empty)?;
    Ok((format, packets))
}

/// Saf bellek içi klasik PCAP (little-endian, mikrosaniye) yazıcısı.
#[must_use]
pub fn write_pcap(packets: &[RawPacket], link_type: LinkType) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + packets.len() * 80);
    // Global header: magic, major=2, minor=4, thiszone=0, sigfigs=0, snaplen=65535, network
    out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65_535u32.to_le_bytes());
    out.extend_from_slice(&link_type.to_raw().to_le_bytes());

    for pkt in packets {
        let secs = u32::try_from(pkt.ts.secs).unwrap_or(u32::MAX);
        let usecs = pkt.ts.nanos / 1_000;
        let cap_len = u32::try_from(pkt.data.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&secs.to_le_bytes());
        out.extend_from_slice(&usecs.to_le_bytes());
        out.extend_from_slice(&cap_len.to_le_bytes());
        out.extend_from_slice(&pkt.orig_len.to_le_bytes());
        out.extend_from_slice(&pkt.data);
    }
    out
}

/// Saf bellek içi PCAPNG (little-endian, SHB + IDB + EPB) yazıcısı.
#[must_use]
pub fn write_pcapng(packets: &[RawPacket], link_type: LinkType) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + packets.len() * 100);

    // Section Header Block (28 bytes)
    let shb_len = 28u32;
    out.extend_from_slice(&SHB.to_le_bytes());
    out.extend_from_slice(&shb_len.to_le_bytes());
    out.extend_from_slice(&BOM.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // major
    out.extend_from_slice(&0u16.to_le_bytes()); // minor
    out.extend_from_slice(&(-1i64).to_le_bytes()); // section length unspecified
    out.extend_from_slice(&shb_len.to_le_bytes());

    // Interface Description Block (20 bytes, varsayılan tsresol = 10^-6)
    let idb_len = 20u32;
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&idb_len.to_le_bytes());
    let lt = u16::try_from(link_type.to_raw()).unwrap_or(1);
    out.extend_from_slice(&lt.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&65_535u32.to_le_bytes()); // snaplen
    out.extend_from_slice(&idb_len.to_le_bytes());

    // Enhanced Packet Blocks
    for pkt in packets {
        let cap_len = u32::try_from(pkt.data.len()).unwrap_or(u32::MAX);
        let pad = (4 - (pkt.data.len() % 4)) % 4;
        let block_len = u32::try_from(32 + pkt.data.len() + pad).unwrap_or(u32::MAX);
        let micros = pkt.ts.secs * 1_000_000 + u64::from(pkt.ts.nanos / 1_000);
        let hi = u32::try_from(micros >> 32).unwrap_or(0);
        let lo = u32::try_from(micros & 0xffff_ffff).unwrap_or(0);

        out.extend_from_slice(&6u32.to_le_bytes());
        out.extend_from_slice(&block_len.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // interface_id
        out.extend_from_slice(&hi.to_le_bytes());
        out.extend_from_slice(&lo.to_le_bytes());
        out.extend_from_slice(&cap_len.to_le_bytes());
        out.extend_from_slice(&pkt.orig_len.to_le_bytes());
        out.extend_from_slice(&pkt.data);
        out.resize(out.len() + pad, 0);
        out.extend_from_slice(&block_len.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_packets() -> Vec<RawPacket> {
        vec![
            RawPacket::ethernet(Timestamp::from_micros(1_700_000_000, 123_456), vec![1; 60]),
            RawPacket::ethernet(Timestamp::from_micros(1_700_000_001, 654_321), vec![2; 42]),
        ]
    }

    #[test]
    fn pcap_roundtrip_and_byte_by_byte_streaming() {
        let orig = sample_packets();
        let bytes = write_pcap(&orig, LinkType::Ethernet);

        let (fmt, parsed) = parse_all(&bytes).unwrap();
        assert_eq!(fmt, CaptureFormat::Pcap);
        assert_eq!(parsed, orig);

        // 1 baytlık parçalarla artımlı besleme.
        let mut p = IncrementalParser::new();
        let mut streamed = Vec::new();
        for b in bytes.chunks(1) {
            streamed.extend(p.push(b).unwrap());
        }
        p.finish().unwrap();
        assert_eq!(p.format(), Some(CaptureFormat::Pcap));
        assert_eq!(streamed, orig);
    }

    #[test]
    fn pcap_big_endian_nanosecond() {
        let mut bytes = Vec::new();
        // Big-endian nanosecond magic: 0xa1b23c4d written BE -> [a1, b2, 3c, 4d] -> LE u32 = 0x4d3cb2a1
        bytes.extend_from_slice(&0xa1b2_3c4du32.to_be_bytes());
        bytes.extend_from_slice(&2u16.to_be_bytes());
        bytes.extend_from_slice(&4u16.to_be_bytes());
        bytes.extend_from_slice(&0i32.to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&65_535u32.to_be_bytes());
        bytes.extend_from_slice(&1u32.to_be_bytes());

        // 1 packet
        bytes.extend_from_slice(&100u32.to_be_bytes());
        bytes.extend_from_slice(&987_654_321u32.to_be_bytes());
        bytes.extend_from_slice(&4u32.to_be_bytes());
        bytes.extend_from_slice(&4u32.to_be_bytes());
        bytes.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

        let (fmt, pkts) = parse_all(&bytes).unwrap();
        assert_eq!(fmt, CaptureFormat::Pcap);
        assert_eq!(pkts.len(), 1);
        assert_eq!(pkts[0].ts, Timestamp::new(100, 987_654_321));
        assert_eq!(pkts[0].data, [0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn pcapng_roundtrip_and_chunked_streaming() {
        let orig = sample_packets();
        let bytes = write_pcapng(&orig, LinkType::Ethernet);

        let (fmt, parsed) = parse_all(&bytes).unwrap();
        assert_eq!(fmt, CaptureFormat::Pcapng);
        assert_eq!(parsed, orig);

        // 7 baytlık parçalarla artımlı besleme.
        let mut p = IncrementalParser::new();
        let mut streamed = Vec::new();
        for c in bytes.chunks(7) {
            streamed.extend(p.push(c).unwrap());
        }
        p.finish().unwrap();
        assert_eq!(p.format(), Some(CaptureFormat::Pcapng));
        assert_eq!(streamed, orig);
    }

    #[test]
    fn errors_empty_magic_and_truncated() {
        assert!(matches!(parse_all(&[]), Err(ParseError::Empty)));
        assert!(matches!(
            parse_all(&[0x11, 0x22, 0x33, 0x44]),
            Err(ParseError::UnknownMagic(0x1122_3344))
        ));

        let full = write_pcap(&sample_packets(), LinkType::Ethernet);
        assert!(matches!(
            parse_all(&full[..full.len() - 5]),
            Err(ParseError::Truncated(_))
        ));
    }
}
