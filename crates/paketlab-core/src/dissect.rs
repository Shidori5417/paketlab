//! `Dissector` trait'i ve katman katman ayrıştıran `Registry`.

use std::ops::Range;

use serde::{Deserialize, Serialize};

use crate::field::{Field, FieldDef, FieldType, FieldValue, Layer};
use crate::types::{LinkType, RawPacket};

/// En fazla protokol katmanı (frame ve data hariç).
const MAX_LAYERS: usize = 16;

/// Sonraki katmanın nasıl seçileceğine dair ipucu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextHint {
    EtherType(u16),
    IpProto(u8),
    UdpPort { src: u16, dst: u16 },
    TcpPort { src: u16, dst: u16 },
    Named(&'static str),
    None,
}

/// Paket başına paylaşılan ayrıştırma durumu. Üst katmanlar alt katmanların
/// yazdığı `src`/`dst`/`info` değerlerinin üzerine yazar.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ctx {
    /// Kablodaki uzunluk.
    pub frame_len: usize,
    /// Yakalanan uzunluk.
    pub cap_len: usize,
    pub src: Option<String>,
    pub dst: Option<String>,
    pub info: Option<String>,
    /// Ağ katmanının başlığa göre bildirdiği L4 uzunluğu (yakalama kırpılsa da doğru).
    pub l4_len: Option<usize>,
}

/// Bir dissector çağrısının sonucu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DissectResult {
    pub layer: Layer,
    pub next: NextHint,
    /// Yükün, `dissect`'e verilen dilime göre (yerel) aralığı.
    pub payload: Range<usize>,
}

impl DissectResult {
    #[must_use]
    pub const fn new(layer: Layer, next: NextHint, payload: Range<usize>) -> Self {
        Self {
            layer,
            next,
            payload,
        }
    }

    /// Yükü olmayan son katman.
    #[must_use]
    pub const fn last(layer: Layer) -> Self {
        Self::new(layer, NextHint::None, 0..0)
    }
}

/// Protokol ayrıştırıcısı. Uygulamalar asla panic etmemeli.
pub trait Dissector: Send + Sync {
    /// Filtre adı (ör. `tcp`).
    fn name(&self) -> &'static str;
    /// Özet tablosundaki protokol adı (ör. `TCP`).
    fn display_name(&self) -> &'static str {
        self.name()
    }
    fn can_dissect(&self, ctx: &Ctx, hint: &NextHint, data: &[u8]) -> bool;
    /// `data` bu katmandan itibaren kalan bayttır; `base_offset` onun frame'deki mutlak ofseti.
    fn dissect(&self, ctx: &mut Ctx, data: &[u8], base_offset: usize) -> DissectResult;
    /// Bu protokolün tüm alanları (filtre doğrulama/tamamlama için).
    fn fields(&self) -> &'static [FieldDef];
}

/// Paket listesinde gösterilen tek satırlık özet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub src: String,
    pub dst: String,
    /// En üst protokolün görünen adı.
    pub protocol: String,
    pub info: String,
    /// Kablodaki uzunluk.
    pub len: u32,
}

/// Bir paketin tam ayrıştırması.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dissection {
    /// İlk katman her zaman `frame`.
    pub layers: Vec<Layer>,
    pub summary: Summary,
}

impl Dissection {
    /// Ada göre ilk alan.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<&Field> {
        self.layers.iter().find_map(|l| l.find(name))
    }

    #[must_use]
    pub fn layer(&self, protocol: &str) -> Option<&Layer> {
        self.layers.iter().find(|l| l.protocol == protocol)
    }

    #[must_use]
    pub fn layer_mut(&mut self, protocol: &str) -> Option<&mut Layer> {
        self.layers.iter_mut().find(|l| l.protocol == protocol)
    }

    #[must_use]
    pub fn protocols(&self) -> Vec<&'static str> {
        self.layers.iter().map(|l| l.protocol).collect()
    }
}

const FRAME_FIELDS: &[FieldDef] = &[
    FieldDef::new("frame", FieldType::None, "Frame"),
    FieldDef::new("frame.number", FieldType::U64, "Frame number"),
    FieldDef::new("frame.time", FieldType::Time, "Arrival time"),
    FieldDef::new("frame.len", FieldType::U32, "Frame length on the wire"),
    FieldDef::new("frame.cap_len", FieldType::U32, "Captured length"),
];

const DATA_FIELDS: &[FieldDef] = &[
    FieldDef::new("data", FieldType::None, "Data"),
    FieldDef::new("data.data", FieldType::Bytes, "Data bytes"),
    FieldDef::new("data.len", FieldType::U32, "Data length"),
];

/// Kayıtlı dissector'lar. `Registry::default()` tüm yerleşik protokolleri içerir.
pub struct Registry {
    dissectors: Vec<Box<dyn Dissector>>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new(crate::proto::builtin())
    }
}

impl Registry {
    #[must_use]
    pub fn new(dissectors: Vec<Box<dyn Dissector>>) -> Self {
        Self { dissectors }
    }

    pub fn register(&mut self, d: Box<dyn Dissector>) {
        self.dissectors.push(d);
    }

    /// frame + data + tüm dissector alanları.
    #[must_use]
    pub fn all_fields(&self) -> Vec<FieldDef> {
        let mut v: Vec<FieldDef> = FRAME_FIELDS.to_vec();
        for d in &self.dissectors {
            v.extend_from_slice(d.fields());
        }
        v.extend_from_slice(DATA_FIELDS);
        v
    }

    #[must_use]
    pub fn dissect(&self, pkt: &RawPacket) -> Dissection {
        self.dissect_numbered(pkt, None)
    }

    /// `frame.number` alanını da üretir.
    #[must_use]
    pub fn dissect_numbered(&self, pkt: &RawPacket, number: Option<u64>) -> Dissection {
        let data = pkt.data.as_slice();
        let cap_len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let mut layers = vec![frame_layer(pkt, number, cap_len)];
        let mut ctx = Ctx {
            frame_len: usize::try_from(pkt.orig_len).unwrap_or(usize::MAX),
            cap_len: data.len(),
            ..Ctx::default()
        };
        let mut protocol = "FRAME";
        let (mut hint, mut start) = initial_link_hint(pkt.link_type, data);
        let mut end = data.len();

        for _ in 0..MAX_LAYERS {
            let Some(slice) = data.get(start..end) else {
                break;
            };
            if slice.is_empty() {
                break;
            }
            let Some(d) = self
                .dissectors
                .iter()
                .find(|d| d.can_dissect(&ctx, &hint, slice))
            else {
                break;
            };
            let r = d.dissect(&mut ctx, slice, start);
            protocol = d.display_name();
            layers.push(r.layer);
            hint = r.next;
            let ps = r.payload.start.min(slice.len());
            let pe = r.payload.end.clamp(ps, slice.len());
            end = start + pe;
            start += ps;
        }

        if let Some(rest) = data.get(start..end).filter(|s| !s.is_empty()) {
            layers.push(data_layer(start, rest.len()));
        }

        let summary = Summary {
            src: ctx.src.unwrap_or_default(),
            dst: ctx.dst.unwrap_or_default(),
            protocol: protocol.to_owned(),
            info: ctx.info.unwrap_or_default(),
            len: pkt.orig_len,
        };
        Dissection { layers, summary }
    }
}

fn initial_link_hint(link_type: LinkType, data: &[u8]) -> (NextHint, usize) {
    match link_type {
        LinkType::Ethernet => (NextHint::Named("eth"), 0),
        LinkType::RawIp => match data.first().map(|b| b >> 4) {
            Some(4) => (NextHint::EtherType(0x0800), 0),
            Some(6) => (NextHint::EtherType(0x86dd), 0),
            _ => (NextHint::None, 0),
        },
        LinkType::LinuxSll => {
            if data.len() >= 16 {
                let etype = u16::from_be_bytes([data[14], data[15]]);
                (NextHint::EtherType(etype), 16)
            } else {
                (NextHint::None, 0)
            }
        }
        LinkType::Loopback => {
            if data.len() >= 4 {
                let fam = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
                let fam_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                let hint = if fam == 2 || fam_be == 2 {
                    NextHint::EtherType(0x0800)
                } else if matches!(fam, 10 | 24 | 28 | 30) || matches!(fam_be, 10 | 24 | 28 | 30) {
                    NextHint::EtherType(0x86dd)
                } else {
                    NextHint::None
                };
                (hint, 4)
            } else {
                (NextHint::None, 0)
            }
        }
        LinkType::Other(_) => (NextHint::None, 0),
    }
}

fn frame_layer(pkt: &RawPacket, number: Option<u64>, cap_len: u32) -> Layer {
    let mut l = Layer::new(
        "frame",
        format!(
            "Frame{}: {} bytes on wire, {cap_len} bytes captured",
            number.map_or_default(|n| format!(" {n}")),
            pkt.orig_len
        ),
        0,
        pkt.data.len(),
    );
    if let Some(n) = number {
        l.push(Field::opt(
            "frame.number",
            "Frame Number",
            Some(FieldValue::U64(n)),
            0,
            0,
        ));
    }
    l.push(Field::opt(
        "frame.time",
        "Arrival Time",
        Some(FieldValue::Time(pkt.ts)),
        0,
        0,
    ));
    l.push(Field::opt(
        "frame.len",
        "Frame Length",
        Some(FieldValue::U32(pkt.orig_len)),
        0,
        0,
    ));
    l.push(Field::opt(
        "frame.cap_len",
        "Capture Length",
        Some(FieldValue::U32(cap_len)),
        0,
        0,
    ));
    l
}

fn data_layer(offset: usize, len: usize) -> Layer {
    let mut l = Layer::new("data", format!("Data ({len} bytes)"), offset, len);
    l.push(Field::opt(
        "data.data",
        "Data",
        Some(FieldValue::Bytes { offset, len }),
        offset,
        len,
    ));
    l.push(Field::opt(
        "data.len",
        "Length",
        Some(FieldValue::U32(u32::try_from(len).unwrap_or(u32::MAX))),
        offset,
        0,
    ));
    l
}
