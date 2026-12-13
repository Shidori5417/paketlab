//! Ethernet II / IEEE 802.3.

use crate::dissect::{Ctx, DissectResult, Dissector, NextHint};
use crate::field::{Field, FieldDef, FieldType as T, FieldValue as V, Layer, fmt_mac};
use crate::reader::Reader;

pub struct Ethernet;

const FIELDS: &[FieldDef] = &[
    FieldDef::new("eth", T::None, "Ethernet II"),
    FieldDef::new("eth.dst", T::Mac, "Destination"),
    FieldDef::new("eth.src", T::Mac, "Source"),
    FieldDef::alias(
        "eth.addr",
        T::Mac,
        "Source or Destination",
        &["eth.src", "eth.dst"],
    ),
    FieldDef::new("eth.type", T::U16, "Type"),
    FieldDef::new("eth.len", T::U16, "Length (802.3)"),
];

pub(crate) const fn ethertype_name(t: u16) -> &'static str {
    match t {
        0x0800 => "IPv4",
        0x0806 => "ARP",
        0x86dd => "IPv6",
        0x8100 => "802.1Q Virtual LAN",
        0x88a8 => "802.1ad",
        0x88cc => "LLDP",
        0x8847 => "MPLS",
        0x888e => "802.1X",
        _ => "Unknown",
    }
}

impl Dissector for Ethernet {
    fn name(&self) -> &'static str {
        "eth"
    }
    fn display_name(&self) -> &'static str {
        "ETH"
    }
    fn can_dissect(&self, _: &Ctx, hint: &NextHint, _: &[u8]) -> bool {
        *hint == NextHint::Named("eth")
    }
    fn fields(&self) -> &'static [FieldDef] {
        FIELDS
    }

    fn dissect(&self, ctx: &mut Ctx, data: &[u8], base: usize) -> DissectResult {
        let r = Reader::new(data, base);
        let hdr = 14.min(data.len());
        let mut l = Layer::new("eth", "Ethernet II", base, hdr);
        let (dst, src, ty) = (r.mac(0), r.mac(6), r.be_u16(12));
        l.push(Field::opt(
            "eth.dst",
            "Destination",
            dst.map(V::Mac),
            r.abs(0),
            6,
        ));
        l.push(Field::opt(
            "eth.src",
            "Source",
            src.map(V::Mac),
            r.abs(6),
            6,
        ));
        let next = match ty {
            Some(t) if t >= 0x0600 => {
                l.push(
                    Field::opt("eth.type", "Type", Some(V::U16(t)), r.abs(12), 2)
                        .relabel(format!("Type: {} (0x{t:04x})", ethertype_name(t))),
                );
                ctx.info = Some(format!("Ethertype 0x{t:04x}"));
                NextHint::EtherType(t)
            }
            Some(n) => {
                l.push(Field::opt(
                    "eth.len",
                    "Length",
                    Some(V::U16(n)),
                    r.abs(12),
                    2,
                ));
                ctx.info = Some(format!("IEEE 802.3, length {n}"));
                NextHint::None
            }
            None => {
                l.push(Field::opt("eth.type", "Type", None, r.abs(12), 2));
                NextHint::None
            }
        };
        if let (Some(s), Some(d)) = (src, dst) {
            let (s, d) = (fmt_mac(&s), fmt_mac(&d));
            l.set_label(format!("Ethernet II, Src: {s}, Dst: {d}"));
            ctx.src = Some(s);
            ctx.dst = Some(d);
        }
        DissectResult::new(l, next, hdr..data.len())
    }
}
