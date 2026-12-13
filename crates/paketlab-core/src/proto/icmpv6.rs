//! `ICMPv6` (Echo ve temel NDP).

use crate::dissect::{Ctx, DissectResult, Dissector, NextHint};
use crate::field::{Field, FieldDef, FieldType as T, FieldValue as V, Layer, fmt_mac};
use crate::reader::Reader;

pub struct Icmpv6;

const FIELDS: &[FieldDef] = &[
    FieldDef::new("icmpv6", T::None, "Internet Control Message Protocol v6"),
    FieldDef::new("icmpv6.type", T::U8, "Type"),
    FieldDef::new("icmpv6.code", T::U8, "Code"),
    FieldDef::new("icmpv6.checksum", T::U16, "Checksum"),
    FieldDef::new("icmpv6.echo.identifier", T::U16, "Echo identifier"),
    FieldDef::new(
        "icmpv6.echo.sequence_number",
        T::U16,
        "Echo sequence number",
    ),
    FieldDef::new("icmpv6.mtu", T::U32, "MTU"),
    FieldDef::new("icmpv6.nd.ns.target_address", T::Ipv6, "NS target address"),
    FieldDef::new("icmpv6.nd.na.target_address", T::Ipv6, "NA target address"),
    FieldDef::new("icmpv6.opt", T::Bytes, "ND option"),
    FieldDef::new("icmpv6.opt.type", T::U8, "ND option type"),
    FieldDef::new("icmpv6.opt.length", T::U8, "ND option length"),
    FieldDef::new(
        "icmpv6.opt.src_linkaddr",
        T::Mac,
        "Source link-layer address",
    ),
    FieldDef::new(
        "icmpv6.opt.target_linkaddr",
        T::Mac,
        "Target link-layer address",
    ),
];

const fn type_name(t: u8) -> &'static str {
    match t {
        1 => "Destination Unreachable",
        2 => "Packet Too Big",
        3 => "Time Exceeded",
        4 => "Parameter Problem",
        128 => "Echo (ping) request",
        129 => "Echo (ping) reply",
        133 => "Router Solicitation",
        134 => "Router Advertisement",
        135 => "Neighbor Solicitation",
        136 => "Neighbor Advertisement",
        137 => "Redirect",
        _ => "Unknown",
    }
}

fn nd_options(r: &Reader<'_>, mut off: usize, l: &mut Layer) -> Option<[u8; 6]> {
    let mut lladdr = None;
    while off < r.len() {
        let (t, n) = (r.u8(off), r.u8(off + 1));
        let size = n.map_or(0, |n| usize::from(n) * 8);
        let mut f = Field::new(
            "icmpv6.opt",
            "ICMPv6 Option",
            V::Bytes {
                offset: r.abs(off),
                len: size,
            },
            r.abs(off),
            size,
        );
        f.push(Field::opt(
            "icmpv6.opt.type",
            "Type",
            t.map(V::U8),
            r.abs(off),
            1,
        ));
        f.push(Field::opt(
            "icmpv6.opt.length",
            "Length",
            n.map(V::U8),
            r.abs(off + 1),
            1,
        ));
        if size == 0 || r.slice(off, size).is_none() {
            l.push(f.malformed());
            break;
        }
        let mac = r.mac(off + 2);
        match t {
            Some(1) => {
                f.label = "ICMPv6 Option (Source link-layer address)".into();
                f.push(Field::opt(
                    "icmpv6.opt.src_linkaddr",
                    "Link-layer address",
                    mac.map(V::Mac),
                    r.abs(off + 2),
                    6,
                ));
                lladdr = mac;
            }
            Some(2) => {
                f.label = "ICMPv6 Option (Target link-layer address)".into();
                f.push(Field::opt(
                    "icmpv6.opt.target_linkaddr",
                    "Link-layer address",
                    mac.map(V::Mac),
                    r.abs(off + 2),
                    6,
                ));
                lladdr = mac;
            }
            _ => {}
        }
        l.push(f);
        off += size;
    }
    lladdr
}

impl Dissector for Icmpv6 {
    fn name(&self) -> &'static str {
        "icmpv6"
    }
    fn display_name(&self) -> &'static str {
        "ICMPv6"
    }
    fn can_dissect(&self, _: &Ctx, hint: &NextHint, _: &[u8]) -> bool {
        *hint == NextHint::IpProto(58)
    }
    fn fields(&self) -> &'static [FieldDef] {
        FIELDS
    }

    fn dissect(&self, ctx: &mut Ctx, data: &[u8], base: usize) -> DissectResult {
        let r = Reader::new(data, base);
        let mut l = Layer::new(
            "icmpv6",
            "Internet Control Message Protocol v6",
            base,
            data.len(),
        );
        let (t, c) = (r.u8(0), r.u8(1));
        let mut tf = Field::opt("icmpv6.type", "Type", t.map(V::U8), r.abs(0), 1);
        if let Some(t) = t {
            tf = tf.relabel(format!("Type: {} ({t})", type_name(t)));
        }
        l.push(tf);
        l.push(Field::opt("icmpv6.code", "Code", c.map(V::U8), r.abs(1), 1));
        let ck = r.be_u16(2);
        let mut cf = Field::opt("icmpv6.checksum", "Checksum", ck.map(V::U16), r.abs(2), 2);
        if let Some(v) = ck {
            cf = cf.relabel(format!("Checksum: 0x{v:04x}"));
        }
        l.push(cf);
        let Some(t) = t else {
            return DissectResult::last(l);
        };
        let mut info = type_name(t).to_owned();
        let mut payload = data.len()..data.len();
        match t {
            128 | 129 => {
                let (id, seq) = (r.be_u16(4), r.be_u16(6));
                l.push(Field::opt(
                    "icmpv6.echo.identifier",
                    "Identifier",
                    id.map(V::U16),
                    r.abs(4),
                    2,
                ));
                l.push(Field::opt(
                    "icmpv6.echo.sequence_number",
                    "Sequence",
                    seq.map(V::U16),
                    r.abs(6),
                    2,
                ));
                if let (Some(i), Some(s)) = (id, seq) {
                    info = format!("{info} id=0x{i:04x}, seq={s}");
                }
                l.len = 8.min(data.len());
                l.fields.len = l.len;
                payload = l.len..data.len();
            }
            2 => l.push(Field::opt(
                "icmpv6.mtu",
                "MTU",
                r.be_u32(4).map(V::U32),
                r.abs(4),
                4,
            )),
            135 => {
                let tgt = r.ipv6(8);
                l.push(Field::opt(
                    "icmpv6.nd.ns.target_address",
                    "Target Address",
                    tgt.map(V::Ipv6),
                    r.abs(8),
                    16,
                ));
                if let Some(a) = tgt {
                    info = format!("{info} for {a}");
                }
                if let Some(m) = nd_options(&r, 24, &mut l) {
                    info = format!("{info} from {}", fmt_mac(&m));
                }
            }
            136 => {
                let tgt = r.ipv6(8);
                l.push(Field::opt(
                    "icmpv6.nd.na.target_address",
                    "Target Address",
                    tgt.map(V::Ipv6),
                    r.abs(8),
                    16,
                ));
                if let Some(a) = tgt {
                    info = format!("{info} {a}");
                }
                if let Some(m) = nd_options(&r, 24, &mut l) {
                    info = format!("{info} is at {}", fmt_mac(&m));
                }
            }
            _ => {
                l.len = 4.min(data.len());
                l.fields.len = l.len;
                payload = l.len..data.len();
            }
        }
        l.set_label(format!("Internet Control Message Protocol v6, {info}"));
        ctx.info = Some(info);
        DissectResult::new(l, NextHint::None, payload)
    }
}
