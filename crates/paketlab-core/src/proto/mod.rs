//! Yerleşik protokol ayrıştırıcıları.

pub(crate) mod arp;
pub(crate) mod dns;
pub(crate) mod eth;
pub(crate) mod http;
pub(crate) mod icmp;
pub(crate) mod icmpv6;
pub(crate) mod ipv4;
pub(crate) mod ipv6;
pub(crate) mod tcp;
pub(crate) mod tls;
pub(crate) mod udp;
pub(crate) mod util;
pub(crate) mod vlan;

use crate::dissect::Dissector;

/// Tüm yerleşik dissector'lar (kayıt sırası = eşleşme önceliği).
#[must_use]
pub fn builtin() -> Vec<Box<dyn Dissector>> {
    vec![
        Box::new(eth::Ethernet),
        Box::new(vlan::Vlan),
        Box::new(arp::Arp),
        Box::new(ipv4::Ipv4),
        Box::new(ipv6::Ipv6),
        Box::new(icmp::Icmp),
        Box::new(icmpv6::Icmpv6),
        Box::new(tcp::Tcp),
        Box::new(udp::Udp),
        // Uygulama katmanı: port tabanlılar önce, içerik sezgisi kullananlar sonra.
        Box::new(dns::Dns),
        Box::new(dns::DnsTcp),
        Box::new(dns::Mdns),
        Box::new(tls::Tls),
        Box::new(http::Http),
    ]
}
