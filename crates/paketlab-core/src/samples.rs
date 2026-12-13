//! Sentetik örnek yakalama (`.pcap` / `.pcapng`) üreticisi.
//!
//! Yalnızca RFC 5737 / RFC 3849 belgeleme IP adresleri ve yerel yönetimli
//! (`02:00:00:...`) sentetik MAC adresleri kullanır; hiçbir gerçek trafik içermez.

use crate::pcap::{write_pcap, write_pcapng};
use crate::proto::ipv4::ones_sum;
use crate::types::{LinkType, RawPacket, Timestamp};

const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x0a];
const GATEWAY_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];

const CLIENT_IP: [u8; 4] = [192, 0, 2, 10];
const GATEWAY_IP: [u8; 4] = [192, 0, 2, 1];
const DNS_IP: [u8; 4] = [203, 0, 113, 53];
const WEB_IP: [u8; 4] = [198, 51, 100, 42];
const API_IP: [u8; 4] = [198, 51, 100, 43];

const CLIENT_IPV6: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];
const SERVER_IPV6: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42,
];

/// Örnek 1: ARP + DNS + HTTP/1.1 (çok parçalı TCP akışı) + TLS 1.3 ClientHello/ServerHello + ICMP.
#[must_use]
pub fn build_web_session_pcap() -> Vec<u8> {
    let base = 1_765_000_000u64;
    let mut pkts = Vec::new();
    let ts = |ms: u64| {
        Timestamp::new(
            base + ms / 1000,
            u32::try_from((ms % 1000) * 1_000_000).unwrap_or(0),
        )
    };

    // 1-2: ARP request & reply
    pkts.push(RawPacket::ethernet(
        ts(0),
        arp_frame(
            CLIENT_MAC, [0xff; 6], 1, CLIENT_MAC, CLIENT_IP, [0; 6], GATEWAY_IP,
        ),
    ));
    pkts.push(RawPacket::ethernet(
        ts(2),
        arp_frame(
            GATEWAY_MAC,
            CLIENT_MAC,
            2,
            GATEWAY_MAC,
            GATEWAY_IP,
            CLIENT_MAC,
            CLIENT_IP,
        ),
    ));

    // 3-4: DNS query & response for paketlab.example -> 198.51.100.42
    pkts.push(RawPacket::ethernet(
        ts(15),
        eth_ipv4_udp(
            CLIENT_MAC,
            GATEWAY_MAC,
            CLIENT_IP,
            DNS_IP,
            51_400,
            53,
            &dns_query(0x1a2b, "paketlab.example", 1),
        ),
    ));
    pkts.push(RawPacket::ethernet(
        ts(38),
        eth_ipv4_udp(
            GATEWAY_MAC,
            CLIENT_MAC,
            DNS_IP,
            CLIENT_IP,
            53,
            51_400,
            &dns_response_a(0x1a2b, "paketlab.example", WEB_IP),
        ),
    ));

    // 5-12: HTTP/1.1 TCP stream (stream 0) with handshake, GET, 2-segment 200 OK response, FIN
    let c_isn = 10_000u32;
    let s_isn = 50_000u32;
    let c_port = 52_100u16;
    pkts.push(RawPacket::ethernet(
        ts(50),
        eth_ipv4_tcp(
            CLIENT_MAC,
            GATEWAY_MAC,
            CLIENT_IP,
            WEB_IP,
            c_port,
            80,
            c_isn,
            0,
            0x02,
            &[],
        ),
    ));
    pkts.push(RawPacket::ethernet(
        ts(72),
        eth_ipv4_tcp(
            GATEWAY_MAC,
            CLIENT_MAC,
            WEB_IP,
            CLIENT_IP,
            80,
            c_port,
            s_isn,
            c_isn + 1,
            0x12,
            &[],
        ),
    ));
    pkts.push(RawPacket::ethernet(
        ts(74),
        eth_ipv4_tcp(
            CLIENT_MAC,
            GATEWAY_MAC,
            CLIENT_IP,
            WEB_IP,
            c_port,
            80,
            c_isn + 1,
            s_isn + 1,
            0x10,
            &[],
        ),
    ));

    let http_req = b"GET /demo/status HTTP/1.1\r\nHost: paketlab.example\r\nUser-Agent: PaketLab-Sample/0.1\r\nAccept: application/json\r\nConnection: close\r\n\r\n";
    pkts.push(RawPacket::ethernet(
        ts(80),
        eth_ipv4_tcp(
            CLIENT_MAC,
            GATEWAY_MAC,
            CLIENT_IP,
            WEB_IP,
            c_port,
            80,
            c_isn + 1,
            s_isn + 1,
            0x18,
            http_req,
        ),
    ));
    let c_next = c_isn + 1 + u32::try_from(http_req.len()).unwrap_or(0);

    let http_resp_1 = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nServer: PaketLab-Mock/1.0\r\nContent-Length: 74\r\nConnection: close\r\n\r\n{\"service\":\"paketlab\",\"mode\":\"client-only\",";
    let http_resp_2 = b"\"status\":\"ok\",\"synthetic\":true}";
    pkts.push(RawPacket::ethernet(
        ts(110),
        eth_ipv4_tcp(
            GATEWAY_MAC,
            CLIENT_MAC,
            WEB_IP,
            CLIENT_IP,
            80,
            c_port,
            s_isn + 1,
            c_next,
            0x18,
            http_resp_1,
        ),
    ));
    let s_mid = s_isn + 1 + u32::try_from(http_resp_1.len()).unwrap_or(0);
    pkts.push(RawPacket::ethernet(
        ts(115),
        eth_ipv4_tcp(
            GATEWAY_MAC,
            CLIENT_MAC,
            WEB_IP,
            CLIENT_IP,
            80,
            c_port,
            s_mid,
            c_next,
            0x18,
            http_resp_2,
        ),
    ));
    let s_end = s_mid + u32::try_from(http_resp_2.len()).unwrap_or(0);
    pkts.push(RawPacket::ethernet(
        ts(120),
        eth_ipv4_tcp(
            CLIENT_MAC,
            GATEWAY_MAC,
            CLIENT_IP,
            WEB_IP,
            c_port,
            80,
            c_next,
            s_end,
            0x11,
            &[],
        ),
    ));
    pkts.push(RawPacket::ethernet(
        ts(132),
        eth_ipv4_tcp(
            GATEWAY_MAC,
            CLIENT_MAC,
            WEB_IP,
            CLIENT_IP,
            80,
            c_port,
            s_end,
            c_next + 1,
            0x11,
            &[],
        ),
    ));

    // 13-14: DNS lookup for api.paketlab.example
    pkts.push(RawPacket::ethernet(
        ts(180),
        eth_ipv4_udp(
            CLIENT_MAC,
            GATEWAY_MAC,
            CLIENT_IP,
            DNS_IP,
            51_401,
            53,
            &dns_query(0x2b3c, "api.paketlab.example", 1),
        ),
    ));
    pkts.push(RawPacket::ethernet(
        ts(199),
        eth_ipv4_udp(
            GATEWAY_MAC,
            CLIENT_MAC,
            DNS_IP,
            CLIENT_IP,
            53,
            51_401,
            &dns_response_a(0x2b3c, "api.paketlab.example", API_IP),
        ),
    ));

    // 15-20: TLS 1.3 ClientHello (SNI=api.paketlab.example) + ServerHello + App Data (stream 1)
    let tc_isn = 20_000u32;
    let ts_isn = 90_000u32;
    let t_port = 52_200u16;
    pkts.push(RawPacket::ethernet(
        ts(210),
        eth_ipv4_tcp(
            CLIENT_MAC,
            GATEWAY_MAC,
            CLIENT_IP,
            API_IP,
            t_port,
            443,
            tc_isn,
            0,
            0x02,
            &[],
        ),
    ));
    pkts.push(RawPacket::ethernet(
        ts(235),
        eth_ipv4_tcp(
            GATEWAY_MAC,
            CLIENT_MAC,
            API_IP,
            CLIENT_IP,
            443,
            t_port,
            ts_isn,
            tc_isn + 1,
            0x12,
            &[],
        ),
    ));
    pkts.push(RawPacket::ethernet(
        ts(236),
        eth_ipv4_tcp(
            CLIENT_MAC,
            GATEWAY_MAC,
            CLIENT_IP,
            API_IP,
            t_port,
            443,
            tc_isn + 1,
            ts_isn + 1,
            0x10,
            &[],
        ),
    ));
    let client_hello = tls_client_hello("api.paketlab.example", &["h2", "http/1.1"]);
    pkts.push(RawPacket::ethernet(
        ts(242),
        eth_ipv4_tcp(
            CLIENT_MAC,
            GATEWAY_MAC,
            CLIENT_IP,
            API_IP,
            t_port,
            443,
            tc_isn + 1,
            ts_isn + 1,
            0x18,
            &client_hello,
        ),
    ));
    let tc_next = tc_isn + 1 + u32::try_from(client_hello.len()).unwrap_or(0);
    let server_hello = tls_server_hello_with_app_data();
    pkts.push(RawPacket::ethernet(
        ts(270),
        eth_ipv4_tcp(
            GATEWAY_MAC,
            CLIENT_MAC,
            API_IP,
            CLIENT_IP,
            443,
            t_port,
            ts_isn + 1,
            tc_next,
            0x18,
            &server_hello,
        ),
    ));

    // 20-21: ICMP Echo Request & Reply
    pkts.push(RawPacket::ethernet(
        ts(320),
        eth_ipv4_icmp_echo(
            CLIENT_MAC,
            GATEWAY_MAC,
            CLIENT_IP,
            WEB_IP,
            8,
            0x4242,
            1,
            b"paketlab-ping-01",
        ),
    ));
    pkts.push(RawPacket::ethernet(
        ts(334),
        eth_ipv4_icmp_echo(
            GATEWAY_MAC,
            CLIENT_MAC,
            WEB_IP,
            CLIENT_IP,
            0,
            0x4242,
            1,
            b"paketlab-ping-01",
        ),
    ));

    write_pcap(&pkts, LinkType::Ethernet)
}

/// Örnek 2: PCAPNG biçiminde IPv6 + `ICMPv6` + DNS + HTTP POST + TLS SNI.
#[must_use]
pub fn build_mixed_pcapng() -> Vec<u8> {
    let base = 1_765_001_000u64;
    let ts = |ms: u64| {
        Timestamp::new(
            base + ms / 1000,
            u32::try_from((ms % 1000) * 1_000_000).unwrap_or(0),
        )
    };
    let mut pkts = vec![
        // 1-2: ICMPv6 Echo Request & Reply
        RawPacket::ethernet(
            ts(0),
            eth_ipv6_icmpv6_echo(
                CLIENT_MAC,
                GATEWAY_MAC,
                CLIENT_IPV6,
                SERVER_IPV6,
                128,
                0x1010,
                1,
                b"v6ping",
            ),
        ),
        RawPacket::ethernet(
            ts(12),
            eth_ipv6_icmpv6_echo(
                GATEWAY_MAC,
                CLIENT_MAC,
                SERVER_IPV6,
                CLIENT_IPV6,
                129,
                0x1010,
                1,
                b"v6ping",
            ),
        ),
        // 3-4: DNS AAAA query & response
        RawPacket::ethernet(
            ts(40),
            eth_ipv4_udp(
                CLIENT_MAC,
                GATEWAY_MAC,
                CLIENT_IP,
                DNS_IP,
                53_100,
                53,
                &dns_query(0x7788, "cdn.paketlab.example", 28),
            ),
        ),
        RawPacket::ethernet(
            ts(62),
            eth_ipv4_udp(
                GATEWAY_MAC,
                CLIENT_MAC,
                DNS_IP,
                CLIENT_IP,
                53,
                53_100,
                &dns_response_aaaa(0x7788, "cdn.paketlab.example", SERVER_IPV6),
            ),
        ),
    ];

    // 5-9: HTTP POST over TCP 8080
    let c_isn = 40_000u32;
    let s_isn = 80_000u32;
    let c_port = 54_001u16;
    pkts.push(RawPacket::ethernet(
        ts(100),
        eth_ipv4_tcp(
            CLIENT_MAC,
            GATEWAY_MAC,
            CLIENT_IP,
            API_IP,
            c_port,
            8080,
            c_isn,
            0,
            0x02,
            &[],
        ),
    ));
    pkts.push(RawPacket::ethernet(
        ts(115),
        eth_ipv4_tcp(
            GATEWAY_MAC,
            CLIENT_MAC,
            API_IP,
            CLIENT_IP,
            8080,
            c_port,
            s_isn,
            c_isn + 1,
            0x12,
            &[],
        ),
    ));
    pkts.push(RawPacket::ethernet(
        ts(116),
        eth_ipv4_tcp(
            CLIENT_MAC,
            GATEWAY_MAC,
            CLIENT_IP,
            API_IP,
            c_port,
            8080,
            c_isn + 1,
            s_isn + 1,
            0x10,
            &[],
        ),
    ));
    let post = b"POST /api/events HTTP/1.1\r\nHost: api.paketlab.example:8080\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n{\"event\":\"capture_started\"}";
    pkts.push(RawPacket::ethernet(
        ts(120),
        eth_ipv4_tcp(
            CLIENT_MAC,
            GATEWAY_MAC,
            CLIENT_IP,
            API_IP,
            c_port,
            8080,
            c_isn + 1,
            s_isn + 1,
            0x18,
            post,
        ),
    ));
    let c_next = c_isn + 1 + u32::try_from(post.len()).unwrap_or(0);
    let resp = b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"accepted\":ok}";
    pkts.push(RawPacket::ethernet(
        ts(145),
        eth_ipv4_tcp(
            GATEWAY_MAC,
            CLIENT_MAC,
            API_IP,
            CLIENT_IP,
            8080,
            c_port,
            s_isn + 1,
            c_next,
            0x18,
            resp,
        ),
    ));

    // 10: TLS ClientHello for cdn.paketlab.example
    let ch = tls_client_hello("cdn.paketlab.example", &["h2"]);
    pkts.push(RawPacket::ethernet(
        ts(200),
        eth_ipv4_tcp(
            CLIENT_MAC,
            GATEWAY_MAC,
            CLIENT_IP,
            WEB_IP,
            55_000,
            443,
            1001,
            2001,
            0x18,
            &ch,
        ),
    ));

    write_pcapng(&pkts, LinkType::Ethernet)
}

fn eth_header(src: [u8; 6], dst: [u8; 6], ethertype: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(64);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f
}

fn arp_frame(
    eth_src: [u8; 6],
    eth_dst: [u8; 6],
    opcode: u16,
    sha: [u8; 6],
    spa: [u8; 4],
    tha: [u8; 6],
    tpa: [u8; 4],
) -> Vec<u8> {
    let mut f = eth_header(eth_src, eth_dst, 0x0806);
    f.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
    f.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    f.push(6);
    f.push(4);
    f.extend_from_slice(&opcode.to_be_bytes());
    f.extend_from_slice(&sha);
    f.extend_from_slice(&spa);
    f.extend_from_slice(&tha);
    f.extend_from_slice(&tpa);
    f
}

fn ipv4_header(src: [u8; 4], dst: [u8; 4], proto: u8, payload_len: usize) -> [u8; 20] {
    let total = u16::try_from(20 + payload_len).unwrap_or(u16::MAX);
    let mut h = [0u8; 20];
    h[0] = 0x45;
    h[2..4].copy_from_slice(&total.to_be_bytes());
    h[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    h[6] = 0x40; // DF
    h[8] = 64; // TTL
    h[9] = proto;
    h[12..16].copy_from_slice(&src);
    h[16..20].copy_from_slice(&dst);
    let csum = !ones_sum(&h);
    h[10..12].copy_from_slice(&csum.to_be_bytes());
    h
}

fn eth_ipv4_udp(
    eth_src: [u8; 6],
    eth_dst: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = u16::try_from(8 + payload.len()).unwrap_or(u16::MAX);
    let mut f = eth_header(eth_src, eth_dst, 0x0800);
    f.extend_from_slice(&ipv4_header(src_ip, dst_ip, 17, 8 + payload.len()));
    f.extend_from_slice(&sport.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    f.extend_from_slice(&udp_len.to_be_bytes());
    f.extend_from_slice(&0u16.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

#[allow(clippy::too_many_arguments)]
fn eth_ipv4_tcp(
    eth_src: [u8; 6],
    eth_dst: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut f = eth_header(eth_src, eth_dst, 0x0800);
    f.extend_from_slice(&ipv4_header(src_ip, dst_ip, 6, 20 + payload.len()));
    f.extend_from_slice(&sport.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    f.extend_from_slice(&seq.to_be_bytes());
    f.extend_from_slice(&ack.to_be_bytes());
    f.push(0x50); // 20-byte header
    f.push(flags);
    f.extend_from_slice(&65_535u16.to_be_bytes());
    f.extend_from_slice(&0u16.to_be_bytes());
    f.extend_from_slice(&0u16.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

#[allow(clippy::too_many_arguments)]
fn eth_ipv4_icmp_echo(
    eth_src: [u8; 6],
    eth_dst: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    icmp_type: u8,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut icmp = Vec::with_capacity(8 + payload.len());
    icmp.push(icmp_type);
    icmp.push(0);
    icmp.extend_from_slice(&0u16.to_be_bytes());
    icmp.extend_from_slice(&ident.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(payload);
    let csum = !ones_sum(&icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());

    let mut f = eth_header(eth_src, eth_dst, 0x0800);
    f.extend_from_slice(&ipv4_header(src_ip, dst_ip, 1, icmp.len()));
    f.extend_from_slice(&icmp);
    f
}

#[allow(clippy::too_many_arguments)]
fn eth_ipv6_icmpv6_echo(
    eth_src: [u8; 6],
    eth_dst: [u8; 6],
    src: [u8; 16],
    dst: [u8; 16],
    icmp_type: u8,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let plen = u16::try_from(8 + payload.len()).unwrap_or(u16::MAX);
    let mut f = eth_header(eth_src, eth_dst, 0x86dd);
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&plen.to_be_bytes());
    f.push(58); // ICMPv6
    f.push(64); // hop limit
    f.extend_from_slice(&src);
    f.extend_from_slice(&dst);
    f.push(icmp_type);
    f.push(0);
    f.extend_from_slice(&0u16.to_be_bytes());
    f.extend_from_slice(&ident.to_be_bytes());
    f.extend_from_slice(&seq.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

fn encode_dns_name(domain: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in domain.split('.') {
        out.push(u8::try_from(label.len()).unwrap_or(0));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn dns_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD
    m.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    m.extend_from_slice(&[0; 6]);
    m.extend_from_slice(&encode_dns_name(domain));
    m.extend_from_slice(&qtype.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes()); // IN
    m
}

fn dns_response_a(id: u16, domain: &str, addr: [u8; 4]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&0x8180u16.to_be_bytes()); // response, RD, RA
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&[0; 4]);
    m.extend_from_slice(&encode_dns_name(domain));
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    // Compressed pointer to offset 12 (0xc00c)
    m.extend_from_slice(&[0xc0, 0x0c]);
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&300u32.to_be_bytes());
    m.extend_from_slice(&4u16.to_be_bytes());
    m.extend_from_slice(&addr);
    m
}

fn dns_response_aaaa(id: u16, domain: &str, addr: [u8; 16]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&0x8180u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&[0; 4]);
    m.extend_from_slice(&encode_dns_name(domain));
    m.extend_from_slice(&28u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&[0xc0, 0x0c]);
    m.extend_from_slice(&28u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&300u32.to_be_bytes());
    m.extend_from_slice(&16u16.to_be_bytes());
    m.extend_from_slice(&addr);
    m
}

fn tls_client_hello(sni: &str, alpn: &[&str]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes()); // TLS 1.2 legacy version
    body.extend_from_slice(&[0x11; 32]); // synthetic random
    body.push(0); // session_id_len = 0
    // Cipher suites (3 TLS 1.3 suites)
    let suites: [u16; 3] = [0x1301, 0x1302, 0x1303];
    body.extend_from_slice(&u16::try_from(suites.len() * 2).unwrap_or(0).to_be_bytes());
    for c in suites {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.push(1); // compression methods len
    body.push(0); // null compression

    let mut exts = Vec::new();
    // SNI extension (type 0)
    let sni_bytes = sni.as_bytes();
    let sni_list_len = u16::try_from(3 + sni_bytes.len()).unwrap_or(0);
    let sni_ext_len = sni_list_len + 2;
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&sni_ext_len.to_be_bytes());
    exts.extend_from_slice(&sni_list_len.to_be_bytes());
    exts.push(0); // host_name
    exts.extend_from_slice(&u16::try_from(sni_bytes.len()).unwrap_or(0).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    // ALPN extension (type 16)
    if !alpn.is_empty() {
        let mut proto_list = Vec::new();
        for p in alpn {
            proto_list.push(u8::try_from(p.len()).unwrap_or(0));
            proto_list.extend_from_slice(p.as_bytes());
        }
        let ext_len = u16::try_from(2 + proto_list.len()).unwrap_or(0);
        exts.extend_from_slice(&16u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&u16::try_from(proto_list.len()).unwrap_or(0).to_be_bytes());
        exts.extend_from_slice(&proto_list);
    }

    // supported_versions (type 43): TLS 1.3 + TLS 1.2
    exts.extend_from_slice(&43u16.to_be_bytes());
    exts.extend_from_slice(&5u16.to_be_bytes());
    exts.push(4);
    exts.extend_from_slice(&0x0304u16.to_be_bytes());
    exts.extend_from_slice(&0x0303u16.to_be_bytes());

    body.extend_from_slice(&u16::try_from(exts.len()).unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(1); // ClientHello
    let blen = u32::try_from(body.len()).unwrap_or(0);
    hs.extend_from_slice(&blen.to_be_bytes()[1..4]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.push(22); // Handshake
    rec.extend_from_slice(&0x0301u16.to_be_bytes());
    rec.extend_from_slice(&u16::try_from(hs.len()).unwrap_or(0).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn tls_server_hello_with_app_data() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x22; 32]);
    body.push(0); // session_id_len
    body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    body.push(0); // compression
    // supported_versions = 0x0304 (TLS 1.3)
    body.extend_from_slice(&6u16.to_be_bytes());
    body.extend_from_slice(&43u16.to_be_bytes());
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0x0304u16.to_be_bytes());

    let mut hs = Vec::new();
    hs.push(2); // ServerHello
    let blen = u32::try_from(body.len()).unwrap_or(0);
    hs.extend_from_slice(&blen.to_be_bytes()[1..4]);
    hs.extend_from_slice(&body);

    let mut out = Vec::new();
    out.push(22);
    out.extend_from_slice(&0x0303u16.to_be_bytes());
    out.extend_from_slice(&u16::try_from(hs.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&hs);

    // ChangeCipherSpec record
    out.extend_from_slice(&[20, 0x03, 0x03, 0x00, 0x01, 0x01]);
    // Encrypted Application Data record (synthetic bytes)
    out.extend_from_slice(&[23, 0x03, 0x03, 0x00, 0x10]);
    out.extend_from_slice(&[0xa0; 16]);
    out
}
