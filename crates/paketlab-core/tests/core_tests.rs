#![allow(clippy::unwrap_used)]

use std::net::Ipv4Addr;

use paketlab_core::filter::{FieldCatalog, Filter, parse};
use paketlab_core::flow::{Dir, Reassembler};
use paketlab_core::pcap::{CaptureFormat, IncrementalParser, parse_all};
use paketlab_core::samples::{build_mixed_pcapng, build_web_session_pcap};
use paketlab_core::{CaptureSession, FieldValue as V, RawPacket, Registry, Timestamp};

fn hex(s: &str) -> Vec<u8> {
    let clean: String = s.split_whitespace().collect();
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

fn dissect_hex(h: &str) -> paketlab_core::Dissection {
    Registry::default().dissect(&RawPacket::ethernet(Timestamp::ZERO, hex(h)))
}

fn sweep_hex(h: &str) {
    let reg = Registry::default();
    let data = hex(h);
    for n in 0..=data.len() {
        let d = reg.dissect(&RawPacket::ethernet(Timestamp::ZERO, data[..n].to_vec()));
        assert_eq!(d.layers[0].protocol, "frame");
    }
}

#[test]
fn dissect_ethernet_and_arp() {
    let arp_req = "ffffffffffff 000c29aabbcc 0806 0001 0800 06 04 0001 000c29aabbcc 0a000002 000000000000 0a000001";
    let d = dissect_hex(arp_req);
    assert_eq!(d.protocols(), ["frame", "eth", "arp"]);
    assert_eq!(d.summary.protocol, "ARP");
    assert_eq!(d.summary.info, "Who has 10.0.0.1? Tell 10.0.0.2");
    assert_eq!(d.find("arp.opcode").unwrap().value, V::U16(1));
    assert_eq!(
        d.find("arp.src.proto_ipv4").unwrap().value,
        V::Ipv4(Ipv4Addr::new(10, 0, 0, 2))
    );
    assert_eq!(d.find("arp.src.proto_ipv4").unwrap().offset, 28);
    assert_eq!(d.find("arp.src.proto_ipv4").unwrap().len, 4);
    sweep_hex(arp_req);
}

#[test]
fn dissect_ipv4_icmp_and_bad_checksum() {
    let icmp = "0000000000000000000000000800450000241c464000400120917f0000017f00000108006668000100016162636465666768";
    let d = dissect_hex(icmp);
    assert_eq!(d.protocols(), ["frame", "eth", "ip", "icmp", "data"]);
    assert_eq!(d.summary.protocol, "ICMP");
    assert_eq!(
        d.find("ip.src").unwrap().value,
        V::Ipv4(Ipv4Addr::LOCALHOST)
    );
    assert_eq!(d.find("ip.checksum.status").unwrap().value, V::Bool(true));
    assert_eq!(d.find("icmp.type").unwrap().value, V::U8(8));
    assert_eq!(d.find("icmp.seq").unwrap().offset, 40);
    sweep_hex(icmp);

    let mut bad = icmp.to_owned();
    bad.replace_range(48..52, "0000");
    let d_bad = dissect_hex(&bad);
    assert_eq!(
        d_bad.find("ip.checksum.status").unwrap().value,
        V::Bool(false)
    );
}

#[test]
fn dissect_ipv6_and_icmpv6() {
    let echo = "02000000000202000000000186dd6000000000120040fe800000000000000000000000000001fe8000000000000000000000000000023a0001040000000080000000123400016869";
    let d = dissect_hex(echo);
    assert_eq!(d.protocols(), ["frame", "eth", "ipv6", "icmpv6", "data"]);
    assert_eq!(d.summary.protocol, "ICMPv6");
    assert_eq!(d.find("ipv6.nxt").unwrap().value, V::U8(0));
    assert_eq!(d.find("ipv6.hopopts.nxt").unwrap().value, V::U8(58));
    assert_eq!(d.find("icmpv6.type").unwrap().value, V::U8(128));
    sweep_hex(echo);
}

#[test]
fn dissect_tcp_udp_dns_http_tls_from_synthetic_fixtures() {
    let pcap_bytes = build_web_session_pcap();
    let (fmt, pkts) = parse_all(&pcap_bytes).unwrap();
    assert_eq!(fmt, CaptureFormat::Pcap);
    assert!(pkts.len() >= 20);

    let reg = Registry::default();
    let dissections: Vec<_> = pkts.iter().map(|p| reg.dissect(p)).collect();

    // DNS query & response
    let dns_q = dissections
        .iter()
        .find(|d| {
            d.summary.protocol == "DNS"
                && d.find("dns.flags.response").unwrap().value == V::Bool(false)
        })
        .unwrap();
    assert_eq!(
        dns_q.find("dns.qry.name").unwrap().value,
        V::Str("paketlab.example".into())
    );
    let dns_r = dissections
        .iter()
        .find(|d| {
            d.summary.protocol == "DNS"
                && d.find("dns.flags.response").unwrap().value == V::Bool(true)
        })
        .unwrap();
    assert_eq!(
        dns_r.find("dns.a").unwrap().value,
        V::Ipv4(Ipv4Addr::new(198, 51, 100, 42))
    );

    // HTTP request & response
    let http_req = dissections
        .iter()
        .find(|d| d.find("http.request.method").is_some())
        .unwrap();
    assert_eq!(
        http_req.find("http.request.method").unwrap().value,
        V::Str("GET".into())
    );
    assert_eq!(
        http_req.find("http.request.uri").unwrap().value,
        V::Str("/demo/status".into())
    );
    assert_eq!(
        http_req.find("http.host").unwrap().value,
        V::Str("paketlab.example".into())
    );

    let http_resp = dissections
        .iter()
        .find(|d| d.find("http.response.code").is_some())
        .unwrap();
    assert_eq!(
        http_resp.find("http.response.code").unwrap().value,
        V::U16(200)
    );

    // TLS ClientHello SNI & ServerHello
    let tls_ch = dissections
        .iter()
        .find(|d| d.find("tls.handshake.extensions_server_name").is_some())
        .unwrap();
    assert_eq!(
        tls_ch
            .find("tls.handshake.extensions_server_name")
            .unwrap()
            .value,
        V::Str("api.paketlab.example".into())
    );
    assert_eq!(
        tls_ch
            .find("tls.handshake.extensions_alpn_str")
            .unwrap()
            .value,
        V::Str("h2".into())
    );
    assert!(tls_ch.summary.info.contains("SNI=api.paketlab.example"));

    // Truncation sweep over every packet in the synthetic capture
    for p in &pkts {
        for cut in 0..=p.data.len() {
            let d = reg.dissect(&RawPacket::ethernet(p.ts, p.data[..cut].to_vec()));
            assert_eq!(d.layers[0].protocol, "frame");
        }
    }
}

#[test]
fn display_filter_parser_and_evaluator() {
    assert!(parse("ip.addr == 198.51.100.42 && tcp.port == 443").is_ok());
    assert!(parse("dns || http || !arp").is_ok());
    assert!(parse("tcp &&").is_err());

    let catalog = FieldCatalog::default();
    assert!(Filter::compile("unknown.field == 1", &catalog).is_err());
    let typo_err = Filter::compile("tpc", &catalog).unwrap_err();
    assert!(typo_err.msg.contains("tcp"));

    let mut session = CaptureSession::new();
    session.push_chunk(&build_web_session_pcap()).unwrap();
    session.finish().unwrap();
    let total = session.total_packets();
    assert!(total >= 20);

    // Protocol filters
    let dns_res = session.set_filter("dns");
    assert!(dns_res.valid);
    assert_eq!(dns_res.matched_packets, 4);

    let http_res = session.set_filter("http");
    assert!(http_res.valid);
    assert_eq!(http_res.matched_packets, 3); // GET + 200 OK + Continuation

    // Compound filter with IP + port + boolean operators
    let tls_res = session.set_filter("ip.addr == 198.51.100.43 && tcp.port == 443 && tls");
    assert!(tls_res.valid);
    assert_eq!(tls_res.matched_packets, 2);

    // SNI alias + contains
    let sni_res = session.set_filter(r#"tls.sni contains "api.paketlab""#);
    assert!(sni_res.valid);
    assert_eq!(sni_res.matched_packets, 1);

    // Negation and OR
    let or_res = session.set_filter("(dns || icmp) && !arp");
    assert!(or_res.valid);
    assert_eq!(or_res.matched_packets, 6);

    // TCP stream filter
    let stream0 = session.set_filter("tcp.stream == 0");
    assert!(stream0.valid);
    assert_eq!(stream0.matched_packets, 8);

    // Clear filter restores full list
    let cleared = session.set_filter("");
    assert!(cleared.valid);
    assert_eq!(cleared.matched_packets, total);
}

#[test]
fn tcp_reassembly_out_of_order_and_follow_stream() {
    // Low-level Reassembler out-of-order + first-wins overlap
    let mut r = Reassembler::new(1 << 20);
    let mut out = Vec::new();
    r.insert(5, b"WORLD", 2, &mut out);
    assert_eq!(out.len(), 0);
    r.insert(0, b"HELLO", 1, &mut out);
    let combined: Vec<u8> = out
        .iter()
        .flat_map(|d| match d {
            paketlab_core::flow::Delivery::Data { data, .. } => data.clone(),
            paketlab_core::flow::Delivery::Lost(_) => Vec::new(),
        })
        .collect();
    assert_eq!(combined, b"HELLOWORLD");

    // End-to-end Follow TCP Stream across 2-segment HTTP response
    let mut session = CaptureSession::new();
    session.push_chunk(&build_web_session_pcap()).unwrap();
    session.finish().unwrap();

    let streams = session.get_tcp_streams();
    assert_eq!(streams.len(), 2);
    assert_eq!(streams[0].stream_id, 0);
    assert_eq!(streams[0].state, paketlab_core::TcpState::Closed);

    let follow = session.follow_tcp_stream(0).unwrap();
    assert_eq!(follow.chunks.len(), 2); // Client GET, then merged Server 200 OK (2 segments)
    assert_eq!(follow.chunks[0].dir, Dir::Client);
    assert!(follow.chunks[0].ascii.contains("GET /demo/status HTTP/1.1"));
    assert_eq!(follow.chunks[1].dir, Dir::Server);
    assert!(follow.chunks[1].ascii.contains("\"service\":\"paketlab\""));
    assert!(follow.chunks[1].ascii.contains("\"synthetic\":true"));
}

#[test]
fn stats_hierarchy_and_pcapng_streaming_session() {
    let pcapng = build_mixed_pcapng();
    // Feed in small 13-byte chunks to verify incremental PCAPNG parsing end-to-end
    let mut session = CaptureSession::new();
    for chunk in pcapng.chunks(13) {
        session.push_chunk(chunk).unwrap();
    }
    session.finish().unwrap();
    assert_eq!(session.format(), Some(CaptureFormat::Pcapng));
    assert_eq!(session.total_packets(), 10);

    let stats = session.get_stats();
    assert_eq!(stats.total_packets, 10);
    assert!(stats.total_bytes > 0);
    assert!(stats.hierarchy.iter().any(|h| h.path == "eth/ipv6/icmpv6"));
    assert!(stats.hierarchy.iter().any(|h| h.path == "eth/ip/tcp/http"));
    assert!(stats.hierarchy.iter().any(|h| h.path == "eth/ip/tcp/tls"));
    assert_ne!(stats.top_talkers.len(), 0);

    // Packet detail byte ranges stay within raw_bytes
    let detail = session.get_packet_detail(10).unwrap();
    assert_eq!(detail.protocol, "TLS");
    for layer in &detail.layers {
        assert!(layer.offset + layer.len <= detail.raw_bytes.len());
    }

    // Verify IncrementalParser standalone
    let mut p = IncrementalParser::new();
    let mut count = 0;
    for chunk in pcapng.chunks(5) {
        count += p.push(chunk).unwrap().len();
    }
    p.finish().unwrap();
    assert_eq!(count, 10);
}
