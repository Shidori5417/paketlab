//! Yüksek seviyeli yakalama oturumu: artımlı besleme, sayfalı paket listesi,
//! paket detayı, display filter, TCP akış takibi ve istatistikler.

use serde::{Deserialize, Serialize};

use crate::dissect::{Dissection, Registry, Summary};
use crate::field::{Field, FieldValue, LayerDto};
use crate::filter::{FieldCatalog, Filter, FilterError};
use crate::flow::{ConversationDto, FlowTable, StreamDetailDto};
use crate::pcap::{CaptureFormat, IncrementalParser, ParseError};
use crate::stats::{Stats, StatsDto};
use crate::types::{RawPacket, Timestamp};

/// Paket tablosunda bir satır (sayfalı liste öğesi).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PacketRowDto {
    /// 1-tabanlı paket numarası.
    pub number: u64,
    /// İlk pakete göre saniye cinsinden göreli zaman.
    pub rel_time_secs: f64,
    /// UNIX epoch saniyesi.
    pub ts_secs: u64,
    /// Nanosaniye bileşeni.
    pub ts_nanos: u32,
    pub src: String,
    pub dst: String,
    pub protocol: String,
    pub len: u32,
    pub info: String,
    /// TCP paketiyse akış kimliği (`tcp.stream`).
    pub tcp_stream: Option<u32>,
}

/// Sayfalı paket listesi yanıtı.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PacketPageDto {
    pub total_packets: usize,
    pub filtered_packets: usize,
    pub offset: usize,
    pub rows: Vec<PacketRowDto>,
}

/// Seçili paketin tam katman ağacı ve ham baytları.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PacketDetailDto {
    pub number: u64,
    pub rel_time_secs: f64,
    pub timestamp_utc: String,
    pub orig_len: u32,
    pub cap_len: usize,
    pub protocol: String,
    pub info: String,
    pub tcp_stream: Option<u32>,
    pub layers: Vec<LayerDto>,
    pub raw_bytes: Vec<u8>,
}

/// Parça besleme sonucu (ilerleme raporu).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestProgressDto {
    pub added_packets: usize,
    pub total_packets: usize,
    pub bytes_consumed: u64,
    pub format: Option<CaptureFormat>,
}

/// Filtre uygulama sonucu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterResultDto {
    pub valid: bool,
    pub error: Option<String>,
    pub error_start: Option<usize>,
    pub error_end: Option<usize>,
    pub matched_packets: usize,
    pub total_packets: usize,
}

struct StoredPacket {
    number: u64,
    raw: RawPacket,
    summary: Summary,
    tcp_stream: Option<u32>,
}

/// Tek bir yakalama dosyasının tüm analiz durumunu yönetir.
pub struct CaptureSession {
    parser: IncrementalParser,
    registry: Registry,
    catalog: FieldCatalog,
    flows: FlowTable,
    stats: Stats,
    packets: Vec<StoredPacket>,
    first_ts: Option<Timestamp>,
    active_filter: Option<Filter>,
    /// Aktif filtre varsa eşleşen 0-tabanlı `packets` indeksleri.
    filtered_indices: Vec<usize>,
}

impl Default for CaptureSession {
    fn default() -> Self {
        Self::new()
    }
}

impl CaptureSession {
    #[must_use]
    pub fn new() -> Self {
        let registry = Registry::default();
        let catalog = FieldCatalog::from_registry(&registry);
        Self {
            parser: IncrementalParser::new(),
            registry,
            catalog,
            flows: FlowTable::new(),
            stats: Stats::new(),
            packets: Vec::new(),
            first_ts: None,
            active_filter: None,
            filtered_indices: Vec::new(),
        }
    }

    /// Yeni dosya parçası besler ve tamamlanan paketleri işler.
    ///
    /// # Errors
    /// Geçersiz veya bozuk PCAP/PCAPNG verisi.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<IngestProgressDto, ParseError> {
        let raw_pkts = self.parser.push(chunk)?;
        let added = raw_pkts.len();
        for raw in raw_pkts {
            let idx = self.packets.len();
            let number = u64::try_from(idx + 1).unwrap_or(u64::MAX);
            if self.first_ts.is_none() {
                self.first_ts = Some(raw.ts);
            }
            let mut dis = self.registry.dissect_numbered(&raw, Some(number));
            let tcp_stream = self.flows.process(number, &raw, &dis);
            if let Some(sid) = tcp_stream {
                annotate_tcp_stream(&mut dis, sid);
            }
            self.stats.record_packet(&raw, &dis);
            if let Some(ref flt) = self.active_filter
                && flt.matches(&dis, &raw)
            {
                self.filtered_indices.push(idx);
            }
            self.packets.push(StoredPacket {
                number,
                raw,
                summary: dis.summary,
                tcp_stream,
            });
        }
        Ok(IngestProgressDto {
            added_packets: added,
            total_packets: self.packets.len(),
            bytes_consumed: self.parser.bytes_consumed(),
            format: self.parser.format(),
        })
    }

    /// Dosya akışını sonlandırır ve bekleyen TCP segmentlerini tamamlar.
    ///
    /// # Errors
    /// Boş dosya veya sonda eksik/kesik veri varsa.
    pub fn finish(&mut self) -> Result<IngestProgressDto, ParseError> {
        self.parser.finish()?;
        self.flows.flush_all();
        Ok(IngestProgressDto {
            added_packets: 0,
            total_packets: self.packets.len(),
            bytes_consumed: self.parser.bytes_consumed(),
            format: self.parser.format(),
        })
    }

    #[must_use]
    pub const fn format(&self) -> Option<CaptureFormat> {
        self.parser.format()
    }

    #[must_use]
    pub const fn total_packets(&self) -> usize {
        self.packets.len()
    }

    #[must_use]
    pub fn filtered_packets(&self) -> usize {
        if self.active_filter.is_some() {
            self.filtered_indices.len()
        } else {
            self.packets.len()
        }
    }

    /// Yalnızca filtre sözdizimini ve alan adlarını doğrular (filtreyi değiştirmez).
    ///
    /// # Errors
    /// Geçersiz sözdizimi veya bilinmeyen alan adı.
    pub fn validate_filter(&self, expr: &str) -> Result<(), FilterError> {
        if expr.trim().is_empty() {
            return Ok(());
        }
        crate::filter::validate(expr, &self.catalog)
    }

    /// Display filter uygular (boş metin filtreyi temizler).
    pub fn set_filter(&mut self, expr: &str) -> FilterResultDto {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            self.active_filter = None;
            self.filtered_indices.clear();
            return FilterResultDto {
                valid: true,
                error: None,
                error_start: None,
                error_end: None,
                matched_packets: self.packets.len(),
                total_packets: self.packets.len(),
            };
        }
        match Filter::compile(trimmed, &self.catalog) {
            Ok(flt) => {
                let mut matched = Vec::new();
                for (i, entry) in self.packets.iter().enumerate() {
                    let mut dis = self
                        .registry
                        .dissect_numbered(&entry.raw, Some(entry.number));
                    if let Some(sid) = entry.tcp_stream {
                        annotate_tcp_stream(&mut dis, sid);
                    }
                    if flt.matches(&dis, &entry.raw) {
                        matched.push(i);
                    }
                }
                let matched_count = matched.len();
                self.active_filter = Some(flt);
                self.filtered_indices = matched;
                FilterResultDto {
                    valid: true,
                    error: None,
                    error_start: None,
                    error_end: None,
                    matched_packets: matched_count,
                    total_packets: self.packets.len(),
                }
            }
            Err(err) => FilterResultDto {
                valid: false,
                error: Some(err.msg),
                error_start: Some(err.span.start),
                error_end: Some(err.span.end),
                matched_packets: self.filtered_packets(),
                total_packets: self.packets.len(),
            },
        }
    }

    /// Sayfalı paket listesi döner (filtre etkinse yalnızca eşleşenler).
    #[must_use]
    pub fn get_packets(&self, offset: usize, limit: usize) -> PacketPageDto {
        let first_ts = self.first_ts.unwrap_or(Timestamp::ZERO);
        let filtered_total = self.filtered_packets();
        let end = offset.saturating_add(limit).min(filtered_total);
        let mut rows = Vec::with_capacity(end.saturating_sub(offset));

        if self.active_filter.is_some() {
            for &pkt_idx in self.filtered_indices.get(offset..end).unwrap_or(&[]) {
                if let Some(p) = self.packets.get(pkt_idx) {
                    rows.push(to_row(p, first_ts));
                }
            }
        } else {
            for p in self.packets.get(offset..end).unwrap_or(&[]) {
                rows.push(to_row(p, first_ts));
            }
        }

        PacketPageDto {
            total_packets: self.packets.len(),
            filtered_packets: filtered_total,
            offset,
            rows,
        }
    }

    /// 1-tabanlı paket numarasına göre katman ağacı ve ham baytları döner.
    #[must_use]
    pub fn get_packet_detail(&self, number: u64) -> Option<PacketDetailDto> {
        let idx = usize::try_from(number.checked_sub(1)?).ok()?;
        let entry = self.packets.get(idx)?;
        let mut dis = self
            .registry
            .dissect_numbered(&entry.raw, Some(entry.number));
        if let Some(sid) = entry.tcp_stream {
            annotate_tcp_stream(&mut dis, sid);
        }
        let first_ts = self.first_ts.unwrap_or(Timestamp::ZERO);
        Some(PacketDetailDto {
            number: entry.number,
            rel_time_secs: entry.raw.ts.seconds_since(first_ts),
            timestamp_utc: entry.raw.ts.format_utc(),
            orig_len: entry.raw.orig_len,
            cap_len: entry.raw.data.len(),
            protocol: dis.summary.protocol,
            info: dis.summary.info,
            tcp_stream: entry.tcp_stream,
            layers: dis.layers.iter().map(crate::field::Layer::to_dto).collect(),
            raw_bytes: entry.raw.data.clone(),
        })
    }

    /// Tüm TCP konuşmalarını listeler.
    #[must_use]
    pub fn get_tcp_streams(&self) -> Vec<ConversationDto> {
        self.flows.conversations()
    }

    /// Belirli bir TCP akışının birleştirilmiş içeriğini (Follow TCP Stream) döner.
    #[must_use]
    pub fn follow_tcp_stream(&self, stream_id: u32) -> Option<StreamDetailDto> {
        self.flows.follow_stream(stream_id)
    }

    /// İstatistik özetini döner (protokol hiyerarşisi + en çok konuşanlar).
    #[must_use]
    pub fn get_stats(&self) -> StatsDto {
        self.stats.to_dto(25)
    }
}

fn annotate_tcp_stream(dis: &mut Dissection, sid: u32) {
    if let Some(tcp) = dis.layer_mut("tcp") {
        let off = tcp.offset;
        tcp.push(Field::new(
            "tcp.stream",
            format!("Stream index: {sid}"),
            FieldValue::U32(sid),
            off,
            0,
        ));
    }
}

fn to_row(p: &StoredPacket, first_ts: Timestamp) -> PacketRowDto {
    PacketRowDto {
        number: p.number,
        rel_time_secs: p.raw.ts.seconds_since(first_ts),
        ts_secs: p.raw.ts.secs,
        ts_nanos: p.raw.ts.nanos,
        src: p.summary.src.clone(),
        dst: p.summary.dst.clone(),
        protocol: p.summary.protocol.clone(),
        len: p.summary.len,
        info: p.summary.info.clone(),
        tcp_stream: p.tcp_stream,
    }
}
