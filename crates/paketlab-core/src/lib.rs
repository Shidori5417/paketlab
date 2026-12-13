//! `paketlab-core`: G/Ç'siz, `&[u8]` üzerinde çalışan paket yakalama ayrıştırıcısı,
//! protokol çözücüler, display filter, TCP akış birleştirici ve istatistik motoru.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names
)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod dissect;
pub mod field;
pub mod filter;
pub mod flow;
pub mod pcap;
pub mod proto;
pub mod reader;
pub mod samples;
pub mod session;
pub mod stats;
pub mod types;

pub use dissect::{Ctx, DissectResult, Dissection, Dissector, NextHint, Registry, Summary};
pub use field::{Field, FieldDef, FieldDto, FieldType, FieldValue, Layer, LayerDto, fmt_mac};
pub use filter::{FieldCatalog, Filter, FilterError};
pub use flow::{ConversationDto, Dir, FlowTable, StreamChunkDto, StreamDetailDto, TcpState};
pub use pcap::{CaptureFormat, IncrementalParser, ParseError, parse_all, write_pcap, write_pcapng};
pub use reader::Reader;
pub use session::{
    CaptureSession, FilterResultDto, IngestProgressDto, PacketDetailDto, PacketPageDto,
    PacketRowDto,
};
pub use stats::{Counter, HierarchyNodeDto, ProtocolShareDto, Stats, StatsDto, TalkerDto};
pub use types::{LinkType, RawPacket, Timestamp};
