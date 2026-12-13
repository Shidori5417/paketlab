//! Temel zaman damgası, bağlantı katmanı ve ham paket tipleri.
//!
//! `std::time::SystemTime` yerine saf `u64`/`u32` tabanlı [`Timestamp`] kullanılır;
//! böylece `wasm32-unknown-unknown` hedefinde sıfır işletim sistemi bağımlılığıyla çalışır.

use std::fmt;

use serde::{Deserialize, Serialize};

/// UNIX epoch'tan itibaren nanosaniye hassasiyetinde zaman damgası.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Timestamp {
    pub secs: u64,
    pub nanos: u32,
}

impl Timestamp {
    pub const ZERO: Self = Self { secs: 0, nanos: 0 };

    #[must_use]
    pub const fn new(secs: u64, nanos: u32) -> Self {
        let extra = (nanos / 1_000_000_000) as u64;
        Self {
            secs: secs.saturating_add(extra),
            nanos: nanos % 1_000_000_000,
        }
    }

    #[must_use]
    pub const fn from_micros(secs: u64, micros: u32) -> Self {
        let extra = (micros / 1_000_000) as u64;
        Self {
            secs: secs.saturating_add(extra),
            nanos: (micros % 1_000_000) * 1_000,
        }
    }

    /// Toplam nanosaniye (u128, taşmasız).
    #[must_use]
    pub const fn as_nanos(self) -> u128 {
        (self.secs as u128) * 1_000_000_000 + (self.nanos as u128)
    }

    /// Saniye cinsinden kesirli süre.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn as_secs_f64(self) -> f64 {
        self.secs as f64 + f64::from(self.nanos) / 1_000_000_000.0
    }

    /// `self - earlier` nanosaniye farkı (`earlier > self` ise `None`).
    #[must_use]
    pub const fn checked_sub_nanos(self, earlier: Self) -> Option<u128> {
        self.as_nanos().checked_sub(earlier.as_nanos())
    }

    /// `self - earlier` saniye cinsinden fark (`earlier > self` ise 0.0).
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn seconds_since(self, earlier: Self) -> f64 {
        self.checked_sub_nanos(earlier)
            .map_or(0.0, |ns| ns as f64 / 1_000_000_000.0)
    }

    /// `Jan 01, 1970 00:00:00.000000000 UTC` biçimi.
    #[must_use]
    pub fn format_utc(self) -> String {
        let secs = i64::try_from(self.secs).unwrap_or(i64::MAX);
        crate::proto::util::fmt_utc(secs, self.nanos)
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:09}", self.secs, self.nanos)
    }
}

/// PCAP / PCAPNG bağlantı katmanı türü (`LINKTYPE_*`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LinkType {
    /// BSD Loopback (`LINKTYPE_NULL = 0`).
    Loopback,
    /// IEEE 802.3 Ethernet (`LINKTYPE_ETHERNET = 1`).
    #[default]
    Ethernet,
    /// Ham IPv4/IPv6 (`LINKTYPE_RAW = 101`).
    RawIp,
    /// Linux cooked capture v1 (`LINKTYPE_LINUX_SLL = 113`).
    LinuxSll,
    /// Desteklenmeyen diğer bağlantı türleri.
    Other(u32),
}

impl LinkType {
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            0 => Self::Loopback,
            1 => Self::Ethernet,
            101 => Self::RawIp,
            113 => Self::LinuxSll,
            other => Self::Other(other),
        }
    }

    #[must_use]
    pub const fn to_raw(self) -> u32 {
        match self {
            Self::Loopback => 0,
            Self::Ethernet => 1,
            Self::RawIp => 101,
            Self::LinuxSll => 113,
            Self::Other(v) => v,
        }
    }
}

/// Yakalanmış ham çerçeve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPacket {
    /// Paket zaman damgası.
    pub ts: Timestamp,
    /// Yakalanan ham baytlar (snaplen ile kırpılmış olabilir).
    pub data: Vec<u8>,
    /// Kablodaki orijinal uzunluk.
    pub orig_len: u32,
    /// Arayüz indeksi (pcapng IDB).
    pub ifindex: u32,
    /// Bağlantı katmanı türü.
    pub link_type: LinkType,
}

impl RawPacket {
    #[must_use]
    pub fn ethernet(ts: Timestamp, data: Vec<u8>) -> Self {
        let orig_len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        Self {
            ts,
            data,
            orig_len,
            ifindex: 0,
            link_type: LinkType::Ethernet,
        }
    }
}
