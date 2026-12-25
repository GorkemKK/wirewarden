pub mod pcap_file;

#[cfg(feature = "live-capture")]
pub mod live;

use std::io;

use thiserror::Error;

/// A single captured link-layer frame with its capture timestamp in microseconds since Unix epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPacket {
    pub timestamp_us: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid PCAP magic number: 0x{0:08x}")]
    InvalidMagic(u32),
    #[error("unsupported link-layer type: {0} (expected Ethernet = 1)")]
    UnsupportedLinkType(u32),
    #[error("truncated PCAP record header or packet payload")]
    Truncated,
    #[error("live capture error: {0}")]
    Live(String),
}

/// Unified packet source abstraction so offline PCAP replay and live capture share one engine.
pub trait PacketSource {
    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError>;
}
