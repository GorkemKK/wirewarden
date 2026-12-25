use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use pcap::{Active, Capture, Device, Linktype};

use super::{CaptureError, PacketSource, RawPacket};

/// Live network interface capture backed by `libpcap` / `Npcap`.
pub struct LiveCapture {
    cap: Capture<Active>,
    stop_flag: Arc<AtomicBool>,
}

impl LiveCapture {
    pub fn open(interface: &str) -> Result<Self, CaptureError> {
        Self::open_with_options(interface, true, Arc::new(AtomicBool::new(false)))
    }

    pub fn open_with_options(
        interface: &str,
        promisc: bool,
        stop_flag: Arc<AtomicBool>,
    ) -> Result<Self, CaptureError> {
        let device = Device::list()
            .map_err(|e| CaptureError::Live(e.to_string()))?
            .into_iter()
            .find(|d| d.name == interface)
            .ok_or_else(|| CaptureError::Live(format!("interface '{interface}' not found")))?;

        let cap = Capture::from_device(device)
            .map_err(|e| CaptureError::Live(e.to_string()))?
            .promisc(promisc)
            .snaplen(65_535)
            .timeout(500)
            .open()
            .map_err(|e| CaptureError::Live(e.to_string()))?;

        let linktype = cap.get_datalink();
        if linktype != Linktype::ETHERNET {
            return Err(CaptureError::UnsupportedLinkType(linktype.0 as u32));
        }

        Ok(Self { cap, stop_flag })
    }

    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop_flag)
    }
}

impl PacketSource for LiveCapture {
    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        loop {
            if self.stop_flag.load(Ordering::Relaxed) {
                return Ok(None);
            }
            match self.cap.next_packet() {
                Ok(packet) => {
                    let ts_sec = packet.header.ts.tv_sec.max(0) as u64;
                    let ts_usec = packet.header.ts.tv_usec.max(0) as u64;
                    let timestamp_us = ts_sec.saturating_mul(1_000_000).saturating_add(ts_usec);
                    return Ok(Some(RawPacket {
                        timestamp_us,
                        data: packet.data.to_vec(),
                    }));
                }
                Err(pcap::Error::TimeoutExpired) => {
                    if self.stop_flag.load(Ordering::Relaxed) {
                        return Ok(None);
                    }
                    continue;
                }
                Err(pcap::Error::NoMorePackets) => return Ok(None),
                Err(e) => return Err(CaptureError::Live(e.to_string())),
            }
        }
    }
}
