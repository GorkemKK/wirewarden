use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;

use super::{CaptureError, PacketSource, RawPacket};

const MAGIC_LE_MICRO: u32 = 0xa1b2_c3d4;
const MAGIC_BE_MICRO: u32 = 0xd4c3_b2a1;
const MAGIC_LE_NANO: u32 = 0xa1b2_3c4d;
const MAGIC_BE_NANO: u32 = 0x4d3c_b2a1;

const PCAPNG_SHB: u32 = 0x0a0d_0d0a;
const PCAPNG_IDB: u32 = 0x0000_0001;
const PCAPNG_SPB: u32 = 0x0000_0003;
const PCAPNG_EPB: u32 = 0x0000_0006;
const PCAPNG_BOM_LE: u32 = 0x1a2b_3c4d;
const PCAPNG_BOM_BE: u32 = 0x4d3c_2b1a;
const PCAPNG_OPT_TSRESOL: u16 = 9;
const PCAPNG_OPT_TSOFFSET: u16 = 14;
const MAX_PCAPNG_BLOCK_LEN: usize = 4 * 1024 * 1024;

const LINKTYPE_ETHERNET: u32 = 1;
const MAX_PACKET_SIZE: usize = 65_535 * 4;

#[derive(Debug, Clone, Copy)]
struct PcapngInterface {
    link_type: u16,
    snaplen: u32,
    ts_ticks_per_sec: u64,
    is_base2: bool,
    ts_shift: u32,
    ts_offset_secs: i64,
}

impl Default for PcapngInterface {
    fn default() -> Self {
        Self {
            link_type: LINKTYPE_ETHERNET as u16,
            snaplen: 0,
            ts_ticks_per_sec: 1_000_000,
            is_base2: false,
            ts_shift: 0,
            ts_offset_secs: 0,
        }
    }
}

impl PcapngInterface {
    fn from_options(
        link_type: u16,
        snaplen: u32,
        opts: &[u8],
        big_endian: bool,
    ) -> Result<Self, CaptureError> {
        let mut iface = Self {
            link_type,
            snaplen,
            ..Default::default()
        };
        let mut off = 0;
        while off + 4 <= opts.len() {
            let code = read_u16(&opts[off..off + 2], big_endian);
            let len = read_u16(&opts[off + 2..off + 4], big_endian) as usize;
            off += 4;
            if code == 0 {
                break; // opt_endofopt
            }
            if off + len > opts.len() {
                break;
            }
            match code {
                PCAPNG_OPT_TSRESOL => {
                    if len != 1 {
                        return Err(CaptureError::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid PCAPNG if_tsresol option length: {len}"),
                        )));
                    }
                    let raw = opts[off];
                    if (raw & 0x80) != 0 {
                        let exp = (raw & 0x7f) as u32;
                        if exp > 63 {
                            return Err(CaptureError::Io(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("PCAPNG base-2 if_tsresol out of range: {exp}"),
                            )));
                        }
                        iface.is_base2 = true;
                        iface.ts_shift = exp;
                        iface.ts_ticks_per_sec = 1u64 << exp;
                    } else {
                        let exp = raw as u32;
                        if exp > 18 {
                            return Err(CaptureError::Io(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("PCAPNG base-10 if_tsresol out of range: {exp}"),
                            )));
                        }
                        iface.is_base2 = false;
                        iface.ts_ticks_per_sec = 10u64.saturating_pow(exp);
                    }
                }
                PCAPNG_OPT_TSOFFSET => {
                    if len != 8 {
                        return Err(CaptureError::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid PCAPNG if_tsoffset option length: {len}"),
                        )));
                    }
                    let mut bytes = [0u8; 8];
                    bytes.copy_from_slice(&opts[off..off + 8]);
                    iface.ts_offset_secs = if big_endian {
                        i64::from_be_bytes(bytes)
                    } else {
                        i64::from_le_bytes(bytes)
                    };
                }
                _ => {}
            }
            // Options are padded to 32-bit boundaries.
            let padded = (len + 3) & !3;
            off = off.saturating_add(padded);
        }
        Ok(iface)
    }

    fn to_micros(self, raw_ts: u64) -> u64 {
        let rel_us = if self.is_base2 {
            let secs = raw_ts >> self.ts_shift;
            let mask = if self.ts_shift == 0 {
                0
            } else {
                (1u64 << self.ts_shift) - 1
            };
            let frac = raw_ts & mask;
            let sub_us = (((frac as u128) * 1_000_000u128) >> self.ts_shift) as u64;
            secs.saturating_mul(1_000_000).saturating_add(sub_us)
        } else if self.ts_ticks_per_sec == 1_000_000 {
            raw_ts
        } else if self.ts_ticks_per_sec > 1_000_000 {
            raw_ts / (self.ts_ticks_per_sec / 1_000_000)
        } else {
            let factor = 1_000_000 / self.ts_ticks_per_sec.max(1);
            raw_ts.saturating_mul(factor)
        };
        let offset_us = (self.ts_offset_secs as i128).saturating_mul(1_000_000);
        let total_us = (rel_us as i128).saturating_add(offset_us);
        total_us.clamp(0, u64::MAX as i128) as u64
    }
}

enum ReaderFormat {
    Classic { nanos: bool },
    Pcapng { interfaces: Vec<PcapngInterface> },
}

/// Pure-Rust reader for classic `.pcap` files (little/big endian, µs/ns) and `.pcapng` files
/// (including Windows `pktmon etl2pcap` and default Wireshark `.pcapng` captures).
pub struct PcapFileReader<R: Read> {
    reader: R,
    big_endian: bool,
    format: ReaderFormat,
    skipped_non_ethernet: u64,
    scratch: Vec<u8>,
}

impl PcapFileReader<BufReader<File>> {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CaptureError> {
        let file = File::open(path)?;
        Self::new(BufReader::new(file))
    }
}

impl<R: Read> PcapFileReader<R> {
    pub fn skipped_non_ethernet(&self) -> u64 {
        self.skipped_non_ethernet
    }

    pub fn new(mut reader: R) -> Result<Self, CaptureError> {
        let mut prefix = [0u8; 4];
        reader.read_exact(&mut prefix).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                CaptureError::Truncated
            } else {
                CaptureError::Io(e)
            }
        })?;

        let magic = u32::from_le_bytes(prefix);
        if magic == PCAPNG_SHB {
            let mut shb_head = [0u8; 8];
            reader.read_exact(&mut shb_head).map_err(|e| {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    CaptureError::Truncated
                } else {
                    CaptureError::Io(e)
                }
            })?;
            let bom = u32::from_le_bytes([shb_head[4], shb_head[5], shb_head[6], shb_head[7]]);
            let big_endian = match bom {
                PCAPNG_BOM_LE => false,
                PCAPNG_BOM_BE => true,
                _ => return Err(CaptureError::InvalidMagic(bom)),
            };
            let total_len = read_u32(&shb_head[0..4], big_endian) as usize;
            if !(28..=MAX_PCAPNG_BLOCK_LEN).contains(&total_len) || !total_len.is_multiple_of(4) {
                return Err(CaptureError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid PCAPNG SHB block length: {total_len}"),
                )));
            }
            // Already read 12 bytes (block_type + block_total_length + byte_order_magic).
            let mut scratch = vec![0u8; total_len - 12];
            reader.read_exact(&mut scratch).map_err(|e| {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    CaptureError::Truncated
                } else {
                    CaptureError::Io(e)
                }
            })?;
            let trail_len = read_u32(&scratch[scratch.len() - 4..], big_endian) as usize;
            if trail_len != total_len {
                return Err(CaptureError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("PCAPNG SHB trailing length mismatch: {trail_len} != {total_len}"),
                )));
            }
            return Ok(Self {
                reader,
                big_endian,
                format: ReaderFormat::Pcapng {
                    interfaces: Vec::new(),
                },
                skipped_non_ethernet: 0,
                scratch,
            });
        }

        let (big_endian, nanos) = match magic {
            MAGIC_LE_MICRO => (false, false),
            MAGIC_BE_MICRO => (true, false),
            MAGIC_LE_NANO => (false, true),
            MAGIC_BE_NANO => (true, true),
            // Check magic before reading the remaining 20 header bytes so 4..23B bad files return InvalidMagic.
            other => return Err(CaptureError::InvalidMagic(other)),
        };

        let mut header_rest = [0u8; 20];
        reader.read_exact(&mut header_rest).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                CaptureError::Truncated
            } else {
                CaptureError::Io(e)
            }
        })?;

        let version_major = read_u16(&header_rest[0..2], big_endian);
        if version_major != 2 {
            return Err(CaptureError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported PCAP major version: {version_major} (expected 2)"),
            )));
        }

        let link_type = read_u32(&header_rest[16..20], big_endian);
        if link_type != LINKTYPE_ETHERNET {
            return Err(CaptureError::UnsupportedLinkType(link_type));
        }

        Ok(Self {
            reader,
            big_endian,
            format: ReaderFormat::Classic { nanos },
            skipped_non_ethernet: 0,
            scratch: Vec::new(),
        })
    }

    fn next_classic(&mut self, nanos: bool) -> Result<Option<RawPacket>, CaptureError> {
        let mut rec_header = [0u8; 16];
        let mut read = 0;
        while read < rec_header.len() {
            match self.reader.read(&mut rec_header[read..]) {
                Ok(0) if read == 0 => return Ok(None),
                Ok(0) => return Err(CaptureError::Truncated),
                Ok(n) => read += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(CaptureError::Io(e)),
            }
        }

        let ts_sec = read_u32(&rec_header[0..4], self.big_endian) as u64;
        let ts_sub = read_u32(&rec_header[4..8], self.big_endian) as u64;
        let incl_len = read_u32(&rec_header[8..12], self.big_endian) as usize;
        let orig_len = read_u32(&rec_header[12..16], self.big_endian) as usize;

        let max_sub = if nanos { 1_000_000_000 } else { 1_000_000 };
        if ts_sub >= max_sub {
            return Err(CaptureError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid PCAP sub-second timestamp: {ts_sub}"),
            )));
        }

        if incl_len > MAX_PACKET_SIZE {
            return Err(CaptureError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("packet length {incl_len} exceeds safety limit"),
            )));
        }

        if orig_len < incl_len {
            return Err(CaptureError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("PCAP orig_len ({orig_len}) is smaller than incl_len ({incl_len})"),
            )));
        }

        let mut data = vec![0u8; incl_len];
        self.reader.read_exact(&mut data).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                CaptureError::Truncated
            } else {
                CaptureError::Io(e)
            }
        })?;

        let sub_us = if nanos { ts_sub / 1_000 } else { ts_sub };
        let timestamp_us = ts_sec.saturating_mul(1_000_000).saturating_add(sub_us);

        Ok(Some(RawPacket { timestamp_us, data }))
    }

    fn next_pcapng(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        loop {
            let mut blk_head = [0u8; 8];
            let mut read = 0;
            while read < blk_head.len() {
                match self.reader.read(&mut blk_head[read..]) {
                    Ok(0) if read == 0 => return Ok(None),
                    Ok(0) => return Err(CaptureError::Truncated),
                    Ok(n) => read += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(CaptureError::Io(e)),
                }
            }

            let block_type_le =
                u32::from_le_bytes([blk_head[0], blk_head[1], blk_head[2], blk_head[3]]);
            if block_type_le == PCAPNG_SHB {
                // New section: re-detect endianness from byte-order magic inside body.
                let mut bom_bytes = [0u8; 4];
                self.reader.read_exact(&mut bom_bytes).map_err(|e| {
                    if e.kind() == io::ErrorKind::UnexpectedEof {
                        CaptureError::Truncated
                    } else {
                        CaptureError::Io(e)
                    }
                })?;
                let bom = u32::from_le_bytes(bom_bytes);
                let big_endian = match bom {
                    PCAPNG_BOM_LE => false,
                    PCAPNG_BOM_BE => true,
                    _ => return Err(CaptureError::InvalidMagic(bom)),
                };
                let total_len = read_u32(&blk_head[4..8], big_endian) as usize;
                if !(28..=MAX_PCAPNG_BLOCK_LEN).contains(&total_len) || !total_len.is_multiple_of(4)
                {
                    return Err(CaptureError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid PCAPNG SHB block length: {total_len}"),
                    )));
                }
                self.scratch.resize(total_len - 12, 0);
                self.reader.read_exact(&mut self.scratch).map_err(|e| {
                    if e.kind() == io::ErrorKind::UnexpectedEof {
                        CaptureError::Truncated
                    } else {
                        CaptureError::Io(e)
                    }
                })?;
                let trail_len =
                    read_u32(&self.scratch[self.scratch.len() - 4..], big_endian) as usize;
                if trail_len != total_len {
                    return Err(CaptureError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("PCAPNG SHB trailing length mismatch: {trail_len} != {total_len}"),
                    )));
                }
                self.big_endian = big_endian;
                if let ReaderFormat::Pcapng { interfaces } = &mut self.format {
                    interfaces.clear();
                }
                continue;
            }

            let block_type = read_u32(&blk_head[0..4], self.big_endian);
            let total_len = read_u32(&blk_head[4..8], self.big_endian) as usize;
            if !(12..=MAX_PCAPNG_BLOCK_LEN).contains(&total_len) || !total_len.is_multiple_of(4) {
                return Err(CaptureError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid PCAPNG block length: {total_len}"),
                )));
            }

            // Read body + trailing total_len (total_len - 8 bytes) into reusable scratch buffer.
            self.scratch.resize(total_len - 8, 0);
            self.reader.read_exact(&mut self.scratch).map_err(|e| {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    CaptureError::Truncated
                } else {
                    CaptureError::Io(e)
                }
            })?;
            let trail_len =
                read_u32(&self.scratch[self.scratch.len() - 4..], self.big_endian) as usize;
            if trail_len != total_len {
                return Err(CaptureError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("PCAPNG trailing block length mismatch: {trail_len} != {total_len}"),
                )));
            }
            let body = &self.scratch[..self.scratch.len() - 4];

            match block_type {
                PCAPNG_IDB => {
                    if body.len() >= 8 {
                        let link_type = read_u16(&body[0..2], self.big_endian);
                        let snaplen = read_u32(&body[4..8], self.big_endian);
                        let iface = PcapngInterface::from_options(
                            link_type,
                            snaplen,
                            &body[8..],
                            self.big_endian,
                        )?;
                        if iface.link_type as u32 != LINKTYPE_ETHERNET {
                            tracing::warn!(
                                link_type = iface.link_type,
                                "PCAPNG interface uses non-Ethernet link type; its packets will be skipped and counted"
                            );
                        }
                        if let ReaderFormat::Pcapng { interfaces } = &mut self.format {
                            interfaces.push(iface);
                        }
                    }
                }
                PCAPNG_EPB => {
                    if body.len() < 20 {
                        continue;
                    }
                    let iface_id = read_u32(&body[0..4], self.big_endian) as usize;
                    let iface = match &self.format {
                        ReaderFormat::Pcapng { interfaces } => interfaces.get(iface_id).copied(),
                        _ => None,
                    };
                    let Some(iface) = iface else {
                        continue;
                    };
                    if iface.link_type as u32 != LINKTYPE_ETHERNET {
                        self.skipped_non_ethernet += 1;
                        continue;
                    }
                    let ts_high = read_u32(&body[4..8], self.big_endian) as u64;
                    let ts_low = read_u32(&body[8..12], self.big_endian) as u64;
                    let cap_len = read_u32(&body[12..16], self.big_endian) as usize;
                    let orig_len = read_u32(&body[16..20], self.big_endian) as usize;
                    if orig_len < cap_len {
                        return Err(CaptureError::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "PCAPNG EPB orig_len ({orig_len}) is smaller than cap_len ({cap_len})"
                            ),
                        )));
                    }
                    if cap_len > MAX_PACKET_SIZE || 20 + cap_len > body.len() {
                        return Err(CaptureError::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid PCAPNG EPB captured length: {cap_len}"),
                        )));
                    }
                    let raw_ts = (ts_high << 32) | ts_low;
                    let timestamp_us = iface.to_micros(raw_ts);
                    let data = body[20..20 + cap_len].to_vec();
                    return Ok(Some(RawPacket { timestamp_us, data }));
                }
                PCAPNG_SPB => {
                    if body.len() < 4 {
                        continue;
                    }
                    let iface = match &self.format {
                        ReaderFormat::Pcapng { interfaces } => interfaces.first().copied(),
                        _ => None,
                    };
                    let Some(iface) = iface else {
                        continue;
                    };
                    if iface.link_type as u32 != LINKTYPE_ETHERNET {
                        self.skipped_non_ethernet += 1;
                        continue;
                    }
                    let orig_len = read_u32(&body[0..4], self.big_endian) as usize;
                    let expected_cap_len = if iface.snaplen > 0 {
                        orig_len.min(iface.snaplen as usize)
                    } else {
                        orig_len
                    };
                    let padded_len = (expected_cap_len + 3) & !3;
                    if expected_cap_len > MAX_PACKET_SIZE || 4 + padded_len > body.len() {
                        return Err(CaptureError::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid PCAPNG SPB packet length: {orig_len}"),
                        )));
                    }
                    let data = body[4..4 + expected_cap_len].to_vec();
                    return Ok(Some(RawPacket {
                        timestamp_us: 0,
                        data,
                    }));
                }
                _ => continue,
            }
        }
    }
}

impl<R: Read> PacketSource for PcapFileReader<R> {
    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        match self.format {
            ReaderFormat::Classic { nanos } => self.next_classic(nanos),
            ReaderFormat::Pcapng { .. } => self.next_pcapng(),
        }
    }
}

/// Pure-Rust writer for classic little-endian microsecond Ethernet `.pcap` files.
pub struct PcapFileWriter<W: Write> {
    writer: W,
}

impl PcapFileWriter<BufWriter<File>> {
    pub fn create(path: impl AsRef<Path>) -> Result<Self, CaptureError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = File::create(path)?;
        Self::new(BufWriter::new(file))
    }
}

impl<W: Write> PcapFileWriter<W> {
    pub fn new(mut writer: W) -> Result<Self, CaptureError> {
        let mut header = [0u8; 24];
        header[0..4].copy_from_slice(&MAGIC_LE_MICRO.to_le_bytes());
        header[4..6].copy_from_slice(&2u16.to_le_bytes()); // major version
        header[6..8].copy_from_slice(&4u16.to_le_bytes()); // minor version
        header[8..12].copy_from_slice(&0i32.to_le_bytes()); // thiszone
        header[12..16].copy_from_slice(&0u32.to_le_bytes()); // sigfigs
        header[16..20].copy_from_slice(&65_535u32.to_le_bytes()); // snaplen
        header[20..24].copy_from_slice(&LINKTYPE_ETHERNET.to_le_bytes()); // network (Ethernet)
        writer.write_all(&header)?;
        Ok(Self { writer })
    }

    pub fn write_packet(&mut self, timestamp_us: u64, data: &[u8]) -> Result<(), CaptureError> {
        let ts_sec_u64 = timestamp_us / 1_000_000;
        let ts_sec = u32::try_from(ts_sec_u64).map_err(|_| {
            CaptureError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("timestamp seconds {ts_sec_u64} exceeds u32::MAX"),
            ))
        })?;
        let ts_usec = (timestamp_us % 1_000_000) as u32;
        let len = u32::try_from(data.len()).map_err(|_| {
            CaptureError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("packet length {} exceeds u32::MAX", data.len()),
            ))
        })?;

        let mut rec_header = [0u8; 16];
        rec_header[0..4].copy_from_slice(&ts_sec.to_le_bytes());
        rec_header[4..8].copy_from_slice(&ts_usec.to_le_bytes());
        rec_header[8..12].copy_from_slice(&len.to_le_bytes());
        rec_header[12..16].copy_from_slice(&len.to_le_bytes());

        self.writer.write_all(&rec_header)?;
        self.writer.write_all(data)?;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), CaptureError> {
        self.writer.flush()?;
        Ok(())
    }
}

fn read_u16(bytes: &[u8], big_endian: bool) -> u16 {
    let arr = [bytes[0], bytes[1]];
    if big_endian {
        u16::from_be_bytes(arr)
    } else {
        u16::from_le_bytes(arr)
    }
}

fn read_u32(bytes: &[u8], big_endian: bool) -> u32 {
    let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if big_endian {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn pcap_round_trip_microseconds() {
        let mut buf = Vec::new();
        {
            let mut writer = PcapFileWriter::new(&mut buf).expect("writer");
            writer
                .write_packet(1_700_000_000_123_456, b"hello")
                .unwrap();
            writer
                .write_packet(1_700_000_001_000_001, b"world!")
                .unwrap();
            writer.flush().unwrap();
        }

        let mut reader = PcapFileReader::new(Cursor::new(buf)).expect("reader");
        let p1 = reader.next_packet().unwrap().expect("p1");
        assert_eq!(p1.timestamp_us, 1_700_000_000_123_456);
        assert_eq!(p1.data, b"hello");

        let p2 = reader.next_packet().unwrap().expect("p2");
        assert_eq!(p2.timestamp_us, 1_700_000_001_000_001);
        assert_eq!(p2.data, b"world!");

        assert!(reader.next_packet().unwrap().is_none());
    }

    #[test]
    fn rejects_invalid_magic() {
        let data = vec![0u8; 24];
        let err = PcapFileReader::new(Cursor::new(data)).err().unwrap();
        assert!(matches!(err, CaptureError::InvalidMagic(0)));
    }

    #[test]
    fn reads_big_endian_nanosecond_pcap() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&MAGIC_LE_NANO.to_be_bytes());
        buf.extend_from_slice(&2u16.to_be_bytes());
        buf.extend_from_slice(&4u16.to_be_bytes());
        buf.extend_from_slice(&0i32.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&65_535u32.to_be_bytes());
        buf.extend_from_slice(&LINKTYPE_ETHERNET.to_be_bytes());

        // 1 record: ts_sec=10, ts_nsec=5_500 -> 10_000_005 us
        buf.extend_from_slice(&10u32.to_be_bytes());
        buf.extend_from_slice(&5_500u32.to_be_bytes());
        buf.extend_from_slice(&3u32.to_be_bytes());
        buf.extend_from_slice(&3u32.to_be_bytes());
        buf.extend_from_slice(b"abc");

        let mut reader = PcapFileReader::new(Cursor::new(buf)).expect("reader");
        let pkt = reader.next_packet().unwrap().expect("pkt");
        assert_eq!(pkt.timestamp_us, 10_000_005);
        assert_eq!(pkt.data, b"abc");
    }

    #[test]
    fn reads_pcapng_shb_idb_and_epb() {
        let mut buf = Vec::new();

        // SHB (28 bytes LE)
        buf.extend_from_slice(&PCAPNG_SHB.to_le_bytes());
        buf.extend_from_slice(&28u32.to_le_bytes());
        buf.extend_from_slice(&PCAPNG_BOM_LE.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes()); // major
        buf.extend_from_slice(&0u16.to_le_bytes()); // minor
        buf.extend_from_slice(&(-1i64).to_le_bytes()); // section length
        buf.extend_from_slice(&28u32.to_le_bytes());

        // IDB with if_tsresol = 9 (nanoseconds), total length = 32 bytes
        buf.extend_from_slice(&PCAPNG_IDB.to_le_bytes());
        buf.extend_from_slice(&32u32.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes()); // Ethernet
        buf.extend_from_slice(&0u16.to_le_bytes()); // reserved
        buf.extend_from_slice(&65_535u32.to_le_bytes()); // snaplen
        buf.extend_from_slice(&PCAPNG_OPT_TSRESOL.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&[9u8, 0, 0, 0]); // opt value + 3 bytes padding
        buf.extend_from_slice(&0u32.to_le_bytes()); // opt_endofopt
        buf.extend_from_slice(&32u32.to_le_bytes());

        // EPB with payload "hello" (padded to 8 bytes) -> total = 12 + 20 + 8 = 40 bytes
        let ts_ns: u64 = 1_700_000_000_123_456_000;
        buf.extend_from_slice(&PCAPNG_EPB.to_le_bytes());
        buf.extend_from_slice(&40u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // interface_id
        buf.extend_from_slice(&((ts_ns >> 32) as u32).to_le_bytes());
        buf.extend_from_slice(&(ts_ns as u32).to_le_bytes());
        buf.extend_from_slice(&5u32.to_le_bytes()); // captured_len
        buf.extend_from_slice(&5u32.to_le_bytes()); // orig_len
        buf.extend_from_slice(b"hello\0\0\0");
        buf.extend_from_slice(&40u32.to_le_bytes());

        let mut reader = PcapFileReader::new(Cursor::new(buf)).expect("pcapng reader");
        let pkt = reader.next_packet().unwrap().expect("epb packet");
        assert_eq!(pkt.timestamp_us, 1_700_000_000_123_456);
        assert_eq!(pkt.data, b"hello");
        assert!(reader.next_packet().unwrap().is_none());
    }

    #[test]
    fn rejects_short_invalid_magic_as_invalid_magic() {
        let err = PcapFileReader::new(Cursor::new(b"BAD!".to_vec()))
            .err()
            .unwrap();
        assert!(matches!(err, CaptureError::InvalidMagic(_)));
    }

    #[test]
    fn pcapng_supports_tsoffset_and_validates_lengths() {
        let mut buf = Vec::new();
        // SHB (28 bytes)
        buf.extend_from_slice(&PCAPNG_SHB.to_le_bytes());
        buf.extend_from_slice(&28u32.to_le_bytes());
        buf.extend_from_slice(&PCAPNG_BOM_LE.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(-1i64).to_le_bytes());
        buf.extend_from_slice(&28u32.to_le_bytes());

        // IDB with if_tsoffset = 100s (len=8), total length = 12 + 8 + 12 + 4 = 36
        buf.extend_from_slice(&PCAPNG_IDB.to_le_bytes());
        buf.extend_from_slice(&36u32.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&65_535u32.to_le_bytes());
        buf.extend_from_slice(&PCAPNG_OPT_TSOFFSET.to_le_bytes());
        buf.extend_from_slice(&8u16.to_le_bytes());
        buf.extend_from_slice(&100i64.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // endofopt
        buf.extend_from_slice(&36u32.to_le_bytes());

        // EPB with ts = 5_000_000 us (5s) -> with offset should be 105s
        let ts_us: u64 = 5_000_000;
        buf.extend_from_slice(&PCAPNG_EPB.to_le_bytes());
        buf.extend_from_slice(&40u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&((ts_us >> 32) as u32).to_le_bytes());
        buf.extend_from_slice(&(ts_us as u32).to_le_bytes());
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(b"test\0\0\0\0");
        buf.extend_from_slice(&40u32.to_le_bytes());

        let mut reader = PcapFileReader::new(Cursor::new(buf)).expect("reader");
        let pkt = reader.next_packet().unwrap().expect("pkt");
        assert_eq!(pkt.timestamp_us, 105_000_000);
    }
}
