use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Write},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
pub const MAX_CAPTURE_RECORD: usize = 16 * 1024 * 1024;
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceInfo {
    pub name: String,
    pub description: String,
    pub snap_length: u32,
    pub fcs_length: Option<u8>,
}
#[derive(Clone, Debug)]
pub struct RawPacket {
    pub timestamp_ns: i64,
    pub timestamp_valid: bool,
    pub link_type: u32,
    pub original_length: u32,
    pub interface_id: u32,
    pub bytes: crate::storage::PacketBytes,
    pub interface_info: Option<Arc<InterfaceInfo>>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureFormat {
    Pcap,
    Pcapng,
}
#[derive(Clone)]
struct Interface {
    id: u32,
    link: u32,
    snap: u32,
    resolution: u8,
    offset: i64,
    info: Arc<InterfaceInfo>,
}
fn invalid(message: &str) -> Error {
    Error::Invalid(message.into())
}
fn integer(b: &[u8], o: usize, n: usize, little: bool) -> Result<u64> {
    let part = b
        .get(
            o..o.checked_add(n)
                .ok_or_else(|| invalid("Capture length overflow"))?,
        )
        .ok_or_else(|| invalid("Capture file is truncated"))?;
    let mut v = 0u64;
    if little {
        for byte in part.iter().rev() {
            v = (v << 8) | u64::from(*byte);
        }
    } else {
        for byte in part {
            v = (v << 8) | u64::from(*byte);
        }
    }
    Ok(v)
}
fn options(b: &[u8], little: bool) -> Result<Vec<(u16, &[u8])>> {
    let mut at = 0;
    let mut values = vec![];
    while at < b.len() {
        let code = integer(b, at, 2, little)? as u16;
        let n = integer(b, at + 2, 2, little)? as usize;
        at += 4;
        if code == 0 {
            if n != 0 || b[at..].iter().any(|v| *v != 0) {
                return Err(invalid("Invalid capture option terminator"));
            }
            return Ok(values);
        }
        let value = b
            .get(at..at + n)
            .ok_or_else(|| invalid("Capture option is truncated"))?;
        values.push((code, value));
        at += (n + 3) & !3;
        if at > b.len() {
            return Err(invalid("Capture option padding is truncated"));
        }
    }
    Ok(values)
}
fn timestamp(value: u64, resolution: u8, offset: i64) -> Result<i64> {
    let power = resolution & 127;
    let divisor = if resolution & 128 != 0 {
        if power > 63 {
            return Err(invalid("Unsupported timestamp resolution"));
        }
        1u128 << power
    } else {
        if power > 19 {
            return Err(invalid("Unsupported timestamp resolution"));
        }
        10u128.pow(power as u32)
    };
    let base = (value as u128) * 1_000_000_000 / divisor;
    let total = base as i128 + (offset as i128) * 1_000_000_000;
    i64::try_from(total).map_err(|_| invalid("Capture timestamp is out of range"))
}
pub struct CaptureReader<R: Read> {
    stream: R,
    little: bool,
    nano: bool,
    snap: u32,
    link: u32,
    format: CaptureFormat,
    interfaces: Vec<Interface>,
    next_interface: u32,
    metadata: usize,
}
impl CaptureReader<BufReader<File>> {
    pub fn open(path: &Path) -> Result<Self> {
        Self::new(BufReader::new(File::open(path)?))
    }
}
impl<R: Read> CaptureReader<R> {
    pub fn new(mut stream: R) -> Result<Self> {
        let mut first = [0; 12];
        stream.read_exact(&mut first)?;
        let mut result = Self {
            stream,
            little: true,
            nano: false,
            snap: 0,
            link: 1,
            format: CaptureFormat::Pcap,
            interfaces: vec![],
            next_interface: 0,
            metadata: 0,
        };
        if first[..4] == [10, 13, 13, 10] {
            result.format = CaptureFormat::Pcapng;
            result.section_header(first)?;
            return Ok(result);
        }
        (result.little, result.nano) = match &first[..4] {
            [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
            [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
            [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
            [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
            _ => return Err(invalid("Unsupported capture file format")),
        };
        let mut rest = [0; 12];
        result.stream.read_exact(&mut rest)?;
        if integer(&first, 4, 2, result.little)? != 2 || integer(&first, 6, 2, result.little)? != 4
        {
            return Err(invalid("不支持的 PCAP 版本"));
        }
        result.snap = integer(&rest, 4, 4, result.little)? as u32;
        let link = integer(&rest, 8, 4, result.little)? as u32;
        result.link = link & 65535;
        if result.snap == 0 || result.snap as usize > MAX_CAPTURE_RECORD {
            return Err(invalid("PCAP 快照长度异常"));
        }
        if link & 0xfc000000 != 0 {
            return Err(invalid("暂不支持声明了 FCS 元信息的 PCAP，请先转换"));
        }
        if result.link != 1 {
            return Err(invalid("该 PCAP 不是 Ethernet 链路，不能作为以太网帧解析"));
        }
        Ok(result)
    }
    fn section_header(&mut self, first: [u8; 12]) -> Result<()> {
        self.little = match &first[8..12] {
            [0x4d, 0x3c, 0x2b, 0x1a] => true,
            [0x1a, 0x2b, 0x3c, 0x4d] => false,
            _ => return Err(invalid("Invalid PCAPNG byte order")),
        };
        let n = integer(&first, 4, 4, self.little)? as usize;
        if n < 28 || n % 4 != 0 || n > MAX_CAPTURE_RECORD {
            return Err(invalid("Invalid PCAPNG section length"));
        }
        let mut body = vec![0; n - 12];
        self.stream.read_exact(&mut body)?;
        if integer(&body, body.len() - 4, 4, self.little)? as usize != n {
            return Err(invalid("PCAPNG block lengths differ"));
        }
        if integer(&body, 0, 2, self.little)? != 1 || integer(&body, 2, 2, self.little)? != 0 {
            return Err(invalid("Unsupported PCAPNG section version"));
        }
        options(&body[12..body.len() - 4], self.little)?;
        self.interfaces.clear();
        Ok(())
    }
    pub fn format(&self) -> CaptureFormat {
        self.format
    }
    pub fn next_packet(&mut self) -> Result<Option<RawPacket>> {
        if self.format == CaptureFormat::Pcap {
            return self.next_pcap();
        }
        self.next_pcapng()
    }
    fn next_pcap(&mut self) -> Result<Option<RawPacket>> {
        let mut h = [0; 16];
        if self.stream.read(&mut h[..1])? == 0 {
            return Ok(None);
        }
        self.stream.read_exact(&mut h[1..])?;
        let seconds = integer(&h, 0, 4, self.little)?;
        let fraction = integer(&h, 4, 4, self.little)?;
        let cap = integer(&h, 8, 4, self.little)? as usize;
        let original = integer(&h, 12, 4, self.little)? as u32;
        if cap > self.snap as usize
            || cap > MAX_CAPTURE_RECORD
            || (original as usize) < cap
            || fraction >= if self.nano { 1_000_000_000 } else { 1_000_000 }
        {
            return Err(invalid("PCAP 数据包长度或时间戳异常"));
        }
        let mut b = vec![0; cap];
        self.stream.read_exact(&mut b)?;
        Ok(Some(RawPacket {
            timestamp_ns: (seconds * 1_000_000_000 + fraction * if self.nano { 1 } else { 1000 })
                as i64,
            timestamp_valid: true,
            link_type: self.link,
            original_length: original,
            interface_id: 0,
            bytes: b.into(),
            interface_info: None,
        }))
    }
    fn next_pcapng(&mut self) -> Result<Option<RawPacket>> {
        loop {
            let mut h = [0; 8];
            if self.stream.read(&mut h[..1])? == 0 {
                return Ok(None);
            }
            self.stream.read_exact(&mut h[1..])?;
            if h[..4] == [10, 13, 13, 10] {
                let mut first = [0; 12];
                first[..8].copy_from_slice(&h);
                self.stream.read_exact(&mut first[8..])?;
                self.section_header(first)?;
                continue;
            }
            let kind = integer(&h, 0, 4, self.little)? as u32;
            let n = integer(&h, 4, 4, self.little)? as usize;
            if n < 12 || n % 4 != 0 {
                return Err(invalid("Invalid PCAPNG block length"));
            }
            if ![1, 2, 3, 6].contains(&kind) {
                let copied = io::copy(
                    &mut self.stream.by_ref().take((n - 12) as u64),
                    &mut io::sink(),
                )?;
                if copied != (n - 12) as u64 {
                    return Err(invalid("Capture file is truncated"));
                }
                let mut tail = [0; 4];
                self.stream.read_exact(&mut tail)?;
                if integer(&tail, 0, 4, self.little)? as usize != n {
                    return Err(invalid("PCAPNG block lengths differ"));
                }
                continue;
            }
            if n > MAX_CAPTURE_RECORD + 65536 {
                return Err(invalid("Capture block limit reached"));
            }
            let mut b = vec![0; n - 8];
            self.stream.read_exact(&mut b)?;
            if integer(&b, b.len() - 4, 4, self.little)? as usize != n {
                return Err(invalid("PCAPNG block lengths differ"));
            }
            b.truncate(b.len() - 4);
            if kind == 1 {
                if self.interfaces.len() >= 1024 || self.next_interface == u32::MAX {
                    return Err(invalid("Capture interface limit reached"));
                }
                let link = integer(&b, 0, 2, self.little)? as u32;
                let snap = integer(&b, 4, 4, self.little)? as u32;
                if snap as usize > MAX_CAPTURE_RECORD {
                    return Err(invalid("Invalid interface snapshot length"));
                }
                let mut info = InterfaceInfo {
                    snap_length: snap,
                    ..Default::default()
                };
                let mut res = 6;
                let mut offset = 0;
                for (code, value) in options(
                    b.get(8..)
                        .ok_or_else(|| invalid("Interface header truncated"))?,
                    self.little,
                )? {
                    match code {
                        2 | 3 => {
                            self.metadata += value.len();
                            if self.metadata > 4 * 1024 * 1024 {
                                return Err(invalid("Capture metadata limit reached"));
                            }
                            let s = String::from_utf8_lossy(value).into_owned();
                            if code == 2 {
                                info.name = s
                            } else {
                                info.description = s
                            }
                        }
                        9 => {
                            if value.len() != 1 {
                                return Err(invalid("Invalid timestamp resolution"));
                            }
                            res = value[0];
                            timestamp(0, res, 0)?;
                        }
                        14 => {
                            if value.len() != 8 {
                                return Err(invalid("Invalid timestamp offset"));
                            }
                            offset = integer(value, 0, 8, self.little)? as i64;
                        }
                        13 => {
                            if value.len() != 1 {
                                return Err(invalid("Invalid FCS length"));
                            }
                            info.fcs_length = Some(value[0]);
                        }
                        _ => {}
                    }
                }
                if self.interfaces.is_empty() {
                    self.link = link;
                }
                self.interfaces.push(Interface {
                    id: self.next_interface,
                    link,
                    snap,
                    resolution: res,
                    offset,
                    info: Arc::new(info),
                });
                self.next_interface += 1;
                continue;
            }
            let simple = kind == 3;
            let index = if simple {
                0
            } else {
                integer(&b, 0, if kind == 2 { 2 } else { 4 }, self.little)? as usize
            };
            let interface = self
                .interfaces
                .get(index)
                .ok_or_else(|| invalid("Invalid PCAPNG interface reference"))?;
            let original = integer(&b, if simple { 0 } else { 16 }, 4, self.little)? as u32;
            let cap = if simple {
                original.min(if interface.snap == 0 {
                    original
                } else {
                    interface.snap
                }) as usize
            } else {
                integer(&b, 12, 4, self.little)? as usize
            };
            if cap > MAX_CAPTURE_RECORD
                || cap > original as usize
                || (interface.snap != 0 && cap > interface.snap as usize)
            {
                return Err(invalid("Invalid capture record length"));
            }
            let start = if simple { 4 } else { 20 };
            let end = start + ((cap + 3) & !3);
            if end > b.len() {
                return Err(invalid("Capture file is truncated"));
            }
            if simple {
                if end != b.len() {
                    return Err(invalid("Invalid simple packet length"));
                }
            } else {
                options(&b[end..], self.little)?;
            }
            return Ok(Some(RawPacket {
                timestamp_ns: if simple {
                    0
                } else {
                    timestamp(
                        integer(&b, 4, 4, self.little)? << 32 | integer(&b, 8, 4, self.little)?,
                        interface.resolution,
                        interface.offset,
                    )?
                },
                timestamp_valid: !simple,
                link_type: interface.link,
                original_length: original,
                interface_id: interface.id,
                bytes: b[start..start + cap].to_vec().into(),
                interface_info: Some(interface.info.clone()),
            }));
        }
    }
}
fn put(out: &mut Vec<u8>, value: u64, n: usize) {
    out.extend((0..n).map(|i| (value >> (i * 8)) as u8));
}
fn pad(out: &mut Vec<u8>) {
    while out.len() % 4 != 0 {
        out.push(0)
    }
}
fn option(out: &mut Vec<u8>, code: u16, value: &[u8]) {
    put(out, code as u64, 2);
    put(out, value.len() as u64, 2);
    out.extend(value);
    pad(out);
}
fn block<W: Write>(out: &mut W, kind: u32, body: &[u8]) -> Result<u64> {
    out.write_all(&kind.to_le_bytes())?;
    out.write_all(&((body.len() + 12) as u32).to_le_bytes())?;
    out.write_all(body)?;
    out.write_all(&((body.len() + 12) as u32).to_le_bytes())?;
    Ok((body.len() + 12) as u64)
}
pub struct CaptureWriter<W: Write> {
    out: W,
    format: CaptureFormat,
    interfaces: BTreeMap<u32, (u32, u32, u32)>,
    pub bytes_written: u64,
}
impl<W: Write> CaptureWriter<W> {
    pub fn new(mut out: W, format: CaptureFormat, packets: &[&RawPacket]) -> Result<Self> {
        let mut examples: BTreeMap<u32, &RawPacket> = BTreeMap::new();
        for p in packets {
            validate(p)?;
            if let Some(old) = examples.get(&p.interface_id) {
                if old.link_type != p.link_type {
                    return Err(invalid("Conflicting capture interface"));
                }
            }
            examples.entry(p.interface_id).or_insert(p);
        }
        let mut interfaces = BTreeMap::new();
        let mut bytes = 0;
        if format == CaptureFormat::Pcap {
            if examples.len() > 1 || examples.values().any(|p| p.link_type != 1) {
                return Err(invalid("PCAP requires one Ethernet interface"));
            }
            if packets.iter().any(|p| {
                !p.timestamp_valid
                    || p.timestamp_ns < 0
                    || p.timestamp_ns / 1_000_000_000 > u32::MAX as i64
            }) {
                return Err(invalid("PCAP timestamp is out of range"));
            }
            let snap = packets
                .iter()
                .map(|p| p.bytes.len() as u32)
                .max()
                .unwrap_or(0)
                .max(
                    examples
                        .values()
                        .next()
                        .and_then(|p| p.interface_info.as_ref())
                        .map(|i| i.snap_length)
                        .unwrap_or(65535),
                );
            let mut h = vec![];
            put(&mut h, 0xa1b23c4d, 4);
            put(&mut h, 2, 2);
            put(&mut h, 4, 2);
            put(&mut h, 0, 8);
            put(&mut h, snap as u64, 4);
            put(&mut h, 1, 4);
            out.write_all(&h)?;
            bytes = 24;
            for id in examples.keys() {
                interfaces.insert(*id, (0, 1, snap));
            }
        } else {
            let mut b = vec![];
            put(&mut b, 0x1a2b3c4d, 4);
            put(&mut b, 1, 2);
            put(&mut b, 0, 2);
            put(&mut b, u64::MAX, 8);
            bytes += block(&mut out, 0x0a0d0d0a, &b)?;
            let missing: Vec<_> = packets
                .iter()
                .filter(|p| !p.timestamp_valid)
                .map(|p| p.interface_id)
                .collect();
            if missing.iter().any(|id| *id != missing[0]) {
                return Err(invalid("Untimed packets require one capture interface"));
            }
            let mut ids: Vec<_> = examples.keys().copied().collect();
            if let Some(first) = missing.first() {
                ids.sort_by_key(|id| (*id != *first, *id));
            }
            for (index, id) in ids.into_iter().enumerate() {
                let p = examples[&id];
                if p.link_type > 65535 {
                    return Err(invalid("Invalid link type"));
                }
                let snap = packets
                    .iter()
                    .filter(|p| p.interface_id == id)
                    .map(|p| p.bytes.len() as u32)
                    .max()
                    .unwrap_or(65535)
                    .max(
                        p.interface_info
                            .as_ref()
                            .map(|i| i.snap_length)
                            .unwrap_or(65535),
                    );
                interfaces.insert(id, (index as u32, p.link_type, snap));
                b.clear();
                put(&mut b, p.link_type as u64, 2);
                put(&mut b, 0, 2);
                put(&mut b, snap as u64, 4);
                option(&mut b, 9, &[9]);
                if let Some(info) = &p.interface_info {
                    for (code, text) in [(2, &info.name), (3, &info.description)] {
                        if text.len() > 65535 {
                            return Err(invalid("Capture interface name too long"));
                        }
                        if !text.is_empty() {
                            option(&mut b, code, text.as_bytes());
                        }
                    }
                    if let Some(fcs) = info.fcs_length {
                        option(&mut b, 13, &[fcs]);
                    }
                }
                put(&mut b, 0, 4);
                bytes += block(&mut out, 1, &b)?;
            }
        }
        Ok(Self {
            out,
            format,
            interfaces,
            bytes_written: bytes,
        })
    }
    pub fn write(&mut self, p: &RawPacket) -> Result<()> {
        validate(p)?;
        let &(index, link, snap) = self
            .interfaces
            .get(&p.interface_id)
            .ok_or_else(|| invalid("Invalid capture interface"))?;
        if link != p.link_type || p.bytes.len() > snap as usize {
            return Err(invalid("Invalid capture interface"));
        }
        let mut b = vec![];
        if self.format == CaptureFormat::Pcap {
            if !p.timestamp_valid
                || p.timestamp_ns < 0
                || p.timestamp_ns / 1_000_000_000 > u32::MAX as i64
            {
                return Err(invalid("PCAP timestamp is out of range"));
            }
            put(&mut b, (p.timestamp_ns / 1_000_000_000) as u64, 4);
            put(&mut b, (p.timestamp_ns % 1_000_000_000) as u64, 4);
            put(&mut b, p.bytes.len() as u64, 4);
            put(&mut b, p.original_length as u64, 4);
            self.out.write_all(&b)?;
            self.out.write_all(&p.bytes)?;
            self.bytes_written += (16 + p.bytes.len()) as u64;
            return Ok(());
        }
        if !p.timestamp_valid {
            if index != 0 || p.bytes.len() != p.original_length.min(snap) as usize {
                return Err(invalid(
                    "Missing timestamp cannot be represented losslessly",
                ));
            }
            put(&mut b, p.original_length as u64, 4);
            b.extend(&*p.bytes);
            pad(&mut b);
            self.bytes_written += block(&mut self.out, 3, &b)?;
        } else {
            if p.timestamp_ns < 0 {
                return Err(invalid("PCAPNG timestamp is out of range"));
            }
            put(&mut b, index as u64, 4);
            put(&mut b, p.timestamp_ns as u64 >> 32, 4);
            put(&mut b, p.timestamp_ns as u64 & 0xffffffff, 4);
            put(&mut b, p.bytes.len() as u64, 4);
            put(&mut b, p.original_length as u64, 4);
            b.extend(&*p.bytes);
            pad(&mut b);
            self.bytes_written += block(&mut self.out, 6, &b)?;
        }
        Ok(())
    }
    pub fn finish(mut self) -> Result<W> {
        self.out.flush()?;
        Ok(self.out)
    }
}
fn validate(p: &RawPacket) -> Result<()> {
    if p.bytes.len() > MAX_CAPTURE_RECORD || p.bytes.len() > p.original_length as usize {
        return Err(invalid("Invalid capture record length"));
    }
    Ok(())
}
pub fn write_bytes_atomic(path: &Path, bytes: &[u8], cancel: &AtomicBool) -> Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| invalid("Invalid export path"))?
        .to_string_lossy();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp = path.with_file_name(format!(".{name}.{}.{stamp}.tmp", std::process::id()));
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)?;
    let temp_path = &temp;
    let result = (move || {
        for chunk in bytes.chunks(65536) {
            if cancel.load(Ordering::Relaxed) {
                return Err(invalid("Export cancelled"));
            }
            out.write_all(chunk)?;
        }
        out.sync_all()?;
        drop(out);
        if cancel.load(Ordering::Relaxed) {
            return Err(invalid("Export cancelled"));
        }
        std::fs::rename(temp_path, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}
pub fn write_atomic(
    path: &Path,
    format: CaptureFormat,
    packets: &[&RawPacket],
    cancel: &AtomicBool,
    mut progress: impl FnMut(usize, usize),
) -> Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| invalid("Invalid export path"))?
        .to_string_lossy();
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temporary = path.with_file_name(format!(".{name}.{}.{suffix}.tmp", std::process::id()));
    let result = (|| {
        let out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        let mut writer = CaptureWriter::new(BufWriter::new(out), format, packets)?;
        for (index, packet) in packets.iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                return Err(invalid("Export cancelled"));
            }
            writer.write(packet)?;
            progress(index + 1, packets.len());
        }
        let out = writer.finish()?;
        out.get_ref().sync_all()?;
        drop(out);
        if cancel.load(Ordering::Relaxed) {
            return Err(invalid("Export cancelled"));
        }
        std::fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Vec<RawPacket> {
        let p =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples/synthetic-protocols.pcap");
        let mut r = CaptureReader::open(&p).unwrap();
        let mut out = vec![];
        while let Some(p) = r.next_packet().unwrap() {
            out.push(p)
        }
        out
    }
    #[test]
    fn roundtrip_formats() {
        for format in [CaptureFormat::Pcap, CaptureFormat::Pcapng] {
            let packets = sample();
            let refs: Vec<_> = packets.iter().collect();
            let mut writer = CaptureWriter::new(vec![], format, &refs).unwrap();
            for p in &packets {
                writer.write(p).unwrap();
            }
            let data = writer.finish().unwrap();
            let mut reader = CaptureReader::new(data.as_slice()).unwrap();
            for p in packets {
                let q = reader.next_packet().unwrap().unwrap();
                assert_eq!(q.bytes, p.bytes);
                assert_eq!(q.timestamp_ns, p.timestamp_ns);
            }
            assert!(reader.next_packet().unwrap().is_none());
        }
    }
    #[test]
    fn rejects_untrusted_lengths() {
        let mut data = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        data.extend([0; 8]);
        data.extend(65535u32.to_le_bytes());
        data.extend(1u32.to_le_bytes());
        data.extend([0; 8]);
        data.extend(u32::MAX.to_le_bytes());
        data.extend(u32::MAX.to_le_bytes());
        assert!(CaptureReader::new(data.as_slice())
            .unwrap()
            .next_packet()
            .is_err());
    }
    #[test]
    fn truncated_blocks() {
        let packets = sample();
        let refs: Vec<_> = packets.iter().collect();
        let mut w = CaptureWriter::new(vec![], CaptureFormat::Pcapng, &refs).unwrap();
        w.write(&packets[0]).unwrap();
        let data = w.finish().unwrap();
        for n in 0..data.len() {
            if let Ok(mut r) = CaptureReader::new(&data[..n]) {
                while let Ok(Some(_)) = r.next_packet() {}
            }
        }
    }
}
