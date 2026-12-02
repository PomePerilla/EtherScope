use crate::file::RawPacket;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};
mod network;
mod transport;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Field {
    pub key: String,
    pub name: String,
    pub value: String,
    pub offset: usize,
    pub length: usize,
    pub children: Vec<Field>,
}
impl Field {
    pub fn new(key: &str, name: &str, value: impl ToString, offset: usize, length: usize) -> Self {
        Self {
            key: key.into(),
            name: name.into(),
            value: value.to_string(),
            offset,
            length,
            children: vec![],
        }
    }
}
fn field(name: &str, value: impl ToString, o: usize, n: usize) -> Field {
    Field::new("", name, value, o, n)
}
fn hex(value: impl Into<u64>, width: usize) -> String {
    format!("0x{:0width$X}", value.into())
}
pub fn format_mac(b: &[u8]) -> String {
    b.iter()
        .map(|n| format!("{n:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}
fn ip4(b: &[u8]) -> String {
    Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string()
}
fn ip6(b: &[u8]) -> String {
    Ipv6Addr::from(<[u8; 16]>::try_from(b).unwrap()).to_string()
}
fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(b[o..o + 4].try_into().unwrap())
}
pub fn key_for(parent: &str, name: &str) -> &'static str {
    match (parent, name) {
        ("Ethernet II", "源 MAC") => "eth.src",
        ("Ethernet II", "目的 MAC") => "eth.dst",
        ("Ethernet II", "类型/长度") => "eth.type",
        ("802.1Q", "VLAN ID") => "vlan.id",
        ("IPv4", "源地址") => "ip.src",
        ("IPv4", "目的地址") => "ip.dst",
        ("IPv4", "生存时间 TTL") => "ip.ttl",
        ("IPv4", "总长度") => "ip.len",
        ("IPv4", "首部检验和") => "ip.checksum",
        ("IPv6", "源地址") => "ipv6.src",
        ("IPv6", "目的地址") => "ipv6.dst",
        ("IPv6", "跳数限制") => "ipv6.hlim",
        ("IPv6", "有效载荷长度") => "ipv6.plen",
        ("TCP", "源端口") => "tcp.srcport",
        ("TCP", "目的端口") => "tcp.dstport",
        ("TCP", "序列号") => "tcp.seq",
        ("TCP", "确认号") => "tcp.ack",
        ("TCP", "标志") => "tcp.flags",
        ("TCP", "窗口") => "tcp.window_size",
        ("TCP", "检验和") => "tcp.checksum",
        ("UDP", "源端口") => "udp.srcport",
        ("UDP", "目的端口") => "udp.dstport",
        ("UDP", "长度") => "udp.length",
        ("UDP", "检验和") => "udp.checksum",
        ("ICMP", "类型") => "icmp.type",
        ("ICMP", "代码") => "icmp.code",
        ("ICMP", "检验和") => "icmp.checksum",
        ("ICMPv6", "类型") => "icmpv6.type",
        ("ICMPv6", "代码") => "icmpv6.code",
        ("ICMPv6", "检验和") => "icmpv6.checksum",
        _ => "",
    }
}
fn assign_keys(parent: &str, fields: &mut [Field]) {
    for f in fields {
        f.key = key_for(parent, &f.name).into();
        assign_keys(&f.name, &mut f.children);
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketSummary {
    #[serde(with = "crate::decimal")]
    pub id: u64,
    pub timestamp_ns: String,
    pub timestamp_valid: bool,
    pub source: String,
    pub destination: String,
    pub protocol: String,
    pub summary: String,
    pub length: usize,
    pub error: String,
    pub warnings: Vec<String>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TcpInfo {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence: u32,
    pub acknowledgment: u32,
    pub payload_length: usize,
    pub flags: u8,
    pub complete_segment: bool,
    pub payload_offset: usize,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UdpInfo {
    pub source_port: u16,
    pub destination_port: u16,
    pub payload_offset: usize,
    pub payload_length: usize,
    pub complete: bool,
}
#[derive(Clone, Debug, Default)]
pub struct Metadata {
    pub source_mac: Option<[u8; 6]>,
    pub destination_mac: Option<[u8; 6]>,
    pub source_ip: Option<std::net::IpAddr>,
    pub destination_ip: Option<std::net::IpAddr>,
    pub tcp: Option<TcpInfo>,
    pub udp: Option<UdpInfo>,
    pub icmp_type: Option<u8>,
    pub vlan_id: Option<u16>,
    pub tcp_conversation_id: u64,
}
#[derive(Clone, Debug)]
pub struct Packet {
    pub raw: RawPacket,
    pub summary: PacketSummary,
    pub fields: Vec<Field>,
    pub meta: Metadata,
}
struct Decoder<'a> {
    b: &'a [u8],
    s: PacketSummary,
    meta: Metadata,
    fields: Vec<Field>,
}
impl<'a> Decoder<'a> {
    fn has(&self, o: usize, n: usize, end: usize) -> bool {
        o <= end && n <= end - o && end <= self.b.len()
    }
    fn fail(&mut self, message: &str) {
        if self.s.error.is_empty() {
            self.s.error = message.into();
        }
    }
    fn warn(&mut self, message: &str) {
        if !self.s.warnings.iter().any(|s| s == message) {
            self.s.warnings.push(message.into())
        }
    }
    fn push(&mut self, g: Field) {
        self.fields.push(g)
    }
    fn checksum(&self, o: usize, end: usize, check: usize) -> (bool, u16) {
        let mut sum = 0u32;
        let mut at = o;
        while at < end {
            if at != check {
                sum += (self.b[at] as u32) << 8
                    | if at + 1 < end {
                        self.b[at + 1] as u32
                    } else {
                        0
                    };
            }
            at += 2;
        }
        while sum >> 16 != 0 {
            sum = (sum & 65535) + (sum >> 16);
        }
        let computed = !(sum as u16);
        let mut actual = sum + u16_at(self.b, check) as u32;
        while actual >> 16 != 0 {
            actual = (actual & 65535) + (actual >> 16)
        }
        (actual == 65535, computed)
    }
    fn checksum_field(&self, name: &str, o: usize, result: Option<(bool, u16)>) -> Field {
        let mut f = field(name, hex(u16_at(self.b, o), 4), o, 2);
        f.children.push(field(
            "校验状态",
            match result {
                Some((true, _)) => "一致",
                Some((false, _)) => "不一致",
                None => "未校验",
            },
            o,
            2,
        ));
        if let Some((_, computed)) = result {
            f.children.push(field("计算值", hex(computed, 4), o, 2));
        }
        f
    }
    fn run(&mut self, raw: &RawPacket) {
        if (raw.original_length as usize) < self.b.len() {
            self.fail("原始长度小于捕获长度")
        }
        if raw.link_type == 0 {
            self.s.protocol = "Loopback".into();
            if !self.has(0, 4, self.b.len()) {
                self.fail("回环首部被截断");
                return;
            }
            let family = u32_at(self.b, 0);
            let v4 = family == 2 || family == 0x02000000;
            let v6 = family == 24 || family == 0x18000000;
            let mut link = field("Loopback", "DLT_NULL", 0, 4);
            link.children.push(field(
                "地址族",
                if v4 {
                    "IPv4".into()
                } else if v6 {
                    "IPv6".into()
                } else {
                    hex(family, 8)
                },
                0,
                4,
            ));
            self.push(link);
            if v4 {
                self.ipv4(4)
            } else if v6 {
                self.ipv6(4)
            } else {
                self.s.summary = format!("DLT_NULL {}", hex(family, 8));
            }
            return;
        }
        if raw.link_type != 1 {
            self.s.protocol = "其他链路".into();
            self.s.summary = format!("Link type {}", raw.link_type);
            self.warn("Unsupported link type");
            return;
        }
        if !self.has(0, 14, self.b.len()) {
            self.fail("Ethernet 首部被截断");
            return;
        }
        self.meta.source_mac = Some(self.b[6..12].try_into().unwrap());
        self.meta.destination_mac = Some(self.b[..6].try_into().unwrap());
        self.s.source = format_mac(&self.b[6..12]);
        self.s.destination = format_mac(&self.b[..6]);
        let mut kind = u16_at(self.b, 12);
        let mut o = 14;
        let mut eth = field("Ethernet II", "以太网帧", 0, 14);
        eth.children = vec![
            field("目的 MAC", &self.s.destination, 0, 6),
            field("源 MAC", &self.s.source, 6, 6),
            field("类型/长度", hex(kind, 4), 12, 2),
            field("捕获长度", format!("{} 字节", self.b.len()), 0, 0),
            field("原始长度", format!("{} 字节", raw.original_length), 0, 0),
            field(
                "数据字段",
                format!("{} 字节（捕获内容）", self.b.len() - 14),
                14,
                self.b.len() - 14,
            ),
            field("FCS", "未捕获或无法确认，不作推断", 0, 0),
        ];
        self.push(eth);
        if kind == 0x8100 {
            if !self.has(14, 4, self.b.len()) {
                self.fail("802.1Q VLAN 标记被截断");
                return;
            }
            let t = u16_at(self.b, 14);
            self.meta.vlan_id = Some(t & 4095);
            kind = u16_at(self.b, 16);
            let mut v = field("802.1Q", format!("VLAN {}", t & 4095), 14, 4);
            v.children = vec![
                field("优先级 PCP", t >> 13, 14, 2),
                field("DEI", (t >> 12) & 1, 14, 2),
                field("VLAN ID", t & 4095, 14, 2),
                field("封装类型", hex(kind, 4), 16, 2),
            ];
            self.push(v);
            o = 18;
        }
        match kind {
            0x0800 => self.ipv4(o),
            0x86dd => self.ipv6(o),
            0x0806 => self.arp(o),
            _ => self.s.summary = format!("EtherType {}  保留原始数据", hex(kind, 4)),
        }
        if raw.original_length as usize > self.b.len() {
            self.warn("捕获长度小于原始帧长")
        }
    }
    fn arp(&mut self, o: usize) {
        self.s.protocol = "ARP".into();
        if !self.has(o, 8, self.b.len()) {
            self.fail("ARP 固定首部被截断");
            return;
        }
        let h = self.b[o + 4] as usize;
        let a = self.b[o + 5] as usize;
        let n = 8 + 2 * (h + a);
        if !self.has(o, n, self.b.len()) {
            self.fail("ARP 地址字段被截断");
            return;
        }
        let mut g = field("ARP", "地址解析协议", o, n);
        g.children = vec![
            field("硬件类型", u16_at(self.b, o), o, 2),
            field("协议类型", hex(u16_at(self.b, o + 2), 4), o + 2, 2),
            field("硬件地址长度", h, o + 4, 1),
            field("协议地址长度", a, o + 5, 1),
            field("操作", u16_at(self.b, o + 6), o + 6, 2),
        ];
        if h == 6 && a == 4 && u16_at(self.b, o) == 1 && u16_at(self.b, o + 2) == 0x800 {
            g.children.extend([
                field("发送者 MAC", format_mac(&self.b[o + 8..o + 14]), o + 8, 6),
                field("发送者 IP", ip4(&self.b[o + 14..o + 18]), o + 14, 4),
                field("目标 MAC", format_mac(&self.b[o + 18..o + 24]), o + 18, 6),
                field("目标 IP", ip4(&self.b[o + 24..o + 28]), o + 24, 4),
            ]);
            self.s.summary = format!(
                "{}{}",
                match u16_at(self.b, o + 6) {
                    1 => "查询 ",
                    2 => "应答 ",
                    _ => "操作 ",
                },
                ip4(&self.b[o + 24..o + 28])
            );
        } else {
            self.s.summary = "ARP  非 Ethernet/IPv4 地址格式".into()
        }
        self.push(g);
    }
}
fn decode_impl(raw: RawPacket, id: u64, full: bool) -> Packet {
    let mut d = Decoder {
        b: &raw.bytes,
        s: PacketSummary {
            id,
            timestamp_ns: raw.timestamp_ns.to_string(),
            timestamp_valid: raw.timestamp_valid,
            source: String::new(),
            destination: String::new(),
            protocol: "Ethernet".into(),
            summary: String::new(),
            length: raw.bytes.len(),
            error: String::new(),
            warnings: vec![],
        },
        meta: Metadata::default(),
        fields: vec![],
    };
    d.run(&raw);
    if full {
        assign_keys("", &mut d.fields);
    } else {
        d.fields = Vec::new();
    }
    let summary = d.s;
    let meta = d.meta;
    let fields = d.fields;
    Packet {
        raw,
        summary,
        meta,
        fields,
    }
}
pub fn decode(raw: RawPacket, id: u64) -> Packet {
    decode_impl(raw, id, true)
}
pub fn decode_summary(raw: RawPacket, id: u64) -> Packet {
    decode_impl(raw, id, false)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn truncated_inputs() {
        for n in 0..256 {
            let p = decode(
                RawPacket {
                    timestamp_ns: 0,
                    timestamp_valid: true,
                    link_type: 1,
                    original_length: n as u32,
                    interface_id: 0,
                    interface_info: None,
                    bytes: vec![0; n].into(),
                },
                1,
            );
            assert_eq!(p.summary.id, 1);
        }
    }
    #[test]
    fn ids_are_lossless() {
        let p = decode(
            RawPacket {
                timestamp_ns: 0,
                timestamp_valid: true,
                link_type: 1,
                original_length: 0,
                interface_id: 0,
                interface_info: None,
                bytes: vec![].into(),
            },
            u64::MAX,
        );
        assert_eq!(
            serde_json::to_value(p.summary).unwrap()["id"],
            u64::MAX.to_string()
        );
    }
    #[test]
    fn sample_ranges() {
        fn check(fs: &[Field], len: usize) {
            for f in fs {
                assert!(f.offset <= len);
                assert!(f.length <= len - f.offset);
                check(&f.children, len);
            }
        }
        for name in ["synthetic-protocols.pcap", "synthetic-ipv6.pcap"] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../samples")
                .join(name);
            let mut r = crate::file::CaptureReader::open(&path).unwrap();
            while let Some(raw) = r.next_packet().unwrap() {
                let len = raw.bytes.len();
                check(&decode(raw, 1).fields, len)
            }
        }
    }
}
