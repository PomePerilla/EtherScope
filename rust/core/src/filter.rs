use crate::{packet::Packet, AnalysisStatus};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, net::IpAddr};
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    #[default]
    Either,
    Source,
    Destination,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FilterSpec {
    pub mac: String,
    pub ip: String,
    pub mac_direction: Direction,
    pub ip_direction: Direction,
    pub protocol: String,
    pub icmp_type: Option<u8>,
    pub conversation: Option<String>,
}
pub(crate) fn parse_mac(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() != 17 || ![b':', b'-'].contains(&bytes[2]) {
        return None;
    }
    let mut out = vec![];
    for i in 0..6 {
        let at = i * 3;
        if i < 5 && bytes[at + 2] != bytes[2] {
            return None;
        }
        let part = std::str::from_utf8(&bytes[at..at + 2]).ok()?;
        out.push(u8::from_str_radix(part, 16).ok()?);
    }
    Some(out)
}
fn address_match<T: PartialEq>(
    expected: Option<T>,
    direction: Direction,
    src: Option<T>,
    dst: Option<T>,
) -> bool {
    let Some(value) = expected else { return true };
    let a = src.as_ref() == Some(&value);
    let b = dst.as_ref() == Some(&value);
    match direction {
        Direction::Source => a,
        Direction::Destination => b,
        Direction::Either => a || b,
    }
}
impl FilterSpec {
    pub fn validate(&self) -> Result<(), FilterError> {
        if !self.mac.trim().is_empty() && parse_mac(self.mac.trim()).is_none() {
            return Err(err(0, "MAC 地址无效"));
        }
        if !self.ip.trim().is_empty() && self.ip.trim().parse::<IpAddr>().is_err() {
            return Err(err(0, "IP 地址无效"));
        }
        if ![
            "", "Ethernet", "IPv4", "IPv6", "ARP", "ICMP", "ICMPv6", "TCP", "UDP",
        ]
        .contains(&self.protocol.as_str())
        {
            return Err(err(0, "未知协议过滤条件"));
        }
        if self
            .icmp_type
            .is_some_and(|t| self.protocol != "ICMP" || ![0, 3, 8, 11].contains(&t))
        {
            return Err(err(0, "ICMP 类型无效"));
        }
        if self
            .conversation
            .as_ref()
            .is_some_and(|s| s.parse::<u64>().is_err())
        {
            return Err(err(0, "Invalid conversation ID"));
        }
        Ok(())
    }
    pub fn matches(&self, p: &Packet) -> bool {
        let mac = if self.mac.trim().is_empty() {
            None
        } else {
            parse_mac(self.mac.trim()).map(|v| <[u8; 6]>::try_from(v).unwrap())
        };
        let ip = self.ip.trim().parse::<IpAddr>().ok();
        let layer = match self.protocol.as_str() {
            "" => true,
            "Ethernet" => p.raw.link_type == 1 && p.meta.source_mac.is_some(),
            "IPv4" => p.meta.source_ip.is_some_and(|a| a.is_ipv4()),
            "IPv6" => p.meta.source_ip.is_some_and(|a| a.is_ipv6()),
            v => v == p.summary.protocol,
        };
        layer
            && address_match(
                mac,
                self.mac_direction,
                p.meta.source_mac,
                p.meta.destination_mac,
            )
            && address_match(
                ip,
                self.ip_direction,
                p.meta.source_ip,
                p.meta.destination_ip,
            )
            && self.icmp_type.is_none_or(|t| p.meta.icmp_type == Some(t))
            && self
                .conversation
                .as_ref()
                .is_none_or(|s| s.parse::<u64>().ok() == Some(p.meta.tcp_conversation_id))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Facts {
    pub status: AnalysisStatus,
    pub values: BTreeMap<String, Vec<Value>>,
}
impl Default for Facts {
    fn default() -> Self {
        Self {
            status: AnalysisStatus::Pending,
            values: BTreeMap::new(),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Truth {
    False,
    True,
    Unknown,
}
#[derive(Clone, Debug, Serialize, thiserror::Error)]
#[error("{message} (at {position})")]
pub struct FilterError {
    pub position: usize,
    pub message: String,
}
fn err(position: usize, message: &str) -> FilterError {
    FilterError {
        position,
        message: message.into(),
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Number,
    Boolean,
    Text,
    Ipv4,
    Ipv6,
    Mac,
}
fn definition(name: &str) -> Option<(Kind, bool)> {
    use Kind::*;
    Some(match name {
        "frame.number" | "frame.len" | "frame.cap_len" | "frame.interface_id" | "tcp.srcport"
        | "tcp.dstport" | "tcp.port" | "udp.srcport" | "udp.dstport" | "udp.port" | "tcp.flags"
        | "tcp.stream" | "icmp.type" | "icmpv6.type" => (Number, false),
        "eth" | "ip" | "ipv6" | "tcp" | "udp" | "arp" | "icmp" | "icmpv6" | "packet.error"
        | "packet.warning" | "tcp.flags.syn" | "tcp.flags.ack" | "tcp.flags.fin"
        | "tcp.flags.reset" => (Boolean, false),
        "eth.src" | "eth.dst" | "eth.addr" => (Mac, false),
        "ip.src" | "ip.dst" | "ip.addr" => (Ipv4, false),
        "ipv6.src" | "ipv6.dst" | "ipv6.addr" => (Ipv6, false),
        "dns" | "http" | "http1" | "http2" | "tls" | "dns.flags.response" | "tls.decrypted" => {
            (Boolean, true)
        }
        "dns.id" | "dns.qry.type" | "dns.flags.rcode" | "http.response.code" | "http2.streamid"
        | "tls.version" | "tls.cipher" => (Number, true),
        "dns.qry.name"
        | "dns.resp.name"
        | "http.request.method"
        | "http.request.uri"
        | "http.host"
        | "tls.sni"
        | "tls.alpn"
        | "tls.status" => (Text, true),
        "dns.a" => (Ipv4, true),
        "dns.aaaa" => (Ipv6, true),
        _ => return None,
    })
}
#[derive(Clone, Debug)]
struct Token {
    text: String,
    position: usize,
    quoted: bool,
}
fn lex(text: &str) -> Result<Vec<Token>, FilterError> {
    let mut chars = text.char_indices().peekable();
    let mut out = vec![];
    while let Some((pos, c)) = chars.next() {
        if c.is_whitespace() {
            continue;
        }
        let mut value = String::new();
        let mut quoted = false;
        if c == '\'' || c == '"' {
            quoted = true;
            let mut ended = false;
            while let Some((at, v)) = chars.next() {
                if v == c {
                    ended = true;
                    break;
                }
                if v == '\\' {
                    let (_, escape) = chars.next().ok_or_else(|| err(at, "Unterminated string"))?;
                    value.push(match escape {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        '\\' => '\\',
                        '\'' => '\'',
                        '"' => '"',
                        _ => return Err(err(at, "Invalid string escape")),
                    });
                } else {
                    value.push(v);
                }
            }
            if !ended {
                return Err(err(pos, "Unterminated string"));
            }
        } else if "(){}!,<>=&|".contains(c) {
            value.push(c);
            if chars.peek().is_some_and(|(_, n)| {
                (*n == '=' && "!<>= ".contains(c)) || (*n == c && "&|".contains(c))
            }) {
                value.push(chars.next().unwrap().1);
            }
        } else {
            value.push(c);
            while chars
                .peek()
                .is_some_and(|(_, c)| !c.is_whitespace() && !"(){}!,<>=&|".contains(*c))
            {
                value.push(chars.next().unwrap().1);
            }
        }
        out.push(Token {
            text: value,
            position: pos,
            quoted,
        });
        if out.len() > 1024 {
            return Err(err(pos, "Expression token limit reached"));
        }
    }
    out.push(Token {
        text: String::new(),
        position: text.len(),
        quoted: false,
    });
    Ok(out)
}
#[derive(Clone, Debug)]
struct Literal {
    value: Value,
    address: Option<(Vec<u8>, usize)>,
}
fn literal(t: &Token, kind: Kind) -> Result<Literal, FilterError> {
    let value = match kind {
        Kind::Number => Value::from(
            t.text
                .parse::<u64>()
                .map_err(|_| err(t.position, "Unsigned integer expected"))?,
        ),
        Kind::Boolean => match t.text.as_str() {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => return Err(err(t.position, "Boolean expected")),
        },
        _ => Value::String(t.text.clone()),
    };
    let address = if [Kind::Ipv4, Kind::Ipv6, Kind::Mac].contains(&kind) {
        let (text, prefix) = t
            .text
            .split_once('/')
            .map(|(a, p)| (a, Some(p)))
            .unwrap_or((&t.text, None));
        let bytes = if kind == Kind::Mac {
            parse_mac(text).ok_or_else(|| err(t.position, "Invalid MAC address"))?
        } else {
            let a = text
                .parse::<IpAddr>()
                .map_err(|_| err(t.position, "Invalid IP address"))?;
            match (a, kind) {
                (IpAddr::V4(a), Kind::Ipv4) => a.octets().to_vec(),
                (IpAddr::V6(a), Kind::Ipv6) => a.octets().to_vec(),
                _ => return Err(err(t.position, "Address family mismatch")),
            }
        };
        let bits = prefix
            .map(|p| p.parse::<usize>())
            .transpose()
            .map_err(|_| err(t.position, "Invalid address prefix"))?
            .unwrap_or(bytes.len() * 8);
        if bits > bytes.len() * 8 || kind == Kind::Mac && prefix.is_some() {
            return Err(err(t.position, "Invalid address prefix"));
        }
        Some((bytes, bits))
    } else {
        None
    };
    Ok(Literal { value, address })
}
#[derive(Clone, Debug)]
enum Node {
    Always,
    Predicate {
        field: String,
        kind: Kind,
        op: String,
        values: Vec<Literal>,
    },
    And(usize, usize),
    Or(usize, usize),
    Not(usize),
}
#[derive(Clone, Debug)]
pub struct Expression {
    pub source: String,
    nodes: Vec<Node>,
    root: usize,
    pub requires_applications: bool,
}
struct Parser {
    tokens: Vec<Token>,
    at: usize,
    nodes: Vec<Node>,
    application: bool,
}
impl Parser {
    fn take(&mut self, t: &str) -> bool {
        if !self.tokens[self.at].quoted && self.tokens[self.at].text == t {
            self.at += 1;
            true
        } else {
            false
        }
    }
    fn add(&mut self, n: Node) -> Result<usize, FilterError> {
        if self.nodes.len() >= 512 {
            return Err(err(
                self.tokens[self.at].position,
                "Expression node limit reached",
            ));
        }
        self.nodes.push(n);
        Ok(self.nodes.len() - 1)
    }
    fn expression(&mut self, depth: usize) -> Result<usize, FilterError> {
        let mut a = self.conjunction(depth)?;
        while self.take("or") || self.take("||") {
            let b = self.conjunction(depth)?;
            a = self.add(Node::Or(a, b))?;
        }
        Ok(a)
    }
    fn conjunction(&mut self, depth: usize) -> Result<usize, FilterError> {
        let mut a = self.unary(depth)?;
        while self.take("and") || self.take("&&") {
            let b = self.unary(depth)?;
            a = self.add(Node::And(a, b))?;
        }
        Ok(a)
    }
    fn unary(&mut self, depth: usize) -> Result<usize, FilterError> {
        if depth >= 32 {
            return Err(err(
                self.tokens[self.at].position,
                "Expression nesting limit reached",
            ));
        }
        if self.take("not") || self.take("!") {
            let n = self.unary(depth + 1)?;
            return self.add(Node::Not(n));
        }
        if self.take("(") {
            let n = self.expression(depth + 1)?;
            if !self.take(")") {
                return Err(err(
                    self.tokens[self.at].position,
                    "Closing parenthesis expected",
                ));
            }
            return Ok(n);
        }
        let token = self.tokens[self.at].clone();
        let (kind, application) =
            definition(&token.text).ok_or_else(|| err(token.position, "Unknown field"))?;
        if token.quoted {
            return Err(err(token.position, "Unknown field"));
        }
        self.application |= application;
        self.at += 1;
        let mut op = String::new();
        let mut values = vec![];
        if ["==", "!=", "<", ">", "<=", ">=", "contains", "in"]
            .contains(&self.tokens[self.at].text.as_str())
        {
            op = self.tokens[self.at].text.clone();
            self.at += 1;
            if op == "contains" && kind != Kind::Text {
                return Err(err(token.position, "contains requires a text field"));
            }
            if matches!(kind, Kind::Boolean | Kind::Ipv4 | Kind::Ipv6 | Kind::Mac)
                && !["==", "!=", "in"].contains(&op.as_str())
            {
                return Err(err(token.position, "Invalid comparison"));
            }
            if op == "in" {
                if !self.take("{") {
                    return Err(err(self.tokens[self.at].position, "Value set expected"));
                }
                loop {
                    if self.tokens[self.at].text.is_empty() {
                        return Err(err(self.tokens[self.at].position, "Value expected"));
                    }
                    values.push(literal(&self.tokens[self.at], kind)?);
                    self.at += 1;
                    if values.len() > 512 {
                        return Err(err(token.position, "Value set limit reached"));
                    }
                    if !self.take(",") {
                        break;
                    }
                }
                if !self.take("}") {
                    return Err(err(self.tokens[self.at].position, "Closing brace expected"));
                }
            } else {
                if self.tokens[self.at].text.is_empty() {
                    return Err(err(self.tokens[self.at].position, "Value expected"));
                }
                values.push(literal(&self.tokens[self.at], kind)?);
                self.at += 1;
            }
        }
        self.add(Node::Predicate {
            field: token.text,
            kind,
            op,
            values,
        })
    }
}
pub fn compile(source: &str) -> Result<Expression, FilterError> {
    if source.trim().is_empty() {
        return Ok(Expression {
            source: source.into(),
            nodes: vec![Node::Always],
            root: 0,
            requires_applications: false,
        });
    }
    if source.len() > 4096 {
        return Err(err(4096, "Expression length limit reached"));
    }
    let mut p = Parser {
        tokens: lex(source)?,
        at: 0,
        nodes: vec![],
        application: false,
    };
    let root = p.expression(0)?;
    if !p.tokens[p.at].text.is_empty() {
        return Err(err(p.tokens[p.at].position, "Unexpected token"));
    }
    Ok(Expression {
        source: source.into(),
        nodes: p.nodes,
        root,
        requires_applications: p.application,
    })
}
pub fn resolve(name: &str, p: &Packet, facts: Option<&Facts>) -> (Vec<Value>, bool) {
    if definition(name).is_some_and(|(_, app)| app) {
        return if let Some(f) = facts {
            (
                f.values.get(name).cloned().unwrap_or_default(),
                f.status == AnalysisStatus::Complete,
            )
        } else {
            (
                vec![],
                p.meta.tcp.as_ref().is_none_or(|t| t.payload_length == 0)
                    && p.meta
                        .udp
                        .as_ref()
                        .is_none_or(|u| u.source_port != 53 && u.destination_port != 53),
            )
        };
    }
    let mut v = vec![];
    macro_rules! add {
        ($value:expr) => {
            v.push(Value::from($value))
        };
    }
    match name {
        "frame.number" => add!(p.summary.id),
        "frame.len" => add!(p.raw.original_length),
        "frame.cap_len" => add!(p.raw.bytes.len() as u64),
        "frame.interface_id" => add!(p.raw.interface_id),
        "packet.error" => add!(!p.summary.error.is_empty()),
        "packet.warning" => add!(!p.summary.warnings.is_empty()),
        "eth" => add!(p.meta.source_mac.is_some()),
        "ip" => add!(p.meta.source_ip.is_some_and(|a| a.is_ipv4())),
        "ipv6" => add!(p.meta.source_ip.is_some_and(|a| a.is_ipv6())),
        "tcp" => add!(p.meta.tcp.is_some()),
        "udp" => add!(p.meta.udp.is_some()),
        "arp" => add!(p.summary.protocol == "ARP"),
        "icmp" => add!(p.summary.protocol == "ICMP"),
        "icmpv6" => add!(p.summary.protocol == "ICMPv6"),
        "icmp.type" | "icmpv6.type" => {
            if p.summary.protocol
                == if name == "icmp.type" {
                    "ICMP"
                } else {
                    "ICMPv6"
                }
            {
                if let Some(t) = p.meta.icmp_type {
                    add!(t)
                }
            }
        }
        n if n.starts_with("tcp.") => {
            if let Some(t) = &p.meta.tcp {
                match n {
                    "tcp.srcport" => add!(t.source_port),
                    "tcp.dstport" => add!(t.destination_port),
                    "tcp.port" => {
                        add!(t.source_port);
                        add!(t.destination_port)
                    }
                    "tcp.stream" => add!(p.meta.tcp_conversation_id),
                    "tcp.flags" => add!(t.flags),
                    _ => {
                        if let Some(bit) = match n {
                            "tcp.flags.syn" => Some(2),
                            "tcp.flags.ack" => Some(16),
                            "tcp.flags.fin" => Some(1),
                            "tcp.flags.reset" => Some(4),
                            _ => None,
                        } {
                            add!(t.flags & bit != 0)
                        }
                    }
                }
            }
        }
        n if n.starts_with("udp.") => {
            if let Some(t) = &p.meta.udp {
                if n == "udp.srcport" || n == "udp.port" {
                    add!(t.source_port)
                }
                if n == "udp.dstport" || n == "udp.port" {
                    add!(t.destination_port)
                }
            }
        }
        n if n.starts_with("eth.") => {
            if n == "eth.src" || n == "eth.addr" {
                if let Some(a) = p.meta.source_mac {
                    add!(crate::packet::format_mac(&a))
                }
            }
            if n == "eth.dst" || n == "eth.addr" {
                if let Some(a) = p.meta.destination_mac {
                    add!(crate::packet::format_mac(&a))
                }
            }
        }
        n if n.starts_with("ip.") || n.starts_with("ipv6.") => {
            let v6 = n.starts_with("ipv6.");
            if n.ends_with(".src") || n.ends_with(".addr") {
                if let Some(a) = p.meta.source_ip.filter(|a| a.is_ipv6() == v6) {
                    add!(a.to_string())
                }
            }
            if n.ends_with(".dst") || n.ends_with(".addr") {
                if let Some(a) = p.meta.destination_ip.filter(|a| a.is_ipv6() == v6) {
                    add!(a.to_string())
                }
            }
        }
        _ => {}
    }
    (v, true)
}
fn compare(actual: &Value, expected: &Literal, kind: Kind, op: &str) -> bool {
    let equal;
    if let Some((address, bits)) = &expected.address {
        let Some(text) = actual.as_str() else {
            return false;
        };
        let Ok(parsed) = literal(
            &Token {
                text: text.into(),
                position: 0,
                quoted: false,
            },
            kind,
        ) else {
            return false;
        };
        let Some((bytes, _)) = parsed.address else {
            return false;
        };
        equal = address.len() == bytes.len()
            && (0..*bits)
                .all(|i| (address[i / 8] & (128 >> (i % 8))) == (bytes[i / 8] & (128 >> (i % 8))));
    } else {
        if actual.is_number() != expected.value.is_number()
            || actual.is_boolean() != expected.value.is_boolean()
            || actual.is_string() != expected.value.is_string()
        {
            return false;
        }
        equal = *actual == expected.value;
    }
    let order = if let (Some(a), Some(b)) = (actual.as_u64(), expected.value.as_u64()) {
        a.cmp(&b)
    } else {
        actual.as_str().cmp(&expected.value.as_str())
    };
    match op {
        "==" | "in" => equal,
        "!=" => !equal,
        "contains" => actual
            .as_str()
            .zip(expected.value.as_str())
            .is_some_and(|(a, b)| a.contains(b)),
        "<" => order.is_lt(),
        "<=" => order.is_le(),
        ">" => order.is_gt(),
        ">=" => order.is_ge(),
        _ => false,
    }
}
impl Expression {
    pub fn references_any(&self, fields: &[&str]) -> bool {
        self.nodes.iter().any(|node|
            matches!(node, Node::Predicate { field, .. } if fields.contains(&field.as_str())))
    }
    pub fn evaluate(&self, p: &Packet, facts: Option<&Facts>) -> Truth {
        fn visit(e: &Expression, i: usize, p: &Packet, f: Option<&Facts>) -> Truth {
            use Truth::*;
            match &e.nodes[i] {
                Node::Always => True,
                Node::Not(a) => match visit(e, *a, p, f) {
                    True => False,
                    False => True,
                    Unknown => Unknown,
                },
                Node::And(a, b) => {
                    let a = visit(e, *a, p, f);
                    if a == False {
                        return False;
                    }
                    let b = visit(e, *b, p, f);
                    if b == False {
                        False
                    } else if a == Unknown || b == Unknown {
                        Unknown
                    } else {
                        True
                    }
                }
                Node::Or(a, b) => {
                    let a = visit(e, *a, p, f);
                    if a == True {
                        return True;
                    }
                    let b = visit(e, *b, p, f);
                    if b == True {
                        True
                    } else if a == Unknown || b == Unknown {
                        Unknown
                    } else {
                        False
                    }
                }
                Node::Predicate {
                    field,
                    kind,
                    op,
                    values,
                } => {
                    let (actual, known) = resolve(field, p, f);
                    if actual.iter().any(|a| {
                        if op.is_empty() {
                            *kind != Kind::Boolean || a.as_bool() == Some(true)
                        } else {
                            values.iter().any(|v| compare(a, v, *kind, op))
                        }
                    }) {
                        True
                    } else if known {
                        False
                    } else {
                        Unknown
                    }
                }
            }
        }
        visit(self, self.root, p, facts)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{file::RawPacket, packet::decode};
    fn p() -> Packet {
        let mut p = decode(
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
        p.meta.source_ip = Some("2001:db8::1".parse().unwrap());
        p.meta.tcp = Some(crate::packet::TcpInfo {
            source_port: 65000,
            destination_port: 443,
            payload_length: 10,
            ..Default::default()
        });
        p
    }
    #[test]
    fn ipv6_and_typed_comparisons() {
        let p = p();
        assert_eq!(
            compile("tcp.port == 443 and ipv6.addr in {2001:db8::/32}")
                .unwrap()
                .evaluate(&p, None),
            Truth::True
        );
        assert_eq!(
            compile("frame.number == 18446744073709551615")
                .unwrap()
                .evaluate(&p, None),
            Truth::True
        );
        assert!(compile("tcp.port contains 1").is_err());
        assert!(compile("ipv6.addr == 1.1.1.1").is_err());
    }
    #[test]
    fn three_valued_logic() {
        let p = p();
        assert_eq!(
            compile("http.host == \"example.com\"")
                .unwrap()
                .evaluate(&p, None),
            Truth::Unknown
        );
        assert_eq!(
            compile("tcp.port == 443 or http")
                .unwrap()
                .evaluate(&p, None),
            Truth::True
        );
        assert_eq!(
            compile("tcp.port == 1 and http")
                .unwrap()
                .evaluate(&p, None),
            Truth::False
        );
        let mut facts = Facts::default();
        facts
            .values
            .insert("http.host".into(), vec![Value::from("example.com")]);
        assert_eq!(
            compile("http.host contains \"example\"")
                .unwrap()
                .evaluate(&p, Some(&facts)),
            Truth::True
        );
    }
    #[test]
    fn escaping_and_invalid_syntax() {
        assert!(compile("http.host == \"a\\\"b\\\\c\"").is_ok());
        for s in [
            "tcp and",
            "tcp.port == -1",
            "http.host == \"\\q\"",
            "unknown",
            "tcp.port in {}",
            "(tcp",
        ] {
            assert!(compile(s).is_err(), "{s}");
        }
        assert!(compile(&format!("{}tcp{}", "(".repeat(40), ")".repeat(40))).is_err());
    }
}
