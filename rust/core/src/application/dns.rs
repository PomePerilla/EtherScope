use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};
struct Dns<'a> {
    input: &'a Input,
    data: &'a [u8],
    base: usize,
    message: Message,
}
impl Dns<'_> {
    fn add(
        &mut self,
        name: &str,
        key: &str,
        value: impl Into<Value>,
        at: usize,
        n: usize,
    ) -> ParseResult<()> {
        self.message.field(name, key, value, self.base + at, n)
    }
    fn name(&self, cursor: &mut usize) -> ParseResult<String> {
        let mut at = *cursor;
        let mut jumped = false;
        let mut visited = BTreeSet::new();
        let mut expanded = 1;
        let mut out = String::new();
        for _ in 0..128 {
            if !visited.insert(at) {
                return Err(ParseError::incomplete("DNS compression loop"));
            }
            let n = be(self.data, at, 1)? as usize;
            if n & 0xc0 == 0xc0 {
                let pointer = ((n & 63) << 8) | be(self.data, at + 1, 1)? as usize;
                if pointer >= at {
                    return Err(ParseError::incomplete("Invalid DNS compression pointer"));
                }
                if !jumped {
                    *cursor = at + 2;
                }
                jumped = true;
                at = pointer;
                continue;
            }
            if n & 0xc0 != 0 {
                return Err(ParseError::incomplete("Invalid DNS label"));
            }
            at += 1;
            if n == 0 {
                if !jumped {
                    *cursor = at;
                }
                return Ok(if out.is_empty() { ".".into() } else { out });
            }
            let label = slice(self.data, at, n)?;
            expanded += n + 1;
            if expanded > 255 {
                return Err(ParseError::limited("DNS name exceeds limit"));
            }
            if !out.is_empty() {
                out.push('.');
            }
            for c in label {
                if (33..=126).contains(c) && *c != b'.' && *c != b'\\' {
                    out.push(*c as char);
                } else {
                    out.push_str(&format!("\\x{c:02x}"));
                }
            }
            at += n;
            if !jumped {
                *cursor = at;
            }
        }
        Err(ParseError::limited("DNS compression limit reached"))
    }
    fn record(&mut self, cursor: &mut usize) -> ParseResult<()> {
        let start = *cursor;
        let owner = self.name(cursor)?;
        self.add("Name", "dns.resp.name", owner, start, *cursor - start)?;
        let kind = be(self.data, *cursor, 2)?;
        self.add("Type", "dns.resp.type", kind, *cursor, 2)?;
        self.add(
            "Class",
            "dns.resp.class",
            be(self.data, *cursor + 2, 2)?,
            *cursor + 2,
            2,
        )?;
        self.add(
            "TTL",
            "dns.resp.ttl",
            be(self.data, *cursor + 4, 4)?,
            *cursor + 4,
            4,
        )?;
        let len = be(self.data, *cursor + 8, 2)? as usize;
        *cursor += 10;
        let rdata = slice(self.data, *cursor, len)?;
        let end = *cursor + len;
        match kind {
            1 | 28 => {
                let value = if kind == 1 {
                    let a: [u8; 4] = rdata
                        .try_into()
                        .map_err(|_| ParseError::incomplete("Invalid DNS address length"))?;
                    Ipv4Addr::from(a).to_string()
                } else {
                    let a: [u8; 16] = rdata
                        .try_into()
                        .map_err(|_| ParseError::incomplete("Invalid DNS address length"))?;
                    Ipv6Addr::from(a).to_string()
                };
                self.add(
                    "Address",
                    if kind == 1 { "dns.a" } else { "dns.aaaa" },
                    value,
                    *cursor,
                    len,
                )?;
                *cursor = end;
            }
            2 | 5 | 12 | 15 | 33 | 6 => {
                if kind == 15 {
                    self.add(
                        "Preference",
                        "dns.mx.preference",
                        be(self.data, *cursor, 2)?,
                        *cursor,
                        2,
                    )?;
                    *cursor += 2;
                }
                if kind == 33 {
                    for key in ["dns.srv.priority", "dns.srv.weight", "dns.srv.port"] {
                        self.add(key, key, be(self.data, *cursor, 2)?, *cursor, 2)?;
                        *cursor += 2;
                    }
                }
                let start = *cursor;
                let target = self.name(cursor)?;
                let key = match kind {
                    2 => "dns.ns",
                    5 => "dns.cname",
                    12 => "dns.ptr",
                    15 => "dns.mx",
                    _ => "dns.target",
                };
                self.add("Target", key, target, start, *cursor - start)?;
                if kind == 6 {
                    let start = *cursor;
                    let mailbox = self.name(cursor)?;
                    self.add(
                        "Mailbox",
                        "dns.soa.mailbox",
                        mailbox,
                        start,
                        *cursor - start,
                    )?;
                    for key in [
                        "dns.soa.serial",
                        "dns.soa.refresh",
                        "dns.soa.retry",
                        "dns.soa.expire",
                        "dns.soa.minimum",
                    ] {
                        self.add(key, key, be(self.data, *cursor, 4)?, *cursor, 4)?;
                        *cursor += 4;
                    }
                }
            }
            16 => {
                while *cursor < end {
                    let n = be(self.data, *cursor, 1)? as usize;
                    *cursor += 1;
                    if n > end - *cursor {
                        return Err(ParseError::incomplete("Invalid DNS TXT length"));
                    }
                    let text = String::from_utf8_lossy(slice(self.data, *cursor, n)?).into_owned();
                    self.add("Text", "dns.txt", text, *cursor, n)?;
                    *cursor += n;
                }
            }
            _ => {
                self.add(
                    "Data",
                    "dns.data",
                    rdata.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                    *cursor,
                    len,
                )?;
                *cursor = end;
            }
        }
        if *cursor != end {
            return Err(ParseError::incomplete("Invalid DNS record length"));
        }
        Ok(())
    }
    fn run(&mut self) -> ParseResult<()> {
        self.add("Transaction ID", "dns.id", be(self.data, 0, 2)?, 0, 2)?;
        let flags = be(self.data, 2, 2)?;
        self.add("Response", "dns.flags.response", flags & 0x8000 != 0, 2, 2)?;
        self.add("Response code", "dns.flags.rcode", flags & 15, 2, 2)?;
        self.add("Flags", "dns.flags", flags, 2, 2)?;
        let questions = be(self.data, 4, 2)?;
        let records = be(self.data, 6, 2)? + be(self.data, 8, 2)? + be(self.data, 10, 2)?;
        if questions + records > FIELD_LIMIT as u64 / 2 {
            return Err(ParseError::limited("Application field limit reached"));
        }
        let mut at = 12;
        for _ in 0..questions {
            let start = at;
            let name = self.name(&mut at)?;
            self.add("Name", "dns.qry.name", name.clone(), start, at - start)?;
            self.add("Type", "dns.qry.type", be(self.data, at, 2)?, at, 2)?;
            self.add(
                "Class",
                "dns.qry.class",
                be(self.data, at + 2, 2)?,
                at + 2,
                2,
            )?;
            at += 4;
            if self.message.summary.is_empty() {
                self.message.summary = name;
            }
        }
        for _ in 0..records {
            self.record(&mut at)?;
        }
        if at != self.data.len() {
            return Err(ParseError::incomplete("DNS trailing data"));
        }
        self.message.summary = format!(
            "{} {}",
            if flags & 0x8000 != 0 {
                "Response"
            } else {
                "Query"
            },
            self.message.summary
        );
        Ok(())
    }
}
pub fn decode(input: &Input, offset: usize, length: usize) -> Analysis {
    let mut result = Analysis::default();
    let data = match slice(&input.bytes, offset, length) {
        Ok(d) => d,
        Err(e) => {
            result.failure(e);
            return result;
        }
    };
    let mut decoder = Dns {
        input,
        data,
        base: offset,
        message: Message::new(input, "DNS", offset, length),
    };
    if let Err(e) = decoder.run() {
        decoder.message.status = e.status;
        result.failure(e);
    }
    let _ = decoder.input;
    if let Err(e) = result.append(decoder.message) {
        result.failure(e);
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dns_query_and_pointer_loop() {
        let bytes=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01";
        let mut input = Input {
            bytes: Arc::from(bytes.as_slice()),
            start_known: true,
            ..Default::default()
        };
        let r = decode(&input, 0, input.bytes.len());
        assert_eq!(r.status, AnalysisStatus::Complete);
        assert_eq!(r.messages[0].summary, "Query www.example.com");
        let mut b = bytes.to_vec();
        b[12] = 0xc0;
        b[13] = 12;
        input.bytes = b.into();
        assert_eq!(
            decode(&input, 0, input.bytes.len()).status,
            AnalysisStatus::Incomplete
        );
    }
    #[test]
    fn every_truncation_is_bounded() {
        let bytes=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01";
        for n in 0..bytes.len() {
            let i = Input {
                bytes: Arc::from(&bytes[..n]),
                ..Default::default()
            };
            assert_ne!(decode(&i, 0, n).status, AnalysisStatus::Complete);
        }
    }
}
