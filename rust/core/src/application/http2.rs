use super::*;
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
// Validate representation boundaries before entering the third-party decoder.
// Its integer primitive assumes all continuation octets are present.
fn validate_hpack(data: &[u8]) -> ParseResult<()> {
    fn integer(data: &[u8], at: &mut usize, bits: u8) -> ParseResult<usize> {
        let mask = (1usize << bits) - 1;
        let first = *slice(data, *at, 1)?.first().unwrap();
        *at += 1;
        let mut value = usize::from(first) & mask;
        if value < mask {
            return Ok(value);
        }
        for shift in (0..28).step_by(7) {
            let octet = slice(data, *at, 1)?[0];
            *at += 1;
            value = value
                .checked_add(usize::from(octet & 127) << shift)
                .ok_or_else(|| ParseError::incomplete("HPACK integer overflow"))?;
            if octet & 128 == 0 {
                return Ok(value);
            }
        }
        Err(ParseError::incomplete("HPACK integer overflow"))
    }
    fn string(data: &[u8], at: &mut usize) -> ParseResult<()> {
        let n = integer(data, at, 7)?;
        if n > HEADER_LIMIT {
            return Err(ParseError::limited("HPACK string limit reached"));
        }
        slice(data, *at, n)?;
        *at += n;
        Ok(())
    }
    let mut at = 0;
    let mut fields = 0;
    let mut saw_header = false;
    while at < data.len() {
        let first = data[at];
        if first & 128 != 0 {
            integer(data, &mut at, 7)?;
            fields += 1;
            saw_header = true;
        } else if first & 0xe0 == 0x20 {
            if saw_header {
                return Err(ParseError::incomplete("Late HPACK table update"));
            }
            let n = integer(data, &mut at, 5)?;
            if n > 65536 {
                return Err(ParseError::limited("HPACK table limit reached"));
            }
        } else {
            let bits = if first & 64 != 0 { 6 } else { 4 };
            let name = integer(data, &mut at, bits)?;
            if name == 0 {
                string(data, &mut at)?;
            }
            string(data, &mut at)?;
            fields += 1;
            saw_header = true;
        }
        if fields > 256 {
            return Err(ParseError::limited("HTTP/2 header limit reached"));
        }
    }
    Ok(())
}
#[derive(Clone)]
struct Frame {
    side: usize,
    offset: usize,
    length: usize,
    stream: u32,
    kind: u8,
    flags: u8,
    packet: u64,
}
#[derive(Default)]
struct Pending {
    bytes: Vec<u8>,
    stream: u32,
    message: usize,
    offset: usize,
    open: bool,
    sources: Vec<SourceSpan>,
}
struct State {
    result: Analysis,
    inflaters: [httlib_hpack::Decoder<'static>; 2],
    pending: [Pending; 2],
    max_frame: [usize; 2],
    streams: BTreeSet<u32>,
}
fn inflate(
    inflater: &mut httlib_hpack::Decoder<'_>,
    pending: &mut Pending,
    m: &mut Message,
    end: usize,
) -> ParseResult<()> {
    validate_hpack(&pending.bytes)?;
    let mut headers = 0;
    let mut total = 0;
    let mut pseudo = BTreeSet::new();
    let mut regular = false;
    while !pending.bytes.is_empty() {
        // One output at a time bounds expansion before accepting the next header.
        let mut out = Vec::with_capacity(1);
        let old = pending.bytes.len();
        inflater
            .decode_exact(&mut pending.bytes, &mut out)
            .map_err(|_| ParseError::incomplete("Invalid HPACK block"))?;
        if pending.bytes.len() == old {
            return Err(ParseError::incomplete("Incomplete HPACK block"));
        }
        for (name, value, _) in out {
            headers += 1;
            total += name.len() + value.len();
            if headers > 256 || total > HEADER_LIMIT {
                return Err(ParseError::limited("HTTP/2 header limit reached"));
            }
            if name.is_empty()
                || name
                    .iter()
                    .any(|c| *c < 33 || *c > 126 || c.is_ascii_uppercase())
                || value.iter().any(|c| matches!(c, 0 | 10 | 13))
            {
                return Err(ParseError::incomplete("Invalid HTTP/2 header"));
            }
            let name = String::from_utf8(name)
                .map_err(|_| ParseError::incomplete("Invalid HTTP/2 header name"))?;
            let value = String::from_utf8_lossy(&value).into_owned();
            if name.starts_with(':') {
                if regular || !pseudo.insert(name.clone()) {
                    return Err(ParseError::incomplete("Invalid HTTP/2 pseudo-header order"));
                }
                if !matches!(
                    name.as_str(),
                    ":method" | ":scheme" | ":path" | ":authority" | ":status" | ":protocol"
                ) {
                    return Err(ParseError::incomplete("Unknown HTTP/2 pseudo-header"));
                }
            } else {
                regular = true;
            }
            if pseudo.contains(":status") && pseudo.len() > 1 {
                return Err(ParseError::incomplete("Mixed HTTP/2 pseudo-headers"));
            }
            if matches!(
                name.as_str(),
                "connection" | "proxy-connection" | "keep-alive" | "transfer-encoding" | "upgrade"
            ) || (name == "te" && value != "trailers")
            {
                return Err(ParseError::incomplete("Invalid HTTP/2 connection header"));
            }
            let key = match name.as_str() {
                ":method" => "http.request.method".into(),
                ":path" => "http.request.uri".into(),
                ":authority" | "host" => "http.host".into(),
                ":status" => "http.response.code".into(),
                _ => format!("http.header.{name}"),
            };
            let field = if name == ":status" {
                let status = value
                    .parse::<u64>()
                    .map_err(|_| ParseError::incomplete("Invalid HTTP/2 status"))?;
                if value.len() != 3 || status < 100 {
                    return Err(ParseError::incomplete("Invalid HTTP/2 status"));
                }
                Value::from(status)
            } else {
                Value::from(value)
            };
            m.field(
                &name,
                &key,
                field,
                pending.offset,
                end.saturating_sub(pending.offset),
            )?;
        }
    }
    Ok(())
}
impl State {
    fn process(&mut self, f: &Frame, input: &[Input; 2]) -> ParseResult<()> {
        let source = &input[f.side];
        let data = &source.bytes;
        let pending = &mut self.pending[f.side];
        if f.length > self.max_frame[f.side] {
            return Err(ParseError::incomplete(
                "HTTP/2 frame exceeds negotiated size",
            ));
        }
        if pending.open && (f.kind != 9 || pending.stream != f.stream) {
            return Err(ParseError::incomplete("HTTP/2 CONTINUATION expected"));
        }
        let mut m = Message::new(source, "HTTP2", f.offset, f.length + 9);
        m.stream_id = f.stream;
        m.summary = format!("Frame {} stream {}", f.kind, f.stream);
        m.field("Frame type", "http2.type", f.kind, f.offset + 3, 1)?;
        m.field("Stream", "http2.streamid", f.stream, f.offset + 5, 4)?;
        let mut begin = f.offset + 9;
        let mut end = begin + f.length;
        if matches!(f.kind, 0 | 1 | 5) {
            if f.stream == 0 {
                return Err(ParseError::incomplete("HTTP/2 stream ID is zero"));
            }
            if f.flags & 8 != 0 {
                let padding = be(data, begin, 1)? as usize;
                begin += 1;
                if begin > end || padding > end - begin {
                    return Err(ParseError::incomplete("Invalid HTTP/2 padding"));
                }
                end -= padding;
            }
        }
        if f.kind == 1 || f.kind == 5 {
            if self.streams.len() >= 1024 && !self.streams.contains(&f.stream) {
                return Err(ParseError::limited("HTTP/2 stream limit reached"));
            }
            self.streams.insert(f.stream);
            if f.kind == 1 && f.flags & 32 != 0 {
                if end - begin < 5 || be(data, begin, 4)? & 0x7fff_ffff == u64::from(f.stream) {
                    return Err(ParseError::incomplete("Invalid HTTP/2 priority"));
                }
                begin += 5;
            }
            if f.kind == 5 {
                if end - begin < 4 || be(data, begin, 4)? & 0x7fff_ffff == 0 {
                    return Err(ParseError::incomplete("Invalid HTTP/2 promised stream"));
                }
                m.stream_id = (be(data, begin, 4)? & 0x7fff_ffff) as u32;
                begin += 4;
            }
            *pending = Pending {
                stream: f.stream,
                message: self.result.messages.len(),
                offset: begin,
                open: true,
                sources: vec![],
                ..Default::default()
            };
        }
        match f.kind {
            1 | 5 | 9 => {
                if !pending.open || pending.stream != f.stream {
                    return Err(ParseError::incomplete("Unexpected HTTP/2 CONTINUATION"));
                }
                if end - begin > HEADER_LIMIT - pending.bytes.len() {
                    return Err(ParseError::limited("HTTP/2 header limit reached"));
                }
                pending.bytes.extend_from_slice(&data[begin..end]);
                pending.sources.extend(m.sources.clone());
                if f.flags & 4 != 0 {
                    let target = if f.kind == 9 {
                        self.result
                            .messages
                            .get_mut(pending.message)
                            .ok_or_else(|| ParseError::incomplete("HTTP/2 header target expired"))?
                    } else {
                        &mut m
                    };
                    target.bytes = source.bytes.clone();
                    inflate(&mut self.inflaters[f.side], pending, target, end)?;
                    if f.kind == 9 {
                        target.sources = pending.sources.clone();
                        target.length = end - target.offset;
                    }
                    pending.open = false;
                    pending.bytes.clear();
                }
            }
            2 => {
                if f.stream == 0
                    || f.length != 5
                    || be(data, begin, 4)? & 0x7fff_ffff == u64::from(f.stream)
                {
                    return Err(ParseError::incomplete("Invalid HTTP/2 PRIORITY"));
                }
            }
            3 => {
                if f.stream == 0 || f.length != 4 {
                    return Err(ParseError::incomplete("Invalid HTTP/2 RST_STREAM"));
                }
                m.field("Error code", "http2.error", be(data, begin, 4)?, begin, 4)?;
            }
            4 => {
                if f.stream != 0 || f.length % 6 != 0 || (f.flags & 1 != 0 && f.length != 0) {
                    return Err(ParseError::incomplete("Invalid HTTP/2 SETTINGS"));
                }
                for at in (begin..end).step_by(6) {
                    let key = be(data, at, 2)?;
                    let value = be(data, at + 2, 4)?;
                    match key {
                        1 => {
                            if value > 65536 {
                                return Err(ParseError::limited("HPACK table limit reached"));
                            }
                            self.inflaters[1 - f.side].set_max_dynamic_size(value as u32);
                        }
                        2 if value > 1 => {
                            return Err(ParseError::incomplete("Invalid HTTP/2 ENABLE_PUSH"))
                        }
                        4 if value > 0x7fff_ffff => {
                            return Err(ParseError::incomplete("Invalid HTTP/2 window size"))
                        }
                        5 => {
                            if !(16384..=16777215).contains(&value) {
                                return Err(ParseError::incomplete(
                                    "Invalid HTTP/2 maximum frame size",
                                ));
                            }
                            self.max_frame[1 - f.side] = value as usize;
                        }
                        _ => {}
                    }
                }
            }
            6 => {
                if f.stream != 0 || f.length != 8 {
                    return Err(ParseError::incomplete("Invalid HTTP/2 PING"));
                }
            }
            7 => {
                if f.stream != 0 || f.length < 8 {
                    return Err(ParseError::incomplete("Invalid HTTP/2 GOAWAY"));
                }
                m.field(
                    "Error code",
                    "http2.error",
                    be(data, begin + 4, 4)?,
                    begin + 4,
                    4,
                )?;
            }
            8 => {
                if f.length != 4 || be(data, begin, 4)? & 0x7fff_ffff == 0 {
                    return Err(ParseError::incomplete("Invalid HTTP/2 WINDOW_UPDATE"));
                }
            }
            _ => {}
        }
        self.result.append(m)
    }
    fn run(&mut self, input: &[Input; 2], cancel: &AtomicBool) -> ParseResult<()> {
        let mut client = None;
        let mut frames: [Vec<Frame>; 2] = Default::default();
        for side in 0..2 {
            let source = &input[side];
            if source.bytes.is_empty() {
                continue;
            }
            let data = &source.bytes;
            let mut at = 0;
            if !source.start_known {
                return Err(ParseError::incomplete(
                    "HTTP/2 connection prefix is missing",
                ));
            }
            if data.starts_with(PREFACE) {
                if client.is_some() {
                    return Err(ParseError::incomplete("Duplicate HTTP/2 preface"));
                }
                client = Some(side);
                at = PREFACE.len();
            }
            let mut first = true;
            while at < data.len() {
                check_cancel(cancel)?;
                if frames[side].len() >= 1024 {
                    return Err(ParseError::limited("HTTP/2 frame limit reached"));
                }
                if data.len() - at < 9 {
                    self.result
                        .failure(ParseError::incomplete("Incomplete HTTP/2 frame"));
                    break;
                }
                let n = be(data, at, 3)? as usize;
                if n > data.len() - at - 9 {
                    self.result
                        .failure(ParseError::incomplete("Incomplete HTTP/2 frame"));
                    break;
                }
                let kind = data[at + 3];
                let flags = data[at + 4];
                if first && (kind != 4 || flags & 1 != 0) {
                    return Err(ParseError::incomplete("HTTP/2 SETTINGS expected"));
                }
                first = false;
                let stream = (be(data, at + 5, 4)? & 0x7fff_ffff) as u32;
                let packet = source
                    .spans(at, n + 9)
                    .iter()
                    .map(|s| s.packet_id)
                    .max()
                    .unwrap_or(0);
                frames[side].push(Frame {
                    side,
                    offset: at,
                    length: n,
                    kind,
                    flags,
                    stream,
                    packet,
                });
                at += 9 + n;
            }
        }
        if client.is_none() {
            return Err(ParseError::incomplete("HTTP/2 preface is missing"));
        }
        let mut cursors = [0; 2];
        while cursors[0] < frames[0].len() || cursors[1] < frames[1].len() {
            check_cancel(cancel)?;
            let a = frames[0].get(cursors[0]);
            let b = frames[1].get(cursors[1]);
            let side = match (a, b) {
                (Some(a), Some(b)) => usize::from(b.packet < a.packet),
                (Some(_), None) => 0,
                _ => 1,
            };
            self.process(&frames[side][cursors[side]], input)?;
            cursors[side] += 1;
        }
        if input.iter().any(|i| i.incomplete) || self.pending.iter().any(|p| p.open) {
            return Err(ParseError::incomplete("Incomplete HTTP/2 stream"));
        }
        Ok(())
    }
}
pub fn decode(input: &[Input; 2], cancel: &AtomicBool) -> Analysis {
    let mut state = State {
        result: Analysis::default(),
        inflaters: std::array::from_fn(|_| httlib_hpack::Decoder::with_dynamic_size(4096)),
        pending: Default::default(),
        max_frame: [16384; 2],
        streams: BTreeSet::new(),
    };
    if let Err(e) = state.run(input, cancel) {
        state.result.failure(e);
    }
    state.result
}
pub struct Stream {
    state: State,
    previous: [Input; 2],
    read_at: [usize; 2],
    first: [bool; 2],
    prefix_checked: [bool; 2],
    client: Option<usize>,
    failed: bool,
}
impl Default for Stream {
    fn default() -> Self {
        Self {
            state: State {
                result: Analysis::default(),
                inflaters: std::array::from_fn(|_| httlib_hpack::Decoder::with_dynamic_size(4096)),
                pending: Default::default(),
                max_frame: [16384; 2],
                streams: BTreeSet::new(),
            },
            previous: Default::default(),
            read_at: [0; 2],
            first: [true; 2],
            prefix_checked: [false; 2],
            client: None,
            failed: false,
        }
    }
}
impl Stream {
    pub fn append(&mut self, parts: &[Input; 2], cancel: &AtomicBool) -> Analysis {
        if !self.failed {
            self.state.result.status = AnalysisStatus::Complete;
            self.state.result.error.clear();
            for side in 0..2 {
                let target = &mut self.previous[side];
                let part = &parts[side];
                let old = target.bytes.len();
                if part.bytes.len() > INPUT_LIMIT / 2 - old {
                    self.state
                        .result
                        .failure(ParseError::limited("HTTP/2 input budget reached"));
                    self.failed = true;
                    break;
                }
                let mut bytes = target.bytes.to_vec();
                bytes.extend_from_slice(&part.bytes);
                target.bytes = bytes.into();
                for mut source in part.sources.clone() {
                    source.buffer_offset += old;
                    target.sources.push(source);
                }
                target.direction = side;
                if !part.bytes.is_empty() || old == 0 {
                    target.source = part.source;
                }
                target.start_known |= part.start_known;
                target.end_known = part.end_known;
                target.incomplete = part.incomplete;
            }
        }
        if !self.failed {
            if let Err(e) = self.process_new(cancel) {
                self.state.result.failure(e);
                self.failed = true;
            }
        }
        let mut snapshot = Analysis {
            status: self.state.result.status,
            error: self.state.result.error.clone(),
            ..Default::default()
        };
        for message in &self.state.result.messages {
            if let Err(e) = snapshot.append(super::stream::freeze(message.clone())) {
                snapshot.failure(e);
                break;
            }
        }
        if self.state.pending.iter().all(|p| !p.open) {
            self.state.result.messages.clear();
            self.state.result.estimated_bytes = 0;
            for side in 0..2 {
                let input = &mut self.previous[side];
                let n = self.read_at[side].min(input.bytes.len());
                let mut sources = input.spans(n, input.bytes.len() - n);
                for s in &mut sources {
                    s.buffer_offset = s.buffer_offset.saturating_sub(n);
                }
                input.sources = sources;
                input.bytes = Arc::from(&input.bytes[n..]);
                input.stream_offset += n as u64;
                self.read_at[side] -= n;
            }
        }
        snapshot
    }
    fn process_new(&mut self, cancel: &AtomicBool) -> ParseResult<()> {
        let mut frames: [Vec<Frame>; 2] = Default::default();
        for side in 0..2 {
            let input = &self.previous[side];
            let bytes = &input.bytes;
            if bytes.is_empty() {
                continue;
            }
            if !input.start_known {
                return Err(ParseError::incomplete(
                    "HTTP/2 connection prefix is missing",
                ));
            }
            if !self.prefix_checked[side] {
                if bytes.len() < PREFACE.len() && PREFACE.starts_with(bytes) {
                    self.state
                        .result
                        .failure(ParseError::incomplete("Incomplete HTTP/2 preface"));
                    continue;
                }
                if bytes.starts_with(PREFACE) {
                    if self.client.is_some() {
                        return Err(ParseError::incomplete("Duplicate HTTP/2 preface"));
                    }
                    self.client = Some(side);
                    self.read_at[side] = PREFACE.len();
                }
                self.prefix_checked[side] = true;
            }
            let mut at = self.read_at[side];
            while at < bytes.len() {
                check_cancel(cancel)?;
                if bytes.len() - at < 9 {
                    self.state
                        .result
                        .failure(ParseError::incomplete("Incomplete HTTP/2 frame"));
                    break;
                }
                let n = be(bytes, at, 3)? as usize;
                if n > bytes.len() - at - 9 {
                    self.state
                        .result
                        .failure(ParseError::incomplete("Incomplete HTTP/2 frame"));
                    break;
                }
                if frames[side].len() >= 1024 {
                    return Err(ParseError::limited("HTTP/2 frame limit reached"));
                }
                let kind = bytes[at + 3];
                let flags = bytes[at + 4];
                if self.first[side] && (kind != 4 || flags & 1 != 0) {
                    return Err(ParseError::incomplete("HTTP/2 SETTINGS expected"));
                }
                self.first[side] = false;
                frames[side].push(Frame {
                    side,
                    offset: at,
                    length: n,
                    stream: (be(bytes, at + 5, 4)? & 0x7fff_ffff) as u32,
                    kind,
                    flags,
                    packet: input
                        .spans(at, n + 9)
                        .iter()
                        .map(|s| s.packet_id)
                        .max()
                        .unwrap_or(0),
                });
                at += n + 9;
                self.read_at[side] = at;
            }
        }
        let mut cursor = [0; 2];
        while cursor[0] < frames[0].len() || cursor[1] < frames[1].len() {
            check_cancel(cancel)?;
            let side = match (frames[0].get(cursor[0]), frames[1].get(cursor[1])) {
                (Some(a), Some(b)) => usize::from(b.packet < a.packet),
                (Some(_), None) => 0,
                _ => 1,
            };
            self.state
                .process(&frames[side][cursor[side]], &self.previous)?;
            cursor[side] += 1;
        }
        if self.client.is_none()
            || self.state.pending.iter().any(|p| p.open)
            || self.previous.iter().any(|i| i.incomplete)
        {
            self.state
                .result
                .failure(ParseError::incomplete("Incomplete HTTP/2 stream"));
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    fn input(data: Vec<u8>) -> Input {
        Input {
            bytes: data.into(),
            start_known: true,
            ..Default::default()
        }
    }
    #[test]
    fn hpack_request() {
        let mut b = PREFACE.to_vec();
        b.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        b.extend_from_slice(&[0, 0, 3, 1, 5, 0, 0, 0, 1, 0x82, 0x86, 0x84]);
        let r = decode(&[input(b), Input::default()], &AtomicBool::new(false));
        assert_eq!(r.status, AnalysisStatus::Complete);
        assert!(r.messages[1]
            .fields
            .iter()
            .any(|f| f.key == "http.request.method" && f.value == "GET"));
    }
    #[test]
    fn continuation_must_be_contiguous() {
        let mut b = PREFACE.to_vec();
        b.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        b.extend_from_slice(&[0, 0, 1, 1, 0, 0, 0, 0, 1, 0x82]);
        b.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            decode(&[input(b), Input::default()], &AtomicBool::new(false)).status,
            AnalysisStatus::Incomplete
        );
    }
    #[test]
    fn incremental_continuations_and_dynamic_table_survive_compaction() {
        fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
            let n = payload.len();
            let mut out = vec![(n >> 16) as u8, (n >> 8) as u8, n as u8, kind, flags];
            out.extend_from_slice(&stream.to_be_bytes());
            out.extend_from_slice(payload);
            out
        }
        let mut bytes = PREFACE.to_vec();
        bytes.extend(frame(4, 0, 0, &[]));
        bytes.extend(frame(1, 0, 1, &[0x82, 0x86]));
        bytes.extend(frame(9, 0, 1, &[0x84, 0x41]));
        bytes.extend(frame(9, 4, 1, &[1, b'x']));
        bytes.extend(frame(1, 5, 3, &[0x82, 0x86, 0x84, 0xbe]));
        let mut stream = Stream::default();
        let mut messages = BTreeMap::new();
        let cancel = AtomicBool::new(false);
        for (i, byte) in bytes.iter().enumerate() {
            let parts = [
                Input {
                    bytes: Arc::from([*byte]),
                    direction: 0,
                    start_known: true,
                    source: DataSource::Reassembled,
                    sources: vec![SourceSpan {
                        packet_id: i as u64 + 1,
                        raw_offset: 54,
                        length: 1,
                        buffer_offset: 0,
                        buffer_length: 0,
                    }],
                    ..Default::default()
                },
                Input::default(),
            ];
            let result = stream.append(&parts, &cancel);
            assert_ne!(result.status, AnalysisStatus::Limited, "{}", result.error);
            for message in result.messages {
                messages.insert(message.key.clone(), message);
            }
        }
        let headers: Vec<_> = messages
            .values()
            .filter(|m| m.fields.iter().any(|f| f.key == "http.host"))
            .collect();
        assert_eq!(headers.len(), 2);
        for m in &headers {
            assert!(m
                .fields
                .iter()
                .any(|f| f.key == "http.host" && f.value == "x"));
            assert!(m
                .fields
                .iter()
                .all(|f| f.offset + f.length <= m.bytes.len()));
        }
        assert!(headers.iter().any(|m| m.sources.len() > 20));
    }
}
