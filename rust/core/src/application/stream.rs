//! Incremental TCP delivery and bounded application-result retention.
use super::*;
use crate::{packet::Packet, tcp::Conversation};
use std::collections::{BTreeMap, VecDeque};
struct Segment {
    bytes: crate::storage::PacketBytes,
    offset: usize,
    length: usize,
    packet: u64,
}
#[derive(Default)]
struct Direction {
    start: Option<u32>,
    delivered: u64,
    pending: BTreeMap<u64, Segment>,
    pending_bytes: usize,
    buffer: Input,
    consumed: u64,
}
pub struct Stream {
    directions: [Direction; 2],
    last_seen: u64,
    http: http::State,
    protocol: String,
    retained: BTreeMap<String, (Message, usize)>,
    order: VecDeque<String>,
    retained_bytes: usize,
    fields: usize,
    status: AnalysisStatus,
    error: String,
    updates: Vec<Message>,
    tls: tls::Stream,
    http2: http2::Stream,
    plaintext: [Input; 2],
}
impl Default for Stream {
    fn default() -> Self {
        Self {
            directions: Default::default(),
            last_seen: 0,
            http: http::State::default(),
            protocol: String::new(),
            retained: BTreeMap::new(),
            order: VecDeque::new(),
            retained_bytes: 0,
            fields: 0,
            status: AnalysisStatus::Pending,
            error: String::new(),
            updates: vec![],
            tls: tls::Stream::default(),
            http2: http2::Stream::default(),
            plaintext: Default::default(),
        }
    }
}
pub(super) fn freeze(mut message: Message) -> Message {
    let start = message.offset;
    let end = start
        .saturating_add(message.length)
        .min(message.bytes.len());
    message.bytes = Arc::from(&message.bytes[start.min(end)..end]);
    message.offset = 0;
    for f in &mut message.fields {
        f.offset = f.offset.saturating_sub(start);
        if f.offset > message.length {
            f.offset = message.length;
            f.length = 0;
        } else {
            f.length = f.length.min(message.length - f.offset);
        }
    }
    for source in &mut message.sources {
        source.buffer_offset = source.buffer_offset.saturating_sub(start);
        let logical = if source.buffer_length == 0 {
            source.length
        } else {
            source.buffer_length
        };
        source.buffer_length = logical.min(message.length.saturating_sub(source.buffer_offset));
    }
    message
}
fn estimate(m: &Message) -> usize {
    256 + m.bytes.len()
        + m.key.len()
        + m.summary.len()
        + m.sources.len() * 48
        + m.fields
            .iter()
            .map(|f| 96 + f.key.len() + f.name.len() + f.value.to_string().len())
            .sum::<usize>()
}
impl Stream {
    fn retain(&mut self, message: Message) {
        let message = freeze(message);
        let key = message.key.clone();
        let size = estimate(&message);
        self.updates.push(message.clone());
        if size > RESULT_LIMIT || message.fields.len() > FIELD_LIMIT {
            self.status = AnalysisStatus::Limited;
            self.error = "Application result limit reached".into();
            return;
        }
        if let Some((old, bytes)) = self.retained.remove(&key) {
            self.retained_bytes -= bytes;
            self.fields -= old.fields.len();
        } else {
            self.order.push_back(key.clone());
        }
        self.fields += message.fields.len();
        self.retained_bytes += size;
        self.retained.insert(key, (message, size));
        while self.order.len() > 1024
            || self.fields > FIELD_LIMIT
            || self.retained_bytes > RESULT_LIMIT
        {
            if let Some(key) = self.order.pop_front() {
                if let Some((old, bytes)) = self.retained.remove(&key) {
                    self.retained_bytes -= bytes;
                    self.fields -= old.fields.len();
                }
            } else {
                break;
            }
        }
    }
    fn deliver(
        &mut self,
        conversation: &Conversation,
        packets: &[Arc<Packet>],
        cancel: &AtomicBool,
    ) -> ParseResult<()> {
        let starts = conversation.starts();
        let ends = conversation.ends();
        let mut buffers: [Vec<u8>; 2] =
            std::array::from_fn(|side| self.directions[side].buffer.bytes.to_vec());
        for side in 0..2 {
            let d = &mut self.directions[side];
            if d.start.is_none() {
                d.start = starts[side];
            }
            d.buffer.direction = side;
            d.buffer.source = DataSource::Reassembled;
            d.buffer.start_known = d.start.is_some();
            d.buffer.stream_offset = d.consumed;
        }
        let outcome = (|| -> ParseResult<()> {
            for p in packets {
                check_cancel(cancel)?;
                if p.summary.id <= self.last_seen {
                    continue;
                }
                let Some(tcp) = p.meta.tcp.as_ref() else {
                    continue;
                };
                let Some(side) = conversation.direction(p) else {
                    continue;
                };
                if tcp.payload_length == 0 {
                    continue;
                }
                if !tcp.complete_segment {
                    return Err(ParseError::incomplete("Incomplete TCP segment"));
                }
                let d = &mut self.directions[side];
                let Some(start) = d.start else {
                    continue;
                };
                let expected = start.wrapping_add(d.delivered as u32);
                let sequence = tcp.sequence.wrapping_add(u32::from(tcp.flags & 2 != 0));
                let distance = sequence.wrapping_sub(expected) as i32 as i64;
                if distance > 64 * 1024 * 1024 {
                    return Err(ParseError::limited("TCP sequence window limit reached"));
                }
                let cut = if distance < 0 {
                    (-distance) as usize
                } else {
                    0
                };
                if cut >= tcp.payload_length {
                    continue;
                }
                let low = d.delivered.saturating_add_signed(distance).max(d.delivered);
                let high = low + (tcp.payload_length - cut) as u64;
                let overlaps: Vec<_> = d
                    .pending
                    .range(..high)
                    .filter_map(|(at, s)| {
                        let end = *at + s.length as u64;
                        (end > low).then_some((*at, end))
                    })
                    .collect();
                let mut uncovered = vec![(low, high)];
                for (a, b) in overlaps {
                    let mut next = vec![];
                    for (x, y) in uncovered {
                        if b <= x || a >= y {
                            next.push((x, y));
                        } else {
                            if x < a {
                                next.push((x, a));
                            }
                            if b < y {
                                next.push((b, y));
                            }
                        }
                    }
                    uncovered = next;
                }
                for (a, b) in uncovered {
                    let n = (b - a) as usize;
                    if d.pending.len() >= 4096 || n > 1024 * 1024 - d.pending_bytes {
                        return Err(ParseError::limited("TCP pending-data budget reached"));
                    }
                    d.pending.insert(
                        a,
                        Segment {
                            bytes: p.raw.bytes.clone(),
                            offset: tcp.payload_offset + cut + (a - low) as usize,
                            length: n,
                            packet: p.summary.id,
                        },
                    );
                    d.pending_bytes += n;
                }
                while d
                    .pending
                    .first_key_value()
                    .is_some_and(|(at, _)| *at == d.delivered)
                {
                    let (_, segment) = d.pending.pop_first().unwrap();
                    d.pending_bytes -= segment.length;
                    if segment.length > INPUT_LIMIT / 2 - buffers[side].len() {
                        return Err(ParseError::limited("Application input budget reached"));
                    }
                    d.buffer.sources.push(SourceSpan {
                        packet_id: segment.packet,
                        raw_offset: segment.offset,
                        length: segment.length,
                        buffer_offset: buffers[side].len(),
                        buffer_length: 0,
                    });
                    buffers[side].extend_from_slice(
                        &segment.bytes[segment.offset..segment.offset + segment.length],
                    );
                    d.delivered += segment.length as u64;
                }
            }
            Ok(())
        })();
        self.last_seen = packets.last().map_or(self.last_seen, |p| p.summary.id);
        for side in 0..2 {
            let d = &mut self.directions[side];
            d.buffer.bytes = std::mem::take(&mut buffers[side]).into();
            d.buffer.end_known = ends[side].is_some_and(|end| {
                d.start
                    .is_some_and(|start| start.wrapping_add(d.delivered as u32) == end)
            });
            d.buffer.incomplete = !d.pending.is_empty();
        }
        outcome
    }
    pub fn update(
        &mut self,
        conversation: &Conversation,
        packets: &[Arc<Packet>],
        keys: &tls::KeyLog,
        cancel: &AtomicBool,
    ) -> Analysis {
        self.updates.clear();
        if let Err(e) = self.deliver(conversation, packets, cancel) {
            self.status = e.status;
            self.error = e.message;
            return self.snapshot();
        }
        let input: [Input; 2] = std::array::from_fn(|side| self.directions[side].buffer.clone());
        if self.protocol.is_empty() {
            let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            let wait_h2 = input.iter().any(|i| {
                !i.bytes.is_empty()
                    && i.bytes.len() < preface.len()
                    && preface.starts_with(&i.bytes)
            });
            let nonstandard = ![conversation.key.a.port, conversation.key.b.port]
                .iter()
                .any(|p| matches!(p, 53 | 80 | 443));
            let wait_text = nonstandard
                && input.iter().find(|i| !i.bytes.is_empty()).is_some_and(|i| {
                    i.bytes[0].is_ascii_alphabetic()
                        && i.bytes.len() < HEADER_LIMIT
                        && !i.bytes.windows(2).any(|w| w == b"\r\n")
                });
            if wait_h2 || wait_text {
                self.status = AnalysisStatus::Incomplete;
                self.error = "Application prefix is incomplete".into();
                return self.snapshot();
            }
        }
        if self.protocol.is_empty() {
            if let Some(first) = input.iter().find(|i| !i.bytes.is_empty()) {
                let ports = [conversation.key.a.port, conversation.key.b.port];
                self.protocol = if first.bytes.first() == Some(&22) || ports.contains(&443) {
                    "TLS"
                } else if ports.contains(&53) {
                    "DNS"
                } else if input.iter().any(|i| i.bytes.starts_with(b"PRI * HTTP/2.0")) {
                    "HTTP2"
                } else if ports.contains(&80)
                    || first.bytes.starts_with(b"HTTP/")
                    || first
                        .bytes
                        .windows(8)
                        .take(64)
                        .any(|w| w == b"HTTP/1.1" || w == b"HTTP/1.0")
                {
                    "HTTP"
                } else {
                    "unsupported"
                }
                .into();
            }
        }
        let (analysis, consumed) = if self.protocol == "HTTP" {
            http::decode_incremental(&input, &mut self.http, cancel)
        } else if self.protocol == "HTTP2" {
            (
                self.http2.append(&input, cancel),
                std::array::from_fn(|side| input[side].bytes.len()),
            )
        } else if self.protocol == "DNS" {
            let mut result = Analysis::default();
            let mut consumed = [0; 2];
            for side in 0..2 {
                let bytes = &input[side].bytes;
                let mut at = 0;
                while at + 2 <= bytes.len() {
                    let n = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
                    if at + 2 + n > bytes.len() {
                        break;
                    }
                    result.merge(dns::decode(&input[side], at + 2, n));
                    at += n + 2;
                }
                consumed[side] = at;
                if at < bytes.len() {
                    result.failure(ParseError::incomplete("Incomplete DNS message"));
                }
            }
            (result, consumed)
        } else if self.protocol == "TLS" {
            let tls = self.tls.append(&input, keys, cancel);
            let mut result = tls.analysis;
            for side in 0..2 {
                let target = &mut self.plaintext[side];
                let part = &tls.plaintext[side];
                let old = target.bytes.len();
                if part.bytes.len() > INPUT_LIMIT / 2 - old {
                    result.failure(ParseError::limited("Application plaintext budget reached"));
                    continue;
                }
                let mut bytes = target.bytes.to_vec();
                bytes.extend_from_slice(&part.bytes);
                target.bytes = bytes.into();
                for mut s in part.sources.clone() {
                    s.buffer_offset += old;
                    target.sources.push(s);
                }
                target.direction = side;
                target.source = DataSource::Decrypted;
                target.start_known |= part.start_known;
                target.end_known = part.end_known;
                target.incomplete = part.incomplete;
            }
            if tls.decrypted {
                let (child, plain_consumed) = if tls.alpn == "h2" {
                    (
                        self.http2.append(&self.plaintext, cancel),
                        std::array::from_fn(|side| self.plaintext[side].bytes.len()),
                    )
                } else {
                    http::decode_incremental(&self.plaintext, &mut self.http, cancel)
                };
                let status = result.status;
                let error = result.error.clone();
                result.merge(child);
                if matches!(
                    status,
                    AnalysisStatus::AuthenticationFailed
                        | AnalysisStatus::MissingKeys
                        | AnalysisStatus::Limited
                        | AnalysisStatus::Unsupported
                ) {
                    result.status = status;
                    result.error = error;
                }
                for side in 0..2 {
                    consume(&mut self.plaintext[side], plain_consumed[side]);
                }
            }
            (result, std::array::from_fn(|side| input[side].bytes.len()))
        } else if self.protocol.is_empty() {
            return self.snapshot();
        } else {
            (
                Analysis {
                    status: AnalysisStatus::Unsupported,
                    ..Default::default()
                },
                std::array::from_fn(|side| input[side].bytes.len()),
            )
        };
        self.status = analysis.status;
        self.error = analysis.error;
        for message in analysis.messages {
            self.retain(message);
        }
        for side in 0..2 {
            let d = &mut self.directions[side];
            let n = consumed[side].min(d.buffer.bytes.len());
            if n == 0 {
                continue;
            }
            let mut sources = d.buffer.spans(n, d.buffer.bytes.len() - n);
            for s in &mut sources {
                s.buffer_offset = s.buffer_offset.saturating_sub(n);
            }
            d.buffer.sources = sources;
            d.buffer.bytes = Arc::from(&d.buffer.bytes[n..]);
            d.consumed += n as u64;
            d.buffer.stream_offset = d.consumed;
        }
        self.snapshot()
    }
    pub fn snapshot(&self) -> Analysis {
        Analysis {
            messages: self
                .order
                .iter()
                .filter_map(|key| self.retained.get(key).map(|(m, _)| m.clone()))
                .collect(),
            status: self.status,
            error: self.error.clone(),
            estimated_bytes: self.retained_bytes,
        }
    }
    pub fn last_seen(&self) -> u64 {
        self.last_seen
    }
    pub fn take_updates(&mut self) -> Vec<Message> {
        std::mem::take(&mut self.updates)
    }
}
fn consume(input: &mut Input, n: usize) {
    let n = n.min(input.bytes.len());
    let mut sources = input.spans(n, input.bytes.len() - n);
    for s in &mut sources {
        s.buffer_offset = s.buffer_offset.saturating_sub(n);
    }
    input.sources = sources;
    input.bytes = Arc::from(&input.bytes[n..]);
    input.stream_offset += n as u64;
}
