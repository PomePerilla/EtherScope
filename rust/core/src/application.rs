//! Bounded passive application decoding. All offsets refer to the attached buffer.
pub mod dns;
pub mod http;
pub mod http2;
pub mod stream;
pub mod tls;

use crate::{tcp::StreamResult, AnalysisStatus};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::BTreeSet,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
pub const INPUT_LIMIT: usize = 4 * 1024 * 1024;
pub const RESULT_LIMIT: usize = 2 * 1024 * 1024;
pub const HEADER_LIMIT: usize = 64 * 1024;
pub const FIELD_LIMIT: usize = 4096;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DataSource {
    #[default]
    Original,
    Reassembled,
    Decrypted,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceSpan {
    #[serde(with = "crate::decimal")]
    pub packet_id: u64,
    pub raw_offset: usize,
    pub length: usize,
    pub buffer_offset: usize,
    pub buffer_length: usize,
}
#[derive(Clone, Debug, Default)]
pub struct Input {
    pub bytes: Arc<[u8]>,
    pub sources: Vec<SourceSpan>,
    pub direction: usize,
    pub source: DataSource,
    pub start_known: bool,
    pub end_known: bool,
    pub incomplete: bool,
    pub stream_offset: u64,
}
#[derive(Clone, Debug, Serialize)]
pub struct Field {
    pub name: String,
    pub key: String,
    pub value: Value,
    pub offset: usize,
    pub length: usize,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    pub key: String,
    pub protocol: String,
    pub summary: String,
    pub direction: usize,
    pub stream_id: u32,
    pub source: DataSource,
    pub status: AnalysisStatus,
    #[serde(skip)]
    pub bytes: Arc<[u8]>,
    pub offset: usize,
    pub length: usize,
    pub stream_offset: String,
    pub sources: Vec<SourceSpan>,
    pub fields: Vec<Field>,
}
impl Message {
    pub fn new(input: &Input, protocol: &str, offset: usize, length: usize) -> Self {
        let position = input.stream_offset.saturating_add(offset as u64);
        Self {
            key: String::new(),
            protocol: protocol.into(),
            summary: String::new(),
            direction: input.direction,
            stream_id: 0,
            source: input.source,
            status: AnalysisStatus::Complete,
            bytes: input.bytes.clone(),
            offset,
            length,
            stream_offset: position.to_string(),
            sources: input.spans(offset, length),
            fields: vec![],
        }
    }
    pub fn field(
        &mut self,
        name: &str,
        key: &str,
        value: impl Into<Value>,
        offset: usize,
        length: usize,
    ) -> ParseResult<()> {
        if self.fields.len() >= FIELD_LIMIT {
            return Err(ParseError::limited("Application field limit reached"));
        }
        self.fields.push(Field {
            name: name.into(),
            key: key.into(),
            value: value.into(),
            offset,
            length,
        });
        Ok(())
    }
    pub fn finalize(&mut self) {
        if !self.key.is_empty() {
            return;
        }
        let packet = if self.source == DataSource::Original {
            self.sources.first().map_or(0, |s| s.packet_id)
        } else {
            0
        };
        self.key = format!(
            "{}:{:?}:{}:{}:{}:{}",
            self.protocol, self.source, self.direction, self.stream_id, self.stream_offset, packet
        );
    }
}
impl Input {
    pub fn spans(&self, offset: usize, length: usize) -> Vec<SourceSpan> {
        let end = offset.saturating_add(length);
        self.sources
            .iter()
            .filter_map(|s| {
                if self.source == DataSource::Decrypted {
                    let n = if s.buffer_length == 0 {
                        s.length
                    } else {
                        s.buffer_length
                    };
                    let begin = offset.max(s.buffer_offset);
                    let stop = end.min(s.buffer_offset.saturating_add(n));
                    return (begin < stop).then(|| SourceSpan {
                        buffer_offset: begin,
                        buffer_length: stop - begin,
                        ..s.clone()
                    });
                }
                let start = offset.max(s.buffer_offset);
                let stop = end.min(s.buffer_offset.saturating_add(s.length));
                (start < stop).then(|| SourceSpan {
                    packet_id: s.packet_id,
                    raw_offset: s.raw_offset + start - s.buffer_offset,
                    length: stop - start,
                    buffer_offset: start,
                    buffer_length: 0,
                })
            })
            .collect()
    }
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Analysis {
    pub messages: Vec<Message>,
    pub status: AnalysisStatus,
    pub error: String,
    pub estimated_bytes: usize,
}
impl Default for Analysis {
    fn default() -> Self {
        Self {
            messages: vec![],
            status: AnalysisStatus::Complete,
            error: String::new(),
            estimated_bytes: 0,
        }
    }
}
impl Analysis {
    pub fn append(&mut self, mut message: Message) -> ParseResult<()> {
        if self.messages.len() >= 1024
            || self.messages.iter().map(|m| m.fields.len()).sum::<usize>() + message.fields.len()
                > FIELD_LIMIT
        {
            return Err(ParseError::limited("Application result limit reached"));
        }
        message.finalize();
        self.messages.push(message);
        let mut buffers = BTreeSet::new();
        let mut size = 0usize;
        for m in &self.messages {
            if buffers.insert(m.bytes.as_ptr() as usize) {
                size = size.saturating_add(m.bytes.len());
            }
            size = size.saturating_add(256 + m.key.len() + m.summary.len() + m.sources.len() * 48);
            for f in &m.fields {
                size = size
                    .saturating_add(96 + f.name.len() + f.key.len() + f.value.to_string().len());
            }
        }
        self.estimated_bytes = size;
        if size > RESULT_LIMIT {
            self.messages.pop();
            return Err(ParseError::limited("Application result limit reached"));
        }
        Ok(())
    }
    pub fn failure(&mut self, error: ParseError) {
        self.status = error.status;
        self.error = error.message;
    }
    pub fn merge(&mut self, other: Analysis) {
        for m in other.messages {
            if let Err(e) = self.append(m) {
                self.failure(e);
                break;
            }
        }
        if other.status != AnalysisStatus::Complete {
            self.status = other.status;
            self.error = other.error;
        }
    }
}
#[derive(Debug)]
pub struct ParseError {
    pub status: AnalysisStatus,
    pub message: String,
}
impl ParseError {
    pub fn incomplete(message: &str) -> Self {
        Self {
            status: AnalysisStatus::Incomplete,
            message: message.into(),
        }
    }
    pub fn limited(message: &str) -> Self {
        Self {
            status: AnalysisStatus::Limited,
            message: message.into(),
        }
    }
}
pub type ParseResult<T> = Result<T, ParseError>;
pub(super) fn slice(data: &[u8], at: usize, n: usize) -> ParseResult<&[u8]> {
    data.get(
        at..at
            .checked_add(n)
            .ok_or_else(|| ParseError::incomplete("Invalid length"))?,
    )
    .ok_or_else(|| ParseError::incomplete("Incomplete application data"))
}
pub(super) fn be(data: &[u8], at: usize, n: usize) -> ParseResult<u64> {
    Ok(slice(data, at, n)?
        .iter()
        .fold(0u64, |a, b| (a << 8) | u64::from(*b)))
}
pub(super) fn check_cancel(cancel: &AtomicBool) -> ParseResult<()> {
    if cancel.load(Ordering::Relaxed) {
        Err(ParseError::incomplete("Analysis cancelled"))
    } else {
        Ok(())
    }
}

pub fn stream_inputs(stream: &StreamResult) -> [Input; 2] {
    std::array::from_fn(|side| {
        let d = &stream.directions[side];
        let mut bytes = Vec::new();
        let mut sources = vec![];
        let mut gap = false;
        for b in &d.blocks {
            if b.bytes.is_empty() {
                gap = true;
                break;
            }
            if bytes.len() + b.bytes.len() > INPUT_LIMIT / 2 {
                gap = true;
                break;
            }
            sources.push(SourceSpan {
                packet_id: b.packet_id.parse().unwrap_or(0),
                raw_offset: b.raw_offset,
                length: b.bytes.len(),
                buffer_offset: bytes.len(),
                buffer_length: 0,
            });
            bytes.extend_from_slice(&b.bytes);
        }
        Input {
            bytes: bytes.into(),
            sources,
            direction: side,
            source: DataSource::Reassembled,
            start_known: d.start_known && !d.prefix_missing,
            end_known: !d.suffix_missing && !gap,
            incomplete: gap || d.limited || d.boundary_conflict || stream.cache_partial,
            stream_offset: 0,
        }
    })
}

pub fn analyze_stream(
    inputs: &[Input; 2],
    ports: [u16; 2],
    keys: &tls::KeyLog,
    cancel: &AtomicBool,
) -> Analysis {
    let first = inputs.iter().find(|i| !i.bytes.is_empty());
    let Some(first) = first else {
        return Analysis::default();
    };
    if first.bytes.first() == Some(&22) || ports.contains(&443) {
        let mut tls = tls::decode(inputs, keys, cancel);
        if tls.decrypted {
            let app = if tls.alpn == "h2" {
                http2::decode(&tls.plaintext, cancel)
            } else {
                http::decode(&tls.plaintext, cancel)
            };
            tls.analysis.merge(app);
        }
        return tls.analysis;
    }
    if ports.contains(&53) {
        let mut result = Analysis::default();
        for input in inputs {
            let mut at = 0;
            while at + 2 <= input.bytes.len() {
                if let Err(e) = check_cancel(cancel) {
                    result.failure(e);
                    return result;
                }
                let len = u16::from_be_bytes([input.bytes[at], input.bytes[at + 1]]) as usize;
                if len < 12 || at + 2 + len > input.bytes.len() {
                    result.failure(ParseError::incomplete("Incomplete DNS message"));
                    break;
                }
                result.merge(dns::decode(input, at + 2, len));
                at += 2 + len;
            }
        }
        return result;
    }
    if inputs
        .iter()
        .any(|i| i.bytes.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
    {
        return http2::decode(inputs, cancel);
    }
    if ports.contains(&80)
        || first.bytes.starts_with(b"HTTP/")
        || first.bytes.starts_with(b"GET ")
        || first.bytes.starts_with(b"POST ")
        || first.bytes.starts_with(b"HEAD ")
    {
        return http::decode(inputs, cancel);
    }
    Analysis {
        status: AnalysisStatus::Unsupported,
        ..Default::default()
    }
}
