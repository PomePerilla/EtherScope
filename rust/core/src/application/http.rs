use super::*;
use std::collections::VecDeque;
#[derive(Default)]
pub struct State {
    requests: VecDeque<(String, usize)>,
    queued_through: Option<u64>,
    request_number: usize,
    client: Option<usize>,
}
impl State {
    fn register(&mut self, input: &Input, at: usize, method: String) -> ParseResult<()> {
        let position = input.stream_offset + at as u64;
        if self.queued_through.is_none_or(|last| position > last) {
            if self.requests.len() >= 1024 {
                return Err(ParseError::limited("HTTP request queue limit reached"));
            }
            self.request_number += 1;
            self.requests.push_back((method, self.request_number));
            self.queued_through = Some(position);
        }
        Ok(())
    }
}
fn find(data: &[u8], at: usize, needle: &[u8]) -> Option<usize> {
    data.get(at..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|n| at + n)
}
fn text(data: &[u8], at: usize, len: usize) -> ParseResult<&str> {
    std::str::from_utf8(slice(data, at, len)?)
        .map_err(|_| ParseError::incomplete("Invalid HTTP header text"))
}
fn token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}
fn number(value: &str, radix: u32) -> ParseResult<usize> {
    if value.is_empty()
        || !value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && (radix == 16 || c.is_ascii_digit()))
    {
        return Err(ParseError::incomplete("Invalid HTTP length"));
    }
    usize::from_str_radix(value, radix).map_err(|_| ParseError::incomplete("Invalid HTTP length"))
}
fn chunks(data: &[u8], mut at: usize) -> ParseResult<usize> {
    loop {
        let end = find(data, at, b"\r\n")
            .ok_or_else(|| ParseError::incomplete("Incomplete HTTP chunk"))?;
        if end - at > HEADER_LIMIT {
            return Err(ParseError::limited("HTTP chunk line exceeds limit"));
        }
        let line = text(data, at, end - at)?;
        let n = number(line.split(';').next().unwrap_or("").trim(), 16)?;
        at = end + 2;
        if n == 0 {
            let start = at;
            let mut count = 0;
            loop {
                let end = find(data, at, b"\r\n")
                    .ok_or_else(|| ParseError::incomplete("Incomplete HTTP trailers"))?;
                count += 1;
                if end - start > HEADER_LIMIT || count > 256 {
                    return Err(ParseError::limited("HTTP trailer limit reached"));
                }
                if end == at {
                    return Ok(at + 2);
                }
                let line = text(data, at, end - at)?;
                let (name, _) = line
                    .split_once(':')
                    .ok_or_else(|| ParseError::incomplete("Invalid HTTP trailer"))?;
                if !token(name) {
                    return Err(ParseError::incomplete("Invalid HTTP trailer"));
                }
                at = end + 2;
            }
        }
        slice(data, at, n)?;
        at = at
            .checked_add(n)
            .ok_or_else(|| ParseError::incomplete("Invalid HTTP chunk length"))?;
        if slice(data, at, 2)? != b"\r\n" {
            return Err(ParseError::incomplete("Invalid HTTP chunk delimiter"));
        }
        at += 2;
    }
}
fn direction(
    input: &Input,
    response: bool,
    state: &mut State,
    result: &mut Analysis,
    cancel: &AtomicBool,
    consumed: &mut usize,
) -> ParseResult<()> {
    let bytes = &input.bytes;
    let mut at = 0;
    if !input.start_known && !bytes.is_empty() {
        return Err(ParseError::incomplete("HTTP stream start is unavailable"));
    }
    while at < bytes.len() {
        check_cancel(cancel)?;
        let Some(header_end) = find(bytes, at, b"\r\n\r\n") else {
            return Err(if bytes.len() - at > HEADER_LIMIT {
                ParseError::limited("HTTP header limit reached")
            } else {
                ParseError::incomplete("Incomplete HTTP headers")
            });
        };
        if header_end - at + 4 > HEADER_LIMIT {
            return Err(ParseError::limited("HTTP header limit reached"));
        }
        let line_end = find(bytes, at, b"\r\n")
            .ok_or_else(|| ParseError::incomplete("Incomplete HTTP line"))?;
        let line = text(bytes, at, line_end - at)?;
        let mut m = Message::new(input, "HTTP", at, 0);
        m.summary = line.into();
        let mut status = 0usize;
        let mut method = String::new();
        if response {
            if !(line.starts_with("HTTP/1.0 ") || line.starts_with("HTTP/1.1 "))
                || line.len() < 12
                || (line.len() > 12 && line.as_bytes()[12] != b' ')
            {
                return Err(ParseError::incomplete("Invalid HTTP response line"));
            }
            status = number(&line[9..12], 10)?;
            if !(100..=999).contains(&status) {
                return Err(ParseError::incomplete("Invalid HTTP status"));
            }
            m.field("Status", "http.response.code", status, at + 9, 3)?;
            if let Some((request, index)) = state.requests.front() {
                method = request.clone();
                m.field("Request", "http.request.number", *index, at, 0)?;
            }
        } else {
            let first = line
                .find(' ')
                .ok_or_else(|| ParseError::incomplete("Invalid HTTP request line"))?;
            let last = line.rfind(' ').unwrap();
            if first == last
                || !token(&line[..first])
                || !matches!(&line[last + 1..], "HTTP/1.0" | "HTTP/1.1")
            {
                return Err(ParseError::incomplete("Invalid HTTP request line"));
            }
            method = line[..first].into();
            m.field("Method", "http.request.method", method.clone(), at, first)?;
            m.field(
                "Target",
                "http.request.uri",
                &line[first + 1..last],
                at + first + 1,
                last - first - 1,
            )?;
        }
        let mut content_length = None;
        let mut encoding = String::new();
        let mut cursor = line_end + 2;
        let mut headers = 0;
        while cursor < header_end {
            let end = find(bytes, cursor, b"\r\n")
                .ok_or_else(|| ParseError::incomplete("Incomplete HTTP header"))?;
            let line = text(bytes, cursor, end - cursor)?;
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| ParseError::incomplete("Invalid HTTP header"))?;
            headers += 1;
            if headers > 256 {
                return Err(ParseError::limited("HTTP header limit reached"));
            }
            if !token(name) {
                return Err(ParseError::incomplete("Invalid HTTP header name"));
            }
            let name = name.to_ascii_lowercase();
            let value = value.trim_matches([' ', '\t']);
            if value.bytes().any(|c| (c < 32 && c != 9) || c == 127) {
                return Err(ParseError::incomplete("Invalid HTTP header value"));
            }
            let pos = cursor + line.find(':').unwrap() + 1;
            let leading = bytes[pos..end]
                .iter()
                .take_while(|c| **c == b' ' || **c == b'\t')
                .count();
            let key = if name == "host" {
                "http.host".into()
            } else {
                format!("http.header.{name}")
            };
            m.field(&name, &key, value, pos + leading, value.len())?;
            if name == "content-length" {
                let n = number(value, 10)?;
                if content_length.is_some_and(|old| old != n) {
                    return Err(ParseError::incomplete("Conflicting HTTP content lengths"));
                }
                content_length = Some(n);
            }
            if name == "transfer-encoding" {
                if !encoding.is_empty() {
                    encoding.push(',');
                }
                encoding.push_str(&value.to_ascii_lowercase());
            }
            cursor = end + 2;
        }
        cursor = header_end + 4;
        let empty = response
            && ((100..200).contains(&status)
                || matches!(status, 204 | 304)
                || method == "HEAD"
                || (method == "CONNECT" && (200..300).contains(&status)));
        if !encoding.is_empty() && content_length.is_some() {
            return Err(ParseError::incomplete("Conflicting HTTP body framing"));
        }
        let body = (|| -> ParseResult<usize> {
            if empty {
                return Ok(cursor);
            }
            if !encoding.is_empty() {
                if encoding.rsplit(',').next().unwrap_or("").trim() == "chunked" {
                    return chunks(bytes, cursor);
                }
                if response && input.end_known {
                    return Ok(bytes.len());
                }
                return Err(ParseError::incomplete("Unsupported HTTP transfer framing"));
            }
            if let Some(n) = content_length {
                slice(bytes, cursor, n)?;
                return Ok(cursor + n);
            }
            if response {
                if !input.end_known {
                    return Err(ParseError::incomplete("HTTP body awaits connection close"));
                }
                return Ok(bytes.len());
            }
            Ok(cursor)
        })();
        let end = match body {
            Ok(e) => e,
            Err(e) => {
                m.length = bytes.len() - at;
                m.status = AnalysisStatus::Incomplete;
                m.sources = input.spans(at, m.length);
                result.append(m)?;
                if !response {
                    state.register(input, at, method)?;
                }
                return Err(e);
            }
        };
        m.length = end - at;
        m.sources = input.spans(at, m.length);
        result.append(m)?;
        if !response {
            state.register(input, at, method.clone())?;
        } else if (status >= 200 || status == 101) && !state.requests.is_empty() {
            state.requests.pop_front();
        }
        at = end;
        *consumed = at;
        if response && (status == 101 || (method == "CONNECT" && (200..300).contains(&status))) {
            break;
        }
    }
    if input.incomplete {
        return Err(ParseError::incomplete("HTTP stream contains missing data"));
    }
    Ok(())
}
pub fn decode(input: &[Input; 2], cancel: &AtomicBool) -> Analysis {
    decode_incremental(input, &mut State::default(), cancel).0
}
pub fn decode_incremental(
    input: &[Input; 2],
    state: &mut State,
    cancel: &AtomicBool,
) -> (Analysis, [usize; 2]) {
    if input.iter().all(|i| i.bytes.is_empty()) {
        return (Analysis::default(), [0; 2]);
    }
    let mut result = Analysis::default();
    let mut consumed = [0; 2];
    let client = *state.client.get_or_insert_with(|| {
        if input[0].bytes.starts_with(b"HTTP/")
            || input[0].bytes.is_empty() && !input[1].bytes.starts_with(b"HTTP/")
        {
            1
        } else {
            0
        }
    });
    if let Err(e) = direction(
        &input[client],
        false,
        state,
        &mut result,
        cancel,
        &mut consumed[client],
    ) {
        result.failure(e);
    }
    if let Err(e) = direction(
        &input[1 - client],
        true,
        state,
        &mut result,
        cancel,
        &mut consumed[1 - client],
    ) {
        result.failure(e);
    }
    (result, consumed)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn input(bytes: &[u8], side: usize) -> Input {
        Input {
            bytes: Arc::from(bytes),
            direction: side,
            start_known: true,
            end_known: true,
            ..Default::default()
        }
    }
    #[test]
    fn pipelined_head_and_chunked() {
        let i=[input(b"HEAD /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n",0),input(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX: a\r\n\r\n",1)];
        let r = decode(&i, &AtomicBool::new(false));
        assert_eq!(r.status, AnalysisStatus::Complete);
        assert_eq!(r.messages.len(), 4);
    }
    #[test]
    fn incomplete_body_preserves_headers_and_identity() {
        let i = [
            input(b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab", 0),
            Input::default(),
        ];
        let r = decode(&i, &AtomicBool::new(false));
        assert_eq!(r.status, AnalysisStatus::Incomplete);
        assert_eq!(r.messages.len(), 1);
        let key = r.messages[0].key.clone();
        let j = [
            input(b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nabcde", 0),
            Input::default(),
        ];
        assert_eq!(decode(&j, &AtomicBool::new(false)).messages[0].key, key);
    }
    #[test]
    fn reject_smuggled_framing() {
        for h in [
            "Content-Length: 2\r\nContent-Length: 3",
            "Content-Length: 2\r\nTransfer-Encoding: chunked",
        ] {
            let b = format!("POST / HTTP/1.1\r\n{h}\r\n\r\nabc");
            assert_eq!(
                decode(
                    &[input(b.as_bytes(), 0), Input::default()],
                    &AtomicBool::new(false)
                )
                .status,
                AnalysisStatus::Incomplete
            );
        }
    }
}
