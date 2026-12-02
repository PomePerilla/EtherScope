use etherscope_core::{
    application::{
        self,
        tls::{self, KeyLog},
        Input, SourceSpan,
    },
    AnalysisStatus,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{atomic::AtomicBool, Arc},
};
fn bytes(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}
#[test]
fn openssl_keyupdate_fixtures_and_single_byte_updates() {
    let mut lines = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/tls/keyupdate.txt"
    ))
    .lines();
    let cancel = AtomicBool::new(false);
    while let Some(suite) = lines.next() {
        let suite: u16 = suite.parse().unwrap();
        let data = [bytes(lines.next().unwrap()), bytes(lines.next().unwrap())];
        let mut input: [Input; 2] = Default::default();
        let mut records = BTreeMap::new();
        for side in 0..2 {
            let count: usize = lines.next().unwrap().parse().unwrap();
            for _ in 0..count {
                let n: Vec<usize> = lines
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .map(|s| s.parse().unwrap())
                    .collect();
                let source = SourceSpan {
                    packet_id: n[0] as u64,
                    raw_offset: n[1],
                    length: n[2],
                    buffer_offset: n[3],
                    buffer_length: 0,
                };
                records.insert(source.packet_id, (side, source.clone()));
                input[side].sources.push(source);
            }
            input[side].bytes = data[side].clone().into();
            input[side].direction = side;
            input[side].start_known = true;
            input[side].end_known = true;
        }
        let mut keylog = String::new();
        for line in lines.by_ref() {
            if line == "END" {
                break;
            }
            keylog.push_str(line);
            keylog.push('\n');
        }
        let mut keys = KeyLog::default();
        keys.append(&keylog).unwrap();
        let whole = tls::decode(&input, &keys, &cancel);
        assert_eq!(
            whole.analysis.status,
            AnalysisStatus::Complete,
            "{suite}: {}",
            whole.analysis.error
        );
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let expected = [request.as_slice(), request.as_slice()].concat();
        assert_eq!(whole.plaintext[0].bytes.as_ref(), expected);
        let mut incremental = tls::Stream::default();
        let mut append_stream = tls::Stream::default();
        let mut appended_plaintext: [Vec<u8>; 2] = Default::default();
        let mut appended_messages = BTreeSet::new();
        let mut partial: [Input; 2] = std::array::from_fn(|side| Input {
            direction: side,
            start_known: true,
            ..Default::default()
        });
        let mut result = None;
        for (_, (side, source)) in records {
            for n in 1..=source.length {
                let mut parts: [Input; 2] = std::array::from_fn(|side| Input {
                    direction: side,
                    start_known: true,
                    ..Default::default()
                });
                parts[side].bytes =
                    Arc::from(&data[side][source.buffer_offset + n - 1..source.buffer_offset + n]);
                parts[side].sources = vec![SourceSpan {
                    packet_id: source.packet_id,
                    raw_offset: source.raw_offset + n - 1,
                    length: 1,
                    buffer_offset: 0,
                    buffer_length: 0,
                }];
                let delta = append_stream.append(&parts, &keys, &cancel);
                for side in 0..2 {
                    appended_plaintext[side].extend_from_slice(&delta.plaintext[side].bytes);
                }
                for message in delta.analysis.messages {
                    assert!(appended_messages.insert(message.key));
                }
                let end = source.buffer_offset + n;
                partial[side].bytes = Arc::from(&data[side][..end]);
                partial[side].sources = input[side].spans(0, end);
                result = Some(incremental.update(&partial, &keys, &cancel));
            }
        }
        let result = result.unwrap();
        assert_eq!(
            result.analysis.status,
            AnalysisStatus::Complete,
            "suite {suite}: {}",
            result.analysis.error
        );
        for side in 0..2 {
            assert_eq!(
                appended_plaintext[side],
                whole.plaintext[side].bytes.as_ref()
            );
            assert_eq!(result.plaintext[side].bytes, whole.plaintext[side].bytes);
        }
        assert_eq!(
            result.analysis.messages.len(),
            whole.analysis.messages.len()
        );
        let mut unique = BTreeSet::new();
        for m in &result.analysis.messages {
            assert!(unique.insert(&m.key));
            for field in &m.fields {
                assert!(field.offset + field.length <= m.bytes.len());
            }
            for source in &m.sources {
                let logical = if source.buffer_length == 0 {
                    source.length
                } else {
                    source.buffer_length
                };
                assert!(
                    source.buffer_offset + logical <= m.bytes.len(),
                    "{suite}: {}",
                    m.summary
                );
            }
        }
        let http = application::http::decode(&result.plaintext, &cancel);
        assert_eq!(http.messages.len(), 3);
        let mut tampered = input.clone();
        let mut corrupt = tampered[0].bytes.to_vec();
        *corrupt.last_mut().unwrap() ^= 1;
        tampered[0].bytes = corrupt.into();
        assert_eq!(
            tls::decode(&tampered, &keys, &cancel).analysis.status,
            AnalysisStatus::AuthenticationFailed
        );
    }
}
