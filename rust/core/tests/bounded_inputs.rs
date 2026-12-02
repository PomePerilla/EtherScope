use etherscope_core::{
    application::{self, tls::KeyLog, Input},
    file::{CaptureReader, RawPacket},
    filter, packet,
};
use std::{
    io::Cursor,
    sync::{atomic::AtomicBool, Arc},
};
fn next(seed: &mut u64) -> u8 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed as u8
}
#[test]
fn generated_frames_files_and_application_inputs_are_total() {
    let mut seed = 0xa7e6_88e9_c39d_16ab;
    let cancel = AtomicBool::new(false);
    let keys = KeyLog::default();
    for case in 0..12000 {
        let n = (u16::from_be_bytes([next(&mut seed), next(&mut seed)]) as usize) % 2048;
        let mut bytes: Vec<_> = (0..n).map(|_| next(&mut seed)).collect();
        if n >= 14 && case % 3 == 0 {
            bytes[12] = 0x86;
            bytes[13] = 0xdd;
        } else if n >= 14 && case % 3 == 1 {
            bytes[12] = 8;
            bytes[13] = 0;
        }
        let raw = RawPacket {
            bytes: Arc::<[u8]>::from(bytes.as_slice()).into(),
            timestamp_ns: 0,
            timestamp_valid: true,
            original_length: n as u32,
            interface_id: 0,
            link_type: if case % 4 == 0 { 0 } else { 1 },
            interface_info: None,
        };
        let p = packet::decode(raw, case);
        assert!(p.fields.len() <= 32);
        let input = Input {
            bytes: Arc::from(bytes.as_slice()),
            start_known: true,
            end_known: case % 2 == 0,
            ..Default::default()
        };
        let dns = application::dns::decode(&input, 0, n);
        assert!(dns.messages.iter().map(|m| m.fields.len()).sum::<usize>() <= 4096);
        let _ = application::tls::decode(&[input.clone(), Input::default()], &keys, &cancel);
        let _ = application::http::decode(&[input.clone(), Input::default()], &cancel);
        // A valid HTTP/2 envelope routes arbitrary HPACK encodings through all guards.
        let mut h2 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0".to_vec();
        h2.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8, 1, 4, 0, 0, 0, 1]);
        h2.extend_from_slice(&bytes);
        let input = Input {
            bytes: h2.into(),
            start_known: true,
            ..Default::default()
        };
        let _ = application::http2::decode(&[input, Input::default()], &cancel);
        if let Ok(mut file) = CaptureReader::new(Cursor::new(bytes)) {
            for _ in 0..4 {
                if !matches!(file.next_packet(), Ok(Some(_))) {
                    break;
                }
            }
        }
    }
}
#[test]
fn expression_parser_is_total_for_generated_unicode_and_escapes() {
    let mut seed = 1811;
    for _ in 0..30000 {
        let len = next(&mut seed) as usize;
        let text: String = (0..len)
            .map(|_| {
                let b = next(&mut seed);
                if b % 31 == 0 {
                    '址'
                } else {
                    b as char
                }
            })
            .collect();
        let _ = filter::compile(&text);
    }
}
