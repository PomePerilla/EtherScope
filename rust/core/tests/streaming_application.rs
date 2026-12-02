use etherscope_core::{
    application::{self, stream::Stream, tls::KeyLog},
    file::RawPacket,
    packet::{self, Packet},
    tcp::Conversations,
    AnalysisStatus,
};
use std::sync::{atomic::AtomicBool, Arc};
fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in bytes.chunks(2) {
        sum += u32::from(pair[0]) * 256 + u32::from(*pair.get(1).unwrap_or(&0));
    }
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    !(sum as u16)
}
pub fn frame(id: u64, flags: u8, seq: u32, ack: u32, side: usize, payload: &[u8]) -> Packet {
    let mut bytes = vec![0u8; 54 + payload.len()];
    bytes[12..14].copy_from_slice(&[8, 0]);
    bytes[14] = 0x45;
    bytes[16..18].copy_from_slice(&((40 + payload.len()) as u16).to_be_bytes());
    bytes[22] = 64;
    bytes[23] = 6;
    let (src, dst, sp, dp) = if side == 0 {
        ([192, 0, 2, 1], [192, 0, 2, 2], 50000u16, 80u16)
    } else {
        ([192, 0, 2, 2], [192, 0, 2, 1], 80u16, 50000u16)
    };
    bytes[26..30].copy_from_slice(&src);
    bytes[30..34].copy_from_slice(&dst);
    bytes[34..36].copy_from_slice(&sp.to_be_bytes());
    bytes[36..38].copy_from_slice(&dp.to_be_bytes());
    bytes[38..42].copy_from_slice(&seq.to_be_bytes());
    bytes[42..46].copy_from_slice(&ack.to_be_bytes());
    bytes[46] = 0x50;
    bytes[47] = flags;
    bytes[48..50].copy_from_slice(&65535u16.to_be_bytes());
    bytes[54..].copy_from_slice(payload);
    let ip = checksum(&bytes[14..34]);
    bytes[24..26].copy_from_slice(&ip.to_be_bytes());
    let mut pseudo = bytes[26..34].to_vec();
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    pseudo.extend_from_slice(&bytes[34..]);
    let tcp = checksum(&pseudo);
    bytes[50..52].copy_from_slice(&tcp.to_be_bytes());
    let length = bytes.len() as u32;
    packet::decode(
        RawPacket {
            bytes: bytes.into(),
            timestamp_ns: id as i64 * 1000000,
            timestamp_valid: true,
            original_length: length,
            interface_id: 0,
            link_type: 1,
            interface_info: None,
        },
        id,
    )
}
#[test]
fn bounded_stream_survives_packet_eviction_and_sequence_wrap() {
    let mut conversations = Conversations::default();
    let mut stream = Stream::default();
    let keys = KeyLog::default();
    let cancel = AtomicBool::new(false);
    let mut packets = vec![];
    let mut seq = u32::MAX - 120;
    let mut peer = 500;
    for mut p in [
        frame(1, 2, seq.wrapping_sub(1), 0, 0, b""),
        frame(2, 18, 499, seq, 1, b""),
        frame(3, 16, seq, 500, 0, b""),
    ] {
        conversations.observe(&mut p);
        packets.push(Arc::new(p));
    }
    let mut id = 4;
    let mut result = application::Analysis::default();
    for round in 0..3200 {
        let request = format!(
            "GET /{round} HTTP/1.1\r\nHost: persistent.example\r\n{}\r\n",
            if round % 100 == 0 {
                format!("X-Padding: {}\r\n", "p".repeat(6000))
            } else {
                String::new()
            }
        );
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        for mut p in [
            frame(id, 24, seq, peer, 0, request.as_bytes()),
            frame(
                id + 1,
                24,
                peer,
                seq.wrapping_add(request.len() as u32),
                1,
                response,
            ),
        ] {
            conversations.observe(&mut p);
            packets.push(Arc::new(p));
        }
        id += 2;
        seq = seq.wrapping_add(request.len() as u32);
        peer = peer.wrapping_add(response.len() as u32);
        if round % 50 == 49 {
            let c = conversations.items().back().unwrap();
            result = stream.update(c, &packets, &keys, &cancel);
            assert_eq!(result.status, AnalysisStatus::Complete, "{}", result.error);
            packets.clear();
        }
    }
    assert!(result.messages.iter().any(|m| m.summary.contains("/3199 ")));
    assert!(result.messages.len() <= 1024);
    assert!(result.estimated_bytes <= 2 * 1024 * 1024);
    let last = result.messages.last().unwrap();
    assert!(last.stream_offset.parse::<u64>().unwrap() > 100000);
    for m in &result.messages {
        assert_eq!(m.offset, 0);
        assert!(m
            .fields
            .iter()
            .all(|f| f.offset + f.length <= m.bytes.len()));
    }
}
#[test]
fn out_of_order_and_partial_body_keep_message_identity() {
    let mut c = Conversations::default();
    let mut stream = Stream::default();
    let k = KeyLog::default();
    let cancel = AtomicBool::new(false);
    let mut packets = vec![];
    for mut p in [frame(1, 2, 99, 0, 0, b""), frame(2, 18, 499, 100, 1, b"")] {
        c.observe(&mut p);
        packets.push(Arc::new(p));
    }
    let first = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nab";
    for mut p in [
        frame(3, 24, 120, 500, 0, &first[20..]),
        frame(4, 24, 100, 500, 0, &first[..20]),
    ] {
        c.observe(&mut p);
        packets.push(Arc::new(p));
    }
    let r = stream.update(c.items().back().unwrap(), &packets, &k, &cancel);
    assert_eq!(r.status, AnalysisStatus::Incomplete);
    let key = r.messages[0].key.clone();
    let mut p = frame(5, 24, 100 + first.len() as u32, 500, 0, b"cde");
    c.observe(&mut p);
    let r = stream.update(c.items().back().unwrap(), &[Arc::new(p)], &k, &cancel);
    assert_eq!(r.status, AnalysisStatus::Complete);
    assert_eq!(r.messages.len(), 1);
    assert_eq!(r.messages[0].key, key);
    assert!(r.messages[0].bytes.ends_with(b"abcde"));
}
#[test]
fn http2_preface_split_across_tcp_packets_is_not_http1() {
    let mut c = Conversations::default();
    let mut stream = Stream::default();
    let k = KeyLog::default();
    let cancel = AtomicBool::new(false);
    let mut initial = vec![];
    for mut p in [frame(1, 2, 99, 0, 0, b""), frame(2, 18, 499, 100, 1, b"")] {
        c.observe(&mut p);
        initial.push(Arc::new(p));
    }
    stream.update(c.items().back().unwrap(), &initial, &k, &cancel);
    let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    bytes.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(&[0, 0, 3, 1, 5, 0, 0, 0, 1, 0x82, 0x86, 0x84]);
    let mut result = application::Analysis::default();
    for (i, byte) in bytes.iter().enumerate() {
        let mut p = frame(i as u64 + 3, 24, 100 + i as u32, 500, 0, &[*byte]);
        c.observe(&mut p);
        result = stream.update(c.items().back().unwrap(), &[Arc::new(p)], &k, &cancel);
    }
    assert_eq!(result.status, AnalysisStatus::Complete, "{}", result.error);
    assert_eq!(result.messages.len(), 2);
    assert!(result.messages.iter().all(|m| m.protocol == "HTTP2"));
}
