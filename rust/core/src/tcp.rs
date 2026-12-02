use crate::packet::Packet;
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    net::IpAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Endpoint {
    pub address: IpAddr,
    pub port: u16,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TcpKey {
    pub a: Endpoint,
    pub b: Endpoint,
    pub vlan: Option<u16>,
    pub interface_id: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpState {
    Midstream,
    Handshake,
    Established,
    Closing,
    Closed,
    Reset,
}
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpEventKind {
    Syn,
    SynAck,
    Handshake,
    Fin,
    Reset,
    FinAcknowledged,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpEvent {
    pub packet_id: String,
    pub timestamp_ns: String,
    pub sequence: u32,
    pub acknowledgment: u32,
    pub kind: TcpEventKind,
    pub direction: usize,
    pub timestamp_valid: bool,
}
#[derive(Clone, Copy, Debug, Default)]
struct Syn {
    sequence: u32,
    next: u32,
    time: i64,
    seen: bool,
    timed: bool,
}
#[derive(Clone, Debug)]
pub struct Conversation {
    pub id: u64,
    pub key: TcpKey,
    pub packets: [u64; 2],
    pub wire_bytes: [u64; 2],
    pub payload_bytes: [u64; 2],
    pub first_ns: Option<i64>,
    pub last_ns: Option<i64>,
    pub state: TcpState,
    pub syn_ack_ns: Option<u64>,
    pub handshake_ns: Option<u64>,
    pub syn_repeats: u64,
    pub resets: u64,
    pub events: VecDeque<TcpEvent>,
    pub events_overwritten: u64,
    syn: [Syn; 2],
    syn_ack: Syn,
    initiator: Option<usize>,
    simultaneous: bool,
    handshake: bool,
    fin_next: [Option<u32>; 2],
    fin_acked: [bool; 2],
}
fn endpoints(p: &Packet) -> Option<(Endpoint, Endpoint)> {
    let t = p.meta.tcp.as_ref()?;
    Some((
        Endpoint {
            address: p.meta.source_ip?,
            port: t.source_port,
        },
        Endpoint {
            address: p.meta.destination_ip?,
            port: t.destination_port,
        },
    ))
}
impl Conversation {
    fn event(&mut self, p: &Packet, direction: usize, kind: TcpEventKind) {
        let t = p.meta.tcp.as_ref().unwrap();
        if self.events.len() == 16 {
            self.events.pop_front();
            self.events_overwritten += 1;
        }
        self.events.push_back(TcpEvent {
            packet_id: p.summary.id.to_string(),
            timestamp_ns: p.raw.timestamp_ns.to_string(),
            sequence: t.sequence,
            acknowledgment: t.acknowledgment,
            kind,
            direction,
            timestamp_valid: p.raw.timestamp_valid,
        });
    }
    fn observe(&mut self, p: &Packet, side: usize) {
        let t = p.meta.tcp.as_ref().unwrap();
        let other = 1 - side;
        self.packets[side] += 1;
        self.wire_bytes[side] += p.raw.original_length as u64;
        self.payload_bytes[side] += t.payload_length as u64;
        if p.raw.timestamp_valid {
            self.first_ns = Some(
                self.first_ns
                    .unwrap_or(p.raw.timestamp_ns)
                    .min(p.raw.timestamp_ns),
            );
            self.last_ns = Some(
                self.last_ns
                    .unwrap_or(p.raw.timestamp_ns)
                    .max(p.raw.timestamp_ns),
            );
        }
        if t.flags & 18 == 2 {
            if self.syn[side].seen {
                self.syn_repeats += 1;
            } else {
                self.syn[side] = Syn {
                    sequence: t.sequence,
                    next: t
                        .sequence
                        .wrapping_add(1)
                        .wrapping_add(t.payload_length as u32),
                    time: p.raw.timestamp_ns,
                    seen: true,
                    timed: p.raw.timestamp_valid,
                };
                if self.initiator.is_none() {
                    self.initiator = Some(side)
                } else {
                    self.simultaneous = true;
                }
            }
            self.event(p, side, TcpEventKind::Syn);
        } else if t.flags & 18 == 18 {
            if self.initiator == Some(other)
                && !self.simultaneous
                && t.acknowledgment == self.syn[other].next
                && !self.syn_ack.seen
            {
                self.syn_ack = Syn {
                    sequence: t.sequence,
                    next: t
                        .sequence
                        .wrapping_add(1)
                        .wrapping_add(t.payload_length as u32),
                    time: p.raw.timestamp_ns,
                    seen: true,
                    timed: p.raw.timestamp_valid,
                };
                if self.syn[other].timed
                    && p.raw.timestamp_valid
                    && p.raw.timestamp_ns >= self.syn[other].time
                {
                    self.syn_ack_ns = Some((p.raw.timestamp_ns - self.syn[other].time) as u64);
                }
            }
            self.event(p, side, TcpEventKind::SynAck);
        } else if t.flags & 16 != 0
            && t.flags & 4 == 0
            && self.initiator == Some(side)
            && self.syn_ack.seen
            && !self.simultaneous
            && !self.handshake
            && t.sequence == self.syn[side].next
            && t.acknowledgment == self.syn_ack.next
        {
            self.handshake = true;
            if self.syn_ack_ns.is_some()
                && p.raw.timestamp_valid
                && p.raw.timestamp_ns >= self.syn_ack.time
            {
                self.handshake_ns = Some((p.raw.timestamp_ns - self.syn[side].time) as u64)
            }
            self.event(p, side, TcpEventKind::Handshake);
        }
        if t.flags & 4 != 0 {
            self.resets += 1;
            self.event(p, side, TcpEventKind::Reset);
        } else {
            if t.flags & 16 != 0
                && self.fin_next[other]
                    .is_some_and(|n| t.acknowledgment.wrapping_sub(n) < 0x80000000)
                && !self.fin_acked[other]
            {
                self.fin_acked[other] = true;
                self.event(p, side, TcpEventKind::FinAcknowledged);
            }
            if t.flags & 1 != 0 {
                if self.fin_next[side].is_none() {
                    self.fin_next[side] = Some(
                        t.sequence
                            .wrapping_add(t.payload_length as u32)
                            .wrapping_add(1),
                    );
                }
                self.event(p, side, TcpEventKind::Fin);
            }
        }
        self.state = if self.resets != 0 {
            TcpState::Reset
        } else if self.fin_acked.iter().all(|v| *v) {
            TcpState::Closed
        } else if self.fin_next.iter().any(Option::is_some) {
            TcpState::Closing
        } else if self.handshake {
            TcpState::Established
        } else if self.syn.iter().any(|s| s.seen) || self.syn_ack.seen {
            TcpState::Handshake
        } else {
            TcpState::Midstream
        };
    }
    pub fn starts(&self) -> [Option<u32>; 2] {
        let mut out = self.syn.map(|s| s.seen.then(|| s.sequence.wrapping_add(1)));
        if let Some(side) = self.initiator.filter(|_| self.syn_ack.seen) {
            out[1 - side] = Some(self.syn_ack.sequence.wrapping_add(1));
        }
        out
    }
    pub fn ends(&self) -> [Option<u32>; 2] {
        self.fin_next.map(|v| v.map(|n| n.wrapping_sub(1)))
    }
    pub fn direction(&self, p: &Packet) -> Option<usize> {
        let (src, dst) = endpoints(p)?;
        if src == self.key.a && dst == self.key.b {
            Some(0)
        } else if src == self.key.b && dst == self.key.a {
            Some(1)
        } else {
            None
        }
    }
}
pub struct Conversations {
    items: VecDeque<Conversation>,
    next_id: u64,
    pub overwritten: u64,
    pub skipped: u64,
    pub revision: u64,
}
impl Default for Conversations {
    fn default() -> Self {
        Self {
            items: VecDeque::new(),
            next_id: 1,
            overwritten: 0,
            skipped: 0,
            revision: 0,
        }
    }
}
impl Conversations {
    pub fn items(&self) -> &VecDeque<Conversation> {
        &self.items
    }
    pub fn find(&self, id: u64) -> Option<&Conversation> {
        self.items.iter().find(|c| c.id == id)
    }
    pub fn observe(&mut self, p: &mut Packet) {
        p.meta.tcp_conversation_id = 0;
        if p.summary.protocol != "TCP" {
            return;
        }
        self.revision += 1;
        let Some(t) = &p.meta.tcp else {
            self.skipped += 1;
            return;
        };
        if !t.complete_segment
            || !p.summary.error.is_empty()
            || (t.flags & 2 != 0 && t.flags & 5 != 0)
            || (t.flags & 1 != 0 && t.flags & 4 != 0)
        {
            self.skipped += 1;
            return;
        }
        let Some((src, dst)) = endpoints(p) else {
            self.skipped += 1;
            return;
        };
        if src == dst {
            self.skipped += 1;
            return;
        }
        let side = usize::from(src > dst);
        let key = TcpKey {
            a: src.clone().min(dst.clone()),
            b: src.max(dst),
            vlan: p.meta.vlan_id,
            interface_id: p.raw.interface_id,
        };
        let index = self.items.iter().rposition(|c| c.key == key);
        let pure_syn = t.flags & 18 == 2;
        let fresh = index.is_none_or(|at| {
            let c = &self.items[at];
            pure_syn
                && (c.resets != 0
                    || c.fin_next.iter().any(Option::is_some)
                    || c.initiator.is_none()
                    || c.syn[side].seen && c.syn[side].sequence != t.sequence)
        });
        let mut item = if fresh {
            if self.items.len() >= 1024 {
                self.items.pop_front();
                self.overwritten += 1;
            }
            let id = self.next_id;
            self.next_id += 1;
            Conversation {
                id,
                key,
                packets: [0; 2],
                wire_bytes: [0; 2],
                payload_bytes: [0; 2],
                first_ns: None,
                last_ns: None,
                state: TcpState::Midstream,
                syn_ack_ns: None,
                handshake_ns: None,
                syn_repeats: 0,
                resets: 0,
                events: VecDeque::new(),
                events_overwritten: 0,
                syn: [Syn::default(); 2],
                syn_ack: Syn::default(),
                initiator: None,
                simultaneous: false,
                handshake: false,
                fin_next: [None; 2],
                fin_acked: [false; 2],
            }
        } else {
            self.items.remove(index.unwrap()).unwrap()
        };
        item.observe(p, side);
        p.meta.tcp_conversation_id = item.id;
        self.items.push_back(item);
    }
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamEvent {
    pub kind: String,
    pub direction: usize,
    pub packet_id: String,
    pub related_packet_id: String,
    pub sequence: u32,
    pub length: usize,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamBlock {
    pub sequence: u32,
    pub length: usize,
    pub packet_id: String,
    #[serde(skip)]
    pub bytes: Vec<u8>,
    pub raw_offset: usize,
}
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamDirection {
    pub blocks: Vec<StreamBlock>,
    pub unique_bytes: usize,
    pub duplicate_segments: usize,
    pub overlap_segments: usize,
    pub gap_ahead_segments: usize,
    pub gap_filled_segments: usize,
    pub conflict_bytes: usize,
    pub skipped_segments: usize,
    pub gaps: usize,
    pub start_known: bool,
    pub prefix_missing: bool,
    pub suffix_missing: bool,
    pub boundary_conflict: bool,
    pub limited: bool,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamResult {
    pub conversation_id: String,
    pub directions: [StreamDirection; 2],
    pub events: Vec<StreamEvent>,
    pub events_omitted: usize,
    pub cache_partial: bool,
    pub input_limited: bool,
    pub cancelled: bool,
}
struct Piece {
    packet: u64,
    bytes: crate::storage::PacketBytes,
    raw_offset: usize,
    length: usize,
}
fn distance(seq: u32, anchor: u32) -> i64 {
    seq.wrapping_sub(anchor) as i32 as i64
}
pub fn reassemble(
    conversation: &Conversation,
    packets: &[Arc<Packet>],
    cancel: &AtomicBool,
) -> StreamResult {
    let mut result = StreamResult {
        conversation_id: conversation.id.to_string(),
        directions: Default::default(),
        events: vec![],
        events_omitted: 0,
        cache_partial: packets.len() as u64 != conversation.packets.iter().sum::<u64>(),
        input_limited: false,
        cancelled: false,
    };
    let starts = conversation.starts();
    let ends = conversation.ends();
    let mut maps: [BTreeMap<i64, Piece>; 2] = Default::default();
    let mut anchors = starts;
    let mut bytes_in = 0;
    for (index, p) in packets.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            result.cancelled = true;
            return result;
        }
        if index >= 10000 || bytes_in + p.raw.bytes.len() > 16 * 1024 * 1024 {
            result.input_limited = true;
            break;
        }
        bytes_in += p.raw.bytes.len();
        if p.meta.tcp_conversation_id != conversation.id {
            continue;
        }
        let Some(side) = conversation.direction(p) else {
            continue;
        };
        let Some(t) = &p.meta.tcp else { continue };
        let output = &mut result.directions[side];
        if !t.complete_segment
            || !p.summary.error.is_empty()
            || t.payload_offset > p.raw.bytes.len()
            || t.payload_length > p.raw.bytes.len() - t.payload_offset
        {
            output.skipped_segments += 1;
            continue;
        }
        if t.payload_length == 0 {
            continue;
        }
        let sequence = t.sequence.wrapping_add(u32::from(t.flags & 2 != 0));
        let anchor = *anchors[side].get_or_insert(sequence);
        let low = distance(sequence, anchor);
        let high = low + t.payload_length as i64;
        if low.abs() > 64 * 1024 * 1024 || high.abs() > 64 * 1024 * 1024 {
            output.skipped_segments += 1;
            output.limited = true;
            continue;
        }
        let map = &mut maps[side];
        if map.len() >= 4096 || output.unique_bytes + t.payload_length > 1024 * 1024 {
            output.limited = true;
            continue;
        }
        let old_high = map.iter().next_back().map(|(at, p)| *at + p.length as i64);
        let mut cursor = low;
        let mut uncovered = vec![];
        let mut overlap = false;
        let mut related = 0;
        let conflicts_before = output.conflict_bytes;
        for (&at, old) in map.range(..high) {
            let old_end = at + old.length as i64;
            if old_end <= low {
                continue;
            }
            overlap = true;
            related = old.packet;
            if cursor < at {
                uncovered.push((cursor, at.min(high)));
            }
            let start = low.max(at);
            let end = high.min(old_end);
            for position in start..end {
                let a = p.raw.bytes[t.payload_offset + (position - low) as usize];
                let b = old.bytes[old.raw_offset + (position - at) as usize];
                if a != b {
                    output.conflict_bytes += 1;
                }
            }
            cursor = cursor.max(old_end);
            if cursor >= high {
                break;
            }
        }
        if cursor < high {
            uncovered.push((cursor, high));
        }
        if overlap
            && output.conflict_bytes == conflicts_before
            && uncovered.iter().any(|(a, b)| a < b)
        {
            output.overlap_segments += 1;
        }
        let new_bytes: usize = uncovered.iter().map(|(a, b)| (b - a) as usize).sum();
        let kind = if output.conflict_bytes > conflicts_before {
            Some("conflict")
        } else if new_bytes == 0 {
            output.duplicate_segments += 1;
            Some("duplicate")
        } else if overlap {
            Some("overlap")
        } else if old_high.is_some_and(|v| low > v) {
            output.gap_ahead_segments += 1;
            Some("gap_ahead")
        } else if old_high.is_some_and(|v| high <= v) {
            output.gap_filled_segments += 1;
            Some("gap_filled")
        } else {
            None
        };
        if let Some(kind) = kind {
            if result.events.len() < 1024 {
                result.events.push(StreamEvent {
                    kind: kind.into(),
                    direction: side,
                    packet_id: p.summary.id.to_string(),
                    related_packet_id: related.to_string(),
                    sequence,
                    length: t.payload_length,
                });
            } else {
                result.events_omitted += 1;
            }
        }
        for (a, b) in uncovered {
            if a < b {
                map.insert(
                    a,
                    Piece {
                        packet: p.summary.id,
                        bytes: p.raw.bytes.clone(),
                        raw_offset: t.payload_offset + (a - low) as usize,
                        length: (b - a) as usize,
                    },
                );
            }
        }
        output.unique_bytes += new_bytes;
    }
    for side in 0..2 {
        let output = &mut result.directions[side];
        output.start_known = starts[side].is_some();
        output.prefix_missing = starts[side].is_none();
        output.suffix_missing = ends[side].is_none();
        let Some(anchor) = anchors[side] else {
            continue;
        };
        let map = &maps[side];
        let mut cursor = if starts[side].is_some() {
            0
        } else {
            *map.keys().next().unwrap_or(&0)
        };
        for (&at, piece) in map {
            if at > cursor {
                output.blocks.push(StreamBlock {
                    sequence: anchor.wrapping_add(cursor as u32),
                    length: (at - cursor) as usize,
                    packet_id: "0".into(),
                    bytes: vec![],
                    raw_offset: 0,
                });
                output.gaps += 1;
            }
            output.blocks.push(StreamBlock {
                sequence: anchor.wrapping_add(at as u32),
                length: piece.length,
                packet_id: piece.packet.to_string(),
                bytes: piece.bytes[piece.raw_offset..piece.raw_offset + piece.length].to_vec(),
                raw_offset: piece.raw_offset,
            });
            cursor = at + piece.length as i64;
        }
        if let Some(end) = ends[side] {
            let end = distance(end, anchor);
            if end > cursor {
                output.blocks.push(StreamBlock {
                    sequence: anchor.wrapping_add(cursor as u32),
                    length: (end - cursor) as usize,
                    packet_id: "0".into(),
                    bytes: vec![],
                    raw_offset: 0,
                });
                output.gaps += 1;
            } else if end < cursor {
                output.boundary_conflict = true;
            }
        }
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        file::RawPacket,
        packet::{decode_summary, TcpInfo},
    };
    fn packet(id: u64, seq: u32, ack: u32, flags: u8, payload: &[u8], reverse: bool) -> Packet {
        let mut p = decode_summary(
            RawPacket {
                timestamp_ns: id as i64 * 1000,
                timestamp_valid: true,
                link_type: 1,
                original_length: payload.len() as u32,
                interface_id: 0,
                interface_info: None,
                bytes: payload.to_vec().into(),
            },
            id,
        );
        p.summary.error.clear();
        p.summary.protocol = "TCP".into();
        p.meta.source_ip = Some(
            if reverse { "10.0.0.2" } else { "10.0.0.1" }
                .parse()
                .unwrap(),
        );
        p.meta.destination_ip = Some(
            if reverse { "10.0.0.1" } else { "10.0.0.2" }
                .parse()
                .unwrap(),
        );
        p.meta.tcp = Some(TcpInfo {
            source_port: if reverse { 80 } else { 50000 },
            destination_port: if reverse { 50000 } else { 80 },
            sequence: seq,
            acknowledgment: ack,
            flags,
            payload_offset: 0,
            payload_length: payload.len(),
            complete_segment: true,
        });
        p
    }
    #[test]
    fn handshake_and_reuse() {
        let mut c = Conversations::default();
        for (mut p, expected) in [
            (packet(1, 100, 0, 2, &[], false), TcpState::Handshake),
            (packet(2, 200, 101, 18, &[], true), TcpState::Handshake),
            (packet(3, 101, 201, 16, &[], false), TcpState::Established),
        ] {
            c.observe(&mut p);
            assert_eq!(c.find(p.meta.tcp_conversation_id).unwrap().state, expected);
        }
        let mut p = packet(4, 101, 201, 4, &[], false);
        c.observe(&mut p);
        let old = p.meta.tcp_conversation_id;
        let mut p = packet(5, 300, 0, 2, &[], false);
        c.observe(&mut p);
        assert_ne!(old, p.meta.tcp_conversation_id);
    }
    #[test]
    fn wrap_overlap_gap_and_cancel() {
        let mut c = Conversations::default();
        let mut packets = vec![];
        for mut p in [
            packet(1, u32::MAX - 2, 0, 2, &[], false),
            packet(2, u32::MAX - 1, 0, 16, b"abc", false),
            packet(3, 1, 0, 16, b"def", false),
            packet(4, 1, 0, 16, b"XYZ", false),
        ] {
            c.observe(&mut p);
            packets.push(Arc::new(p));
        }
        let conv = c.items().back().unwrap();
        let r = reassemble(conv, &packets, &AtomicBool::new(false));
        let bytes: Vec<_> = r.directions[0]
            .blocks
            .iter()
            .flat_map(|b| b.bytes.clone())
            .collect();
        assert_eq!(bytes, b"abcdef");
        assert_eq!(r.directions[0].conflict_bytes, 3);
        assert!(r
            .events
            .iter()
            .any(|e| e.kind == "conflict" && e.packet_id == "4"));
        assert_eq!(r.directions[0].duplicate_segments, 0);
        assert!(reassemble(conv, &packets, &AtomicBool::new(true)).cancelled);
    }
}
