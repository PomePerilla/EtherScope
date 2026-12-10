use crate::{
    invalid,
    session::{DisplayFilter, Session},
    Binding, Result,
};
use etherscope_core::{
    file::RawPacket,
    filter::{Expression, Truth},
    overview::{self, PENDING},
    packet::Packet,
    AnalysisStatus,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};

const PACKET_WAIT: Duration = Duration::from_secs(5);
pub const STOP_WAIT: Duration = Duration::from_millis(500);
pub type Observer = Arc<dyn Fn(&RawPacket) + Send + Sync>;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FilteredRecordingInfo {
    criteria: Arc<DisplayFilter>,
    pending: usize,
    undetermined: u64,
    evicted: u64,
}

impl FilteredRecordingInfo {
    pub fn revision(&self) -> (usize, u64, u64) {
        (self.pending, self.undetermined, self.evicted)
    }
}

struct Entry {
    id: u64,
    expires: Instant,
    decision: Truth,
}

pub struct FilteredRecording {
    info: FilteredRecordingInfo,
    expression: Expression,
    time: Option<(i64, i64)>,
    queue: VecDeque<Entry>,
    observer: Option<Observer>,
    stop_at: Option<Instant>,
}

impl FilteredRecording {
    pub fn new(session: &Session) -> Result<Self> {
        let filter = &session.filter;
        if filter.addresses.conversation.is_some()
            || filter
                .application
                .as_ref()
                .is_some_and(|value| value.target.is_some())
            || session
                .expression
                .references_any(&["tcp.stream", "frame.number"])
        {
            return Err(invalid("请移除报文、会话或消息定位条件后再开始录制"));
        }
        Ok(Self {
            info: FilteredRecordingInfo {
                criteria: Arc::new(filter.clone()),
                pending: 0,
                undetermined: 0,
                evicted: 0,
            },
            expression: session.expression.clone(),
            time: filter
                .time_range
                .as_ref()
                .and_then(|time| Some((time.start_ns.parse().ok()?, time.end_ns.parse().ok()?))),
            queue: VecDeque::new(),
            observer: None,
            stop_at: None,
        })
    }

    pub fn attach(&mut self, observer: Observer) {
        self.observer = Some(observer);
    }

    pub fn info(&self) -> FilteredRecordingInfo {
        self.info.clone()
    }

    fn evaluate(&self, source: &Session, packet: &Packet) -> Truth {
        let filter = &self.info.criteria;
        if !filter.addresses.matches(packet)
            || self.time.is_some_and(|(start, end)| {
                !packet.raw.timestamp_valid || !(start..=end).contains(&packet.raw.timestamp_ns)
            })
        {
            return Truth::False;
        }
        let facts = source.facts.get(&packet.summary.id);
        let expression = self.expression.evaluate(packet, facts);
        if expression == Truth::False {
            return Truth::False;
        }
        if let Some(application) = &filter.application {
            if !application.matches(source, packet) {
                let awaiting = overview::initial_mask(&packet.raw) & PENDING != 0
                    && facts.is_none_or(|fact| fact.status != AnalysisStatus::Complete);
                return if awaiting {
                    Truth::Unknown
                } else {
                    Truth::False
                };
            }
        }
        expression
    }

    pub fn enqueue(&mut self, source: &Session, now: Instant) {
        let id = source.next_id - 1;
        let Ok(packet) = source.packet(id) else {
            self.info.evicted += 1;
            return;
        };
        match self.evaluate(source, packet) {
            Truth::True if self.queue.is_empty() => self.write(&packet.raw),
            Truth::False => {}
            decision => {
                self.info.pending += usize::from(decision == Truth::Unknown);
                self.queue.push_back(Entry {
                    id,
                    expires: now + PACKET_WAIT,
                    decision,
                });
            }
        }
        self.flush(source, now);
    }

    pub fn flush(&mut self, source: &Session, now: Instant) {
        while let Some(entry) = self.queue.front() {
            match source.packet(entry.id) {
                Err(_) => self.info.evicted += 1,
                Ok(packet) if entry.decision == Truth::True => self.write(&packet.raw),
                Ok(_) if entry.decision == Truth::Unknown => {
                    if now < entry.expires && self.stop_at.is_none_or(|stop| now < stop) {
                        break;
                    }
                    self.info.undetermined += 1;
                }
                Ok(_) => {}
            }
            let entry = self.queue.pop_front().unwrap();
            self.info.pending -= usize::from(entry.decision == Truth::Unknown);
        }
    }

    pub fn update(&mut self, source: &Session, now: Instant) {
        for index in 0..self.queue.len() {
            let entry = &self.queue[index];
            if entry.decision == Truth::Unknown
                && now <= entry.expires
                && self.stop_at.is_none_or(|stop| now <= stop)
            {
                if let Ok(packet) = source.packet(entry.id) {
                    let decision = self.evaluate(source, packet);
                    self.queue[index].decision = decision;
                    self.info.pending -= usize::from(decision != Truth::Unknown);
                }
            }
        }
        self.flush(source, now);
    }

    pub fn begin_stop(&mut self, now: Instant) {
        self.stop_at.get_or_insert(now + STOP_WAIT);
    }

    pub fn ready_to_stop(&self) -> bool {
        self.stop_at.is_some() && self.queue.is_empty()
    }

    fn write(&self, raw: &RawPacket) {
        if let Some(observer) = &self.observer {
            observer(raw);
        }
    }

    pub fn pending_bindings(&self, source: &Session, used: &mut BTreeSet<String>) -> Vec<Binding> {
        if self.info.pending == 0 {
            return Vec::new();
        }
        let mut newest = BTreeMap::new();
        for packet in source.packets.iter().rev() {
            if packet.meta.tcp_conversation_id != 0 {
                newest
                    .entry(packet.meta.tcp_conversation_id)
                    .or_insert(packet.summary.id);
            }
        }
        let mut bindings = Vec::with_capacity(2);
        let mut seen = BTreeSet::new();
        for entry in self.queue.iter().filter(|e| e.decision == Truth::Unknown) {
            let Ok(packet) = source.packet(entry.id) else {
                continue;
            };
            let conversation = packet.meta.tcp_conversation_id;
            let is_dns = packet
                .meta
                .udp
                .as_ref()
                .is_some_and(|udp| udp.source_port == 53 || udp.destination_port == 53);
            if conversation == 0 && !is_dns {
                continue;
            }
            let binding = Binding {
                context: source.context,
                packet_id: Some(entry.id.to_string()),
                conversation_id: (conversation != 0).then(|| conversation.to_string()),
                view_generation: 0,
            };
            let key = binding.key();
            let newest = newest.get(&conversation).copied().unwrap_or(entry.id);
            if !seen.insert(key.clone())
                || used.contains(&key)
                || source.indexed_revisions.get(&key) == Some(&newest)
            {
                continue;
            }
            used.insert(key);
            bindings.push(binding);
            if bindings.len() == 2 {
                break;
            }
        }
        bindings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recording::{Recorder, RecordingMode, RecordingSettings};
    use etherscope_core::{file::CaptureReader, filter::Facts};

    fn udp(port: u16, stamp: i64) -> RawPacket {
        let mut bytes = vec![0; 42];
        bytes[12..14].copy_from_slice(&[8, 0]);
        bytes[14] = 0x45;
        bytes[16..18].copy_from_slice(&28u16.to_be_bytes());
        bytes[23] = 17;
        bytes[26..34].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
        bytes[34..36].copy_from_slice(&50000u16.to_be_bytes());
        bytes[36..38].copy_from_slice(&port.to_be_bytes());
        bytes[38..40].copy_from_slice(&8u16.to_be_bytes());
        RawPacket {
            timestamp_ns: stamp * 1000,
            timestamp_valid: true,
            link_type: 1,
            interface_id: 0,
            original_length: bytes.len() as u32,
            bytes: bytes.into(),
            interface_info: None,
        }
    }

    #[test]
    fn writes_late_facts_once_in_capture_order_and_freezes_applied_rules() {
        let mut source = Session::new(0);
        source
            .apply_filter(
                DisplayFilter {
                    expression: r#"udp.dstport == 123 or dns.qry.name == "example.test""#.into(),
                    ..Default::default()
                },
                false,
            )
            .unwrap();
        let mut filter = FilteredRecording::new(&source).unwrap();
        source
            .apply_filter(
                DisplayFilter {
                    expression: "tcp".into(),
                    ..Default::default()
                },
                false,
            )
            .unwrap();
        let directory =
            std::env::temp_dir().join(format!("pm-filter-recording-test-{}", std::process::id()));
        let mut recorder = Recorder::start(RecordingSettings {
            mode: RecordingMode::Matching,
            directory: directory.to_string_lossy().into_owned(),
            ..Default::default()
        })
        .unwrap();
        filter.attach(recorder.observer());
        let start = Instant::now();
        for (stamp, port) in [53, 123, 53, 124, 123].into_iter().enumerate() {
            source.push(udp(port, stamp as i64 + 1)).unwrap();
            filter.enqueue(&source, start);
        }
        assert_eq!(source.visible.len(), 0);
        assert_eq!(filter.info().pending, 2);
        assert_eq!(recorder.info().packets, "0");
        source.facts.insert(
            1,
            Facts {
                status: AnalysisStatus::Complete,
                values: BTreeMap::from([("dns.qry.name".into(), vec!["example.test".into()])]),
            },
        );
        filter.update(&source, start + Duration::from_millis(250));
        assert_eq!(filter.info().pending, 1);
        let end = start + Duration::from_secs(1);
        filter.begin_stop(end);
        filter.flush(&source, end + STOP_WAIT - Duration::from_millis(1));
        assert!(!filter.ready_to_stop());
        filter.flush(&source, end + STOP_WAIT);
        assert!(filter.ready_to_stop());
        assert_eq!(filter.info().undetermined, 1);
        filter.update(&source, end + STOP_WAIT);
        recorder.wait();

        let info = recorder.info();
        assert_eq!(info.error, "");
        assert_eq!(info.packets, "3");
        assert_eq!(info.files.len(), 1);
        let mut reader = CaptureReader::open(info.files[0].as_ref()).unwrap();
        for stamp in [1000, 2000, 5000] {
            assert_eq!(reader.next_packet().unwrap().unwrap().timestamp_ns, stamp);
        }
        assert!(reader.next_packet().unwrap().is_none());
        drop(reader);
        std::fs::remove_file(&info.files[0]).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn expiry_eviction_and_previous_source_selectors_are_distinct() {
        let mut source = Session::new(0);
        source
            .apply_filter(
                DisplayFilter {
                    expression: "tcp.stream == 1".into(),
                    ..Default::default()
                },
                false,
            )
            .unwrap();
        assert!(FilteredRecording::new(&source).is_err());
        source
            .apply_filter(
                DisplayFilter {
                    expression: r#"dns.qry.name == "tcp.stream""#.into(),
                    ..Default::default()
                },
                false,
            )
            .unwrap();
        let mut filter = FilteredRecording::new(&source).unwrap();

        let start = Instant::now();
        for id in 1..=2 {
            source.push(udp(53, id)).unwrap();
            filter.enqueue(&source, start);
        }
        source.packets.pop_front().unwrap();
        filter.flush(&source, start + PACKET_WAIT - Duration::from_millis(1));
        assert_eq!(filter.info().revision(), (1, 0, 1));
        filter.flush(&source, start + PACKET_WAIT);
        assert_eq!(filter.info().revision(), (0, 1, 1));
    }
}
