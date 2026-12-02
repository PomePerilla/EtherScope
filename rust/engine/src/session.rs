use etherscope_core::{
    application::{Analysis, Message},
    file::{CaptureReader, RawPacket},
    filter::{self, Expression, Facts, FilterSpec, Truth},
    packet::{self, Packet},
    tcp::{Conversation, Conversations},
    AnalysisStatus, Error, Result, SourceContext,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};
pub const CACHE_BYTES: usize = 64 * 1024 * 1024;
#[cfg(test)]
mod storage_tests {
    use super::*;
    #[test]
    fn full_capacity_eviction_preserves_bytes_and_clears_expired_selection() {
        let mut session = Session::new(1);
        for id in 1..=9000u64 {
            let mut bytes = vec![0u8; 8192];
            bytes[..8].copy_from_slice(&id.to_le_bytes());
            bytes[12..14].copy_from_slice(&[0x88, 0xb5]);
            session
                .push(RawPacket {
                    bytes: bytes.into(),
                    timestamp_ns: id as i64,
                    timestamp_valid: true,
                    original_length: 8192,
                    interface_id: 0,
                    link_type: 1,
                    interface_info: None,
                })
                .unwrap();
            if id == 1 {
                session.selected = Some(1);
            }
        }
        assert_eq!(session.raw_bytes, CACHE_BYTES);
        assert_eq!(session.packets.len(), 8192);
        assert_eq!(session.visible.len(), 8192);
        assert!(session.selected.is_none());
        assert!(session.packet(1).is_err());
        assert!(session.packets.iter().any(|p| p.raw.bytes.is_mapped()));
        for packet in &session.packets {
            assert_eq!(
                u64::from_le_bytes(packet.raw.bytes[..8].try_into().unwrap()),
                packet.summary.id
            );
            assert_eq!(packet.raw.timestamp_ns as u64, packet.summary.id);
        }
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DisplayFilter {
    pub addresses: FilterSpec,
    pub expression: String,
    pub time_range: Option<TimeRange>,
    pub application: Option<crate::overview::ApplicationSelection>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimeRange {
    pub start_ns: String,
    pub end_ns: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentFilter {
    pub context: SourceContext,
    pub filter: DisplayFilter,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Sort {
    pub column: String,
    pub descending: bool,
}
impl Default for Sort {
    fn default() -> Self {
        Self {
            column: "id".into(),
            descending: false,
        }
    }
}
pub struct Session {
    pub context: SourceContext,
    pub revision: u64,
    pub data_revision: u64,
    pub name: String,
    pub path: String,
    pub packets: VecDeque<Arc<Packet>>,
    pub next_id: u64,
    pub raw_bytes: usize,
    pub evicted_latest_ns: Option<i64>,
    pub conversations: Conversations,
    pub filter: DisplayFilter,
    pub expression: Expression,
    pub visible: Vec<u64>,
    pub sort: Sort,
    pub history: VecDeque<DisplayFilter>,
    pub follow: bool,
    pub selected: Option<u64>,
    pub facts: BTreeMap<u64, Facts>,
    pub application: Option<Arc<Analysis>>,
    pub analysis_packets: Vec<u64>,
    pub indexed_revisions: BTreeMap<String, u64>,
    pub facts_bytes: usize,
    pub bookmarks: Vec<crate::timeline::Bookmark>,
    pub overview: Arc<Mutex<etherscope_core::overview::Ledger>>,
    pub external_overview: bool,
    pub app_masks: BTreeMap<u64, u8>,
    spool: etherscope_core::storage::Spool,
    unsealed_since: u64,
    unsealed_bytes: usize,
    unsealed_packets: usize,
}
fn invalid(text: &str) -> Error {
    Error::Invalid(text.into())
}
fn fact_size(f: &Facts) -> usize {
    128 + f
        .values
        .iter()
        .map(|(k, v)| k.len() + 64 + v.iter().map(|x| x.to_string().len() + 32).sum::<usize>())
        .sum::<usize>()
}
impl Session {
    pub fn new(source_id: u8) -> Self {
        Self {
            context: SourceContext {
                source_id,
                data_generation: 1,
                analysis_generation: 1,
            },
            revision: 0,
            data_revision: 0,
            name: String::new(),
            path: String::new(),
            packets: VecDeque::new(),
            next_id: 1,
            raw_bytes: 0,
            evicted_latest_ns: None,
            conversations: Conversations::default(),
            filter: DisplayFilter::default(),
            expression: filter::compile("").unwrap(),
            visible: vec![],
            sort: Sort::default(),
            history: VecDeque::new(),
            follow: true,
            selected: None,
            facts: BTreeMap::new(),
            application: None,
            analysis_packets: vec![],
            indexed_revisions: BTreeMap::new(),
            facts_bytes: 0,
            bookmarks: vec![],
            overview: Arc::new(Mutex::new(Default::default())),
            external_overview: false,
            app_masks: BTreeMap::new(),
            spool: Default::default(),
            unsealed_since: 1,
            unsealed_bytes: 0,
            unsealed_packets: 0,
        }
    }
    pub fn read(path: &Path, context: SourceContext, cancel: &AtomicBool) -> Result<Self> {
        let mut session = Self::new(context.source_id);
        session.context = context;
        session.name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        session.path = path.to_string_lossy().into_owned();
        let mut reader = CaptureReader::open(path)?;
        while let Some(raw) = reader.next_packet()? {
            if cancel.load(Ordering::Relaxed) {
                return Err(invalid("Open cancelled"));
            }
            session.push(raw)?;
        }
        session.reindex();
        session.flush_packets()?;
        session.selected = session.visible.first().copied();
        Ok(session)
    }
    pub fn reset(&mut self, name: String) {
        let id = self.context.source_id;
        let generation = self.context.data_generation.wrapping_add(1);
        let analysis = self.context.analysis_generation.wrapping_add(1);
        let mut filter = self.filter.clone();
        if filter
            .application
            .as_ref()
            .is_some_and(|s| s.target.is_some())
        {
            filter.application = None;
        }
        let sort = self.sort.clone();
        *self = Self::new(id);
        self.context.data_generation = generation;
        self.context.analysis_generation = analysis;
        self.name = name;
        self.sort = sort;
        let _ = self.apply_filter(filter, false);
    }
    pub fn validate(&self, context: SourceContext) -> Result<()> {
        if context != self.context {
            Err(invalid("Source generation changed"))
        } else {
            Ok(())
        }
    }
    pub fn packet(&self, id: u64) -> Result<&Arc<Packet>> {
        self.packets
            .front()
            .and_then(|first| id.checked_sub(first.summary.id))
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| self.packets.get(offset))
            .filter(|p| p.summary.id == id)
            .ok_or_else(|| invalid("Packet is no longer retained"))
    }
    pub fn push(&mut self, raw: RawPacket) -> Result<()> {
        if !self.external_overview {
            self.overview
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .observe(&raw);
        }
        self.unsealed_bytes += raw.bytes.len();
        self.unsealed_packets += 1;
        self.data_revision = self.data_revision.wrapping_add(1);
        let mut p = packet::decode_summary(raw, self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.conversations.observe(&mut p);
        let id = p.summary.id;
        self.raw_bytes = self.raw_bytes.saturating_add(p.raw.bytes.len());
        self.packets.push_back(Arc::new(p));
        while self.packets.len() > 10000 || self.raw_bytes > CACHE_BYTES {
            if let Some(old) = self.packets.pop_front() {
                self.raw_bytes -= old.raw.bytes.len();
                if old.raw.timestamp_valid {
                    self.evicted_latest_ns = Some(
                        self.evicted_latest_ns
                            .map_or(old.raw.timestamp_ns, |n| n.max(old.raw.timestamp_ns)),
                    );
                }
                if self
                    .app_masks
                    .get(&old.summary.id)
                    .copied()
                    .unwrap_or_else(|| etherscope_core::overview::initial_mask(&old.raw))
                    == etherscope_core::overview::PENDING
                {
                    self.overview
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .patch_application(
                            &old.raw,
                            etherscope_core::overview::PENDING,
                            etherscope_core::overview::UNINDEXED,
                        );
                }
                self.app_masks.remove(&old.summary.id);
                if self.selected == Some(old.summary.id) {
                    self.selected = None;
                }
                if let Some(facts) = self.facts.remove(&old.summary.id) {
                    self.facts_bytes = self.facts_bytes.saturating_sub(fact_size(&facts));
                }
                self.indexed_revisions.remove(&format!(
                    "{}:{}:{}::{}",
                    self.context.source_id,
                    self.context.data_generation,
                    self.context.analysis_generation,
                    old.summary.id
                ));
            } else {
                break;
            }
        }
        if let Ok(p) = self.packet(id) {
            if self.matches(p) {
                self.visible.push(id);
                if self.context.source_id == 0 && self.follow {
                    self.selected = Some(id);
                }
            }
        }
        if let Some(first) = self.packets.front() {
            let floor = first.summary.id;
            self.visible.retain(|id| *id >= floor);
        }
        self.revision = self.revision.wrapping_add(1);
        if self.unsealed_bytes >= 1024 * 1024 || self.unsealed_packets >= 2048 {
            self.flush_packets()?;
        }
        Ok(())
    }
    fn flush_packets(&mut self) -> Result<()> {
        if self.unsealed_packets == 0 {
            return Ok(());
        }
        let packets: Vec<_> = self
            .packets
            .iter()
            .filter(|p| p.summary.id >= self.unsealed_since)
            .map(|p| p.raw.bytes.clone())
            .collect();
        let mapped = self.spool.seal(&packets)?;
        let mut replacements = mapped.into_iter();
        for packet in self
            .packets
            .iter_mut()
            .filter(|p| p.summary.id >= self.unsealed_since)
        {
            if let Some(bytes) = replacements.next() {
                Arc::make_mut(packet).raw.bytes = bytes;
            }
        }
        self.unsealed_since = self.next_id;
        self.unsealed_bytes = 0;
        self.unsealed_packets = 0;
        Ok(())
    }
    pub fn matches(&self, p: &Packet) -> bool {
        self.filter.time_range.as_ref().is_none_or(|range| {
            p.raw.timestamp_valid
                && range
                    .start_ns
                    .parse::<i64>()
                    .is_ok_and(|lo| p.raw.timestamp_ns >= lo)
                && range
                    .end_ns
                    .parse::<i64>()
                    .is_ok_and(|hi| p.raw.timestamp_ns <= hi)
        }) && self
            .filter
            .application
            .as_ref()
            .is_none_or(|selection| selection.matches(self, p))
            && self.filter.addresses.matches(p)
            && self.expression.evaluate(p, self.facts.get(&p.summary.id)) == Truth::True
    }
    pub fn reindex(&mut self) {
        self.visible = self
            .packets
            .iter()
            .filter(|p| self.matches(p))
            .map(|p| p.summary.id)
            .collect();
        if self.sort.column != "id" || self.sort.descending {
            let map: BTreeMap<_, _> = self.packets.iter().map(|p| (p.summary.id, p)).collect();
            let col = &self.sort.column;
            let desc = self.sort.descending;
            self.visible.sort_by(|a, b| {
                let a = &map[a].summary;
                let b = &map[b].summary;
                let order = match col.as_str() {
                    "source" => a.source.cmp(&b.source),
                    "destination" => a.destination.cmp(&b.destination),
                    "protocol" => a.protocol.cmp(&b.protocol),
                    "length" => a.length.cmp(&b.length),
                    "timestamp" => a
                        .timestamp_ns
                        .parse::<i64>()
                        .unwrap_or(0)
                        .cmp(&b.timestamp_ns.parse::<i64>().unwrap_or(0)),
                    _ => a.id.cmp(&b.id),
                };
                let order = order.then(a.id.cmp(&b.id));
                if desc {
                    order.reverse()
                } else {
                    order
                }
            });
        }
        if self.selected.is_some_and(|id| !self.visible.contains(&id)) {
            self.selected = None;
        }
        self.revision = self.revision.wrapping_add(1);
    }
    pub fn apply_filter(&mut self, filter: DisplayFilter, remember: bool) -> Result<()> {
        if let Some(selection) = &filter.application {
            selection.validate()?;
            if let Some(target) = &selection.target {
                if target.binding.context != self.context {
                    return Err(invalid("应用选择来源已过期，请重新选择"));
                }
            }
        }
        if let Some(range) = &filter.time_range {
            let lo = range
                .start_ns
                .parse::<i64>()
                .map_err(|_| invalid("Invalid time range"))?;
            let hi = range
                .end_ns
                .parse::<i64>()
                .map_err(|_| invalid("Invalid time range"))?;
            if lo > hi {
                return Err(invalid("Invalid time range"));
            }
        }
        filter
            .addresses
            .validate()
            .map_err(|e| invalid(&e.to_string()))?;
        let expression =
            filter::compile(&filter.expression).map_err(|e| invalid(&e.to_string()))?;
        if filter != self.filter && remember {
            self.history.push_back(self.filter.clone());
            if self.history.len() > 20 {
                self.history.pop_front();
            }
        }
        self.filter = filter;
        self.expression = expression;
        self.reindex();
        Ok(())
    }
    pub fn undo(&mut self) -> Result<()> {
        let previous = self
            .history
            .pop_back()
            .ok_or_else(|| invalid("No filter to undo"))?;
        self.apply_filter(previous, false)
    }
    pub fn conversation(&self, id: u64) -> Result<Conversation> {
        self.conversations
            .find(id)
            .cloned()
            .ok_or_else(|| invalid("Conversation is no longer retained"))
    }
    pub fn analysis_members(&self, conversation: u64) -> Vec<Arc<Packet>> {
        self.packets
            .iter()
            .filter(|p| p.meta.tcp_conversation_id == conversation)
            .cloned()
            .collect()
    }
    pub fn apply_analysis(&mut self, analysis: Arc<Analysis>, members: &[u64]) {
        let updates = analysis.messages.clone();
        self.apply_analysis_updates(analysis, members, &updates);
    }
    pub fn apply_analysis_updates(
        &mut self,
        analysis: Arc<Analysis>,
        members: &[u64],
        updates: &[Message],
    ) {
        let dirty: std::collections::BTreeSet<_> = members
            .iter()
            .copied()
            .chain(
                updates
                    .iter()
                    .flat_map(|m| m.sources.iter().map(|s| s.packet_id)),
            )
            .collect();
        let old = dirty
            .iter()
            .filter_map(|id| self.facts.get(id))
            .map(fact_size)
            .sum::<usize>();
        self.analysis_packets = members.to_vec();
        for id in members {
            if self
                .packets
                .front()
                .is_none_or(|first| *id < first.summary.id)
            {
                continue;
            }
            self.facts
                .entry(*id)
                .or_insert_with(|| Facts {
                    status: analysis.status,
                    values: BTreeMap::new(),
                })
                .status = analysis.status;
        }
        for message in updates {
            self.index_message(message, analysis.status);
        }
        {
            let mut ledger = self.overview.lock().unwrap_or_else(|e| e.into_inner());
            for packet in &self.packets {
                let id = packet.summary.id;
                if !dirty.contains(&id) {
                    continue;
                }
                let old = self
                    .app_masks
                    .get(&id)
                    .copied()
                    .unwrap_or_else(|| etherscope_core::overview::initial_mask(&packet.raw));
                let new = crate::overview::facts_mask(self.facts.get(&id), &packet.raw);
                ledger.patch_application(&packet.raw, old, new);
                self.app_masks.insert(id, new);
            }
        }
        let new = dirty
            .iter()
            .filter_map(|id| self.facts.get(id))
            .map(fact_size)
            .sum::<usize>();
        self.facts_bytes = self.facts_bytes.saturating_sub(old).saturating_add(new);
        while self.facts_bytes > 4 * 1024 * 1024 {
            if let Some((_, facts)) = self.facts.pop_first() {
                self.facts_bytes = self.facts_bytes.saturating_sub(fact_size(&facts));
            } else {
                break;
            }
        }
        self.application = Some(analysis);
        if self.expression.requires_applications || self.filter.application.is_some() {
            self.reindex();
        } else {
            self.revision = self.revision.wrapping_add(1);
        }
    }
    fn index_message(&mut self, message: &Message, status: AnalysisStatus) {
        for id in message
            .sources
            .iter()
            .map(|s| s.packet_id)
            .collect::<std::collections::BTreeSet<_>>()
        {
            if self
                .packets
                .front()
                .is_none_or(|first| id < first.summary.id)
            {
                continue;
            }
            let fact = self.facts.entry(id).or_insert_with(|| Facts {
                status,
                values: BTreeMap::new(),
            });
            fact.status = status;
            let values = fact
                .values
                .entry(message.protocol.to_ascii_lowercase())
                .or_default();
            if values.is_empty() {
                values.push(true.into());
            }
            if message.protocol == "HTTP2" {
                let values = fact.values.entry("http".into()).or_default();
                if values.is_empty() {
                    values.push(true.into());
                }
            }
            if message.protocol == "HTTP" {
                fact.values
                    .entry("http1".into())
                    .or_insert_with(|| vec![true.into()]);
            }
            for field in &message.fields {
                if !field.key.is_empty() {
                    let values = fact.values.entry(field.key.clone()).or_default();
                    if values.len() < 256 && !values.contains(&field.value) {
                        values.push(field.value.clone());
                    }
                }
            }
            if message.protocol == "TLS" {
                fact.values.insert(
                    "tls.status".into(),
                    vec![serde_json::to_value(status).unwrap()],
                );
            }
        }
    }
}
