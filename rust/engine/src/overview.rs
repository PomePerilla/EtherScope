use crate::{invalid, session::Session, task::Job, Binding, Engine, Result, SourceContext};
use etherscope_core::{
    file::{CaptureReader, RawPacket},
    filter::Facts,
    overview::{self as core, CountView, Counts, DirectionReference, Ledger},
    packet::Packet,
    AnalysisStatus,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::atomic::Ordering};
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ApplicationSelection {
    pub protocols: Vec<String>,
    pub target: Option<SelectionTarget>,
    pub field: Option<FieldSelection>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectionTarget {
    pub binding: Binding,
    pub message_key: Option<String>,
    pub mode: String,
    #[serde(skip)]
    pub packet_ids: Vec<u64>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldSelection {
    pub key: String,
    pub value: String,
}
impl ApplicationSelection {
    pub fn validate(&self) -> Result<()> {
        if self.protocols.len() > 6
            || self.protocols.iter().any(|p| {
                !["dns", "http1", "http2", "tls", "pending", "unknown"].contains(&p.as_str())
            })
        {
            return Err(invalid("应用选择无效，请重新选择"));
        }
        if let Some(f) = &self.field {
            if !["dns.qry.name", "http.host", "tls.sni"].contains(&f.key.as_str())
                || f.value.len() > 2048
            {
                return Err(invalid("应用字段无效，请重新选择"));
            }
        }
        if let Some(t) = &self.target {
            if !["messages", "conversation"].contains(&t.mode.as_str())
                || t.packet_ids.len() > 10000
                || t.message_key.as_ref().is_some_and(|k| k.len() > 1024)
            {
                return Err(invalid("分析目标无效，请重新选择"));
            }
        }
        Ok(())
    }
    pub fn matches_mask(&self, mask: u8) -> bool {
        self.protocols.iter().any(|p| match p.as_str() {
            "dns" => mask & core::DNS != 0,
            "http1" => mask & core::HTTP1 != 0,
            "http2" => mask & core::HTTP2 != 0,
            "tls" => mask & core::TLS != 0,
            "pending" => mask & (core::PENDING | core::UNINDEXED) != 0,
            "unknown" => mask == 0,
            _ => false,
        })
    }
    pub fn matches(&self, s: &Session, p: &Packet) -> bool {
        let mask = s
            .app_masks
            .get(&p.summary.id)
            .copied()
            .unwrap_or_else(|| core::initial_mask(&p.raw));
        if !self.matches_mask(mask) {
            return false;
        }
        if let Some(target) = &self.target {
            if target.binding.context != s.context {
                return false;
            }
            if target.mode == "conversation" {
                if target
                    .binding
                    .conversation_id
                    .as_deref()
                    .and_then(|v| v.parse::<u64>().ok())
                    != Some(p.meta.tcp_conversation_id)
                {
                    // DNS/other original messages have no TCP conversation.
                    if target.binding.conversation_id.is_some()
                        || target.packet_ids.binary_search(&p.summary.id).is_err()
                    {
                        return false;
                    }
                }
            } else if target.packet_ids.binary_search(&p.summary.id).is_err() {
                return false;
            }
        }
        if let Some(field) = &self.field {
            if !s
                .facts
                .get(&p.summary.id)
                .and_then(|f| f.values.get(&field.key))
                .is_some_and(|values| values.iter().any(|v| v.as_str() == Some(&field.value)))
            {
                return false;
            }
        }
        true
    }
}
pub fn facts_mask(facts: Option<&Facts>, raw: &RawPacket) -> u8 {
    let Some(f) = facts else {
        return core::initial_mask(raw);
    };
    let mut mask = 0;
    for (key, bit) in [
        ("dns", core::DNS),
        ("http1", core::HTTP1),
        ("http2", core::HTTP2),
        ("tls", core::TLS),
    ] {
        if f.values
            .get(key)
            .is_some_and(|v| v.iter().any(|v| v.as_bool() == Some(true)))
        {
            mask |= bit;
        }
    }
    if mask == 0 && f.status != AnalysisStatus::Complete && f.status != AnalysisStatus::Unsupported
    {
        core::PENDING
    } else {
        mask
    }
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Query {
    pub context: SourceContext,
    pub start_ns: Option<String>,
    pub end_ns: Option<String>,
    pub bins: usize,
    pub scope: String,
    pub tracks: bool,
    pub navigation: bool,
    pub selection: Option<ApplicationSelection>,
}
impl Default for Query {
    fn default() -> Self {
        Self {
            context: Default::default(),
            start_ns: None,
            end_ns: None,
            bins: 256,
            scope: "full".into(),
            tracks: false,
            navigation: false,
            selection: None,
        }
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationCount {
    pub protocol: String,
    pub counts: CountView,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Coverage {
    pub identified: String,
    pub pending: String,
    pub unindexed: String,
    pub unknown: String,
    pub retained_identified: String,
    pub partial: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub full: CountView,
    pub selected: CountView,
    pub untimed: CountView,
    pub bins: Vec<core::Bin>,
    pub background: Vec<core::Bin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub navigation: Option<Vec<core::NavigationBin>>,
    pub partial_history: bool,
    pub applications: Vec<ApplicationCount>,
    pub coverage: Coverage,
    pub reference: DirectionReference,
    pub direction_revision: String,
    pub direction_segments: Vec<core::ReferenceSegment>,
    pub mixed_reference: bool,
    pub retained_start_ns: Option<String>,
    pub retained_end_ns: Option<String>,
    pub scope: String,
    pub resolution_ns: String,
    pub memory_bytes: usize,
    pub rebuilding: bool,
    pub selection: Option<ApplicationSelection>,
    pub fields: Vec<FieldSelection>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    #[serde(flatten)]
    pub timeline: crate::timeline::Timeline,
    pub overview: Snapshot,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetResult {
    pub context: SourceContext,
    pub selection: ApplicationSelection,
    pub start_ns: String,
    pub end_ns: String,
    pub packet_id: String,
}
impl Engine {
    pub fn export_overview(&mut self, path: std::path::PathBuf, bytes: Vec<u8>) -> Result<()> {
        if self.export_job.is_some() {
            return Err(invalid("正在导出，请稍后重试"));
        }
        if bytes.len() > 8 * 1024 * 1024 {
            return Err(invalid("总览记录超出预算"));
        }
        self.task_error.clear();
        self.export_job = Some(Job::start("export-overview", move |cancel, progress| {
            etherscope_core::file::write_bytes_atomic(&path, &bytes, cancel)?;
            progress.store(100, Ordering::Relaxed);
            Ok(())
        })?);
        self.changed();
        Ok(())
    }
    pub fn queue_depth(&self) -> (u64, u64) {
        self.capture.as_ref().map_or((0, 0), |c| {
            (
                c.counters.queued_packets.load(Ordering::Relaxed),
                c.counters.queued_bytes.load(Ordering::Relaxed),
            )
        })
    }
    fn validate_selection(
        &self,
        context: SourceContext,
        selection: &mut ApplicationSelection,
        resolve: bool,
    ) -> Result<()> {
        selection.validate()?;
        self.source(context)?;
        if let Some(target) = &mut selection.target {
            if target.binding.context != context {
                return Err(invalid("应用选择来源不同，请切回分析来源"));
            }
            if !self.bindings.values().any(|b| b == &target.binding) {
                return Err(invalid("分析选择已过期，请重新选择"));
            }
            if target.mode == "messages" && target.message_key.is_none() {
                return Err(invalid("分析目标无效，请重新选择"));
            }
            if let Some(key) = &target.message_key {
                let m = self.message(&target.binding, key)?;
                if resolve {
                    target.packet_ids = m
                        .sources
                        .iter()
                        .map(|s| s.packet_id)
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                }
            }
            if target.mode == "conversation" {
                if let Some(id) = &target.binding.conversation_id {
                    self.source(context)?
                        .conversation(id.parse().map_err(|_| invalid("会话编号无效"))?)?;
                }
            }
        }
        Ok(())
    }
    pub fn prepare_application_filter(
        &self,
        context: SourceContext,
        selection: &mut ApplicationSelection,
    ) -> Result<()> {
        self.validate_selection(context, selection, true)
    }
    pub fn overview_target(
        &self,
        binding: Binding,
        message_key: Option<String>,
        mode: String,
    ) -> Result<TargetResult> {
        let context = binding.context;
        let s = self.source(context)?;
        if self.info().context != context {
            return Err(invalid("应用选择来源不同，请切回分析来源"));
        }
        let mut selection = ApplicationSelection {
            protocols: vec![
                "dns".into(),
                "http1".into(),
                "http2".into(),
                "tls".into(),
                "pending".into(),
                "unknown".into(),
            ],
            target: Some(SelectionTarget {
                binding,
                message_key,
                mode,
                packet_ids: vec![],
            }),
            field: None,
        };
        self.validate_selection(context, &mut selection, true)?;
        // Conversation selection includes handshakes and ACKs; no application-mask exclusion.
        let packets: Vec<_> = s
            .packets
            .iter()
            .filter(|p| selection.matches(s, p) && p.raw.timestamp_valid)
            .collect();
        let first = packets
            .iter()
            .min_by_key(|p| p.raw.timestamp_ns)
            .ok_or_else(|| invalid("分析报文已覆盖，请打开录制文件查看"))?;
        let last = packets.iter().map(|p| p.raw.timestamp_ns).max().unwrap();
        Ok(TargetResult {
            context,
            selection,
            start_ns: first.raw.timestamp_ns.to_string(),
            end_ns: last.to_string(),
            packet_id: first.summary.id.to_string(),
        })
    }
    pub fn overview(&mut self, mut query: Query) -> Result<Response> {
        if !["full", "visible"].contains(&query.scope.as_str()) {
            return Err(invalid("总览范围无效"));
        }
        if let Some(selection) = &mut query.selection {
            self.validate_selection(query.context, selection, true)?;
        }
        self.overview_interest = Some(query.context);
        let s = self.source(query.context)?;
        let ledger = s.overview.lock().unwrap_or_else(|e| e.into_inner());
        let first = ledger.first_ns.unwrap_or(0);
        let last = ledger.last_ns.unwrap_or(first);
        let start = query
            .start_ns
            .as_deref()
            .map(str::parse::<i64>)
            .transpose()
            .map_err(|_| invalid("时间选区无效"))?
            .unwrap_or(first);
        let end = query
            .end_ns
            .as_deref()
            .map(str::parse::<i64>)
            .transpose()
            .map_err(|_| invalid("时间选区无效"))?
            .unwrap_or(last);
        if start > end {
            return Err(invalid("时间选区无效"));
        }
        let mut timeline = if query.tracks {
            crate::timeline::snapshot_range(
                s,
                Some(&start.to_string()),
                Some(&end.to_string()),
                query.bins,
                query.selection.as_ref(),
                query.scope == "visible",
            )?
        } else {
            crate::timeline::header(s, start, end, query.bins.clamp(32, 512))
        };
        timeline.first_ns = first.to_string();
        timeline.last_ns = last.to_string();
        timeline.revision = format!("{}:{}", timeline.revision, ledger.revision);
        timeline.timed_packets = (ledger
            .totals
            .packets()
            .saturating_sub(ledger.untimed.packets()))
        .to_string();
        timeline.untimed_packets = ledger.untimed.packets().to_string();
        timeline.total_bytes = CountView::from(ledger.totals).captured_bytes;
        let app_totals = ledger.application_totals();
        let mut identified = 0u64;
        let mut pending = 0u64;
        let mut unindexed = 0u64;
        let mut unknown = 0;
        for (mask, n) in &app_totals {
            if mask & 15 != 0 {
                identified += n.packets();
            } else if mask & core::PENDING != 0 {
                pending += n.packets();
            } else if mask & core::UNINDEXED != 0 {
                unindexed += n.packets();
            } else {
                unknown += n.packets();
            }
        }
        let applications = [
            ("dns", core::DNS),
            ("http1", core::HTTP1),
            ("http2", core::HTTP2),
            ("tls", core::TLS),
            ("pending", core::PENDING | core::UNINDEXED),
            ("unknown", 0),
        ]
        .into_iter()
        .map(|(protocol, bit)| {
            let mut n = Counts::default();
            for (mask, c) in &app_totals {
                if if bit == 0 {
                    *mask == 0
                } else {
                    mask & bit != 0
                } {
                    n.add(c);
                }
            }
            ApplicationCount {
                protocol: protocol.into(),
                counts: n.into(),
            }
        })
        .collect();
        let retained_mode = query.scope == "visible"
            || query
                .selection
                .as_ref()
                .is_some_and(|x| x.target.is_some() || x.field.is_some())
            || ((query.start_ns.is_some() || query.end_ns.is_some())
                && ledger.totals.packets() == s.next_id.saturating_sub(1)
                && s.evicted_latest_ns.is_none_or(|latest| start > latest));
        let mut selected = Counts::default();
        let bins = if retained_mode {
            let visible: BTreeSet<_> = if query.scope == "visible" {
                s.visible.iter().copied().collect()
            } else {
                BTreeSet::new()
            };
            let limit = query.bins.clamp(32, 512);
            let lo = i128::from(start);
            let span = (i128::from(end) - lo).max(1);
            let mut groups = vec![Counts::default(); limit];
            for p in &s.packets {
                if query.scope == "visible" && !visible.contains(&p.summary.id) {
                    continue;
                }
                if query
                    .selection
                    .as_ref()
                    .is_some_and(|selection| !selection.matches(s, p))
                {
                    continue;
                }
                if p.raw.timestamp_valid && (p.raw.timestamp_ns < start || p.raw.timestamp_ns > end)
                {
                    continue;
                }
                if !p.raw.timestamp_valid && (query.start_ns.is_some() || query.end_ns.is_some()) {
                    continue;
                }
                let count = Counts::packet(ledger.reference.classify(&p.raw), &p.raw);
                selected.add(&count);
                if p.raw.timestamp_valid {
                    let index = ((i128::from(p.raw.timestamp_ns) - lo) * limit as i128 / span)
                        .min(limit as i128 - 1) as usize;
                    groups[index].add(&count);
                }
            }
            let width = limit as i128;
            groups
                .into_iter()
                .enumerate()
                .filter(|(_, n)| n.packets() > 0)
                .map(|(index, n)| {
                    let at = lo + (index as i128 * span + width - 1) / width;
                    let until = if index == limit - 1 {
                        i128::from(end)
                    } else {
                        (lo + ((index + 1) as i128 * span + width - 1) / width).min(i128::from(end))
                    };
                    core::Bin {
                        start_ns: at.to_string(),
                        end_ns: until.to_string(),
                        duration_ns: (until - at).max(0).to_string(),
                        counts: n.into(),
                        peak_packets_per_second: "0".into(),
                        peak_bytes_per_second: "0".into(),
                        peak_partial: true,
                        direction_revision: ledger.direction_revision.to_string(),
                    }
                })
                .collect()
        } else {
            let masks = query.selection.as_ref().map(|selection| {
                (0..64u8)
                    .filter(|mask| selection.matches_mask(*mask))
                    .collect::<Vec<_>>()
            });
            let bins = ledger.bins(start, end, query.bins, masks.as_deref());
            for b in &bins {
                for (d, n) in b.counts.directions.iter().enumerate() {
                    selected.0[d][0] += n.packets.parse::<u64>().unwrap_or(0);
                    selected.0[d][1] += n.original_bytes.parse::<u64>().unwrap_or(0);
                    selected.0[d][2] += n.captured_bytes.parse::<u64>().unwrap_or(0);
                }
            }
            if query.start_ns.is_none() && query.end_ns.is_none() {
                for (mask, count) in &ledger.untimed_apps {
                    if query
                        .selection
                        .as_ref()
                        .is_none_or(|selection| selection.matches_mask(*mask))
                    {
                        selected.add(count);
                    }
                }
            }
            bins
        };
        let retained_identified = s.app_masks.values().filter(|mask| **mask & 15 != 0).count();
        let retained_start = s
            .packets
            .iter()
            .filter(|p| p.raw.timestamp_valid)
            .map(|p| p.raw.timestamp_ns)
            .min();
        let retained_end = s
            .packets
            .iter()
            .filter(|p| p.raw.timestamp_valid)
            .map(|p| p.raw.timestamp_ns)
            .max();
        let mut fields = BTreeSet::new();
        for facts in s.facts.values() {
            for key in ["dns.qry.name", "http.host", "tls.sni"] {
                if let Some(values) = facts.values.get(key) {
                    for value in values {
                        if let Some(text) = value.as_str() {
                            if fields.len() < 100 {
                                fields.insert((key.to_owned(), text.to_owned()));
                            }
                        }
                    }
                }
            }
        }
        let resolution = bins
            .iter()
            .map(|b| {
                b.end_ns.parse::<i128>().unwrap_or(0) - b.start_ns.parse::<i128>().unwrap_or(0)
            })
            .max()
            .unwrap_or(1_000_000_000);
        Ok(Response {
            timeline,
            overview: Snapshot {
                full: ledger.totals.into(),
                selected: selected.into(),
                untimed: ledger.untimed.into(),
                bins,
                background: ledger.bins(start, end, query.bins, None),
                navigation: query.navigation.then(|| ledger.navigation()),
                partial_history: ledger.includes_partial_history(start, end),
                applications,
                coverage: Coverage {
                    identified: identified.to_string(),
                    pending: pending.to_string(),
                    unindexed: unindexed.to_string(),
                    unknown: unknown.to_string(),
                    retained_identified: retained_identified.to_string(),
                    partial: pending > 0 || unindexed > 0,
                },
                reference: ledger.reference.value.clone(),
                direction_revision: ledger.direction_revision.to_string(),
                direction_segments: ledger.segments.clone(),
                mixed_reference: ledger.mixed_reference,
                retained_start_ns: retained_start.map(|v| v.to_string()),
                retained_end_ns: retained_end.map(|v| v.to_string()),
                scope: if retained_mode { "retained" } else { "full" }.into(),
                resolution_ns: resolution.to_string(),
                memory_bytes: ledger.memory_bytes(),
                rebuilding: self.overview_job.is_some(),
                selection: query.selection,
                fields: fields
                    .into_iter()
                    .map(|(key, value)| FieldSelection { key, value })
                    .collect(),
            },
        })
    }
    pub fn set_overview_reference(
        &mut self,
        context: SourceContext,
        value: DirectionReference,
    ) -> Result<()> {
        value.validate()?;
        if let Some(job) = &self.overview_job {
            job.stop();
            return Err(invalid("正在重建上下行统计，请稍后重试"));
        }
        let s = self.source(context)?;
        let mut ledger = s.overview.lock().unwrap_or_else(|e| e.into_inner());
        ledger.set_reference(value.clone())?;
        let revision = ledger.direction_revision;
        if ledger.totals.packets() == s.packets.len() as u64 {
            let mut replacement = Ledger::default();
            replacement.set_reference(value)?;
            replacement.direction_revision = revision;
            for p in &s.packets {
                replacement.observe_classified(
                    &p.raw,
                    replacement.reference.classify(&p.raw),
                    s.app_masks
                        .get(&p.summary.id)
                        .copied()
                        .unwrap_or_else(|| core::initial_mask(&p.raw)),
                );
            }
            *ledger = replacement;
        } else if !s.path.is_empty() {
            let path = s.path.clone();
            drop(ledger);
            self.overview_job = Some(Job::start("overview-direction", move |cancel, _| {
                let mut result = Ledger::default();
                result.set_reference(value)?;
                result.direction_revision = revision;
                let mut reader = CaptureReader::open(std::path::Path::new(&path))?;
                while let Some(raw) = reader.next_packet()? {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(invalid("总览重建已取消"));
                    }
                    result.observe(&raw);
                }
                Ok((context, revision, result))
            })?);
            self.changed();
            return Ok(());
        }
        drop(ledger);
        self.changed();
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../samples/synthetic-protocols.pcap")
    }
    #[test]
    fn whole_source_counts_survive_retention_and_reference_rebuild() {
        let mut e = Engine::default();
        e.open(&sample()).unwrap();
        let context = e.info().context;
        let seed = e.sources[1].packets[0].raw.clone();
        for _ in 0..12000 {
            e.sources[1].push(seed.clone()).unwrap();
        }
        let response = e
            .overview(Query {
                context,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(response.overview.full.packets, "12012");
        assert_eq!(e.info().retained, 10000);
        assert!(e
            .overview(Query {
                context: SourceContext {
                    data_generation: context.data_generation + 1,
                    ..context
                },
                ..Default::default()
            })
            .is_err());
        e.open(&sample()).unwrap();
        let context = e.info().context;
        e.set_overview_reference(
            context,
            DirectionReference {
                addresses: vec!["192.0.2.1".into()],
                ..Default::default()
            },
        )
        .unwrap();
        let result = e
            .overview(Query {
                context,
                ..Default::default()
            })
            .unwrap();
        assert!(
            result.overview.full.directions[0]
                .packets
                .parse::<u64>()
                .unwrap()
                > 0
        );
        assert!(!result.overview.mixed_reference);
    }
    #[test]
    fn tracks_and_packet_lookup_share_application_preview_and_display_filter() {
        use crate::{session::TimeRange, timeline::SeekQuery};
        let mut e = Engine::default();
        let capture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../samples/overview-local-traffic.pcap");
        e.open(&capture).unwrap();
        let ctx = e.info().context;
        // Index a deterministic subset without depending on the background worker's timing.
        let source = e.source_mut(ctx).unwrap();
        let ids: Vec<_> = source
            .packets
            .iter()
            .filter(|p| core::initial_mask(&p.raw) == core::PENDING)
            .take(3)
            .map(|p| (p.summary.id, p.raw.clone()))
            .collect();
        assert_eq!(ids.len(), 3);
        {
            let mut ledger = source.overview.lock().unwrap();
            for (id, raw) in ids {
                ledger.patch_application(&raw, core::PENDING, core::DNS);
                source.app_masks.insert(id, core::DNS);
            }
        }
        let app = ApplicationSelection {
            protocols: vec!["dns".into()],
            ..Default::default()
        };
        let source = e.source(ctx).unwrap();
        let mut matches = source.packets.iter().filter(|p| app.matches(source, p));
        let first = matches
            .next()
            .expect("DNS fixture must have a classified frame");
        let (id, ns) = (
            first.summary.id.to_string(),
            first.raw.timestamp_ns.to_string(),
        );
        let dns_count = 1 + matches.count();
        let selected_packet = e.info().selected_packet;
        let preview = e
            .overview(Query {
                context: ctx,
                tracks: true,
                selection: Some(app.clone()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(preview.timeline.lanes.len(), 1);
        assert_eq!(preview.timeline.lanes[0].protocol, "UDP");
        assert_eq!(preview.timeline.lanes[0].packets, dns_count.to_string());
        assert_eq!(preview.overview.selected.packets, dns_count.to_string());
        let exact = || {
            Some(TimeRange {
                start_ns: ns.clone(),
                end_ns: ns.clone(),
            })
        };
        let search = |track: &str, packet_id: Option<String>, range| SeekQuery {
            context: ctx,
            timestamp_ns: ns.clone(),
            range,
            selection: Some(app.clone()),
            track: Some(track.into()),
            packet_id,
        };
        assert_eq!(
            e.seek_traffic(search("UDP", None, exact()))
                .unwrap()
                .unwrap()
                .0,
            id
        );
        assert_eq!(e.seek_traffic(search("TCP", None, exact())).unwrap(), None);
        let just_after = (ns.parse::<i64>().unwrap() + 1).to_string();
        assert_eq!(
            e.seek_traffic(search(
                "UDP",
                None,
                Some(TimeRange {
                    start_ns: just_after.clone(),
                    end_ns: just_after,
                })
            ))
            .unwrap(),
            None
        );
        assert_eq!(
            e.info().selected_packet,
            selected_packet,
            "lookup must not change selection"
        );
        let mut filter = e.info().filter;
        filter.addresses.protocol = "TCP".into();
        e.filter(ctx, filter).unwrap();
        let filtered = e
            .overview(Query {
                context: ctx,
                tracks: true,
                scope: "visible".into(),
                selection: Some(app.clone()),
                ..Default::default()
            })
            .unwrap();
        assert!(filtered.timeline.lanes.is_empty());
        assert_eq!(filtered.overview.selected.packets, "0");
        assert_eq!(
            e.seek_traffic(search("UDP", Some(id), exact())).unwrap(),
            None
        );
        e.switch_source(0).unwrap();
        assert!(e.seek_traffic(search("UDP", None, exact())).is_err());
    }

    #[test]
    fn zoomed_navigation_remains_source_wide_and_summary_bins_follow_track_resolution() {
        let mut engine = Engine::default();
        engine.open(&sample()).unwrap();
        let context = engine.info().context;
        let source = engine.source_mut(context).unwrap();
        let mut frame = source.packets[0].raw.clone();
        let base = 1_800_000_000_000_000_000i64;
        for offset in [0, 50_000, 500_000, 800_000] {
            frame.timestamp_ns = base + offset;
            frame.timestamp_valid = true;
            source.push(frame.clone()).unwrap();
        }
        let query = |hi: i64| Query {
            context,
            start_ns: Some(base.to_string()),
            end_ns: Some((base + hi).to_string()),
            tracks: true,
            navigation: true,
            bins: 32,
            ..Default::default()
        };
        let response = engine.overview(query(800_000i64)).unwrap();
        assert_eq!(response.overview.selected.packets, "4");
        assert_eq!(response.overview.bins.len(), 4);
        assert!(response.overview.bins.iter().all(|b| {
            b.counts.packets == "1" && b.duration_ns.parse::<i64>().unwrap() <= 25_000
        }));
        let narrowed = engine.overview(query(100_000)).unwrap();
        assert_eq!(narrowed.overview.selected.packets, "2");
        let nav = narrowed.overview.navigation.unwrap();
        assert!(nav.len() <= 96);
        assert_eq!(nav.last().unwrap().end_ns, (base + 800_000).to_string());
        assert_eq!(
            nav.iter()
                .map(|b| b.packets.parse::<u64>().unwrap())
                .sum::<u64>(),
            narrowed.timeline.timed_packets.parse::<u64>().unwrap()
        );
    }
    #[test]
    fn structured_app_selection_is_transactional_and_undoable() {
        let mut e = Engine::default();
        e.open(&sample()).unwrap();
        let context = e.info().context;
        let original = e.info().total;
        let mut filter = e.info().filter;
        filter.expression = "frame.len >= 38".into();
        filter.application = Some(ApplicationSelection {
            protocols: vec!["unknown".into()],
            ..Default::default()
        });
        e.filter(context, filter.clone()).unwrap();
        assert!(e.info().total > 0);
        e.undo_filter(context).unwrap();
        assert_eq!(e.info().total, original);
        filter
            .application
            .as_mut()
            .unwrap()
            .protocols
            .push("process.exe".into());
        assert!(e.filter(context, filter).is_err());
        assert_eq!(e.info().total, original);
        let mut selection = ApplicationSelection {
            protocols: vec!["http2".into(), "tls".into()],
            ..Default::default()
        };
        assert!(selection.matches_mask(core::HTTP2 | core::TLS));
        selection.protocols.clear();
        assert!(!selection.matches_mask(core::TLS));
    }
}
