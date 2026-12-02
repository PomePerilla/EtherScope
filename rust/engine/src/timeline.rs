use crate::{
    invalid,
    overview::ApplicationSelection,
    session::{Session, TimeRange},
    Engine, Result, SourceContext,
};
use serde::Deserialize;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Bookmark {
    pub id: String,
    pub timestamp_ns: String,
    pub label: String,
    pub available: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Lane {
    pub protocol: String,
    pub packets: String,
    pub bytes: String,
    pub counts: Vec<u32>,
    pub visible_counts: Vec<u32>,
    pub byte_counts: Vec<String>,
    pub visible_byte_counts: Vec<String>,
    pub errors: Vec<u32>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Timeline {
    pub context: SourceContext,
    pub revision: String,
    pub first_ns: String,
    pub last_ns: String,
    pub view_start_ns: String,
    pub view_end_ns: String,
    pub selected_ns: Option<String>,
    pub selected_id: Option<String>,
    pub timed_packets: String,
    pub untimed_packets: String,
    pub total_bytes: String,
    pub bins: usize,
    pub lanes: Vec<Lane>,
    pub bookmarks: Vec<Bookmark>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolStatistic {
    pub protocol: String,
    pub packets: String,
    pub visible_packets: String,
    pub bytes: String,
    pub visible_bytes: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Statistics {
    pub context: SourceContext,
    pub protocols: Vec<ProtocolStatistic>,
    pub packets: String,
    pub visible_packets: String,
    pub bytes: String,
    pub errors: String,
}
pub fn statistics(session: &Session) -> Statistics {
    let visible: BTreeSet<_> = session.visible.iter().copied().collect();
    let mut protocols: BTreeMap<String, [u64; 4]> = BTreeMap::new();
    let mut bytes = 0u64;
    let mut errors = 0u64;
    for packet in &session.packets {
        let row = protocols
            .entry(packet.summary.protocol.clone())
            .or_default();
        let size = packet.raw.bytes.len() as u64;
        row[0] += 1;
        row[2] += size;
        bytes += size;
        errors += u64::from(!packet.summary.error.is_empty());
        if visible.contains(&packet.summary.id) {
            row[1] += 1;
            row[3] += size;
        }
    }
    Statistics {
        context: session.context,
        packets: session.packets.len().to_string(),
        visible_packets: session.visible.len().to_string(),
        bytes: bytes.to_string(),
        errors: errors.to_string(),
        protocols: protocols
            .into_iter()
            .map(|(protocol, row)| ProtocolStatistic {
                protocol,
                packets: row[0].to_string(),
                visible_packets: row[1].to_string(),
                bytes: row[2].to_string(),
                visible_bytes: row[3].to_string(),
            })
            .collect(),
    }
}
pub fn snapshot(
    session: &Session,
    lo: Option<&str>,
    hi: Option<&str>,
    bins: usize,
) -> Result<Timeline> {
    snapshot_range(session, lo, hi, bins, None, false)
}

pub(crate) fn snapshot_range(
    session: &Session,
    lo: Option<&str>,
    hi: Option<&str>,
    bins: usize,
    selection: Option<&ApplicationSelection>,
    visible_only: bool,
) -> Result<Timeline> {
    let bins = bins.clamp(32, 512);
    let first = session
        .packets
        .iter()
        .filter(|p| p.raw.timestamp_valid)
        .map(|p| p.raw.timestamp_ns)
        .min()
        .unwrap_or(0);
    let last = session
        .packets
        .iter()
        .filter(|p| p.raw.timestamp_valid)
        .map(|p| p.raw.timestamp_ns)
        .max()
        .unwrap_or(first);
    let start = lo
        .map(|s| {
            s.parse::<i64>()
                .map_err(|_| invalid("Invalid timeline start"))
        })
        .transpose()?
        .unwrap_or(first);
    let end = hi
        .map(|s| {
            s.parse::<i64>()
                .map_err(|_| invalid("Invalid timeline end"))
        })
        .transpose()?
        .unwrap_or(last);
    if start > end {
        return Err(invalid("Invalid timeline range"));
    }
    let span = (i128::from(end) - i128::from(start)).max(1);
    let visible: BTreeSet<_> = session.visible.iter().copied().collect();
    let mut lanes: BTreeMap<String, (Vec<u32>, Vec<u32>, Vec<u64>, Vec<u32>, u64, u64, Vec<u64>)> =
        BTreeMap::new();
    let mut timed = 0u64;
    let mut untimed = 0u64;
    let mut total_bytes = 0u64;
    for p in &session.packets {
        if !p.raw.timestamp_valid {
            untimed += 1;
            continue;
        }
        timed += 1;
        total_bytes += p.raw.bytes.len() as u64;
        if p.raw.timestamp_ns < start || p.raw.timestamp_ns > end {
            continue;
        }
        let is_visible = visible.contains(&p.summary.id);
        if (visible_only && !is_visible)
            || selection.is_some_and(|value| !value.matches(session, p))
        {
            continue;
        }
        let lane = lanes
            .entry(protocol_track(&p.summary.protocol).to_owned())
            .or_insert_with(|| {
                (
                    vec![0; bins],
                    vec![0; bins],
                    vec![0; bins],
                    vec![0; bins],
                    0,
                    0,
                    vec![0; bins],
                )
            });
        let at = (((i128::from(p.raw.timestamp_ns) - i128::from(start)) * bins as i128 / span)
            as usize)
            .min(bins - 1);
        lane.0[at] += 1;
        if is_visible {
            lane.1[at] += 1;
            lane.6[at] += p.raw.bytes.len() as u64;
        }
        lane.2[at] += p.raw.bytes.len() as u64;
        if !p.summary.error.is_empty() {
            lane.3[at] += 1;
        }
        lane.4 += 1;
        lane.5 += p.raw.bytes.len() as u64;
    }
    let lanes = PROTOCOL_TRACKS
        .into_iter()
        .filter_map(|protocol| {
            lanes.remove(protocol).map(
                |(
                    counts,
                    visible_counts,
                    byte_counts,
                    errors,
                    packets,
                    bytes,
                    visible_byte_counts,
                )| Lane {
                    protocol: protocol.into(),
                    packets: packets.to_string(),
                    bytes: bytes.to_string(),
                    counts,
                    visible_counts,
                    byte_counts: byte_counts.into_iter().map(|n| n.to_string()).collect(),
                    visible_byte_counts: visible_byte_counts
                        .into_iter()
                        .map(|n| n.to_string())
                        .collect(),
                    errors,
                },
            )
        })
        .collect();
    let mut timeline = header(session, start, end, bins);
    timeline.first_ns = first.to_string();
    timeline.last_ns = last.to_string();
    timeline.timed_packets = timed.to_string();
    timeline.untimed_packets = untimed.to_string();
    timeline.total_bytes = total_bytes.to_string();
    timeline.lanes = lanes;
    Ok(timeline)
}
const PROTOCOL_TRACKS: [&str; 9] = [
    "TCP", "UDP", "ICMP", "ICMPv6", "ARP", "IPv6", "IPv4", "Ethernet", "其他",
];

fn protocol_track(protocol: &str) -> &str {
    if PROTOCOL_TRACKS.contains(&protocol) {
        protocol
    } else {
        "其他"
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeekQuery {
    pub context: SourceContext,
    pub timestamp_ns: String,
    pub range: Option<TimeRange>,
    pub selection: Option<ApplicationSelection>,
    pub track: Option<String>,
    pub packet_id: Option<String>,
}

impl Engine {
    pub fn seek_traffic(&self, query: SeekQuery) -> Result<Option<(String, usize)>> {
        let SeekQuery {
            context,
            timestamp_ns,
            range,
            mut selection,
            track,
            packet_id,
        } = query;
        if self.current != context.source_id as usize {
            return Err(invalid("Source differs; switch back to the bound source"));
        }
        let timestamp = timestamp_ns
            .parse::<i64>()
            .map_err(|_| invalid("Invalid timeline time"))?;
        let bounds = range
            .map(|r| {
                r.start_ns
                    .parse::<i64>()
                    .ok()
                    .zip(r.end_ns.parse::<i64>().ok())
                    .filter(|(start, end)| start <= end)
                    .ok_or_else(|| invalid("Invalid timeline range"))
            })
            .transpose()?;
        if track
            .as_deref()
            .is_some_and(|value| !PROTOCOL_TRACKS.contains(&value))
        {
            return Err(invalid("Invalid protocol track"));
        }
        let packet_id = packet_id
            .as_deref()
            .map(str::parse::<u64>)
            .transpose()
            .map_err(|_| invalid("Invalid packet ID"))?;
        if let Some(selection) = &mut selection {
            self.prepare_application_filter(context, selection)?;
        }
        let source = self.source(context)?;
        // Walk the packet list's actual visible IDs; a preview never returns a row
        // that the current list cannot display.
        let best = source
            .visible
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, id)| packet_id.is_none_or(|exact| exact == *id))
            .filter_map(|(index, id)| source.packet(id).ok().map(|p| (index, p)))
            .filter(|(_, p)| {
                p.raw.timestamp_valid
                    && bounds.is_none_or(|(lo, hi)| (lo..=hi).contains(&p.raw.timestamp_ns))
                    && track
                        .as_deref()
                        .is_none_or(|name| protocol_track(&p.summary.protocol) == name)
                    && selection
                        .as_ref()
                        .is_none_or(|value| value.matches(source, p))
            })
            .min_by_key(|(_, p)| (i128::from(p.raw.timestamp_ns) - i128::from(timestamp)).abs())
            .map(|(index, p)| (p.summary.id.to_string(), index));
        Ok(best)
    }
}

pub(crate) fn header(session: &Session, start: i64, end: i64, bins: usize) -> Timeline {
    let selected = session
        .selected
        .and_then(|id| session.packet(id).ok())
        .filter(|p| p.raw.timestamp_valid);
    let bookmarks = session
        .bookmarks
        .iter()
        .map(|b| Bookmark {
            available: session.packet(b.id.parse().unwrap_or(0)).is_ok(),
            ..b.clone()
        })
        .collect();
    Timeline {
        context: session.context,
        revision: session.revision.to_string(),
        first_ns: start.to_string(),
        last_ns: end.to_string(),
        view_start_ns: start.to_string(),
        view_end_ns: end.to_string(),
        selected_ns: selected.map(|p| p.raw.timestamp_ns.to_string()),
        selected_id: selected.map(|p| p.summary.id.to_string()),
        timed_packets: "0".into(),
        untimed_packets: "0".into(),
        total_bytes: "0".into(),
        bins,
        lanes: vec![],
        bookmarks,
    }
}
#[cfg(test)]
mod tests {
    use crate::{
        session::{DisplayFilter, TimeRange},
        Engine,
    };
    use std::path::Path;
    fn sample() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples/synthetic-protocols.pcap")
    }
    #[test]
    fn timeline_conserves_packet_counts_and_seeks_with_source_checks() {
        let mut e = Engine::default();
        e.open(&sample()).unwrap();
        let info = e.info();
        let timeline = e.timeline(info.context, None, None, usize::MAX).unwrap();
        assert_eq!(timeline.bins, 512);
        let sum: u64 = timeline
            .lanes
            .iter()
            .map(|l| l.counts.iter().map(|n| u64::from(*n)).sum::<u64>())
            .sum();
        assert_eq!(sum, timeline.timed_packets.parse::<u64>().unwrap());
        assert_eq!(
            sum + timeline.untimed_packets.parse::<u64>().unwrap(),
            info.retained as u64
        );
        let (id, index) = e.seek_time(info.context, &timeline.last_ns).unwrap();
        assert_eq!(
            e.rows(info.context, index, 1).unwrap().rows[0]
                .id
                .to_string(),
            id
        );
        e.switch_source(0).unwrap();
        assert!(e.seek_time(info.context, &timeline.first_ns).is_err());
    }
    #[test]
    fn time_range_combines_with_protocol_and_undo_restores_every_condition() {
        let mut e = Engine::default();
        e.open(&sample()).unwrap();
        let info = e.info();
        let timeline = e.timeline(info.context, None, None, 64).unwrap();
        let start = timeline.first_ns.parse::<i64>().unwrap();
        let end = timeline.last_ns.parse::<i64>().unwrap();
        let midpoint = (i128::from(start) + i128::from(end)) / 2;
        let mut filter = DisplayFilter::default();
        filter.addresses.protocol = "TCP".into();
        filter.time_range = Some(TimeRange {
            start_ns: midpoint.to_string(),
            end_ns: end.to_string(),
        });
        e.filter(info.context, filter.clone()).unwrap();
        let filtered = e.timeline(info.context, None, None, 64).unwrap();
        let visible_bytes: u64 = filtered
            .lanes
            .iter()
            .flat_map(|l| &l.visible_byte_counts)
            .map(|v| v.parse::<u64>().unwrap())
            .sum();
        let expected_bytes: u64 = e
            .rows(info.context, 0, 512)
            .unwrap()
            .rows
            .iter()
            .map(|row| {
                e.source(info.context)
                    .unwrap()
                    .packet(row.id)
                    .unwrap()
                    .raw
                    .bytes
                    .len() as u64
            })
            .sum();
        assert_eq!(visible_bytes, expected_bytes);
        let stats = e.statistics(info.context).unwrap();
        assert_eq!(stats.visible_packets, e.info().total.to_string());
        assert_eq!(stats.packets, info.retained.to_string());
        assert_eq!(
            stats
                .protocols
                .iter()
                .map(|row| row.visible_bytes.parse::<u64>().unwrap())
                .sum::<u64>(),
            expected_bytes
        );
        for row in e.rows(info.context, 0, 512).unwrap().rows {
            assert_eq!(row.protocol, "TCP");
            assert!(row.timestamp_ns.parse::<i64>().unwrap() >= midpoint as i64);
        }
        e.undo_filter(info.context).unwrap();
        assert_eq!(e.info().filter, DisplayFilter::default());
        filter.time_range = Some(TimeRange {
            start_ns: end.to_string(),
            end_ns: start.saturating_sub(1).to_string(),
        });
        assert!(e.filter(info.context, filter).is_err());
        assert_eq!(e.info().filter, DisplayFilter::default());
    }
    #[test]
    fn marker_identity_is_scoped_to_a_source_generation() {
        let mut e = Engine::default();
        e.open(&sample()).unwrap();
        let context = e.info().context;
        e.bookmark(context, 1).unwrap();
        let snap = e.timeline(context, None, None, 32).unwrap();
        assert_eq!(snap.bookmarks.len(), 1);
        assert!(snap.bookmarks[0].available);
        e.bookmark(context, 1).unwrap();
        assert!(e
            .timeline(context, None, None, 32)
            .unwrap()
            .bookmarks
            .is_empty());
        e.bookmark(context, 1).unwrap();
        e.open(&sample()).unwrap();
        assert!(e.timeline(context, None, None, 32).is_err());
        assert!(e
            .timeline(e.info().context, None, None, 32)
            .unwrap()
            .bookmarks
            .is_empty());
    }
}
