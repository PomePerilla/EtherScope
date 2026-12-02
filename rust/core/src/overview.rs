//! Bounded, source-lifetime traffic accounting. Independent of packet retention.
use crate::{file::RawPacket, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};
pub const DNS: u8 = 1;
pub const HTTP1: u8 = 2;
pub const HTTP2: u8 = 4;
pub const TLS: u8 = 8;
pub const PENDING: u8 = 16;
pub const UNINDEXED: u8 = 32;
const SECOND: i128 = 1_000_000_000;
const PER_LEVEL: usize = 128;
const MEMORY_LIMIT: usize = 7 * 1024 * 1024;
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DirectionReference {
    pub label: String,
    pub addresses: Vec<String>,
    pub macs: Vec<String>,
}
impl DirectionReference {
    pub fn validate(&self) -> Result<()> {
        if self.label.len() > 512 || self.addresses.len() > 128 || self.macs.len() > 128 {
            return Err(Error::Invalid("本地主机地址数量超出限制".into()));
        }
        for ip in &self.addresses {
            if ip.parse::<IpAddr>().is_err() {
                return Err(Error::Invalid("本地主机 IP 地址无效".into()));
            }
        }
        for mac in &self.macs {
            if crate::filter::parse_mac(mac).is_none() {
                return Err(Error::Invalid("本地主机 MAC 地址无效".into()));
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Default)]
pub struct Reference {
    pub value: DirectionReference,
    ips: BTreeSet<IpAddr>,
    macs: BTreeSet<Vec<u8>>,
}
impl Reference {
    pub fn new(value: DirectionReference) -> Result<Self> {
        value.validate()?;
        Ok(Self {
            ips: value
                .addresses
                .iter()
                .filter_map(|v| v.parse().ok())
                .collect(),
            macs: value
                .macs
                .iter()
                .filter_map(|v| crate::filter::parse_mac(v))
                .collect(),
            value,
        })
    }
    pub fn classify(&self, raw: &RawPacket) -> usize {
        let b = &raw.bytes;
        let (ip_offset, ethertype, macs) = if raw.link_type == 1 && b.len() >= 14 {
            let mut kind = u16::from_be_bytes([b[12], b[13]]);
            let mut at = 14;
            if kind == 0x8100 && b.len() >= 18 {
                kind = u16::from_be_bytes([b[16], b[17]]);
                at = 18;
            }
            if b[0] & 1 != 0 {
                return 3;
            }
            (at, kind, Some((&b[6..12], &b[..6])))
        } else if raw.link_type == 0 && b.len() >= 5 {
            (4, if b[4] >> 4 == 4 { 0x0800 } else { 0x86dd }, None)
        } else {
            return 4;
        };
        let pair = if ethertype == 0x0800 && b.len() >= ip_offset + 20 {
            Some((
                IpAddr::V4(std::net::Ipv4Addr::new(
                    b[ip_offset + 12],
                    b[ip_offset + 13],
                    b[ip_offset + 14],
                    b[ip_offset + 15],
                )),
                IpAddr::V4(std::net::Ipv4Addr::new(
                    b[ip_offset + 16],
                    b[ip_offset + 17],
                    b[ip_offset + 18],
                    b[ip_offset + 19],
                )),
            ))
        } else if ethertype == 0x86dd && b.len() >= ip_offset + 40 {
            Some((
                IpAddr::V6(std::net::Ipv6Addr::from(
                    <[u8; 16]>::try_from(&b[ip_offset + 8..ip_offset + 24]).unwrap(),
                )),
                IpAddr::V6(std::net::Ipv6Addr::from(
                    <[u8; 16]>::try_from(&b[ip_offset + 24..ip_offset + 40]).unwrap(),
                )),
            ))
        } else {
            None
        };
        let (src, dst) = if let Some((src, dst)) = pair {
            if dst.is_multicast() || dst == IpAddr::V4(std::net::Ipv4Addr::BROADCAST) {
                return 3;
            }
            if src.is_loopback() && dst.is_loopback() {
                return 2;
            }
            if self.ips.is_empty() {
                macs.map_or((false, false), |(s, d)| {
                    (self.macs.contains(s), self.macs.contains(d))
                })
            } else {
                (self.ips.contains(&src), self.ips.contains(&dst))
            }
        } else if let Some((src, dst)) = macs {
            (self.macs.contains(src), self.macs.contains(dst))
        } else {
            return 4;
        };
        match (src, dst) {
            (true, false) => 0,
            (false, true) => 1,
            (true, true) => 2,
            _ => 4,
        }
    }
}
/// Each direction stores packets, original record bytes, captured bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts(pub [[u64; 3]; 5]);
impl Counts {
    pub fn packet(direction: usize, raw: &RawPacket) -> Self {
        let mut n = Self::default();
        n.0[direction] = [1, u64::from(raw.original_length), raw.bytes.len() as u64];
        n
    }
    pub fn add(&mut self, other: &Self) {
        for d in 0..5 {
            for k in 0..3 {
                self.0[d][k] = self.0[d][k].saturating_add(other.0[d][k]);
            }
        }
    }
    pub fn subtract(&mut self, other: &Self) {
        for d in 0..5 {
            for k in 0..3 {
                self.0[d][k] = self.0[d][k].saturating_sub(other.0[d][k]);
            }
        }
    }
    pub fn packets(&self) -> u64 {
        self.0.iter().map(|n| n[0]).sum()
    }
    pub fn wire_bytes(&self) -> u64 {
        self.0.iter().map(|n| n[1]).sum()
    }
}
#[derive(Clone, Debug)]
struct Bucket {
    start: i128,
    end: i128,
    level: u8,
    counts: Counts,
    apps: BTreeMap<u8, Counts>,
    peak_packets: u64,
    peak_bytes: u64,
    peak_partial: bool,
    reference: u64,
}
impl Bucket {
    fn new(start: i128, level: u8, reference: u64) -> Self {
        Self {
            start,
            end: start + (SECOND << level),
            level,
            counts: Counts::default(),
            apps: BTreeMap::new(),
            peak_packets: 0,
            peak_bytes: 0,
            peak_partial: false,
            reference,
        }
    }
    fn merge(&mut self, other: Self) {
        self.counts.add(&other.counts);
        for (mask, count) in other.apps {
            self.apps.entry(mask).or_default().add(&count);
        }
        self.peak_packets = self.peak_packets.max(other.peak_packets);
        self.peak_bytes = self.peak_bytes.max(other.peak_bytes);
        self.peak_partial |= other.peak_partial;
        if self.reference != other.reference {
            self.reference = 0;
        }
    }
    fn memory(&self) -> usize {
        std::mem::size_of::<Self>() + 64 + self.apps.len() * (std::mem::size_of::<Counts>() + 48)
    }
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CountView {
    pub packets: String,
    pub original_bytes: String,
    pub captured_bytes: String,
    pub directions: Vec<DirectionCount>,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectionCount {
    pub packets: String,
    pub original_bytes: String,
    pub captured_bytes: String,
}
impl From<Counts> for CountView {
    fn from(n: Counts) -> Self {
        Self {
            packets: n.packets().to_string(),
            original_bytes: n.wire_bytes().to_string(),
            captured_bytes: n.0.iter().map(|n| n[2]).sum::<u64>().to_string(),
            directions: n
                .0
                .iter()
                .map(|v| DirectionCount {
                    packets: v[0].to_string(),
                    original_bytes: v[1].to_string(),
                    captured_bytes: v[2].to_string(),
                })
                .collect(),
        }
    }
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Bin {
    pub start_ns: String,
    pub end_ns: String,
    pub duration_ns: String,
    pub counts: CountView,
    pub peak_packets_per_second: String,
    pub peak_bytes_per_second: String,
    pub peak_partial: bool,
    pub direction_revision: String,
}
/// Compact source-wide index for the timeline navigator. Each entry is
/// positioned against actual capture edges, independently of the current zoom.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NavigationBin {
    pub start_ns: String,
    pub end_ns: String,
    pub packets: String,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceSegment {
    pub revision: String,
    pub reference: DirectionReference,
    pub start_ns: Option<String>,
}
#[derive(Debug)]
pub struct Ledger {
    buckets: BTreeMap<i128, Bucket>,
    pub totals: Counts,
    pub untimed: Counts,
    pub untimed_apps: BTreeMap<u8, Counts>,
    pub reference: Reference,
    pub revision: u64,
    pub direction_revision: u64,
    pub first_ns: Option<i64>,
    pub last_ns: Option<i64>,
    pub corrections: u64,
    pub segments: Vec<ReferenceSegment>,
    pub mixed_reference: bool,
}
impl Default for Ledger {
    fn default() -> Self {
        Self {
            buckets: BTreeMap::new(),
            totals: Counts::default(),
            untimed: Counts::default(),
            untimed_apps: BTreeMap::new(),
            reference: Reference::default(),
            revision: 0,
            direction_revision: 1,
            first_ns: None,
            last_ns: None,
            corrections: 0,
            segments: vec![],
            mixed_reference: false,
        }
    }
}
pub fn initial_mask(raw: &RawPacket) -> u8 {
    let b = &raw.bytes;
    let at = if raw.link_type == 0 {
        4
    } else if raw.link_type == 1 && b.len() >= 14 {
        if b[12..14] == [0x81, 0] {
            18
        } else {
            14
        }
    } else {
        return 0;
    };
    if b.len() <= at {
        return 0;
    }
    let (protocol, transport) = match b[at] >> 4 {
        4 if b.len() >= at + 20 => {
            let length = usize::from(b[at] & 15) * 4;
            if length < 20 || b.len() < at + length {
                return 0;
            }
            if b[at + 6] & 0x1f != 0 || b[at + 7] != 0 {
                return 0;
            }
            (b[at + 9], at + length)
        }
        6 if b.len() >= at + 40 => (b[at + 6], at + 40),
        _ => return 0,
    };
    if protocol == 6 && b.len() >= transport + 20 {
        let length = usize::from(b[transport + 12] >> 4) * 4;
        if length >= 20 && b.len() > transport + length {
            return PENDING;
        }
    }
    if protocol == 17
        && b.len() > transport + 8
        && (&b[transport..transport + 2] == [0, 53] || &b[transport + 2..transport + 4] == [0, 53])
    {
        return PENDING;
    }
    0
}
impl Ledger {
    pub fn memory_bytes(&self) -> usize {
        self.buckets.values().map(Bucket::memory).sum()
    }
    pub fn set_reference(&mut self, value: DirectionReference) -> Result<()> {
        let reference = Reference::new(value)?;
        if reference.value == self.reference.value {
            return Ok(());
        }
        self.direction_revision = self.direction_revision.wrapping_add(1);
        self.revision = self.revision.wrapping_add(1);
        if self.totals.packets() != 0 {
            self.mixed_reference = true;
        }
        self.reference = reference;
        if self.segments.len() >= 32 {
            self.segments.remove(0);
        }
        self.segments.push(ReferenceSegment {
            revision: self.direction_revision.to_string(),
            reference: self.reference.value.clone(),
            start_ns: None,
        });
        Ok(())
    }
    fn containing(&self, ns: i128) -> Option<i128> {
        self.buckets
            .range(..=ns)
            .next_back()
            .filter(|(_, b)| ns < b.end)
            .map(|(at, _)| *at)
    }
    pub fn observe(&mut self, raw: &RawPacket) {
        let d = self.reference.classify(raw);
        self.observe_classified(raw, d, initial_mask(raw));
    }
    pub fn observe_classified(&mut self, raw: &RawPacket, direction: usize, mask: u8) {
        let n = Counts::packet(direction, raw);
        self.totals.add(&n);
        self.revision = self.revision.wrapping_add(1);
        if !raw.timestamp_valid {
            self.untimed.add(&n);
            self.untimed_apps.entry(mask).or_default().add(&n);
            return;
        }
        self.first_ns = Some(
            self.first_ns
                .map_or(raw.timestamp_ns, |n| n.min(raw.timestamp_ns)),
        );
        self.last_ns = Some(
            self.last_ns
                .map_or(raw.timestamp_ns, |n| n.max(raw.timestamp_ns)),
        );
        if let Some(segment) = self.segments.last_mut() {
            if segment.start_ns.is_none() {
                segment.start_ns = Some(raw.timestamp_ns.to_string());
            }
        }
        let timestamp = i128::from(raw.timestamp_ns);
        let at = self
            .containing(timestamp)
            .unwrap_or(timestamp.div_euclid(SECOND) * SECOND);
        let is_new = !self.buckets.contains_key(&at);
        let bucket = self
            .buckets
            .entry(at)
            .or_insert_with(|| Bucket::new(at, 0, self.direction_revision));
        bucket.counts.add(&n);
        let grew = is_new || !bucket.apps.contains_key(&mask);
        bucket.apps.entry(mask).or_default().add(&n);
        if bucket.level == 0 {
            bucket.peak_packets = bucket.counts.packets();
            bucket.peak_bytes = bucket.counts.wire_bytes();
        } else {
            bucket.peak_partial = true;
        }
        if bucket.reference != self.direction_revision {
            bucket.reference = 0;
        }
        if grew {
            self.compact();
        }
    }
    /// Update an already counted packet's app membership; no frame or byte totals change.
    pub fn patch_application(&mut self, raw: &RawPacket, old: u8, new: u8) {
        if old == new {
            return;
        }
        if !raw.timestamp_valid {
            let direction = self.reference.classify(raw);
            if !self
                .untimed_apps
                .get(&old)
                .is_some_and(|c| c.0[direction][0] > 0)
            {
                return;
            }
            let n = Counts::packet(direction, raw);
            if let Some(previous) = self.untimed_apps.get_mut(&old) {
                previous.subtract(&n);
                if previous.packets() == 0 {
                    self.untimed_apps.remove(&old);
                }
            }
            self.untimed_apps.entry(new).or_default().add(&n);
            self.revision = self.revision.wrapping_add(1);
            return;
        }
        let Some(at) = self.containing(i128::from(raw.timestamp_ns)) else {
            return;
        };
        let direction = self.reference.classify(raw);
        let bucket = self.buckets.get_mut(&at).unwrap();
        // Direction changes segment historical counters. Rebuild retained/offline data for a new reference.
        if bucket.reference != self.direction_revision {
            return;
        }
        let n = Counts::packet(direction, raw);
        if !bucket
            .apps
            .get(&old)
            .is_some_and(|count| count.0[direction][0] > 0)
        {
            self.corrections = self.corrections.saturating_add(1);
            return;
        }
        if let Some(previous) = bucket.apps.get_mut(&old) {
            previous.subtract(&n);
            if previous.packets() == 0 {
                bucket.apps.remove(&old);
            }
        }
        bucket.apps.entry(new).or_default().add(&n);
        self.revision = self.revision.wrapping_add(1);
        self.compact();
    }
    pub fn invalidate_applications(&mut self) {
        let mut expired = Counts::default();
        for (mask, count) in std::mem::take(&mut self.untimed_apps) {
            if mask == 0 {
                self.untimed_apps.entry(0).or_default().add(&count);
            } else {
                expired.add(&count);
            }
        }
        if expired.packets() > 0 {
            self.untimed_apps.insert(UNINDEXED, expired);
        }
        for b in self.buckets.values_mut() {
            let mut n = Counts::default();
            for (mask, c) in std::mem::take(&mut b.apps) {
                if mask == 0 {
                    b.apps.entry(0).or_default().add(&c);
                } else {
                    n.add(&c);
                }
            }
            if n.packets() > 0 {
                b.apps.insert(UNINDEXED, n);
            }
        }
        self.revision = self.revision.wrapping_add(1);
    }
    fn compact(&mut self) {
        loop {
            let mut levels = [0usize; 36];
            for b in self.buckets.values() {
                levels[b.level as usize] += 1;
            }
            let selected = levels
                .iter()
                .position(|n| *n > PER_LEVEL)
                .and_then(|level| {
                    self.buckets
                        .iter()
                        .find(|(_, b)| b.level as usize == level)
                        .map(|(at, _)| *at)
                })
                .or_else(|| {
                    (self.memory_bytes() > MEMORY_LIMIT)
                        .then(|| self.buckets.first_key_value().map(|(at, _)| *at))
                        .flatten()
                });
            let Some(at) = selected else {
                break;
            };
            let level = self.buckets[&at].level.saturating_add(1).min(35);
            let width = SECOND << level;
            let start = at.div_euclid(width) * width;
            let end = start + width;
            let keys: Vec<_> = self.buckets.range(start..end).map(|(at, _)| *at).collect();
            let mut merged = Bucket::new(start, level, self.direction_revision);
            for key in keys {
                merged.merge(self.buckets.remove(&key).unwrap());
            }
            self.buckets.insert(start, merged);
        }
    }
    pub fn application_totals(&self) -> BTreeMap<u8, Counts> {
        let mut result = self.untimed_apps.clone();
        for b in self.buckets.values() {
            for (mask, n) in &b.apps {
                result.entry(*mask).or_insert_with(Counts::default).add(n);
            }
        }
        result
    }
    pub fn navigation(&self) -> Vec<NavigationBin> {
        let (Some(first), Some(last)) = (self.first_ns, self.last_ns) else {
            return vec![];
        };
        let lo = i128::from(first);
        let hi = i128::from(last);
        let span = (hi - lo).max(1);
        let mut groups: BTreeMap<i128, (i128, i128, u64)> = BTreeMap::new();
        for b in self.buckets.values() {
            let start = b.start.max(lo);
            let end = b.end.min(hi);
            let index = ((start - lo) * 96 / span).min(95);
            let group = groups.entry(index).or_insert((start, end, 0));
            group.0 = group.0.min(start);
            group.1 = group.1.max(end);
            group.2 = group.2.saturating_add(b.counts.packets());
        }
        groups
            .into_values()
            .map(|(start, end, packets)| NavigationBin {
                start_ns: start.to_string(),
                end_ns: end.to_string(),
                packets: packets.to_string(),
            })
            .collect()
    }

    /// A history query can only return the total of a bucket that straddles
    /// a requested edge. Report that loss of precision using real data edges.
    pub fn includes_partial_history(&self, start: i64, end: i64) -> bool {
        let lo = i128::from(start);
        let hi = i128::from(end);
        let first = self.first_ns.map(i128::from).unwrap_or(lo);
        let last = self.last_ns.map(i128::from).unwrap_or(hi);
        self.buckets.values().any(|b| {
            let begin = b.start.max(first);
            let finish = (b.end - 1).min(last);
            begin <= hi && finish >= lo && (begin < lo || finish > hi)
        })
    }
    pub fn bins(&self, start: i64, end: i64, max: usize, masks: Option<&[u8]>) -> Vec<Bin> {
        let lo = i128::from(start);
        let hi = i128::from(end);
        let span = (hi - lo).max(1);
        let mut groups: BTreeMap<usize, Bucket> = BTreeMap::new();
        let limit = max.clamp(32, 512);
        for b in self.buckets.values() {
            if b.end <= lo || b.start > hi {
                continue;
            }
            let index = (((b.start.max(lo) - lo) * limit as i128) / span)
                .clamp(0, limit as i128 - 1) as usize;
            let mut copy = b.clone();
            if let Some(selected) = masks {
                copy.counts = Counts::default();
                for (mask, count) in &copy.apps {
                    if selected.contains(mask) {
                        copy.counts.add(count);
                    }
                }
            }
            copy.apps.clear();
            if let Some(group) = groups.get_mut(&index) {
                let start = group.start.min(copy.start);
                let end = group.end.max(copy.end);
                group.merge(copy);
                group.start = start;
                group.end = end;
            } else {
                groups.insert(index, copy);
            }
        }
        groups
            .into_values()
            .map(|b| {
                let first = self
                    .first_ns
                    .map(i128::from)
                    .unwrap_or(b.start)
                    .max(b.start);
                let last = self.last_ns.map(i128::from).unwrap_or(b.end).min(b.end);
                Bin {
                    start_ns: b.start.to_string(),
                    end_ns: b.end.to_string(),
                    duration_ns: (last - first).max(0).to_string(),
                    counts: b.counts.into(),
                    peak_packets_per_second: b.peak_packets.to_string(),
                    peak_bytes_per_second: b.peak_bytes.to_string(),
                    peak_partial: b.peak_partial,
                    direction_revision: b.reference.to_string(),
                }
            })
            .collect()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn raw(ns: i64) -> RawPacket {
        RawPacket {
            bytes: vec![0u8; 64].into(),
            timestamp_ns: ns,
            timestamp_valid: true,
            original_length: 128,
            interface_id: 0,
            link_type: 1,
            interface_info: None,
        }
    }
    #[test]
    fn bounded_levels_conserve_full_history_and_application_union() {
        let mut l = Ledger::default();
        for i in 0..12000i64 {
            let p = raw(i * 1_000_000_000);
            l.observe_classified(
                &p,
                (i % 5) as usize,
                if i % 2 == 0 { HTTP2 | TLS } else { TLS },
            );
        }
        assert_eq!(l.totals.packets(), 12000);
        assert_eq!(l.totals.wire_bytes(), 12000 * 128);
        assert!(l.memory_bytes() < 8 * 1024 * 1024);
        let bins = l.bins(0, 11999 * 1_000_000_000, 512, None);
        assert!(bins.len() <= 512);
        assert_eq!(
            bins.iter()
                .map(|b| b.counts.packets.parse::<u64>().unwrap())
                .sum::<u64>(),
            12000
        );
        let union = l.bins(0, 11999 * 1_000_000_000, 64, Some(&[TLS, HTTP2 | TLS]));
        assert_eq!(
            union
                .iter()
                .map(|b| b.counts.packets.parse::<u64>().unwrap())
                .sum::<u64>(),
            12000
        );
        assert!(l.buckets.len() < 12_000);
        // Late frames update the containing historical bucket without overlapping fine buckets.
        l.observe_classified(&raw(500_000_000), 0, TLS);
        assert_eq!(l.totals.packets(), 12001);
        let mut end = i128::MIN;
        for b in l.buckets.values() {
            assert!(b.start >= end);
            end = b.end;
        }
        assert_eq!(
            l.bins(0, 11999 * 1_000_000_000, 64, None)
                .iter()
                .map(|b| b.counts.packets.parse::<u64>().unwrap())
                .sum::<u64>(),
            12001
        );
    }
    #[test]
    fn navigator_preserves_capture_edges_and_timed_counts_after_compaction() {
        let mut ledger = Ledger::default();
        assert!(ledger.navigation().is_empty());
        for second in -1024..1024 {
            ledger.observe_classified(&raw(second * 1_000_000_000 + 200), 4, 0);
        }
        let mut untimed = raw(80);
        untimed.timestamp_valid = false;
        ledger.observe(&untimed);
        let first = ledger.first_ns.unwrap();
        let last = ledger.last_ns.unwrap();
        let nav = ledger.navigation();
        assert!(nav.len() <= 96);
        assert_eq!(nav.first().unwrap().start_ns, first.to_string());
        assert_eq!(nav.last().unwrap().end_ns, last.to_string());
        assert_eq!(
            nav.iter()
                .map(|b| b.packets.parse::<u64>().unwrap())
                .sum::<u64>(),
            2048
        );
        assert!(!ledger.includes_partial_history(first, last));
        assert!(ledger.includes_partial_history(first + 1000, first + 500_000_000));
        assert!(!ledger.includes_partial_history(last + 1, last + 10));
    }
    #[test]
    fn app_revision_does_not_recount_frames_or_bytes() {
        let mut l = Ledger::default();
        let p = raw(500_000_000);
        l.observe_classified(&p, 4, PENDING);
        l.patch_application(&p, PENDING, TLS);
        l.patch_application(&p, TLS, HTTP2 | TLS);
        assert_eq!(l.totals.packets(), 1);
        assert_eq!(l.application_totals()[&(HTTP2 | TLS)].packets(), 1);
        l.invalidate_applications();
        assert_eq!(l.application_totals()[&UNINDEXED].packets(), 1);
        l.patch_application(&p, UNINDEXED, HTTP1);
        assert_eq!(l.application_totals()[&HTTP1].packets(), 1);
        assert_eq!(l.bins(0, 1_000_000_000, 64, None)[0].duration_ns, "0");
    }
    #[test]
    fn untimed_application_updates_conserve_totals_and_have_no_time_bin() {
        let mut ledger = Ledger::default();
        let mut p = raw(0);
        p.timestamp_valid = false;
        ledger.observe_classified(&p, 4, PENDING);
        ledger.patch_application(&p, PENDING, DNS);
        ledger.patch_application(&p, PENDING, DNS);
        assert_eq!(ledger.application_totals()[&DNS].packets(), 1);
        assert_eq!(ledger.untimed.packets(), ledger.totals.packets());
        assert!(ledger.bins(0, 1, 512, None).is_empty());
        ledger.invalidate_applications();
        assert_eq!(ledger.application_totals()[&UNINDEXED].packets(), 1);
    }
    #[test]
    fn direction_ipv4_ipv6_mac_loopback_multicast_and_truncation() {
        let r = Reference::new(DirectionReference {
            label: "local".into(),
            addresses: vec!["192.0.2.1".into(), "2001:db8::1".into()],
            macs: vec!["02:00:00:00:00:01".into()],
        })
        .unwrap();
        let mut p = raw(0);
        let mut b = vec![0u8; 54];
        b[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        b[12..14].copy_from_slice(&[8, 0]);
        b[14] = 0x45;
        b[26..30].copy_from_slice(&[192, 0, 2, 1]);
        b[30..34].copy_from_slice(&[192, 0, 2, 2]);
        p.bytes = b.clone().into();
        assert_eq!(r.classify(&p), 0);
        b[26..30].copy_from_slice(&[192, 0, 2, 2]);
        b[30..34].copy_from_slice(&[192, 0, 2, 1]);
        p.bytes = b.clone().into();
        assert_eq!(r.classify(&p), 1);
        b[26..30].copy_from_slice(&[192, 0, 2, 1]);
        p.bytes = b.clone().into();
        assert_eq!(r.classify(&p), 2);
        b[0] = 1;
        p.bytes = b.clone().into();
        assert_eq!(r.classify(&p), 3);
        b[0] = 0;
        b[12..14].copy_from_slice(&[0x88, 0xb5]);
        p.bytes = b.clone().into();
        assert_eq!(r.classify(&p), 0);
        b.resize(54, 0);
        b[12..14].copy_from_slice(&[0x86, 0xdd]);
        b[14] = 0x60;
        b[22..38].copy_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        b[38..54].copy_from_slice(
            &"2001:db8::2"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        p.bytes = b.clone().into();
        assert_eq!(r.classify(&p), 0);
        let mut loopback = vec![2, 0, 0, 0];
        loopback.extend_from_slice(&[
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1,
        ]);
        p.bytes = loopback.into();
        p.link_type = 0;
        assert_eq!(r.classify(&p), 2);
        for n in 0..54 {
            p.bytes = b[..n].to_vec().into();
            p.link_type = 1;
            let _ = r.classify(&p);
            let _ = initial_mask(&p);
        }
    }
}
