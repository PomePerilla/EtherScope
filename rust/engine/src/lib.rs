//! Bounded source ownership, task lifetimes and presentation-only queries.
mod filtered_recording;
pub mod overview;
pub mod recording;
pub mod search;
pub mod session;
mod task;
pub mod timeline;
use etherscope_capture::{CaptureInterface, CaptureSession};
use etherscope_core::{
    application::{self, tls::KeyLog, Analysis, Message},
    file::{self, CaptureFormat, RawPacket},
    packet::{self, Field, PacketSummary},
    tcp::{self, StreamResult},
    AnalysisStatus, Error, Result, SourceContext,
};
use filtered_recording::FilteredRecording;
use recording::{Recorder, RecordingInfo, RecordingMode, RecordingSettings};
use serde::{Deserialize, Serialize};
use session::{DisplayFilter, RecentFilter, Session, Sort};
use std::{
    collections::{BTreeMap, VecDeque},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use task::Job;
fn invalid(text: &str) -> Error {
    Error::Invalid(text.into())
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewInfo {
    pub context: SourceContext,
    pub revision: String,
    pub source_name: String,
    pub source_path: String,
    pub selected_packet: Option<String>,
    pub total: usize,
    pub retained: usize,
    pub retained_bytes: usize,
    pub received: String,
    pub stage: String,
    pub capture_state: String,
    pub queue_dropped: String,
    pub driver_dropped: Option<String>,
    pub error: String,
    pub follow: bool,
    pub filter: DisplayFilter,
    pub can_undo: bool,
    pub sort: Sort,
    pub task: TaskInfo,
    pub recording: RecordingInfo,
}
#[derive(Clone, Debug, Serialize)]
pub struct PacketMatch {
    pub id: String,
    pub index: usize,
}
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskInfo {
    pub opening: bool,
    pub file_open: Option<FileOpen>,
    pub exporting: bool,
    pub export_progress: u64,
    pub error: String,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileOpen {
    pub id: String,
    pub path: String,
    pub state: FileOpenState,
    pub error: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum FileOpenState {
    Opening,
    Opened,
    Failed,
    Cancelled,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketPage {
    pub context: SourceContext,
    pub revision: String,
    pub offset: usize,
    pub total: usize,
    pub rows: Vec<PacketSummary>,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketDetails {
    pub context: SourceContext,
    pub id: String,
    pub fields: Vec<Field>,
    pub byte_count: usize,
    pub conversation_id: Option<String>,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BytePage {
    pub context: SourceContext,
    pub id: String,
    pub offset: usize,
    pub total: usize,
    pub bytes: Vec<u8>,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Interface {
    pub name: String,
    pub description: String,
    pub addresses: Vec<String>,
}
impl From<CaptureInterface> for Interface {
    fn from(v: CaptureInterface) -> Self {
        Self {
            name: v.name,
            description: v.description,
            addresses: v.addresses,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Binding {
    pub context: SourceContext,
    pub packet_id: Option<String>,
    pub conversation_id: Option<String>,
    #[serde(default, with = "etherscope_core::decimal")]
    pub view_generation: u64,
}
impl Binding {
    fn key(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}",
            self.context.source_id,
            self.context.data_generation,
            self.context.analysis_generation,
            self.conversation_id.as_deref().unwrap_or(""),
            if self.conversation_id.is_some() {
                ""
            } else {
                self.packet_id.as_deref().unwrap_or("")
            }
        )
    }
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationRow {
    pub id: String,
    pub a: String,
    pub b: String,
    pub a_port: u16,
    pub b_port: u16,
    pub packets: String,
    pub bytes: String,
    pub payload: String,
    pub state: tcp::TcpState,
    pub first_ns: Option<String>,
    pub last_ns: Option<String>,
    pub handshake_ns: Option<String>,
    pub events: Vec<tcp::TcpEvent>,
    pub events_overwritten: String,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageRow {
    pub key: String,
    pub protocol: String,
    pub summary: String,
    pub direction: usize,
    pub stream_id: u32,
    pub source: application::DataSource,
    pub status: AnalysisStatus,
    pub length: usize,
    pub packet_ids: Vec<String>,
    pub available_packet_ids: Vec<String>,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisInfo {
    pub binding: Binding,
    pub source_name: String,
    pub valid: bool,
    pub can_locate: bool,
    pub running: bool,
    pub revision: String,
    pub status: AnalysisStatus,
    pub error: String,
    pub messages: Vec<MessageRow>,
    pub message_keys: Vec<String>,
    pub message_offset: usize,
    pub message_total: usize,
    pub first_key: Option<String>,
    pub requested_selection: Option<String>,
    pub stream: Option<Arc<StreamResult>>,
    pub stream_availability: StreamAvailability,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum StreamState {
    Unselected,
    Pending,
    Ready,
    Unavailable,
    Stale,
    Failed,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamAvailability {
    pub state: StreamState,
    pub revision: Option<String>,
    pub error: Option<String>,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamPage {
    pub availability: StreamAvailability,
    pub page: Option<BytePage>,
}
struct AnalysisOutput {
    binding: Binding,
    revision: u64,
    analysis: Arc<Analysis>,
    stream: Option<Arc<StreamResult>>,
    members: Vec<u64>,
    updates: Vec<Message>,
    incremental: Option<Box<application::stream::Stream>>,
}
struct AnalysisTask {
    job: Job<AnalysisOutput>,
    binding: Binding,
    needs_stream: bool,
}
pub struct Engine {
    sources: [Session; 2],
    current: usize,
    revision: u64,
    recent: VecDeque<RecentFilter>,
    capture: Option<CaptureSession>,
    capture_start: Option<Job<CaptureSession>>,
    capture_state: String,
    capture_error: String,
    driver_dropped: Option<u64>,
    queue_dropped: u64,
    open_job: Option<Job<Session>>,
    file_open: Option<FileOpen>,
    opened_capture: Option<PathBuf>,
    export_job: Option<Job<()>>,
    task_error: String,
    recorder: Option<Recorder>,
    last_recording: RecordingInfo,
    filtered_recording: Option<FilteredRecording>,
    bindings: BTreeMap<String, Binding>,
    analysis_tasks: BTreeMap<String, AnalysisTask>,
    analyses: BTreeMap<String, AnalysisOutput>,
    stream_failure: Option<(String, String)>,
    keys: Arc<KeyLog>,
    last_analysis: Instant,
    notified_revision: String,
    next_view_generation: u64,
    overview_job: Option<Job<(SourceContext, u64, etherscope_core::overview::Ledger)>>,
    overview_interest: Option<SourceContext>,
}
impl Default for Engine {
    fn default() -> Self {
        Self {
            sources: [Session::new(0), Session::new(1)],
            current: 1,
            revision: 0,
            recent: VecDeque::new(),
            capture: None,
            capture_start: None,
            capture_state: "idle".into(),
            capture_error: String::new(),
            driver_dropped: None,
            queue_dropped: 0,
            open_job: None,
            file_open: None,
            opened_capture: None,
            export_job: None,
            task_error: String::new(),
            recorder: None,
            last_recording: RecordingInfo::default(),
            filtered_recording: None,
            bindings: BTreeMap::new(),
            analysis_tasks: BTreeMap::new(),
            analyses: BTreeMap::new(),
            stream_failure: None,
            keys: Arc::new(KeyLog::default()),
            last_analysis: Instant::now(),
            notified_revision: String::new(),
            next_view_generation: 1,
            overview_job: None,
            overview_interest: None,
        }
    }
}
impl Engine {
    fn source(&self, context: SourceContext) -> Result<&Session> {
        let s = self
            .sources
            .get(context.source_id as usize)
            .ok_or_else(|| invalid("Invalid source"))?;
        s.validate(context)?;
        Ok(s)
    }
    fn source_mut(&mut self, context: SourceContext) -> Result<&mut Session> {
        let s = self
            .sources
            .get_mut(context.source_id as usize)
            .ok_or_else(|| invalid("Invalid source"))?;
        s.validate(context)?;
        Ok(s)
    }
    fn changed(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }
    pub fn open(&mut self, path: &Path) -> Result<()> {
        let mut context = self.sources[1].context;
        context.data_generation += 1;
        context.analysis_generation += 1;
        let mut session = Session::read(path, context, &AtomicBool::new(false))?;
        let mut filter = self.sources[1].filter.clone();
        if filter
            .application
            .as_ref()
            .is_some_and(|s| s.target.is_some())
        {
            filter.application = None;
        }
        session.apply_filter(filter, false)?;
        self.opened_capture = Some(path.to_path_buf());
        self.sources[1] = session;
        self.current = 1;
        self.invalidate_source(1);
        self.changed();
        Ok(())
    }
    pub fn open_async(&mut self, path: PathBuf, id: String) -> Result<()> {
        if self.open_job.is_some() {
            return Err(invalid("A file is already opening"));
        }
        let mut context = self.sources[1].context;
        context.data_generation += 1;
        context.analysis_generation += 1;
        self.task_error.clear();
        let display_path = path.to_string_lossy().into_owned();
        self.open_job = Some(Job::start("open-capture", move |cancel, _| {
            Session::read(&path, context, cancel)
        })?);
        self.file_open = Some(FileOpen {
            id,
            path: display_path,
            state: FileOpenState::Opening,
            error: String::new(),
        });
        self.changed();
        Ok(())
    }
    pub fn take_opened_capture(&mut self) -> Option<PathBuf> {
        self.opened_capture.take()
    }
    pub fn switch_source(&mut self, source: u8) -> Result<()> {
        if source > 1 {
            return Err(invalid("Invalid source"));
        }
        self.current = source as usize;
        self.sources[self.current].history.clear();
        self.changed();
        Ok(())
    }
    pub fn reset(&mut self, context: SourceContext) -> Result<()> {
        let s = self.source_mut(context)?;
        s.reset(String::new());
        self.invalidate_source(context.source_id as usize);
        self.changed();
        Ok(())
    }
    fn invalidate_source(&mut self, source: usize) {
        for task in self.analysis_tasks.values() {
            if task.binding.context.source_id as usize == source {
                task.job.stop();
            }
        }
        self.analyses
            .retain(|_, v| v.binding.context.source_id as usize != source);
    }
    pub fn info(&self) -> ViewInfo {
        let s = &self.sources[self.current];
        let counters = self.capture.as_ref().map(|c| &c.counters);
        let recording = self.recording_info();
        let recording_revision = recording.filtered.as_ref().map(|f| f.revision());
        ViewInfo {
            context: s.context,
            revision: format!(
                "{}:{}:{}:{}:{recording_revision:?}",
                self.revision,
                s.revision,
                self.export_job
                    .as_ref()
                    .map_or(0, |j| j.progress.load(Ordering::Relaxed)),
                recording.packets
            ),
            source_name: s.name.clone(),
            source_path: s.path.clone(),
            selected_packet: s.selected.map(|id| id.to_string()),
            total: s.visible.len(),
            retained: s.packets.len(),
            retained_bytes: s.raw_bytes,
            received: (s.next_id - 1).to_string(),
            stage: "migration".into(),
            capture_state: self.capture_state.clone(),
            queue_dropped: counters
                .map_or(self.queue_dropped, |c| {
                    c.queue_dropped.load(Ordering::Relaxed)
                })
                .to_string(),
            driver_dropped: counters
                .and_then(|c| {
                    let value = c.driver_dropped.load(Ordering::Relaxed);
                    (value >= 0).then_some(value as u64)
                })
                .or(self.driver_dropped)
                .map(|v| v.to_string()),
            error: self.capture_error.clone(),
            follow: s.follow,
            filter: s.filter.clone(),
            can_undo: !s.history.is_empty(),
            sort: s.sort.clone(),
            task: TaskInfo {
                opening: self.open_job.is_some(),
                file_open: self.file_open.clone(),
                exporting: self.export_job.is_some(),
                export_progress: self
                    .export_job
                    .as_ref()
                    .map_or(0, |j| j.progress.load(Ordering::Relaxed)),
                error: self.task_error.clone(),
            },
            recording,
        }
    }
    fn recording_info(&self) -> RecordingInfo {
        let Some(recorder) = &self.recorder else {
            return self.last_recording.clone();
        };
        let mut info = recorder.info();
        info.filtered = self
            .filtered_recording
            .as_ref()
            .map(FilteredRecording::info);
        info
    }
    pub fn rows(&self, context: SourceContext, offset: usize, count: usize) -> Result<PacketPage> {
        let s = self.source(context)?;
        let ids = &s.visible[offset.min(s.visible.len())..];
        Ok(PacketPage {
            context,
            revision: format!("{}:{}", self.revision, s.revision),
            offset,
            total: s.visible.len(),
            rows: ids
                .iter()
                .take(count.min(512))
                .filter_map(|id| s.packet(*id).ok().map(|p| p.summary.clone()))
                .collect(),
        })
    }
    pub fn details(&self, context: SourceContext, id: u64) -> Result<PacketDetails> {
        let p = self.source(context)?.packet(id)?;
        Ok(PacketDetails {
            context,
            id: id.to_string(),
            fields: packet::decode(p.raw.clone(), id).fields,
            byte_count: p.raw.bytes.len(),
            conversation_id: (p.meta.tcp_conversation_id != 0)
                .then(|| p.meta.tcp_conversation_id.to_string()),
        })
    }
    pub fn bytes(&self, context: SourceContext, id: u64, offset: usize) -> Result<BytePage> {
        let p = self.source(context)?.packet(id)?;
        Ok(byte_page(context, &id.to_string(), &p.raw.bytes, offset))
    }
    pub fn filter(&mut self, context: SourceContext, mut filter: DisplayFilter) -> Result<()> {
        if let Some(selection) = &mut filter.application {
            self.prepare_application_filter(context, selection)?;
        }
        self.source_mut(context)?
            .apply_filter(filter.clone(), true)?;
        self.recent
            .retain(|r| r.filter != filter || r.context != context);
        self.recent.push_front(RecentFilter { context, filter });
        self.recent.truncate(20);
        self.changed();
        Ok(())
    }
    pub fn undo_filter(&mut self, context: SourceContext) -> Result<()> {
        self.source_mut(context)?.undo()?;
        self.changed();
        Ok(())
    }
    pub fn recent_filters(&self) -> Vec<RecentFilter> {
        self.recent.iter().cloned().collect()
    }
    pub fn sort(&mut self, context: SourceContext, sort: Sort) -> Result<()> {
        if ![
            "id",
            "timestamp",
            "source",
            "destination",
            "protocol",
            "length",
        ]
        .contains(&sort.column.as_str())
        {
            return Err(invalid("Invalid sort column"));
        }
        let s = self.source_mut(context)?;
        s.sort = sort;
        s.reindex();
        Ok(())
    }
    pub fn follow(&mut self, context: SourceContext, enabled: bool) -> Result<()> {
        self.source_mut(context)?.follow = enabled;
        self.changed();
        Ok(())
    }
    pub fn select(&mut self, context: SourceContext, id: u64) -> Result<()> {
        let source = self.source_mut(context)?;
        source.packet(id)?;
        source.selected = Some(id);
        if context.source_id == 0 {
            source.follow = false;
        }
        self.changed();
        Ok(())
    }
    pub fn locate(&mut self, context: SourceContext, id: u64) -> Result<usize> {
        if self.current != context.source_id as usize {
            return Err(invalid("Source differs; switch back to the bound source"));
        }
        let s = self.source_mut(context)?;
        s.packet(id)?;
        let index = s
            .visible
            .iter()
            .position(|v| *v == id)
            .ok_or_else(|| invalid("Packet is hidden by the display filter"))?;
        s.follow = false;
        s.selected = Some(id);
        self.changed();
        Ok(index)
    }
    pub fn find(
        &self,
        context: SourceContext,
        query: &str,
        after: Option<u64>,
    ) -> Result<Option<PacketMatch>> {
        if query.len() > 4096 {
            return Err(invalid("Search text exceeds limit"));
        }
        if self.current != context.source_id as usize {
            return Err(invalid("Source differs; switch back to the bound source"));
        }
        let s = self.source(context)?;
        if query.trim().is_empty() {
            return Ok(None);
        }
        let text = query.to_ascii_lowercase();
        let start = after
            .and_then(|id| s.visible.iter().position(|v| *v == id))
            .map_or(0, |n| n + 1);
        for (index, id) in s
            .visible
            .iter()
            .enumerate()
            .skip(start)
            .chain(s.visible.iter().enumerate().take(start))
        {
            let p = s.packet(*id)?;
            if format!(
                "{} {} {} {} {}",
                id, p.summary.source, p.summary.destination, p.summary.protocol, p.summary.summary
            )
            .to_ascii_lowercase()
            .contains(&text)
            {
                return Ok(Some(PacketMatch {
                    id: id.to_string(),
                    index,
                }));
            }
        }
        Ok(None)
    }
    pub fn timeline(
        &self,
        context: SourceContext,
        start: Option<&str>,
        end: Option<&str>,
        bins: usize,
    ) -> Result<timeline::Timeline> {
        timeline::snapshot(self.source(context)?, start, end, bins)
    }
    pub fn statistics(&self, context: SourceContext) -> Result<timeline::Statistics> {
        Ok(timeline::statistics(self.source(context)?))
    }
    pub fn seek_time(&mut self, context: SourceContext, time: &str) -> Result<(String, usize)> {
        let timestamp = time
            .parse::<i64>()
            .map_err(|_| invalid("Invalid timeline time"))?;
        let source = self.source(context)?;
        let visible: std::collections::BTreeSet<_> = source.visible.iter().copied().collect();
        let id = source
            .packets
            .iter()
            .filter(|p| p.raw.timestamp_valid && visible.contains(&p.summary.id))
            .min_by_key(|p| (i128::from(p.raw.timestamp_ns) - i128::from(timestamp)).abs())
            .map(|p| p.summary.id)
            .ok_or_else(|| invalid("No timed packet matches the display filter"))?;
        let index = self.locate(context, id)?;
        Ok((id.to_string(), index))
    }
    pub fn bookmark(&mut self, context: SourceContext, id: u64) -> Result<()> {
        let source = self.source_mut(context)?;
        if let Some(index) = source.bookmarks.iter().position(|b| b.id == id.to_string()) {
            source.bookmarks.remove(index);
        } else {
            let p = source.packet(id)?;
            if !p.raw.timestamp_valid {
                return Err(invalid("Packet timestamp is unavailable"));
            }
            let marker = timeline::Bookmark {
                id: id.to_string(),
                timestamp_ns: p.raw.timestamp_ns.to_string(),
                label: p.summary.summary.clone(),
                available: true,
            };
            if source.bookmarks.len() >= 64 {
                source.bookmarks.remove(0);
            }
            source.bookmarks.push(marker);
        }
        self.changed();
        Ok(())
    }
    pub fn interfaces() -> Result<Vec<Interface>> {
        Ok(etherscope_capture::interfaces()?
            .into_iter()
            .map(Into::into)
            .collect())
    }
    pub fn start_capture(
        &mut self,
        device: String,
        bpf: String,
        recording: Option<RecordingSettings>,
    ) -> Result<()> {
        self.start_capture_worker(device, bpf, recording, None)
    }
    pub fn benchmark_replay(
        &mut self,
        path: PathBuf,
        recording: Option<RecordingSettings>,
    ) -> Result<()> {
        self.start_capture_worker(
            "Local benchmark".into(),
            String::new(),
            recording,
            Some(path),
        )
    }
    fn start_capture_worker(
        &mut self,
        device: String,
        bpf: String,
        recording: Option<RecordingSettings>,
        replay: Option<PathBuf>,
    ) -> Result<()> {
        if self.capture.is_some() || self.capture_start.is_some() {
            return Err(invalid("Capture is already active"));
        }
        if self.recorder.is_some() {
            return Err(invalid("Recording is still finishing"));
        }
        let mut filtered = recording
            .as_ref()
            .filter(|settings| settings.mode == RecordingMode::Matching)
            .map(|_| FilteredRecording::new(&self.sources[self.current]))
            .transpose()?;
        let recorder = recording
            .map(|mut settings| {
                if filtered.is_some() {
                    settings.format = CaptureFormat::Pcapng;
                }
                Recorder::start(settings)
            })
            .transpose()?;
        let mut recording_observer = recorder.as_ref().map(Recorder::observer);
        if let Some(filter) = &mut filtered {
            if let Some(observer) = recording_observer.take() {
                filter.attach(observer);
            }
        }
        let name = device.clone();
        self.sources[0].reset(name.clone());
        self.sources[0].external_overview = true;
        let overview = self.sources[0].overview.clone();
        let worker_overview = overview.clone();
        let observer: Arc<dyn Fn(&RawPacket) + Send + Sync> = Arc::new(move |raw| {
            overview
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .observe(raw);
            if let Some(observe) = &recording_observer {
                observe(raw);
            }
        });
        self.capture_start = Some(Job::start("start-capture", move |cancel, _| {
            let session = if let Some(path) = replay {
                worker_overview
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .set_reference(etherscope_core::overview::DirectionReference {
                        label: "Local benchmark".into(),
                        addresses: vec!["192.0.2.1".into()],
                        macs: vec![],
                    })?;
                CaptureSession::benchmark_replay(&path, Some(observer))?
            } else {
                if let Ok(interfaces) = etherscope_capture::interfaces() {
                    if let Some(interface) = interfaces.iter().find(|i| i.name == device) {
                        let reference = etherscope_core::overview::DirectionReference {
                            label: interface.description.clone(),
                            addresses: interface
                                .addresses
                                .iter()
                                .filter(|a| a.parse::<std::net::IpAddr>().is_ok())
                                .cloned()
                                .collect(),
                            macs: vec![],
                        };
                        let _ = worker_overview
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .set_reference(reference);
                    }
                }
                CaptureSession::start(device, bpf, Some(observer))?
            };
            if cancel.load(Ordering::Acquire) {
                session.request_stop();
            }
            Ok(session)
        })?);
        self.last_recording = RecordingInfo::default();
        self.recorder = recorder;
        self.filtered_recording = filtered;
        self.invalidate_source(0);
        self.current = 0;
        self.capture_state = "starting".into();
        self.capture_error.clear();
        self.queue_dropped = 0;
        self.driver_dropped = None;
        self.changed();
        Ok(())
    }
    pub fn stop_capture(&mut self) {
        if let Some(c) = &self.capture {
            c.request_stop();
            self.capture_state = "stopping".into();
        }
        if let Some(start) = &self.capture_start {
            start.stop();
            self.capture_state = "stopping".into();
        }
        self.changed();
    }
    pub fn export(
        &mut self,
        context: SourceContext,
        path: PathBuf,
        format: CaptureFormat,
        visible_only: bool,
    ) -> Result<()> {
        if self.export_job.is_some() {
            return Err(invalid("Export is already active"));
        }
        let s = self.source(context)?;
        let selected: std::collections::BTreeSet<_> = s.visible.iter().copied().collect();
        let packets: Vec<_> = s
            .packets
            .iter()
            .filter(|p| !visible_only || selected.contains(&p.summary.id))
            .map(|p| p.raw.clone())
            .collect();
        self.task_error.clear();
        self.export_job = Some(Job::start("export-capture", move |cancel, progress| {
            let refs: Vec<_> = packets.iter().collect();
            file::write_atomic(&path, format, &refs, cancel, |done, total| {
                progress.store(
                    (done as u64 * 100 / total.max(1) as u64).min(100),
                    Ordering::Relaxed,
                );
            })
        })?);
        self.changed();
        Ok(())
    }
    pub fn cancel_task(&mut self, kind: &str) {
        match kind {
            "open" => {
                if let Some(j) = &self.open_job {
                    j.stop();
                }
            }
            "export" => {
                if let Some(j) = &self.export_job {
                    j.stop();
                }
            }
            _ => {
                for task in self.analysis_tasks.values() {
                    task.job.stop();
                }
            }
        }
        self.changed();
    }
    pub fn append_keys(&mut self, text: &str) -> Result<()> {
        let mut keys = (*self.keys).clone();
        keys.append(text).map_err(Error::Invalid)?;
        self.keys = Arc::new(keys);
        for s in &mut self.sources {
            s.context.analysis_generation += 1;
            s.facts.clear();
            s.facts_bytes = 0;
            s.overview
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .invalidate_applications();
            for packet in &s.packets {
                let mask = s
                    .app_masks
                    .entry(packet.summary.id)
                    .or_insert_with(|| etherscope_core::overview::initial_mask(&packet.raw));
                if *mask != 0 {
                    *mask = etherscope_core::overview::UNINDEXED;
                }
            }
            s.indexed_revisions.clear();
            s.application = None;
            s.reindex();
        }
        for task in self.analysis_tasks.values() {
            task.job.stop();
        }
        self.analyses.clear();
        self.changed();
        Ok(())
    }
    pub fn conversations(&self, context: SourceContext) -> Result<Vec<ConversationRow>> {
        let s = self.source(context)?;
        Ok(s.conversations
            .items()
            .iter()
            .map(|c| ConversationRow {
                id: c.id.to_string(),
                a: c.key.a.address.to_string(),
                b: c.key.b.address.to_string(),
                a_port: c.key.a.port,
                b_port: c.key.b.port,
                packets: (c.packets[0] + c.packets[1]).to_string(),
                bytes: (c.wire_bytes[0] + c.wire_bytes[1]).to_string(),
                payload: (c.payload_bytes[0] + c.payload_bytes[1]).to_string(),
                state: c.state,
                first_ns: c.first_ns.map(|v| v.to_string()),
                last_ns: c.last_ns.map(|v| v.to_string()),
                handshake_ns: c.handshake_ns.map(|v| v.to_string()),
                events: vec![],
                events_overwritten: c.events_overwritten.to_string(),
            })
            .collect())
    }
    pub fn bind_analysis(&mut self, panel: &str, mut binding: Binding) -> Result<()> {
        binding.view_generation = self.next_view_generation;
        self.next_view_generation = self.next_view_generation.wrapping_add(1);
        if !["tcp", "application"].contains(&panel) {
            return Err(invalid("Invalid analysis panel"));
        }
        let s = self.source(binding.context)?;
        if let Some(id) = &binding.packet_id {
            let p = s.packet(id.parse().map_err(|_| invalid("Invalid packet ID"))?)?;
            if p.meta.tcp_conversation_id != 0 {
                binding.conversation_id = Some(p.meta.tcp_conversation_id.to_string());
            }
        }
        if let Some(id) = &binding.conversation_id {
            s.conversation(id.parse().map_err(|_| invalid("Invalid conversation ID"))?)?;
        }
        if binding.packet_id.is_none() && binding.conversation_id.is_none() && panel != "tcp" {
            return Err(invalid("Select a packet or conversation"));
        }
        if panel == "tcp" {
            self.stream_failure = None;
        }
        self.bindings.insert(panel.into(), binding.clone());
        let result = self.schedule_analysis(binding.clone());
        if let Err(error) = &result {
            self.note_stream_failure(&binding, error);
        }
        self.changed();
        result
    }
    fn schedule_analysis(&mut self, binding: Binding) -> Result<()> {
        if binding.conversation_id.is_none() && binding.packet_id.is_none() {
            return Ok(());
        }
        let key = binding.key();
        if self.analysis_tasks.contains_key(&key) {
            return Ok(());
        }
        if self.analysis_tasks.len() >= 2 {
            return Ok(());
        }
        let s = self.source(binding.context)?;
        let conversation = binding
            .conversation_id
            .as_ref()
            .map(|id| id.parse().map_err(|_| invalid("Invalid conversation ID")))
            .transpose()?
            .map(|id| s.conversation(id))
            .transpose()?;
        let needs_stream = self.bindings.get("tcp").is_some_and(|b| b.key() == key);
        let previous = self.analyses.get(&key);
        let since = if needs_stream {
            0
        } else {
            previous.map_or(0, |a| a.revision)
        };
        let packets = if let Some(c) = &conversation {
            s.packets
                .iter()
                .rev()
                .take_while(|p| p.summary.id > since)
                .filter(|p| p.meta.tcp_conversation_id == c.id)
                .cloned()
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect()
        } else {
            vec![s
                .packet(
                    binding
                        .packet_id
                        .as_ref()
                        .ok_or_else(|| invalid("Select a packet"))?
                        .parse()
                        .map_err(|_| invalid("Invalid packet ID"))?,
                )?
                .clone()]
        };
        let revision = packets.last().map_or(since, |p| p.summary.id);
        if self.analyses.get(&key).is_some_and(|a| {
            a.revision == revision
                && (!needs_stream || a.stream.is_some() || conversation.is_none())
        }) {
            return Ok(());
        }
        let keys = self.keys.clone();
        let output_binding = binding.clone();
        let mut incremental = self
            .analyses
            .get_mut(&key)
            .and_then(|old| old.incremental.take())
            .unwrap_or_default();
        let job = Job::start("application-analysis", move |cancel, _| {
            let members = packets
                .iter()
                .filter(|p| p.summary.id > incremental.last_seen())
                .map(|p| p.summary.id)
                .collect();
            let mut stream = None;
            let mut updates = vec![];
            let analysis = if let Some(c) = conversation {
                if needs_stream {
                    stream = Some(Arc::new(tcp::reassemble(&c, &packets, cancel)));
                }
                let analysis = incremental.update(&c, &packets, &keys, cancel);
                updates = incremental.take_updates();
                analysis
            } else {
                let p = &packets[0];
                if let Some(udp) = &p.meta.udp {
                    if udp.source_port == 53 || udp.destination_port == 53 {
                        let bytes = p.raw.bytes
                            [udp.payload_offset..udp.payload_offset + udp.payload_length]
                            .into();
                        let input = application::Input {
                            bytes,
                            sources: vec![application::SourceSpan {
                                packet_id: p.summary.id,
                                raw_offset: udp.payload_offset,
                                length: udp.payload_length,
                                buffer_offset: 0,
                                buffer_length: 0,
                            }],
                            start_known: true,
                            end_known: udp.complete,
                            ..Default::default()
                        };
                        application::dns::decode(&input, 0, udp.payload_length)
                    } else {
                        Analysis {
                            status: AnalysisStatus::Unsupported,
                            ..Default::default()
                        }
                    }
                } else {
                    Analysis {
                        status: AnalysisStatus::Unsupported,
                        ..Default::default()
                    }
                }
            };
            if updates.is_empty() && output_binding.conversation_id.is_none() {
                updates = analysis.messages.clone();
            }
            if cancel.load(Ordering::Relaxed) {
                return Err(invalid("Analysis cancelled"));
            }
            Ok(AnalysisOutput {
                binding: output_binding,
                revision,
                analysis: Arc::new(analysis),
                stream,
                members,
                updates,
                incremental: Some(incremental),
            })
        })?;
        self.analysis_tasks.insert(
            key,
            AnalysisTask {
                job,
                binding,
                needs_stream,
            },
        );
        Ok(())
    }
    pub fn analysis_info(&self, panel: &str) -> Result<AnalysisInfo> {
        self.analysis_view(panel, 0, usize::MAX, None, true)
    }
    pub fn analysis_view(
        &self,
        panel: &str,
        offset: usize,
        count: usize,
        selected: Option<&str>,
        events: bool,
    ) -> Result<AnalysisInfo> {
        let binding = self
            .bindings
            .get(panel)
            .ok_or_else(|| invalid("Select a packet to analyze"))?;
        let key = binding.key();
        let source = self.source(binding.context);
        let valid = source.is_ok();
        let output = self.analyses.get(&key);
        let result = output.map(|v| v.analysis.as_ref());
        let retained = source
            .as_ref()
            .ok()
            .and_then(|s| Some(s.packets.front()?.summary.id..=s.packets.back()?.summary.id));
        Ok(AnalysisInfo {
            binding: binding.clone(),
            source_name: source.map_or_else(|_| String::new(), |s| s.name.clone()),
            valid,
            can_locate: valid && self.current == binding.context.source_id as usize,
            running: self.analysis_tasks.contains_key(&key),
            revision: output.map_or_else(|| "0".into(), |v| v.revision.to_string()),
            status: if !valid {
                AnalysisStatus::Incomplete
            } else {
                result.map_or(AnalysisStatus::Pending, |r| r.status)
            },
            error: if !valid {
                "Source was reset; analyze again".into()
            } else {
                result.map_or_else(String::new, |r| r.error.clone())
            },
            message_keys: result.map_or_else(Vec::new, |r| {
                r.messages
                    .iter()
                    .skip(offset)
                    .take(count)
                    .map(|m| m.key.clone())
                    .collect()
            }),
            message_offset: offset,
            message_total: result.map_or(0, |r| r.messages.len()),
            first_key: result
                .and_then(|r| r.messages.first())
                .map(|m| m.key.clone()),
            requested_selection: selected.map(str::to_owned),
            messages: result.map_or_else(Vec::new, |r| {
                r.messages
                    .iter()
                    .enumerate()
                    .filter(|(i, m)| {
                        (*i >= offset && *i - offset < count) || selected == Some(m.key.as_str())
                    })
                    .map(|(_, m)| MessageRow {
                        key: m.key.clone(),
                        protocol: m.protocol.clone(),
                        summary: m.summary.clone(),
                        direction: m.direction,
                        stream_id: m.stream_id,
                        source: m.source,
                        status: m.status,
                        length: m.length,
                        packet_ids: m
                            .sources
                            .iter()
                            .map(|s| s.packet_id.to_string())
                            .collect::<std::collections::BTreeSet<_>>()
                            .into_iter()
                            .collect(),
                        available_packet_ids: m
                            .sources
                            .iter()
                            .filter(|s| {
                                retained
                                    .as_ref()
                                    .is_some_and(|range| range.contains(&s.packet_id))
                            })
                            .map(|s| s.packet_id.to_string())
                            .collect::<std::collections::BTreeSet<_>>()
                            .into_iter()
                            .collect(),
                    })
                    .collect()
            }),
            stream: output.filter(|_| events).and_then(|v| v.stream.clone()),
            stream_availability: self.stream_availability(binding),
        })
    }
    pub fn unbind_analysis(&mut self, panel: &str) {
        if let Some(binding) = self.bindings.remove(panel) {
            let key = binding.key();
            if !self.bindings.values().any(|b| b.key() == key) {
                if let Some(mut task) = self.analysis_tasks.remove(&key) {
                    task.job.wait();
                }
                self.analyses.remove(&key);
            }
        }
        self.changed();
    }
    fn note_stream_failure(&mut self, binding: &Binding, error: &Error) {
        let key = binding.key();
        if binding.conversation_id.is_some()
            && self
                .bindings
                .get("tcp")
                .is_some_and(|active| active.key() == key)
        {
            self.stream_failure = Some((key, error.to_string()));
        }
    }
    fn stream_availability(&self, binding: &Binding) -> StreamAvailability {
        let status = |state| StreamAvailability {
            state,
            revision: None,
            error: None,
        };
        if self.bindings.get("tcp") != Some(binding) {
            return status(StreamState::Stale);
        }
        let Ok(source) = self.source(binding.context) else {
            return status(StreamState::Stale);
        };
        let Some(id) = binding
            .conversation_id
            .as_deref()
            .and_then(|id| id.parse().ok())
        else {
            return status(StreamState::Unselected);
        };
        if source.conversations.find(id).is_none() {
            return status(StreamState::Unavailable);
        }
        let key = binding.key();
        if let Some(output) = self
            .analyses
            .get(&key)
            .filter(|output| output.stream.is_some())
        {
            return StreamAvailability {
                state: StreamState::Ready,
                revision: Some(output.revision.to_string()),
                error: None,
            };
        }
        if let Some((_, error)) = self.stream_failure.as_ref().filter(|(id, _)| id == &key) {
            return StreamAvailability {
                state: StreamState::Failed,
                revision: None,
                error: Some(error.clone()),
            };
        }
        status(StreamState::Pending)
    }
    pub fn stream_bytes(
        &self,
        binding: &Binding,
        direction: usize,
        offset: usize,
    ) -> Result<StreamPage> {
        if direction > 1 {
            return Err(invalid("Invalid direction"));
        }
        let availability = self.stream_availability(binding);
        let page = self
            .analyses
            .get(&binding.key())
            .and_then(|output| output.stream.as_ref())
            .filter(|_| availability.state == StreamState::Ready)
            .map(|stream| {
                stream_page(
                    binding.context,
                    direction,
                    &stream.directions[direction],
                    offset,
                )
            });
        Ok(StreamPage { availability, page })
    }
    pub fn message(&self, binding: &Binding, key: &str) -> Result<&Message> {
        if !self.bindings.values().any(|b| b == binding) {
            return Err(invalid("View binding changed; select again"));
        }
        self.source(binding.context)?;
        let output = self.analyses.get(&binding.key()).ok_or_else(|| {
            invalid("The selected message is no longer in the current result; select again")
        })?;
        let mut matches = output.analysis.messages.iter().filter(|m| m.key == key);
        let message = matches.next().ok_or_else(|| {
            invalid("The selected message is no longer in the current result; select again")
        })?;
        if matches.next().is_some() {
            return Err(invalid("Message identity is ambiguous; select again"));
        }
        Ok(message)
    }
    pub fn validate_field(
        &self,
        binding: &Binding,
        message: Option<&str>,
        identity: &str,
    ) -> Result<()> {
        let fields = if let Some(key) = message {
            let m = self.message(binding, key)?;
            m.fields
                .iter()
                .map(|f| Field {
                    key: f.key.clone(),
                    name: f.name.clone(),
                    value: String::new(),
                    offset: f.offset.saturating_sub(m.offset),
                    length: f.length,
                    children: vec![],
                })
                .collect()
        } else {
            self.details(
                binding.context,
                binding
                    .packet_id
                    .as_ref()
                    .ok_or_else(|| invalid("Select a packet"))?
                    .parse()
                    .map_err(|_| invalid("Invalid packet ID"))?,
            )?
            .fields
        };
        fn find(fields: &[Field], parent: &str, identity: &str) -> bool {
            let mut seen = BTreeMap::new();
            for f in fields {
                let base = format!(
                    "{}:{}",
                    if f.key.is_empty() { &f.name } else { &f.key },
                    f.offset
                );
                let ordinal = seen.entry(base.clone()).or_insert(0usize);
                let id = format!("{parent}/{base}:{ordinal}");
                *ordinal += 1;
                if id == identity || find(&f.children, &id, identity) {
                    return true;
                }
            }
            false
        }
        if find(&fields, "", identity) {
            Ok(())
        } else {
            Err(invalid("Field target expired; select again"))
        }
    }
    pub fn message_bytes(&self, binding: &Binding, key: &str, offset: usize) -> Result<BytePage> {
        let m = self.message(binding, key)?;
        let data = m
            .bytes
            .get(m.offset..m.offset.saturating_add(m.length))
            .ok_or_else(|| invalid("Message bytes are unavailable"))?;
        Ok(byte_page(binding.context, key, data, offset))
    }
    pub fn gate_replay(&mut self) -> Result<()> {
        let s = &mut self.sources[self.current];
        let seed: Vec<RawPacket> = s.packets.iter().take(100).map(|p| p.raw.clone()).collect();
        if seed.is_empty() {
            return Ok(());
        }
        while s.packets.len() < 10000 {
            s.push(seed[s.packets.len() % seed.len()].clone())?;
        }
        s.reindex();
        Ok(())
    }
    pub fn pump(&mut self) -> bool {
        if let Some(result) = self.overview_job.as_mut().and_then(Job::poll) {
            self.overview_job = None;
            match result {
                Ok((context, revision, mut ledger)) => {
                    if let Ok(s) = self.source_mut(context) {
                        let mut current = s.overview.lock().unwrap_or_else(|e| e.into_inner());
                        if current.direction_revision == revision {
                            for packet in &s.packets {
                                if let Some(mask) = s.app_masks.get(&packet.summary.id) {
                                    ledger.patch_application(
                                        &packet.raw,
                                        etherscope_core::overview::initial_mask(&packet.raw),
                                        *mask,
                                    );
                                }
                            }
                            *current = ledger;
                        }
                    }
                }
                Err(error) => self.task_error = error.to_string(),
            }
            self.changed();
        }
        if let Some(result) = self.open_job.as_mut().and_then(Job::poll) {
            let cancelled = self
                .open_job
                .take()
                .is_some_and(|job| job.cancel.load(Ordering::Acquire));
            let attempt = self
                .file_open
                .as_mut()
                .expect("A file job owns an open attempt");
            match result {
                _ if cancelled => attempt.state = FileOpenState::Cancelled,
                Ok(mut session) => {
                    let mut filter = self.sources[1].filter.clone();
                    if filter
                        .application
                        .as_ref()
                        .is_some_and(|s| s.target.is_some())
                    {
                        filter.application = None;
                    }
                    let _ = session.apply_filter(filter, false);
                    self.opened_capture = Some(PathBuf::from(&session.path));
                    self.sources[1] = session;
                    self.current = 1;
                    attempt.state = FileOpenState::Opened;
                    self.invalidate_source(1);
                }
                Err(e) => {
                    attempt.state = FileOpenState::Failed;
                    attempt.error = e.to_string();
                }
            }
            self.changed();
        }
        if let Some(result) = self.export_job.as_mut().and_then(Job::poll) {
            self.export_job = None;
            if let Err(e) = result {
                self.task_error = e.to_string();
            }
            self.changed();
        }
        if let Some(result) = self.capture_start.as_mut().and_then(Job::poll) {
            self.capture_start = None;
            match result {
                Ok(session) => {
                    self.capture_state = if self.capture_state == "stopping" {
                        "stopping"
                    } else {
                        "capturing"
                    }
                    .into();
                    self.capture = Some(session);
                }
                Err(e) => {
                    self.capture_state = "failed".into();
                    self.capture_error = e.to_string();
                    if let Some(r) = &mut self.recorder {
                        r.stop();
                    }
                }
            }
            self.changed();
        }
        if let Some(c) = &mut self.capture {
            for raw in c.drain(512) {
                if let Err(error) = self.sources[0].push(raw) {
                    self.capture_error = format!("临时缓存写入失败，请检查磁盘空间：{error}");
                    c.request_stop();
                    break;
                }
                if let Some(filter) = &mut self.filtered_recording {
                    filter.enqueue(&self.sources[0], Instant::now());
                }
            }
            if self.recorder.as_ref().is_some_and(Recorder::failed) {
                c.request_stop();
                self.capture_error = self.recorder.as_ref().unwrap().info().error;
            }
            if c.finished() {
                let mut c = self.capture.take().unwrap();
                for raw in c.drain(8192) {
                    if let Err(error) = self.sources[0].push(raw) {
                        self.capture_error = format!("临时缓存写入失败，请检查磁盘空间：{error}");
                        break;
                    }
                    if let Some(filter) = &mut self.filtered_recording {
                        filter.enqueue(&self.sources[0], Instant::now());
                    }
                }
                self.queue_dropped = c.counters.queue_dropped.load(Ordering::Relaxed);
                let dropped = c.counters.driver_dropped.load(Ordering::Relaxed);
                self.driver_dropped = (dropped >= 0).then_some(dropped as u64);
                if let Err(e) = c.finish() {
                    self.capture_error = e.to_string();
                }
                if let Some(filter) = &mut self.filtered_recording {
                    filter.begin_stop(Instant::now());
                    self.capture_state = "stopping".into();
                } else {
                    self.capture_state = if self.capture_error.is_empty() {
                        "idle"
                    } else {
                        "failed"
                    }
                    .into();
                    if let Some(r) = &mut self.recorder {
                        r.stop();
                    }
                }
                self.changed();
            }
            if self.sources[0].sort.column != "id" || self.sources[0].sort.descending {
                self.sources[0].reindex();
            }
        }

        let completed: Vec<_> = self
            .analysis_tasks
            .iter_mut()
            .filter_map(|(k, t)| t.job.poll().map(|r| (k.clone(), r)))
            .collect();
        let analysis_updated = !completed.is_empty();
        for (key, result) in completed {
            let task = self
                .analysis_tasks
                .remove(&key)
                .expect("Completed job was registered");
            if let Err(error) = &result {
                if task.needs_stream && !task.job.cancel.load(Ordering::Acquire) {
                    self.note_stream_failure(&task.binding, error);
                }
            }
            if let Ok(output) = result {
                if let Ok(s) = self.source_mut(output.binding.context) {
                    s.apply_analysis_updates(
                        output.analysis.clone(),
                        &output.members,
                        &output.updates,
                    );
                    s.indexed_revisions.insert(key.clone(), output.revision);
                    while s.indexed_revisions.len() > 11024 {
                        s.indexed_revisions.pop_first();
                    }
                    if output.stream.is_some()
                        && self
                            .stream_failure
                            .as_ref()
                            .is_some_and(|(failure_key, _)| failure_key == &key)
                    {
                        self.stream_failure = None;
                    }
                    self.analyses.insert(key, output);
                }
            }
            self.changed();
        }
        if let Some(filter) = &mut self.filtered_recording {
            let now = Instant::now();
            if analysis_updated {
                filter.update(&self.sources[0], now);
            } else {
                filter.flush(&self.sources[0], now);
            }
            if filter.ready_to_stop() {
                if let Some(recorder) = &mut self.recorder {
                    recorder.stop();
                }
            }
        }
        let capture_finished = self.capture.is_none() && self.capture_start.is_none();
        if capture_finished && self.recorder.as_ref().is_some_and(Recorder::finished) {
            self.last_recording = self.recording_info();
            self.filtered_recording = None;
            self.recorder.take().unwrap().wait();
            if self.capture_state == "stopping" {
                self.capture_state = if self.capture_error.is_empty() {
                    "idle"
                } else {
                    "failed"
                }
                .into();
            }
            self.changed();
        }
        // A running job owns one snapshot. Changes coalesce into the next snapshot.
        if self.last_analysis.elapsed() >= Duration::from_millis(100) {
            self.last_analysis = Instant::now();
            let bindings: Vec<_> = self.bindings.values().cloned().collect();
            for b in bindings {
                if self
                    .stream_failure
                    .as_ref()
                    .is_some_and(|(key, _)| key == &b.key())
                {
                    continue;
                }
                if let Err(error) = self.schedule_analysis(b.clone()) {
                    if self.source(b.context).is_ok() {
                        self.note_stream_failure(&b, &error);
                    }
                }
            }
            let mut used: std::collections::BTreeSet<_> =
                self.bindings.values().map(Binding::key).collect();
            used.extend(self.analysis_tasks.keys().cloned());
            let mut background = self
                .filtered_recording
                .as_ref()
                .map_or_else(Vec::new, |filter| {
                    filter.pending_bindings(&self.sources[0], &mut used)
                });
            for source in &self.sources {
                if !source.expression.requires_applications
                    && source.filter.application.is_none()
                    && self.overview_interest != Some(source.context)
                {
                    continue;
                }
                let mut seen = std::collections::BTreeSet::new();
                for packet in source.packets.iter().rev() {
                    let conversation = (packet.meta.tcp_conversation_id != 0)
                        .then(|| packet.meta.tcp_conversation_id.to_string());
                    if conversation.is_none()
                        && !packet
                            .meta
                            .udp
                            .as_ref()
                            .is_some_and(|u| u.source_port == 53 || u.destination_port == 53)
                    {
                        continue;
                    }
                    if !seen.insert(
                        conversation
                            .clone()
                            .unwrap_or_else(|| format!("packet:{}", packet.summary.id)),
                    ) {
                        continue;
                    }
                    let binding = Binding {
                        context: source.context,
                        conversation_id: conversation,
                        packet_id: Some(packet.summary.id.to_string()),
                        view_generation: 0,
                    };
                    let key = binding.key();
                    if source.indexed_revisions.get(&key) != Some(&packet.summary.id)
                        && used.insert(key)
                    {
                        background.push(binding);
                        break;
                    }
                }
            }
            for binding in background {
                let _ = self.schedule_analysis(binding);
            }
            for (key, task) in &self.analysis_tasks {
                if !used.contains(key) {
                    task.job.stop();
                }
            }
            self.analyses.retain(|k, _| used.contains(k));
        }
        let revision = self.info().revision;
        let changed = revision != self.notified_revision;
        self.notified_revision = revision;
        changed
    }
    pub fn dismiss_errors(&mut self) {
        self.capture_error.clear();
        self.task_error.clear();
        self.changed();
    }
    pub fn shutdown(&mut self) {
        if let Some(job) = &mut self.overview_job {
            job.wait();
        }
        self.stop_capture();
        if let Some(j) = &mut self.capture_start {
            j.wait();
            if let Some(Ok(c)) = j.poll() {
                c.request_stop();
                self.capture = Some(c);
            }
        }
        self.capture_start = None;
        if self.filtered_recording.is_some() {
            let deadline =
                Instant::now() + filtered_recording::STOP_WAIT + Duration::from_millis(100);
            while self.recorder.is_some() && Instant::now() < deadline {
                self.pump();
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        if let Some(mut c) = self.capture.take() {
            c.request_stop();
            let _ = c.finish();
        }
        if let Some(r) = &mut self.recorder {
            r.wait();
        }
        if let Some(j) = &mut self.open_job {
            j.wait();
        }
        if let Some(j) = &mut self.export_job {
            j.wait();
        }
        for task in self.analysis_tasks.values_mut() {
            task.job.wait();
        }
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        self.shutdown();
    }
}
fn page_bounds(total: usize, offset: usize) -> (usize, usize) {
    let start = (offset / 4096).min(total.saturating_sub(1) / 4096) * 4096;
    (start, (start + 4096).min(total))
}
fn stream_page(
    context: SourceContext,
    direction: usize,
    stream: &tcp::StreamDirection,
    offset: usize,
) -> BytePage {
    let total = stream.blocks.iter().map(|block| block.bytes.len()).sum();
    let (start, end) = page_bounds(total, offset);
    let mut bytes = Vec::with_capacity(end - start);
    let mut cursor = 0;
    for block in &stream.blocks {
        let next = cursor + block.bytes.len();
        if next > start && cursor < end {
            let slice_start = start.saturating_sub(cursor);
            let slice_end = end.min(next) - cursor;
            bytes.extend_from_slice(&block.bytes[slice_start..slice_end]);
        }
        if next >= end {
            break;
        }
        cursor = next;
    }
    BytePage {
        context,
        id: format!("stream:{direction}"),
        offset: start,
        total,
        bytes,
    }
}
fn byte_page(context: SourceContext, id: &str, data: &[u8], offset: usize) -> BytePage {
    let (start, end) = page_bounds(data.len(), offset);
    BytePage {
        context,
        id: id.into(),
        offset: start,
        total: data.len(),
        bytes: data[start..end].to_vec(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples/synthetic-protocols.pcap")
    }
    #[test]
    fn stream_waits_for_reassembly_and_checks_the_exact_view_binding() {
        let mut engine = Engine::default();
        engine.open(&sample()).unwrap();
        let context = engine.info().context;
        let mut binding = Binding {
            context,
            packet_id: None,
            conversation_id: None,
            view_generation: 0,
        };
        engine.bind_analysis("tcp", binding.clone()).unwrap();
        let initial = engine.analysis_view("tcp", 0, 1, None, false).unwrap();
        assert_eq!(initial.stream_availability.state, StreamState::Unselected);
        assert!(engine
            .stream_bytes(&initial.binding, 0, 0)
            .unwrap()
            .page
            .is_none());

        binding.conversation_id = Some(engine.conversations(context).unwrap()[0].id.clone());
        engine.bind_analysis("tcp", binding.clone()).unwrap();
        let first = engine.analysis_info("tcp").unwrap().binding;
        let pending = engine.stream_bytes(&first, 0, 0).unwrap();
        assert_eq!(pending.availability.state, StreamState::Pending);
        assert!(pending.page.is_none());

        engine.bind_analysis("tcp", binding).unwrap();
        let latest = engine.analysis_info("tcp").unwrap().binding;
        assert_ne!(first.view_generation, latest.view_generation);
        assert_eq!(
            engine
                .stream_bytes(&first, 0, 0)
                .unwrap()
                .availability
                .state,
            StreamState::Stale
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            engine.pump();
            let reply = engine.stream_bytes(&latest, 0, 0).unwrap();
            if let Some(page) = reply.page {
                assert_eq!(reply.availability.state, StreamState::Ready);
                assert_eq!(page.context, context);
                assert_eq!(page.offset, 0);
                assert!(page.bytes.len() <= 4096);
                let light = engine.analysis_view("tcp", 0, 1, None, false).unwrap();
                assert!(light.stream.is_none());
                assert_eq!(light.stream_availability.state, StreamState::Ready);
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        }
        engine.open(&sample()).unwrap();
        assert_eq!(
            engine
                .stream_bytes(&latest, 1, 0)
                .unwrap()
                .availability
                .state,
            StreamState::Stale
        );
    }

    #[test]
    fn stream_page_copies_intersections_in_order_and_supports_empty_directions() {
        let context = Engine::default().info().context;
        let a = vec![3; 4093];
        let b = vec![5; 12];
        let direction = tcp::StreamDirection {
            blocks: [a, b]
                .into_iter()
                .map(|bytes| tcp::StreamBlock {
                    sequence: 0,
                    length: bytes.len(),
                    packet_id: "1".into(),
                    bytes,
                    raw_offset: 0,
                })
                .collect(),
            ..Default::default()
        };
        let page = stream_page(context, 0, &direction, 0);
        assert_eq!(page.total, 4105);
        assert_eq!(&page.bytes[4093..], &[5; 3]);
        let last = stream_page(context, 0, &direction, usize::MAX);
        assert_eq!((last.offset, last.bytes), (4096, vec![5; 9]));
        let empty = stream_page(context, 1, &Default::default(), 8192);
        assert_eq!((empty.offset, empty.total, empty.bytes.len()), (0, 0, 0));
    }

    #[test]
    fn failed_or_cancelled_open_leaves_the_current_capture_available() {
        let mut engine = Engine::default();
        engine.open(&sample()).unwrap();
        assert!(engine.take_opened_capture().is_some());
        let context = engine.info().context;
        for (path, id, expected) in [
            (
                sample().with_extension("missing.pcap"),
                "missing",
                FileOpenState::Failed,
            ),
            (sample(), "cancel", FileOpenState::Cancelled),
        ] {
            engine.open_async(path, id.to_owned()).unwrap();
            if expected == FileOpenState::Cancelled {
                engine.cancel_task("open");
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            while engine.info().task.opening {
                engine.pump();
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(2));
            }
            let info = engine.info();
            let attempt = info.task.file_open.unwrap();
            assert_eq!((attempt.id.as_str(), attempt.state), (id, expected));
            assert_eq!(info.context, context);
            assert!(engine.take_opened_capture().is_none());
        }
    }

    #[test]
    fn reset_invalidates_same_packet_number() {
        let mut e = Engine::default();
        e.open(&sample()).unwrap();
        let c = e.info().context;
        assert!(e.details(c, 1).is_ok());
        e.open(&sample()).unwrap();
        assert!(e.details(c, 1).is_err());
        assert!(e.details(e.info().context, 1).is_ok());
    }
    #[test]
    fn ipc_and_filters_are_transactional() {
        let mut e = Engine::default();
        e.open(&sample()).unwrap();
        e.gate_replay().unwrap();
        let c = e.info().context;
        assert_eq!(e.rows(c, 0, 100000).unwrap().rows.len(), 512);
        assert_eq!(e.bytes(c, 1, usize::MAX).unwrap().offset, 0);
        let original = e.info().total;
        assert!(e
            .filter(
                c,
                DisplayFilter {
                    expression: "ip.src ==".into(),
                    ..Default::default()
                }
            )
            .is_err());
        assert_eq!(e.info().total, original);
        e.filter(
            c,
            DisplayFilter {
                expression: "tcp".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(e.info().total < original);
        e.undo_filter(c).unwrap();
        assert_eq!(e.info().total, original);
    }
    #[test]
    fn find_returns_the_visible_index_without_selecting() {
        let mut engine = Engine::default();
        engine.open(&sample()).unwrap();
        let context = engine.info().context;
        let original = engine.info().selected_packet;
        let first = engine.find(context, "1", None).unwrap().unwrap();
        assert_eq!(engine.sources[1].visible[first.index].to_string(), first.id);
        let next = engine
            .find(context, "1", Some(first.id.parse().unwrap()))
            .unwrap()
            .unwrap();
        assert_eq!(engine.sources[1].visible[next.index].to_string(), next.id);
        assert_eq!(engine.info().selected_packet, original);
        assert!(engine.find(context, "  ", None).unwrap().is_none());
        engine.switch_source(0).unwrap();
        assert!(engine.find(context, "1", None).is_err());
    }

    #[test]
    fn locate_checks_source_filter_and_retention() {
        let mut e = Engine::default();
        e.open(&sample()).unwrap();
        let c = e.info().context;
        e.switch_source(0).unwrap();
        assert!(e.locate(c, 1).unwrap_err().to_string().contains("differs"));
        e.switch_source(1).unwrap();
        e.filter(
            c,
            DisplayFilter {
                expression: "frame.number == 99999".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(e.locate(c, 1).unwrap_err().to_string().contains("hidden"));
        assert!(e
            .locate(c, 999999)
            .unwrap_err()
            .to_string()
            .contains("retained"));
    }
}
