use crate::filtered_recording::FilteredRecordingInfo;
use etherscope_core::{
    file::{CaptureFormat, CaptureWriter, RawPacket},
    Error, Result,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    fs::{File, OpenOptions},
    io::BufWriter,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, SyncSender},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const QUEUE_LIMIT: u64 = 4 * 1024 * 1024;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RecordingMode {
    #[default]
    All,
    Matching,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RecordingSettings {
    pub mode: RecordingMode,
    pub directory: String,
    pub prefix: String,
    pub segment_mib: u32,
    pub maximum_files: u32,
    pub disk_mib: u32,
    pub seconds: u32,
    pub format: CaptureFormat,
}
impl Default for RecordingSettings {
    fn default() -> Self {
        Self {
            mode: RecordingMode::All,
            directory: String::new(),
            prefix: "EtherScope".into(),
            segment_mib: 64,
            maximum_files: 100,
            disk_mib: 1024,
            seconds: 300,
            format: CaptureFormat::Pcapng,
        }
    }
}
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordingInfo {
    pub active: bool,
    pub stopping: bool,
    pub packets: String,
    pub bytes: String,
    pub files: Vec<String>,
    pub error: String,
    pub queue_dropped: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filtered: Option<FilteredRecordingInfo>,
}
struct Shared {
    done: AtomicBool,
    stop: AtomicBool,
    queued: AtomicU64,
    info: Mutex<RecordingInfo>,
}
pub struct Recorder {
    sender: Option<SyncSender<RawPacket>>,
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}
type Output = CaptureWriter<BufWriter<File>>;
struct Segment {
    writer: Option<Output>,
    temp: PathBuf,
    final_path: PathBuf,
    committed: bool,
}
impl Segment {
    fn new(
        settings: &RecordingSettings,
        stamp: u128,
        index: u32,
        first: &RawPacket,
    ) -> Result<Self> {
        let ext = if settings.format == CaptureFormat::Pcap {
            "pcap"
        } else {
            "pcapng"
        };
        let final_path = PathBuf::from(&settings.directory)
            .join(format!("{}-{stamp}-{index:04}.{ext}", settings.prefix));
        let temp = final_path.with_extension(format!("{ext}.partial"));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        let mut guard = Self {
            writer: None,
            temp,
            final_path,
            committed: false,
        };
        guard.writer = Some(CaptureWriter::new(
            BufWriter::new(file),
            settings.format,
            &[first],
        )?);
        Ok(guard)
    }
    fn commit(mut self) -> Result<String> {
        let out = self
            .writer
            .take()
            .ok_or_else(|| Error::Invalid("Recording output ended".into()))?
            .finish()?;
        let file = out.into_inner().map_err(|e| e.into_error())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&self.temp, &self.final_path)?;
        self.committed = true;
        Ok(self.final_path.to_string_lossy().into_owned())
    }
}
impl Drop for Segment {
    fn drop(&mut self) {
        if !self.committed {
            drop(self.writer.take());
            let _ = std::fs::remove_file(&self.temp);
        }
    }
}
impl Recorder {
    pub fn start(settings: RecordingSettings) -> Result<Self> {
        if settings.directory.is_empty()
            || settings.prefix.is_empty()
            || settings.prefix.len() > 80
            || settings
                .prefix
                .chars()
                .any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))
            || !(1..=4096).contains(&settings.segment_mib)
            || !(1..=10000).contains(&settings.maximum_files)
            || !(2..=1048576).contains(&settings.disk_mib)
            || settings.disk_mib < settings.segment_mib.saturating_mul(2)
            || !(1..=86400).contains(&settings.seconds)
        {
            return Err(Error::Invalid("Invalid recording settings".into()));
        }
        std::fs::create_dir_all(&settings.directory)?;
        let (tx, rx) = mpsc::sync_channel::<RawPacket>(2048);
        let shared = Arc::new(Shared {
            done: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            queued: AtomicU64::new(0),
            info: Mutex::new(RecordingInfo {
                active: true,
                packets: "0".into(),
                bytes: "0".into(),
                ..Default::default()
            }),
        });
        let state = shared.clone();
        let worker = thread::Builder::new()
            .name("recording".into())
            .spawn(move || {
                let run = (|| -> Result<()> {
                    let stamp = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos();
                    let mut index = 0;
                    let mut segment: Option<Segment> = None;
                    let mut count = 0u64;
                    let mut bytes = 0u64;
                    let mut completed: VecDeque<(String, u64)> = VecDeque::new();
                    let mut disk_bytes = 0u64;
                    let mut segment_started = Instant::now();
                    let commit = |segment: Segment,
                                  completed: &mut VecDeque<(String, u64)>,
                                  disk_bytes: &mut u64|
                     -> Result<()> {
                        let size = segment.writer.as_ref().map_or(0, |w| w.bytes_written);
                        let path = segment.commit()?;
                        *disk_bytes += size;
                        completed.push_back((path, size));
                        Ok(())
                    };
                    loop {
                        let p = match rx.recv_timeout(std::time::Duration::from_millis(20)) {
                            Ok(p) => p,
                            Err(mpsc::RecvTimeoutError::Timeout) => {
                                if segment.is_some()
                                    && segment_started.elapsed().as_secs()
                                        >= u64::from(settings.seconds)
                                {
                                    commit(
                                        segment.take().unwrap(),
                                        &mut completed,
                                        &mut disk_bytes,
                                    )?;
                                    state.info.lock().unwrap_or_else(|e| e.into_inner()).files =
                                        completed.iter().map(|(p, _)| p.clone()).collect();
                                }
                                if state.stop.load(Ordering::Acquire) {
                                    break;
                                }
                                continue;
                            }
                            Err(_) => break,
                        };
                        state
                            .queued
                            .fetch_sub(p.bytes.len() as u64, Ordering::Release);
                        if segment.is_none() {
                            index += 1;
                            segment_started = Instant::now();
                            segment = Some(Segment::new(&settings, stamp, index, &p)?);
                        }
                        let pending = segment
                            .as_ref()
                            .unwrap()
                            .writer
                            .as_ref()
                            .unwrap()
                            .bytes_written
                            + p.bytes.len() as u64
                            + 64;
                        while completed.len() >= settings.maximum_files as usize
                            || disk_bytes + pending > u64::from(settings.disk_mib) * 1024 * 1024
                        {
                            let Some((path, size)) = completed.pop_front() else {
                                return Err(Error::Invalid("Recording disk budget reached".into()));
                            };
                            std::fs::remove_file(&path)?;
                            disk_bytes -= size;
                        }
                        let output = segment.as_mut().unwrap().writer.as_mut().unwrap();
                        output.write(&p)?;
                        count += 1;
                        bytes += p.bytes.len() as u64;
                        {
                            let mut info = state.info.lock().unwrap_or_else(|e| e.into_inner());
                            info.packets = count.to_string();
                            info.bytes = bytes.to_string();
                        }
                        if output.bytes_written >= u64::from(settings.segment_mib) * 1024 * 1024
                            || segment_started.elapsed().as_secs() >= u64::from(settings.seconds)
                        {
                            commit(segment.take().unwrap(), &mut completed, &mut disk_bytes)?;
                            state.info.lock().unwrap_or_else(|e| e.into_inner()).files =
                                completed.iter().map(|(p, _)| p.clone()).collect();
                        }
                    }
                    if let Some(s) = segment {
                        commit(s, &mut completed, &mut disk_bytes)?;
                        state.info.lock().unwrap_or_else(|e| e.into_inner()).files =
                            completed.iter().map(|(p, _)| p.clone()).collect();
                    }
                    Ok(())
                })();
                let mut info = state.info.lock().unwrap_or_else(|e| e.into_inner());
                if let Err(e) = run {
                    info.error = e.to_string();
                }
                info.active = false;
                info.stopping = false;
                state.done.store(true, Ordering::Release);
            })?;
        Ok(Self {
            sender: Some(tx),
            shared,
            worker: Some(worker),
        })
    }
    pub fn observer(&self) -> Arc<dyn Fn(&RawPacket) + Send + Sync> {
        let sender = self.sender.as_ref().unwrap().clone();
        let state = self.shared.clone();
        Arc::new(move |p| {
            if state.stop.load(Ordering::Acquire) || state.done.load(Ordering::Acquire) {
                return;
            }
            let n = p.bytes.len() as u64;
            let previous = state.queued.fetch_add(n, Ordering::AcqRel);
            if previous + n > QUEUE_LIMIT || sender.try_send(p.clone()).is_err() {
                state.queued.fetch_sub(n, Ordering::Release);
                state.stop.store(true, Ordering::Release);
                let mut info = state.info.lock().unwrap_or_else(|e| e.into_inner());
                info.queue_dropped += 1;
                info.error = "Recording queue capacity reached; capture stopped".into();
            }
        })
    }
    pub fn info(&self) -> RecordingInfo {
        self.shared
            .info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
    pub fn failed(&self) -> bool {
        !self.info().error.is_empty()
    }
    pub fn finished(&self) -> bool {
        self.shared.done.load(Ordering::Acquire)
    }
    pub fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        self.sender.take();
        if !self.finished() {
            self.shared
                .info
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .stopping = true;
        }
    }
    pub fn wait(&mut self) {
        self.stop();
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}
impl Drop for Recorder {
    fn drop(&mut self) {
        self.wait();
    }
}
