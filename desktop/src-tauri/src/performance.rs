//! One-second samples of the owned process tree; independent of the capture worker.
use etherscope_core::SourceContext;
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    time::Instant,
};
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sample {
    pub elapsed_ms: u64,
    pub context: SourceContext,
    pub private_mib: Option<f64>,
    pub cpu_percent: Option<f64>,
    pub process_count: usize,
    pub complete: bool,
    pub queue_packets: String,
    pub queue_bytes: String,
    pub latency_p99_ms: Option<f64>,
    pub latency_max_ms: Option<f64>,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub samples: Vec<Sample>,
    pub revision: String,
    pub available: bool,
    pub scope: String,
}
pub struct Monitor {
    start: Instant,
    samples: VecDeque<Sample>,
    cpu: BTreeMap<(u32, u64), u64>,
    last: Instant,
    ui: BTreeMap<String, (Instant, f64, f64)>,
    revision: u64,
}
impl Default for Monitor {
    fn default() -> Self {
        Self {
            start: Instant::now(),
            samples: VecDeque::new(),
            cpu: BTreeMap::new(),
            last: Instant::now(),
            ui: BTreeMap::new(),
            revision: 0,
        }
    }
}
impl Monitor {
    pub fn latency(&mut self, label: String, p99: f64, max: f64) {
        if !["main", "tcp", "application"].contains(&label.as_str())
            || !p99.is_finite()
            || !max.is_finite()
            || p99 < 0.
            || max < 0.
            || p99 > 60000.
            || max > 60000.
        {
            return;
        }
        self.ui.insert(label, (Instant::now(), p99, max));
    }
    pub fn record(&mut self, context: SourceContext, queue: (u64, u64), processes: ProcessSample) {
        let now = Instant::now();
        let seconds = now.duration_since(self.last).as_secs_f64();
        let delta = processes.cpu.iter().try_fold(0u64, |sum, (key, current)| {
            self.cpu
                .get(key)
                .and_then(|old| current.checked_sub(*old))
                .and_then(|delta| sum.checked_add(delta))
        });
        let cpu_percent = if self.cpu.is_empty() || !processes.complete {
            None
        } else {
            delta.map(|ticks| {
                ((ticks as f64 / 10_000_000.)
                    / seconds
                    / std::thread::available_parallelism().map_or(1, usize::from) as f64
                    * 100.)
                    .clamp(0., 100.)
            })
        };
        self.cpu = processes.cpu;
        self.last = now;
        let p99 = self
            .ui
            .values()
            .filter(|(at, _, _)| at.elapsed().as_secs() < 4)
            .map(|(_, v, _)| *v)
            .max_by(f64::total_cmp);
        let maximum = self
            .ui
            .values()
            .filter(|(at, _, _)| at.elapsed().as_secs() < 4)
            .map(|(_, _, v)| *v)
            .max_by(f64::total_cmp);
        self.samples.push_back(Sample {
            elapsed_ms: self.start.elapsed().as_millis() as u64,
            context,
            private_mib: processes
                .complete
                .then_some(processes.private_bytes as f64 / 1048576.),
            cpu_percent,
            process_count: processes.count,
            complete: processes.complete,
            queue_packets: queue.0.to_string(),
            queue_bytes: queue.1.to_string(),
            latency_p99_ms: p99,
            latency_max_ms: maximum,
        });
        while self.samples.len() > 3600 {
            self.samples.pop_front();
        }
        self.revision = self.revision.wrapping_add(1);
    }
    pub fn snapshot(&self, context: SourceContext, metric: Option<&str>) -> Snapshot {
        let matching: Vec<_> = self
            .samples
            .iter()
            .filter(|s| s.context == context)
            .collect();
        let mut samples = Vec::new();
        if let Some(metric) = metric.filter(|_| matching.len() > 512) {
            // Keep real sample times. Preserve extrema and unavailable readings per group.
            let value = |s: &Sample| match metric {
                "memory" => s.private_mib,
                "cpu" => s.cpu_percent,
                "queue" => s.queue_packets.parse().ok(),
                "queueBytes" => s.queue_bytes.parse().ok(),
                _ => s.latency_p99_ms,
            };
            samples.push(matching[0].clone());
            for group in matching[1..matching.len() - 1].chunks((matching.len() - 2).div_ceil(170))
            {
                let mut low = None;
                let mut high = None;
                let mut gap = None;
                for (i, sample) in group.iter().enumerate() {
                    if let Some(v) = value(sample) {
                        if low.is_none_or(|(_, n)| v < n) {
                            low = Some((i, v));
                        }
                        if high.is_none_or(|(_, n)| v > n) {
                            high = Some((i, v));
                        }
                    } else {
                        gap = Some(i);
                    }
                }
                let indices: std::collections::BTreeSet<_> =
                    [low.map(|p| p.0), high.map(|p| p.0), gap]
                        .into_iter()
                        .flatten()
                        .collect();
                samples.extend(indices.into_iter().map(|i| group[i].clone()));
            }
            samples.push(matching[matching.len() - 1].clone());
        } else {
            samples.extend(matching.into_iter().cloned());
        }
        Snapshot {
            samples,
            revision: self.revision.to_string(),
            available: cfg!(windows),
            scope: "runtime".into(),
        }
    }
}
pub struct ProcessSample {
    private_bytes: u64,
    cpu: BTreeMap<(u32, u64), u64>,
    count: usize,
    complete: bool,
}
#[cfg(not(windows))]
pub fn processes() -> ProcessSample {
    ProcessSample {
        private_bytes: 0,
        cpu: BTreeMap::new(),
        count: 0,
        complete: false,
    }
}
#[cfg(windows)]
pub fn processes() -> ProcessSample {
    use std::{
        ffi::c_void,
        mem::{size_of, zeroed},
    };
    type Handle = *mut c_void;
    #[repr(C)]
    struct Entry {
        size: u32,
        usage: u32,
        pid: u32,
        heap: usize,
        module: u32,
        threads: u32,
        parent: u32,
        priority: i32,
        flags: u32,
        name: [u16; 260],
    }
    #[repr(C)]
    struct Memory {
        size: u32,
        faults: u32,
        peak_working: usize,
        working: usize,
        peak_paged: usize,
        paged: usize,
        peak_nonpaged: usize,
        nonpaged: usize,
        pagefile: usize,
        peak_pagefile: usize,
        private: usize,
    }
    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    fn ticks(n: &FileTime) -> u64 {
        (u64::from(n.high) << 32) | u64::from(n.low)
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
        fn Process32FirstW(h: Handle, e: *mut Entry) -> i32;
        fn Process32NextW(h: Handle, e: *mut Entry) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn CloseHandle(h: Handle) -> i32;
        fn GetProcessTimes(
            h: Handle,
            created: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn GetLastError() -> u32;
    }
    #[link(name = "psapi")]
    extern "system" {
        fn GetProcessMemoryInfo(h: Handle, m: *mut Memory, size: u32) -> i32;
    }
    struct Guard(Handle);
    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    let mut sample = ProcessSample {
        private_bytes: 0,
        cpu: BTreeMap::new(),
        count: 0,
        complete: true,
    };
    let snapshot = unsafe { CreateToolhelp32Snapshot(2, 0) };
    if snapshot as isize == -1 {
        sample.complete = false;
        return sample;
    }
    let guard = Guard(snapshot);
    let mut entry: Entry = unsafe { zeroed() };
    entry.size = size_of::<Entry>() as u32;
    let mut all = BTreeMap::new();
    let mut found = unsafe { Process32FirstW(guard.0, &mut entry) } != 0;
    while found {
        all.insert(entry.pid, entry.parent);
        found = unsafe { Process32NextW(guard.0, &mut entry) } != 0;
    }
    let root = std::process::id();
    let mut owned = std::collections::BTreeSet::from([root]);
    loop {
        let additional: Vec<_> = all
            .iter()
            .filter(|(pid, parent)| owned.contains(parent) && !owned.contains(pid))
            .map(|(pid, _)| *pid)
            .collect();
        if additional.is_empty() {
            break;
        }
        owned.extend(additional);
    }
    for pid in owned {
        let h = unsafe { OpenProcess(0x410, 0, pid) };
        if h.is_null() {
            if unsafe { GetLastError() } != 87 {
                sample.complete = false;
            }
            continue;
        }
        let h = Guard(h);
        let mut memory: Memory = unsafe { zeroed() };
        memory.size = size_of::<Memory>() as u32;
        let (mut created, mut exit, mut kernel, mut user) = (
            FileTime::default(),
            FileTime::default(),
            FileTime::default(),
            FileTime::default(),
        );
        if unsafe { GetProcessMemoryInfo(h.0, &mut memory, memory.size) } != 0
            && unsafe { GetProcessTimes(h.0, &mut created, &mut exit, &mut kernel, &mut user) } != 0
        {
            sample.private_bytes = sample.private_bytes.saturating_add(memory.private as u64);
            sample.cpu.insert(
                (pid, ticks(&created)),
                ticks(&kernel).saturating_add(ticks(&user)),
            );
            sample.count += 1;
        } else {
            sample.complete = false;
        }
    }
    sample
}
