//! The only driver FFI boundary; loading a capture driver is always explicit.
use etherscope_core::{file::RawPacket, Error, Result};
use libloading::Library;
use std::{
    ffi::{c_char, c_int, c_void, CStr, CString},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
        Arc,
    },
    thread,
};
#[cfg(windows)]
type TimeWord = i32;
#[cfg(not(windows))]
type TimeWord = std::os::raw::c_long;
#[repr(C)]
struct TimeVal {
    sec: TimeWord,
    usec: TimeWord,
}
#[repr(C)]
struct Header {
    time: TimeVal,
    caplen: u32,
    len: u32,
}
#[repr(C)]
struct Device {
    next: *mut Device,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut Address,
    flags: u32,
}
#[repr(C)]
struct Address {
    next: *mut Address,
    address: *const u8,
    mask: *const u8,
    broadcast: *const u8,
    destination: *const u8,
}
#[repr(C)]
struct Bpf {
    len: u32,
    instructions: *mut c_void,
}
#[repr(C)]
#[derive(Default)]
struct Stats {
    received: u32,
    dropped: u32,
    interface_dropped: u32,
    #[cfg(windows)]
    captured: u32,
    #[cfg(windows)]
    sent: u32,
    #[cfg(windows)]
    network_dropped: u32,
}
type Handle = *mut c_void;
type Find = unsafe extern "C" fn(*mut *mut Device, *mut c_char) -> c_int;
type Free = unsafe extern "C" fn(*mut Device);
type Open = unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> Handle;
type Close = unsafe extern "C" fn(Handle);
type Datalink = unsafe extern "C" fn(Handle) -> c_int;
type Next = unsafe extern "C" fn(Handle, *mut *mut Header, *mut *const u8) -> c_int;
type Nonblock = unsafe extern "C" fn(Handle, c_int, *mut c_char) -> c_int;
type GetError = unsafe extern "C" fn(Handle) -> *const c_char;
type Compile = unsafe extern "C" fn(Handle, *mut Bpf, *const c_char, c_int, u32) -> c_int;
type SetFilter = unsafe extern "C" fn(Handle, *mut Bpf) -> c_int;
type FreeCode = unsafe extern "C" fn(*mut Bpf);
type GetStats = unsafe extern "C" fn(Handle, *mut Stats) -> c_int;
#[cfg(windows)]
type GetEvent = unsafe extern "C" fn(Handle) -> *mut c_void;
struct Api {
    _library: Library,
    find: Find,
    free: Free,
    open: Open,
    close: Close,
    link: Datalink,
    next: Next,
    nonblock: Nonblock,
    error: GetError,
    compile: Compile,
    filter: SetFilter,
    freecode: FreeCode,
    stats: GetStats,
    #[cfg(windows)]
    event: Option<GetEvent>,
}
fn invalid(message: impl Into<String>) -> Error {
    Error::Invalid(message.into())
}
unsafe fn text(p: *const c_char) -> String {
    if p.is_null() {
        String::new()
    } else {
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}
#[cfg(windows)]
fn driver_paths() -> Result<Vec<PathBuf>> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, length: u32) -> u32;
    }
    let mut buffer = vec![0u16; 32768];
    let n = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if n == 0 || n >= buffer.len() {
        return Err(invalid("无法定位系统目录"));
    }
    use std::os::windows::ffi::OsStringExt;
    Ok(vec![PathBuf::from(std::ffi::OsString::from_wide(
        &buffer[..n],
    ))
    .join("Npcap")
    .join("wpcap.dll")])
}
#[cfg(not(windows))]
fn driver_paths() -> Result<Vec<PathBuf>> {
    Ok(vec!["libpcap.so.1".into(), "libpcap.so".into()])
}
impl Api {
    fn load() -> Result<Self> {
        let mut loaded = None;
        let mut load_error = String::new();
        for path in driver_paths()? {
            #[cfg(windows)]
            let result = unsafe {
                libloading::os::windows::Library::load_with_flags(&path, 0x100 | 0x800)
                    .map(Library::from)
            };
            #[cfg(not(windows))]
            let result = unsafe { Library::new(&path) };
            match result {
                Ok(lib) => {
                    loaded = Some(lib);
                    break;
                }
                Err(error) => {
                    load_error = format!("{error:?}");
                }
            }
        }
        let library = loaded.ok_or_else(|| {
            invalid(if cfg!(windows) {
                format!("Npcap 加载失败，请检查驱动安装后刷新接口：{load_error}")
            } else {
                format!("libpcap 不可用：{load_error}")
            })
        })?;
        unsafe {
            macro_rules! symbol {
                ($name:literal,$ty:ty) => {
                    *library
                        .get::<$ty>(concat!($name, "\0").as_bytes())
                        .map_err(|e| invalid(e.to_string()))?
                };
            }
            Ok(Self {
                find: symbol!("pcap_findalldevs", Find),
                free: symbol!("pcap_freealldevs", Free),
                open: symbol!("pcap_open_live", Open),
                close: symbol!("pcap_close", Close),
                link: symbol!("pcap_datalink", Datalink),
                next: symbol!("pcap_next_ex", Next),
                nonblock: symbol!("pcap_setnonblock", Nonblock),
                error: symbol!("pcap_geterr", GetError),
                compile: symbol!("pcap_compile", Compile),
                filter: symbol!("pcap_setfilter", SetFilter),
                freecode: symbol!("pcap_freecode", FreeCode),
                stats: symbol!("pcap_stats", GetStats),
                #[cfg(windows)]
                event: library.get::<GetEvent>(b"pcap_getevent\0").ok().map(|v| *v),
                _library: library,
            })
        }
    }
}
#[derive(Clone, Debug)]
pub struct CaptureInterface {
    pub name: String,
    pub description: String,
    pub addresses: Vec<String>,
}
pub fn interfaces() -> Result<Vec<CaptureInterface>> {
    let api = Api::load()?;
    let mut list = std::ptr::null_mut();
    let mut error = [0 as c_char; 256];
    if unsafe { (api.find)(&mut list, error.as_mut_ptr()) } != 0 {
        return Err(invalid(unsafe { text(error.as_ptr()) }));
    }
    struct Guard<'a> {
        api: &'a Api,
        list: *mut Device,
    }
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            unsafe { (self.api.free)(self.list) }
        }
    }
    let _guard = Guard { api: &api, list };
    let mut out = vec![];
    let mut cursor = list;
    while !cursor.is_null() {
        if out.len() >= 1024 {
            return Err(invalid("Capture interface limit reached"));
        }
        let d = unsafe { &*cursor };
        let mut addresses = vec![];
        let mut at = d.addresses;
        let mut count = 0;
        while !at.is_null() {
            count += 1;
            if count > 256 {
                break;
            }
            let a = unsafe { &*at };
            if !a.address.is_null() {
                let family = unsafe { u16::from_ne_bytes([*a.address, *a.address.add(1)]) };
                if family == 2 {
                    let bytes = unsafe { std::slice::from_raw_parts(a.address.add(4), 4) };
                    addresses.push(
                        std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string(),
                    );
                } else if family == if cfg!(windows) { 23 } else { 10 } {
                    let bytes: [u8; 16] =
                        unsafe { std::slice::from_raw_parts(a.address.add(8), 16) }
                            .try_into()
                            .unwrap();
                    addresses.push(std::net::Ipv6Addr::from(bytes).to_string());
                }
            }
            at = a.next;
        }
        out.push(CaptureInterface {
            name: unsafe { text(d.name) },
            description: unsafe { text(d.description) },
            addresses,
        });
        cursor = d.next;
    }
    Ok(out)
}
#[derive(Default)]
pub struct Counters {
    pub received: AtomicU64,
    pub wire_bytes: AtomicU64,
    pub queue_dropped: AtomicU64,
    pub driver_dropped: AtomicI64,
    pub queued_bytes: AtomicU64,
    pub queued_packets: AtomicU64,
    pub max_queued_bytes: AtomicU64,
}
impl Counters {
    pub fn new() -> Self {
        Self {
            driver_dropped: AtomicI64::new(-1),
            ..Default::default()
        }
    }
}
pub struct CaptureSession {
    pub stop: Arc<AtomicBool>,
    pub counters: Arc<Counters>,
    pub receiver: std::sync::mpsc::Receiver<RawPacket>,
    worker: Option<thread::JoinHandle<Result<()>>>,
}
pub type Observer = Arc<dyn Fn(&RawPacket) + Send + Sync>;
fn enqueue(
    stats: &Counters,
    sender: &std::sync::mpsc::SyncSender<RawPacket>,
    observer: &Option<Observer>,
    raw: RawPacket,
) -> bool {
    stats.received.fetch_add(1, Ordering::Relaxed);
    stats
        .wire_bytes
        .fetch_add(u64::from(raw.original_length), Ordering::Relaxed);
    if let Some(observe) = observer {
        observe(&raw);
    }
    let bytes = raw.bytes.len() as u64;
    if stats.queued_bytes.load(Ordering::Relaxed) + bytes > 8 * 1024 * 1024 {
        stats.queue_dropped.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    let depth = stats.queued_bytes.fetch_add(bytes, Ordering::Relaxed) + bytes;
    stats.queued_packets.fetch_add(1, Ordering::Relaxed);
    match sender.try_send(raw) {
        Ok(()) => {
            stats.max_queued_bytes.fetch_max(depth, Ordering::Relaxed);
            true
        }
        Err(error) => {
            stats.queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
            stats.queued_packets.fetch_sub(1, Ordering::Relaxed);
            if matches!(error, std::sync::mpsc::TrySendError::Full(_)) {
                stats.queue_dropped.fetch_add(1, Ordering::Relaxed);
                true
            } else {
                false
            }
        }
    }
}
impl CaptureSession {
    pub fn start(
        device: String,
        bpf: String,
        observer: Option<Arc<dyn Fn(&RawPacket) + Send + Sync>>,
    ) -> Result<Self> {
        let api = Api::load()?;
        let name = CString::new(device).map_err(|_| invalid("Invalid capture interface"))?;
        let expression = CString::new(bpf).map_err(|_| invalid("Invalid BPF expression"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let cancel = stop.clone();
        let counters = Arc::new(Counters::new());
        let stats = counters.clone();
        let (sender, receiver) = std::sync::mpsc::sync_channel(8192);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("capture".into())
            .spawn(move || {
                let mut error = [0 as c_char; 256];
                let handle = unsafe { (api.open)(name.as_ptr(), 65535, 1, 50, error.as_mut_ptr()) };
                if handle.is_null() {
                    let e = unsafe { text(error.as_ptr()) };
                    let _ = ready_tx.send(Err(e.clone()));
                    return Err(invalid(e));
                }
                struct CloseGuard<'a> {
                    api: &'a Api,
                    handle: Handle,
                }
                impl Drop for CloseGuard<'_> {
                    fn drop(&mut self) {
                        unsafe { (self.api.close)(self.handle) }
                    }
                }
                let _guard = CloseGuard { api: &api, handle };
                let setup = (|| {
                    let link = unsafe { (api.link)(handle) };
                    if link != 1 && link != 0 {
                        return Err(invalid(format!("Unsupported capture link type {link}")));
                    }
                    if unsafe { (api.nonblock)(handle, 1, error.as_mut_ptr()) } != 0 {
                        return Err(invalid(unsafe { text(error.as_ptr()) }));
                    }
                    if !expression.as_bytes().is_empty() {
                        let mut code = Bpf {
                            len: 0,
                            instructions: std::ptr::null_mut(),
                        };
                        if unsafe {
                            (api.compile)(handle, &mut code, expression.as_ptr(), 1, u32::MAX)
                        } != 0
                        {
                            return Err(invalid(unsafe { text((api.error)(handle)) }));
                        }
                        let status = unsafe { (api.filter)(handle, &mut code) };
                        unsafe { (api.freecode)(&mut code) };
                        if status != 0 {
                            return Err(invalid(unsafe { text((api.error)(handle)) }));
                        }
                    }
                    Ok(link as u32)
                })();
                let link = match setup {
                    Ok(link) => {
                        let _ = ready_tx.send(Ok(()));
                        link
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e.to_string()));
                        return Err(e);
                    }
                };
                let mut last_stats = std::time::Instant::now();
                while !cancel.load(Ordering::Relaxed) {
                    let mut header = std::ptr::null_mut();
                    let mut bytes = std::ptr::null();
                    let status = unsafe { (api.next)(handle, &mut header, &mut bytes) };
                    if status == 1 {
                        if header.is_null() || bytes.is_null() {
                            return Err(invalid("Invalid capture driver packet"));
                        }
                        let h = unsafe { &*header };
                        if h.caplen > 65535 || h.caplen > h.len {
                            return Err(invalid("Invalid capture driver length"));
                        }
                        let timestamp =
                            (h.time.sec as i128) * 1_000_000_000 + (h.time.usec as i128) * 1000;
                        let raw = RawPacket {
                            timestamp_ns: i64::try_from(timestamp)
                                .map_err(|_| invalid("Capture timestamp out of range"))?,
                            timestamp_valid: true,
                            link_type: link,
                            original_length: h.len,
                            interface_id: 0,
                            interface_info: None,
                            bytes: unsafe { std::slice::from_raw_parts(bytes, h.caplen as usize) }
                                .to_vec()
                                .into(),
                        };
                        if !enqueue(&stats, &sender, &observer, raw) {
                            break;
                        }
                    } else if status == -1 {
                        return Err(invalid(unsafe { text((api.error)(handle)) }));
                    } else if status == -2 {
                        break;
                    } else {
                        #[cfg(windows)]
                        {
                            #[link(name = "kernel32")]
                            extern "system" {
                                fn WaitForSingleObject(
                                    handle: *mut c_void,
                                    milliseconds: u32,
                                ) -> u32;
                            }
                            if let Some(event) = api.event {
                                let h = unsafe { event(handle) };
                                if !h.is_null() {
                                    unsafe {
                                        WaitForSingleObject(h, 20);
                                    }
                                } else {
                                    thread::sleep(std::time::Duration::from_millis(5));
                                }
                            } else {
                                thread::sleep(std::time::Duration::from_millis(5));
                            }
                        }
                        #[cfg(not(windows))]
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    if last_stats.elapsed().as_millis() >= 250 {
                        let mut values = Stats::default();
                        if unsafe { (api.stats)(handle, &mut values) } == 0 {
                            stats
                                .driver_dropped
                                .store(values.dropped as i64, Ordering::Relaxed);
                        }
                        last_stats = std::time::Instant::now();
                    }
                }
                let mut values = Stats::default();
                if unsafe { (api.stats)(handle, &mut values) } == 0 {
                    stats
                        .driver_dropped
                        .store(values.dropped as i64, Ordering::Relaxed);
                }
                Ok(())
            })?;
        match ready_rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(Ok(())) => Ok(Self {
                stop,
                counters,
                receiver,
                worker: Some(worker),
            }),
            Ok(Err(e)) => {
                let _ = worker.join();
                Err(invalid(e))
            }
            Err(e) => {
                stop.store(true, Ordering::Relaxed);
                let _ = worker.join();
                Err(invalid(e.to_string()))
            }
        }
    }
    /// Feed a local capture through the normal bounded queue at 1,000 frames/s for UI acceptance.
    pub fn benchmark_replay(path: &std::path::Path, observer: Option<Observer>) -> Result<Self> {
        let mut reader = etherscope_core::file::CaptureReader::open(path)?;
        let stop = Arc::new(AtomicBool::new(false));
        let cancel = stop.clone();
        let counters = Arc::new(Counters::new());
        let stats = counters.clone();
        let (sender, receiver) = std::sync::mpsc::sync_channel(8192);
        let worker = thread::Builder::new()
            .name("benchmark-replay".into())
            .spawn(move || {
                let start = std::time::Instant::now();
                let mut sent = 0u64;
                while !cancel.load(Ordering::Relaxed) {
                    if sent >= 60_000 {
                        thread::sleep(std::time::Duration::from_millis(2));
                        continue;
                    }
                    let due = (start.elapsed().as_millis() as u64).min(60_000);
                    if sent >= due {
                        thread::sleep(std::time::Duration::from_millis(1));
                        continue;
                    }
                    let Some(raw) = reader.next_packet()? else {
                        break;
                    };
                    if !enqueue(&stats, &sender, &observer, raw) {
                        break;
                    }
                    sent += 1;
                }
                Ok(())
            })?;
        Ok(Self {
            stop,
            counters,
            receiver,
            worker: Some(worker),
        })
    }
    pub fn drain(&self, max: usize) -> Vec<RawPacket> {
        let mut out = vec![];
        for _ in 0..max {
            match self.receiver.try_recv() {
                Ok(p) => {
                    self.counters.queued_packets.fetch_sub(1, Ordering::Relaxed);
                    self.counters
                        .queued_bytes
                        .fetch_sub(p.bytes.len() as u64, Ordering::Relaxed);
                    out.push(p)
                }
                Err(_) => break,
            }
        }
        out
    }
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Relaxed)
    }
    pub fn finish(&mut self) -> Result<()> {
        self.request_stop();
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| invalid("Capture worker failed"))??;
        }
        Ok(())
    }
    pub fn finished(&self) -> bool {
        self.worker.as_ref().is_none_or(|w| w.is_finished())
    }
}
impl Drop for CaptureSession {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ffi_layout() {
        assert_eq!(
            std::mem::size_of::<Header>(),
            if cfg!(windows) { 16 } else { 24 }
        );
        assert_eq!(std::mem::size_of::<Bpf>(), 16);
    }
    #[test]
    fn missing_driver_is_recoverable() {
        let _ = interfaces();
        let c = Counters::new();
        assert_eq!(c.driver_dropped.load(Ordering::Relaxed), -1);
    }
}
