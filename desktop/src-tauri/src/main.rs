#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use etherscope_core::SourceContext;
use etherscope_engine::{BytePage, Engine, PacketDetails, PacketPage, ViewInfo};
mod api;
mod capture_library;
mod performance;
mod settings;
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};
use tauri::{Manager, State, WebviewUrl, WebviewWindowBuilder};
const LOW_MEMORY_BROWSER_ARGS: &str =
    "--disable-gpu --disable-gpu-compositing --process-per-site --renderer-process-limit=1 --enable-low-end-device-mode --js-flags=--optimize-for-size";
struct AppState {
    engine: Arc<Mutex<Engine>>,
    settings: Mutex<settings::Store>,
    recent_captures: Arc<Mutex<capture_library::RecentCaptures>>,
    subscribers: Mutex<BTreeMap<String, Subscriber>>,
    presentations: Mutex<BTreeMap<String, (etherscope_engine::Binding, serde_json::Value)>>,
    stopping: Arc<AtomicBool>,
    gate: bool,
    window_creation: Mutex<()>,
    performance: Mutex<performance::Monitor>,
}
struct Subscriber {
    channel: tauri::ipc::Channel<serde_json::Value>,
    in_flight: bool,
    pending: Option<serde_json::Value>,
}
fn locked(state: &AppState) -> Result<std::sync::MutexGuard<'_, Engine>, String> {
    state.engine.lock().map_err(|_| "Engine task failed".into())
}
#[tauri::command]
fn subscribe(
    state: State<AppState>,
    window: tauri::WebviewWindow,
    channel: tauri::ipc::Channel<serde_json::Value>,
) -> Result<(), String> {
    state
        .subscribers
        .lock()
        .map_err(|_| "Notification task failed")?
        .insert(
            window.label().into(),
            Subscriber {
                channel,
                in_flight: false,
                pending: None,
            },
        );
    Ok(())
}
#[tauri::command]
fn ack_events(state: State<AppState>, window: tauri::WebviewWindow) -> Result<(), String> {
    let mut subscribers = state
        .subscribers
        .lock()
        .map_err(|_| "Notification task failed")?;
    if let Some(s) = subscribers.get_mut(window.label()) {
        s.in_flight = false;
        if let Some(p) = s.pending.take() {
            s.channel.send(p).map_err(|e| e.to_string())?;
            s.in_flight = true;
        }
    }
    Ok(())
}
#[tauri::command]
fn read_view_state(
    state: State<AppState>,
    kind: String,
    binding: etherscope_engine::Binding,
) -> Result<Option<serde_json::Value>, String> {
    Ok(state
        .presentations
        .lock()
        .map_err(|_| "View state failed")?
        .get(&kind)
        .filter(|(b, _)| b == &binding)
        .map(|(_, v)| v.clone()))
}
#[tauri::command]
fn save_view_state(
    state: State<AppState>,
    kind: String,
    binding: etherscope_engine::Binding,
    value: serde_json::Value,
) -> Result<(), String> {
    if !["tcp", "application"].contains(&kind.as_str())
        || serde_json::to_vec(&value).map_err(|e| e.to_string())?.len() > 65536
    {
        return Err("Invalid view state".into());
    }
    if locked(&state)?
        .analysis_info(&kind)
        .map_err(|e| e.to_string())?
        .binding
        != binding
    {
        return Err("View binding changed".into());
    }
    state
        .presentations
        .lock()
        .map_err(|_| "View state failed")?
        .insert(kind, (binding, value));
    Ok(())
}
#[tauri::command]
fn view_info(state: State<AppState>) -> Result<ViewInfo, String> {
    Ok(locked(&state)?.info())
}
#[tauri::command]
async fn analysis_view(
    state: State<'_, AppState>,
    panel: String,
    offset: usize,
    count: usize,
    selected: Option<String>,
    events: bool,
) -> Result<etherscope_engine::AnalysisInfo, String> {
    let engine = state.engine.clone();
    tauri::async_runtime::spawn_blocking(move || {
        engine
            .lock()
            .map_err(|_| "Engine task failed".to_owned())?
            .analysis_view(&panel, offset, count.min(512), selected.as_deref(), events)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
fn packet_rows(
    state: State<AppState>,
    context: SourceContext,
    offset: usize,
    count: usize,
) -> Result<PacketPage, String> {
    locked(&state)?
        .rows(context, offset, count)
        .map_err(|e| e.to_string())
}
#[tauri::command]
fn packet_details(
    state: State<AppState>,
    context: SourceContext,
    id: String,
) -> Result<PacketDetails, String> {
    locked(&state)?
        .details(context, id.parse().map_err(|_| "Invalid packet ID")?)
        .map_err(|e| e.to_string())
}
#[tauri::command]
fn packet_bytes(
    state: State<AppState>,
    context: SourceContext,
    id: String,
    offset: usize,
) -> Result<BytePage, String> {
    locked(&state)?
        .bytes(
            context,
            id.parse().map_err(|_| "Invalid packet ID")?,
            offset,
        )
        .map_err(|e| e.to_string())
}
#[tauri::command]
async fn open_analysis(app: tauri::AppHandle, kind: String) -> Result<(), String> {
    if !["tcp", "application"].contains(&kind.as_str()) {
        return Err("Unknown analysis panel".into());
    }
    let state = app.state::<AppState>();
    let _creating = state
        .window_creation
        .lock()
        .map_err(|_| "Window creation failed")?;
    if let Some(w) = app.get_webview_window(&kind) {
        use tauri::Emitter;
        w.emit("restore-presentation", &kind)
            .map_err(|e| e.to_string())?;
        w.show().map_err(|e| e.to_string())?;
        return w.set_focus().map_err(|e| e.to_string());
    }
    let title = if kind == "tcp" {
        "TCP 会话 · Packet Meridian"
    } else {
        "应用分析 · Packet Meridian"
    };
    let mut builder = WebviewWindowBuilder::new(
        &app,
        &kind,
        WebviewUrl::App(format!("index.html?panel={kind}").into()),
    )
    .title(title)
    .inner_size(760., 600.)
    .min_inner_size(480., 360.)
    .position(
        if kind == "tcp" { 40. } else { 580. },
        if kind == "tcp" { 110. } else { 160. },
    );
    if let Some(path) = std::env::var_os("ETHERSCOPE_WEBVIEW_DATA") {
        builder = builder.data_directory(PathBuf::from(path));
    }
    let args = if app.state::<AppState>().gate {
        std::env::var("ETHERSCOPE_WEBVIEW_ARGS").unwrap_or_else(|_| LOW_MEMORY_BROWSER_ARGS.into())
    } else {
        LOW_MEMORY_BROWSER_ARGS.into()
    };
    builder = builder.additional_browser_args(&args);
    builder.build().map_err(|e| e.to_string())?;
    Ok(())
}
#[tauri::command]
fn set_panel_visibility(app: tauri::AppHandle, kind: String, visible: bool) -> Result<(), String> {
    if !["tcp", "application"].contains(&kind.as_str()) {
        return Err("Unknown panel".into());
    }
    if let Some(w) = app.get_webview_window(&kind) {
        if visible { w.show() } else { w.hide() }.map_err(|e| e.to_string())?;
    }
    Ok(())
}
#[tauri::command]
async fn close_analysis(app: tauri::AppHandle, kind: String) -> Result<(), String> {
    if !["tcp", "application"].contains(&kind.as_str()) {
        return Err("Unknown panel".into());
    }
    let engine = app.state::<AppState>().engine.clone();
    let panel = kind.clone();
    tauri::async_runtime::spawn_blocking(move || {
        engine
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .unbind_analysis(&panel);
    })
    .await
    .map_err(|e| e.to_string())?;
    if let Some(w) = app.get_webview_window(&kind) {
        w.destroy().map_err(|e| e.to_string())?;
    }
    Ok(())
}
#[tauri::command]
fn focus_packet(
    app: tauri::AppHandle,
    context: SourceContext,
    id: String,
    index: usize,
) -> Result<(), String> {
    use tauri::Emitter;
    if let Some(w) = app.get_webview_window("main") {
        w.show().map_err(|e| e.to_string())?;
        w.set_focus().map_err(|e| e.to_string())?;
        w.emit(
            "focus-packet",
            serde_json::json!({"context":context,"id":id,"index":index}),
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}
#[tauri::command]
fn focus_sessions(app: tauri::AppHandle, kind: String) -> Result<(), String> {
    if !matches!(kind.as_str(), "tcp" | "application") {
        return Err("Unknown analysis panel".into());
    }
    use tauri::Emitter;
    if let Some(main) = app.get_webview_window("main") {
        main.show().map_err(|e| e.to_string())?;
        main.set_focus().map_err(|e| e.to_string())?;
        main.emit("focus-sessions", kind)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn focus_overview(
    app: tauri::AppHandle,
    binding: etherscope_engine::Binding,
    message_key: Option<String>,
    mode: String,
) -> Result<(), String> {
    let shared = app.state::<AppState>().engine.clone();
    let target = tauri::async_runtime::spawn_blocking(move || {
        shared
            .lock()
            .map_err(|_| "Engine task failed".to_string())?
            .overview_target(binding, message_key, mode)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    use tauri::Emitter;
    if let Some(window) = app.get_webview_window("main") {
        window.show().map_err(|e| e.to_string())?;
        window.set_focus().map_err(|e| e.to_string())?;
        window
            .emit("overview-selection", target)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}
#[tauri::command]
fn metrics_mode(state: State<AppState>) -> bool {
    state.gate
}

#[tauri::command]
fn gate_metrics(
    state: State<AppState>,
    window: tauri::WebviewWindow,
    metrics: serde_json::Value,
) -> Result<(), String> {
    if let (Some(p99), Some(max)) = (
        metrics.get("intervalP99Ms").and_then(|v| v.as_f64()),
        metrics.get("intervalMaxMs").and_then(|v| v.as_f64()),
    ) {
        state
            .performance
            .lock()
            .map_err(|_| "Performance monitor failed")?
            .latency(window.label().to_string(), p99, max);
    }
    if !state.gate {
        return Ok(());
    }
    let dir = std::env::var_os("ETHERSCOPE_GATE_EVIDENCE")
        .map(PathBuf::from)
        .ok_or("Missing evidence directory")?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(
        dir.join(format!("{}-ui.json", window.label())),
        serde_json::to_vec_pretty(&metrics).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let gate = args.iter().any(|s| s == "--resource-gate");
    let diagnostics = gate || args.iter().any(|s| s == "--ui-test");
    let mut engine = Engine::default();
    let settings_dir = std::env::var_os("PACKET_MERIDIAN_SETTINGS")
        .or_else(|| std::env::var_os("ETHERSCOPE_PREVIEW_SETTINGS"))
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            #[cfg(windows)]
            let base = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            #[cfg(not(windows))]
            let base = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    std::env::var_os("HOME")
                        .map(PathBuf::from)
                        .unwrap_or_else(std::env::temp_dir)
                        .join(".config")
                });
            base.join("PacketMeridian-Preview")
        });
    let preferences = settings::Store::load(settings_dir.join("preferences.json"));
    if let Some(at) = args.iter().position(|s| s == "--open") {
        if let Some(path) = args.get(at + 1) {
            if let Err(error) = engine.open(&PathBuf::from(path)) {
                eprintln!("{error}")
            }
        }
    }
    let mut recent_captures =
        capture_library::RecentCaptures::load(settings_dir.join("recent-captures.json"));
    if let Some(path) = engine.take_opened_capture() {
        if let Err(error) = recent_captures.remember(&path) {
            eprintln!("{error}");
        }
    }
    if gate {
        let _ = engine.gate_replay();
    }
    for source in [0, 1] {
        let _ = engine.switch_source(source);
        let context = engine.info().context;
        let _ = engine.filter(context, preferences.value.filter.clone());
    }
    let _ = engine.switch_source(if gate || args.iter().any(|arg| arg == "--open") {
        1
    } else {
        0
    });
    let engine = Arc::new(Mutex::new(engine));
    let stopping = Arc::new(AtomicBool::new(false));
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState {
            engine: engine.clone(),
            settings: Mutex::new(preferences),
            recent_captures: Arc::new(Mutex::new(recent_captures)),
            subscribers: Mutex::new(BTreeMap::new()),
            presentations: Mutex::new(BTreeMap::new()),
            stopping: stopping.clone(),
            gate: diagnostics,
            window_creation: Mutex::new(()),
            performance: Mutex::new(Default::default()),
        })
        .setup(move |app| {
            if std::env::var_os("ETHERSCOPE_WEBVIEW_DATA").is_none() {
                std::env::set_var("ETHERSCOPE_WEBVIEW_DATA", settings_dir.join("webview"));
            }
            let mut builder =
                WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                    .title("Packet Meridian")
                    .inner_size(1440., 900.)
                    .min_inner_size(900., 580.)
                    .decorations(false);
            if let Some(path) = std::env::var_os("ETHERSCOPE_WEBVIEW_DATA") {
                builder = builder.data_directory(PathBuf::from(path));
            }
            let args = if diagnostics {
                std::env::var("ETHERSCOPE_WEBVIEW_ARGS")
                    .unwrap_or_else(|_| LOW_MEMORY_BROWSER_ARGS.into())
            } else {
                LOW_MEMORY_BROWSER_ARGS.into()
            };
            builder = builder.additional_browser_args(&args);
            builder.build()?;
            if gate {
                let handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let _ = open_analysis(handle.clone(), "tcp".into()).await;
                    let _ = open_analysis(handle, "application".into()).await;
                });
            }
            let handle = app.handle().clone();
            std::thread::Builder::new()
                .name("engine-pump".into())
                .spawn(move || {
                    let mut last_performance = std::time::Instant::now();
                    let mut last_notify = std::time::Instant::now();
                    let mut dirty = false;
                    while !stopping.load(Ordering::Acquire) {
                        let (update, opened_capture) = {
                            let mut engine = engine.lock().unwrap_or_else(|e| e.into_inner());
                            dirty |= engine.pump();
                            let update = if dirty
                                && last_notify.elapsed() >= std::time::Duration::from_millis(150)
                            {
                                last_notify = std::time::Instant::now();
                                dirty = false;
                                serde_json::to_value(engine.info()).ok()
                            } else {
                                None
                            };
                            (update, engine.take_opened_capture())
                        };
                        if let Some(path) = opened_capture {
                            let state = handle.state::<AppState>();
                            let mut history = state
                                .recent_captures
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            if let Err(error) = history.remember(&path) {
                                eprintln!("{error}");
                            }
                        }
                        if let Some(info) = update {
                            let state = handle.state::<AppState>();
                            let mut subs =
                                state.subscribers.lock().unwrap_or_else(|e| e.into_inner());
                            subs.retain(|_, s| {
                                if s.in_flight {
                                    s.pending = Some(info.clone());
                                    true
                                } else if s.channel.send(info.clone()).is_ok() {
                                    s.in_flight = true;
                                    true
                                } else {
                                    false
                                }
                            });
                        }
                        if last_performance.elapsed() >= std::time::Duration::from_secs(1) {
                            last_performance = std::time::Instant::now();
                            let sample = performance::processes();
                            let (context, queue) = {
                                let engine = engine.lock().unwrap_or_else(|e| e.into_inner());
                                (engine.info().context, engine.queue_depth())
                            };
                            handle
                                .state::<AppState>()
                                .performance
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .record(context, queue, sample);
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                })?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle().clone();
                let state = app.state::<AppState>();
                if window.label() == "main" {
                    api.prevent_close();
                    if state.stopping.swap(true, Ordering::AcqRel) {
                        return;
                    }
                    let engine = state.engine.clone();
                    std::thread::spawn(move || {
                        engine.lock().unwrap_or_else(|e| e.into_inner()).shutdown();
                        app.exit(0);
                    });
                } else {
                    state
                        .subscribers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(window.label());
                    let engine = state.engine.clone();
                    let panel = window.label().to_string();
                    std::thread::spawn(move || {
                        engine
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .unbind_analysis(&panel);
                    });
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            view_info,
            packet_rows,
            analysis_view,
            packet_details,
            packet_bytes,
            open_analysis,
            metrics_mode,
            gate_metrics,
            subscribe,
            ack_events,
            set_panel_visibility,
            close_analysis,
            focus_packet,
            focus_overview,
            focus_sessions,
            read_view_state,
            save_view_state,
            api::request,
            api::interfaces,
            capture_library::recent_captures,
            capture_library::forget_recent_capture,
            capture_library::recording_directory,
            api::preferences,
            api::save_preferences,
            api::import_preferences,
            api::choose_path
        ])
        .run(tauri::generate_context!())
        .expect("Tauri runtime failed");
}
