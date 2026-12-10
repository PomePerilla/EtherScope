use crate::AppState;
use etherscope_core::{file::CaptureFormat, SourceContext};
use etherscope_engine::{
    recording::RecordingSettings,
    session::{DisplayFilter, Sort},
    Binding,
};
use serde_json::{json, Value};
use std::path::PathBuf;
use tauri::{Manager, State};
fn arg<T: serde::de::DeserializeOwned>(p: &Value, key: &str) -> Result<T, String> {
    serde_json::from_value(
        p.get(key)
            .cloned()
            .ok_or_else(|| format!("Missing {key}"))?,
    )
    .map_err(|e| e.to_string())
}
fn id(p: &Value, key: &str) -> Result<u64, String> {
    arg::<String>(p, key)?
        .parse()
        .map_err(|_| format!("Invalid {key}"))
}
#[tauri::command]
pub async fn request(
    state: State<'_, AppState>,
    request_id: String,
    action: String,
    payload: Value,
) -> Result<Value, String> {
    let performance = if (action == "overview"
        && payload
            .get("withPerformance")
            .and_then(serde_json::Value::as_bool)
            == Some(true))
        || action == "exportOverview"
    {
        let context = arg(&payload, "context")?;
        Some(
            state
                .performance
                .lock()
                .map_err(|_| "Performance monitor failed")?
                .snapshot(
                    context,
                    (action == "overview").then(|| {
                        payload
                            .get("performanceMetric")
                            .and_then(Value::as_str)
                            .unwrap_or("latency")
                    }),
                ),
        )
    } else {
        None
    };
    let diagnostic = state.gate;
    let shared = state.engine.clone();
    tauri::async_runtime::spawn_blocking(move || {
        if action == "searchPackets" {
            let context = arg(&payload, "context")?;
            let ids: Vec<String> = arg(&payload, "ids")?;
            let ids = ids.iter().map(|id| id.parse()).collect::<Result<Vec<_>, _>>()
                .map_err(|_| "Invalid packet ID")?;
            let packets = shared.lock().map_err(|_| "Engine task failed")?
                .search_packets(context, &ids).map_err(|e| e.to_string())?;
            let hits = etherscope_engine::search::scan(arg(&payload, "query")?, &packets)
                .map_err(|e| e.to_string())?;
            return Ok(json!({"requestId":request_id,"result":{"context":context,"hits":hits}}));
        }
        let mut engine = shared.lock().map_err(|_| "Engine task failed")?;
        let result: Result<Value, etherscope_core::Error> = (|| {
            Ok(match action.as_str() {
                "benchmarkReplay" if diagnostic => {
                    let path=arg::<String>(&payload,"path").map_err(etherscope_core::Error::Invalid)?;
                    let recording=payload.get("recording").map(|r| serde_json::from_value(r.clone())).transpose().map_err(|e| etherscope_core::Error::Invalid(e.to_string()))?;
                    engine.benchmark_replay(path.into(),recording)?;
                    Value::Null
                }
                "exportOverview"=>{
                    let context=arg(&payload,"context").map_err(etherscope_core::Error::Invalid)?;
                    let response=engine.overview(etherscope_engine::overview::Query{context,bins:512,..Default::default()})?;
                    let value=json!({"schema":"etherscope.overview.v1","source":engine.info().source_name,"context":context,"traffic":response,"performance":performance});
                    engine.export_overview(PathBuf::from(arg::<String>(&payload,"path").map_err(etherscope_core::Error::Invalid)?),serde_json::to_vec_pretty(&value).map_err(|e|etherscope_core::Error::Invalid(e.to_string()))?)?;Value::Null
                }
                "overview" => {
                    let mut value = serde_json::to_value(
                        engine.overview(
                            serde_json::from_value(payload.clone())
                                .map_err(|e| etherscope_core::Error::Invalid(e.to_string()))?,
                        )?,
                    )
                    .unwrap();
                    value["performance"] = serde_json::to_value(&performance).unwrap();
                    value
                }
                "overviewReference" => {
                    engine.set_overview_reference(
                        arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?,
                        arg(&payload, "reference").map_err(etherscope_core::Error::Invalid)?,
                    )?;
                    Value::Null
                }
                "overviewTarget" => serde_json::to_value(
                    engine.overview_target(
                        arg(&payload, "binding").map_err(etherscope_core::Error::Invalid)?,
                        payload
                            .get("messageKey")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        arg(&payload, "mode").map_err(etherscope_core::Error::Invalid)?,
                    )?,
                )
                .unwrap(),
                "statistics" => serde_json::to_value(engine.statistics(
                    arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?,
                )?)
                .unwrap(),
                "timeline" => serde_json::to_value(engine.timeline(
                    arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?,
                    payload.get("startNs").and_then(Value::as_str),
                    payload.get("endNs").and_then(Value::as_str),
                    payload.get("bins").and_then(Value::as_u64).unwrap_or(256) as usize,
                )?)
                .unwrap(),
                "seekTime" => {
                    let (id, index) = engine.seek_time(
                        arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?,
                        &arg::<String>(&payload, "timestampNs")
                            .map_err(etherscope_core::Error::Invalid)?,
                    )?;
                    json!({"id":id,"index":index})
                }
                "seekTraffic" => {
                    let query = serde_json::from_value(payload)
                        .map_err(|e| etherscope_core::Error::Invalid(e.to_string()))?;
                    engine.seek_traffic(query)?.map_or(Value::Null, |(id, index)| json!({"id":id,"index":index}))
                }
                "bookmark" => {
                    engine.bookmark(
                        arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?,
                        id(&payload, "id").map_err(etherscope_core::Error::Invalid)?,
                    )?;
                    Value::Null
                }
                "dismiss" => {
                    engine.dismiss_errors();
                    Value::Null
                }
                "open" => {
                    let path = arg::<String>(&payload, "path").map_err(etherscope_core::Error::Invalid)?;
                    let token = payload.get("token").and_then(Value::as_str)
                        .filter(|value| !value.is_empty() && value.len() <= 128)
                        .map_or_else(|| request_id.clone(), str::to_owned);
                    engine.open_async(PathBuf::from(path), token)?;
                    Value::Null
                }
                "source" => {
                    engine.switch_source(
                        arg(&payload, "source").map_err(etherscope_core::Error::Invalid)?,
                    )?;
                    Value::Null
                }
                "reset" => {
                    engine.reset(
                        arg::<SourceContext>(&payload, "context")
                            .map_err(etherscope_core::Error::Invalid)?,
                    )?;
                    Value::Null
                }
                "filter" => {
                    engine.filter(
                        arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?,
                        arg::<DisplayFilter>(&payload, "filter")
                            .map_err(etherscope_core::Error::Invalid)?,
                    )?;
                    Value::Null
                }
                "undo" => {
                    engine.undo_filter(
                        arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?,
                    )?;
                    Value::Null
                }
                "recent" => serde_json::to_value(engine.recent_filters()).unwrap(),
                "sort" => {
                    engine.sort(
                        arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?,
                        arg::<Sort>(&payload, "sort").map_err(etherscope_core::Error::Invalid)?,
                    )?;
                    Value::Null
                }
                "select" => {
                    engine.select(
                        arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?,
                        id(&payload, "id").map_err(etherscope_core::Error::Invalid)?,
                    )?;
                    Value::Null
                }
                "follow" => {
                    engine.follow(
                        arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?,
                        arg(&payload, "enabled").map_err(etherscope_core::Error::Invalid)?,
                    )?;
                    Value::Null
                }
                "locate" => Value::from(engine.locate(
                    arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?,
                    id(&payload, "id").map_err(etherscope_core::Error::Invalid)?,
                )?),
                "searchPacketIds" => {
                    let context = arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?;
                    let selected = payload.get("selected").filter(|v| !v.is_null())
                        .map(|_| id(&payload, "selected")).transpose().map_err(etherscope_core::Error::Invalid)?;
                    json!(engine.search_packet_ids(context, selected)?.iter().map(u64::to_string).collect::<Vec<_>>())
                }
                "searchPosition" => json!(engine.search_position(
                    arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?,
                    id(&payload, "id").map_err(etherscope_core::Error::Invalid)?,
                )?),
                "find" => serde_json::to_value(
                    engine.find(
                        arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?,
                        &arg::<String>(&payload, "query")
                            .map_err(etherscope_core::Error::Invalid)?,
                        payload
                            .get("after")
                            .and_then(Value::as_str)
                            .and_then(|s| s.parse().ok()),
                    )?,
                )
                .unwrap(),
                "start" => {
                    engine.start_capture(
                        arg(&payload, "device").map_err(etherscope_core::Error::Invalid)?,
                        arg(&payload, "bpf").map_err(etherscope_core::Error::Invalid)?,
                        payload
                            .get("recording")
                            .filter(|v| !v.is_null())
                            .map(|v| {
                                serde_json::from_value::<RecordingSettings>(v.clone())
                                    .map_err(|e| etherscope_core::Error::Invalid(e.to_string()))
                            })
                            .transpose()?,
                    )?;
                    Value::Null
                }
                "stop" => {
                    engine.stop_capture();
                    Value::Null
                }
                "export" => {
                    engine.export(
                        arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?,
                        PathBuf::from(
                            arg::<String>(&payload, "path")
                                .map_err(etherscope_core::Error::Invalid)?,
                        ),
                        arg::<CaptureFormat>(&payload, "format")
                            .map_err(etherscope_core::Error::Invalid)?,
                        payload
                            .get("visibleOnly")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false),
                    )?;
                    Value::Null
                }
                "cancel" => {
                    engine.cancel_task(
                        &arg::<String>(&payload, "kind")
                            .map_err(etherscope_core::Error::Invalid)?,
                    );
                    Value::Null
                }
                "keys" => {
                    let path = PathBuf::from(
                        arg::<String>(&payload, "path").map_err(etherscope_core::Error::Invalid)?,
                    );
                    if std::fs::metadata(&path)?.len() > 4 * 1024 * 1024 {
                        return Err(etherscope_core::Error::Invalid(
                            "TLS key log exceeds limit".into(),
                        ));
                    }
                    engine.append_keys(&std::fs::read_to_string(path)?)?;
                    Value::Null
                }
                "conversations" => serde_json::to_value(engine.conversations(
                    arg(&payload, "context").map_err(etherscope_core::Error::Invalid)?,
                )?)
                .unwrap(),
                "bind" => {
                    engine.bind_analysis(
                        &arg::<String>(&payload, "panel")
                            .map_err(etherscope_core::Error::Invalid)?,
                        arg::<Binding>(&payload, "binding")
                            .map_err(etherscope_core::Error::Invalid)?,
                    )?;
                    Value::Null
                }
                "analysis" => serde_json::to_value(engine.analysis_info(
                    &arg::<String>(&payload, "panel").map_err(etherscope_core::Error::Invalid)?,
                )?)
                .unwrap(),
                "message" => {
                    let binding: Binding =
                        arg(&payload, "binding").map_err(etherscope_core::Error::Invalid)?;
                    let key: String =
                        arg(&payload, "key").map_err(etherscope_core::Error::Invalid)?;
                    serde_json::to_value(engine.message(&binding, &key)?).unwrap()
                }
                "messageBytes" => serde_json::to_value(
                    engine.message_bytes(
                        &arg::<Binding>(&payload, "binding")
                            .map_err(etherscope_core::Error::Invalid)?,
                        &arg::<String>(&payload, "key").map_err(etherscope_core::Error::Invalid)?,
                        arg(&payload, "offset").map_err(etherscope_core::Error::Invalid)?,
                    )?,
                )
                .unwrap(),
                "streamBytes" => serde_json::to_value(
                    engine.stream_bytes(
                        &arg::<Binding>(&payload, "binding")
                            .map_err(etherscope_core::Error::Invalid)?,
                        arg(&payload, "direction").map_err(etherscope_core::Error::Invalid)?,
                        arg(&payload, "offset").map_err(etherscope_core::Error::Invalid)?,
                    )?,
                )
                .unwrap(),
                "validateTarget" => {
                    let binding: Binding =
                        arg(&payload, "binding").map_err(etherscope_core::Error::Invalid)?;
                    if let Some(key) = payload.get("key").and_then(Value::as_str) {
                        engine.message(&binding, key)?;
                    } else {
                        engine.details(
                            binding.context,
                            id(&payload, "id").map_err(etherscope_core::Error::Invalid)?,
                        )?;
                    }
                    if let Some(identity) = payload.get("fieldId").and_then(Value::as_str) {
                        engine.validate_field(
                            &binding,
                            payload.get("key").and_then(Value::as_str),
                            identity,
                        )?;
                    }
                    Value::Bool(true)
                }
                _ => return Err(etherscope_core::Error::Invalid("Unknown action".into())),
            })
        })();
        match result {
            Ok(result) => Ok(
                json!({"requestId":request_id,"revision":engine.info().revision,"result":result}),
            ),
            Err(e) => Err(e.to_string()),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
pub async fn interfaces() -> Result<Vec<etherscope_engine::Interface>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        etherscope_engine::Engine::interfaces().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
pub fn preferences(state: State<AppState>) -> Result<crate::settings::Settings, String> {
    Ok(state
        .settings
        .lock()
        .map_err(|_| "Settings task failed")?
        .value
        .clone())
}
#[tauri::command]
pub fn save_preferences(
    app: tauri::AppHandle,
    state: State<AppState>,
    value: crate::settings::Settings,
) -> Result<(), String> {
    state
        .settings
        .lock()
        .map_err(|_| "Settings task failed")?
        .save(value.clone())?;
    use tauri::Emitter;
    app.emit("preferences-changed", value)
        .map_err(|e| e.to_string())
}
#[tauri::command]
pub async fn import_preferences(
    app: tauri::AppHandle,
    path: String,
) -> Result<crate::settings::Settings, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let value = state
            .settings
            .lock()
            .map_err(|_| "Settings task failed")?
            .import_previous(&PathBuf::from(path))?;
        use tauri::Emitter;
        app.emit("preferences-changed", &value)
            .map_err(|e| e.to_string())?;
        Ok(value)
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
pub async fn choose_path(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    kind: String,
) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::DialogExt;
    tauri::async_runtime::spawn_blocking(move || {
        let picker = app.dialog().file().set_parent(&window);
        let selection = match kind.as_str() {
            "capture" => picker
                .add_filter("PCAP / PCAPNG", &["pcap", "pcapng"])
                .blocking_pick_file(),
            "exportPcap" => picker
                .add_filter("PCAP", &["pcap"])
                .set_file_name("Packet-Meridian.pcap")
                .blocking_save_file(),
            "export" => picker
                .add_filter("PCAPNG", &["pcapng"])
                .set_file_name("Packet-Meridian.pcapng")
                .blocking_save_file(),
            "overview" => picker
                .add_filter("Packet Meridian overview", &["json"])
                .set_file_name("Packet-Meridian-overview.json")
                .blocking_save_file(),
            "directory" => picker.blocking_pick_folder(),
            "ini" => picker
                .add_filter("Previous preview settings", &["ini", "json"])
                .blocking_pick_file(),
            "keys" => picker.blocking_pick_file(),
            _ => return Err("Unknown file picker".into()),
        };
        Ok(selection.map(|path| path.to_string()))
    })
    .await
    .map_err(|e| e.to_string())?
}
