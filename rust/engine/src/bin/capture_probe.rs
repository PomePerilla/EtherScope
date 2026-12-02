use etherscope_core::file::CaptureFormat;
use etherscope_engine::{recording::RecordingSettings, Binding, Engine};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};
fn pump_until(
    engine: &mut Engine,
    timeout: Duration,
    condition: impl Fn(&Engine) -> bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        engine.pump();
        if condition(engine) {
            return Ok(());
        }
        if start.elapsed() > timeout {
            return Err(format!("Timed out: {:?}", serde_json::to_value(engine.info())?).into());
        }
        thread::sleep(Duration::from_millis(5));
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    let interfaces = Engine::interfaces()?;
    if args.iter().any(|a| a == "--interfaces") {
        println!("{}", serde_json::to_string_pretty(&interfaces)?);
        return Ok(());
    }
    let dir = PathBuf::from(args.get(1).ok_or("Pass an evidence directory")?);
    std::fs::create_dir_all(&dir)?;
    let device = interfaces
        .iter()
        .find(|i| i.name.to_ascii_lowercase().contains("loopback"))
        .ok_or("No loopback capture interface")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let settings = RecordingSettings {
        directory: dir.join("recording").to_string_lossy().into_owned(),
        prefix: "native-http".into(),
        segment_mib: 1,
        format: CaptureFormat::Pcapng,
        ..Default::default()
    };
    let mut engine = Engine::default();
    engine.start_capture(
        device.name.clone(),
        format!("tcp port {port}"),
        Some(settings),
    )?;
    pump_until(&mut engine, Duration::from_secs(10), |e| {
        e.info().capture_state != "starting"
    })?;
    if engine.info().capture_state != "capturing" {
        return Err(engine.info().error.into());
    }
    let request = b"GET /rust-preview HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let server = thread::spawn(move || {
        let (mut peer, _) = listener.accept().unwrap();
        let mut b = vec![];
        let mut chunk = [0; 256];
        while !b.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = peer.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            b.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(b, request);
        peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc")
            .unwrap();
    });
    let mut client = TcpStream::connect(("127.0.0.1", port))?;
    client.write_all(request)?;
    let mut response = vec![];
    client.read_to_end(&mut response)?;
    assert!(response.ends_with(b"abc"));
    drop(client);
    server.join().unwrap();
    pump_until(&mut engine, Duration::from_secs(5), |e| {
        e.info().retained >= 6
    })?;
    let started = Instant::now();
    engine.stop_capture();
    pump_until(&mut engine, Duration::from_secs(5), |e| {
        !matches!(e.info().capture_state.as_str(), "capturing" | "stopping")
            && !e.info().recording.active
    })?;
    let stop_ms = started.elapsed().as_millis();
    let info = engine.info();
    assert_eq!(info.queue_dropped, "0");
    assert!(stop_ms <= 1000);
    let rows = engine.rows(info.context, 0, 512)?;
    let target = rows
        .rows
        .iter()
        .find(|p| p.protocol == "TCP")
        .ok_or("No TCP packets captured")?;
    let binding = Binding {
        context: info.context,
        packet_id: Some(target.id.to_string()),
        conversation_id: None,
        view_generation: 0,
    };
    engine.bind_analysis("application", binding)?;
    pump_until(&mut engine, Duration::from_secs(5), |e| {
        e.analysis_info("application")
            .is_ok_and(|a| !a.running && !a.messages.is_empty())
    })?;
    let analysis = engine.analysis_info("application")?;
    assert!(analysis
        .messages
        .iter()
        .any(|m| m.summary.contains("/rust-preview")));
    let packet = analysis
        .messages
        .iter()
        .flat_map(|m| m.packet_ids.iter())
        .next()
        .ok_or("No message packet mapping")?
        .parse()?;
    let locate = engine.locate(info.context, packet)?;
    let export = dir.join("captured.pcapng");
    engine.export(info.context, export.clone(), CaptureFormat::Pcapng, false)?;
    pump_until(&mut engine, Duration::from_secs(5), |e| {
        !e.info().task.exporting
    })?;
    assert!(engine.info().task.error.is_empty());
    let capture_count = info.retained;
    let recording = engine.info().recording;
    assert!(!recording.files.is_empty());
    assert!(recording.error.is_empty());
    engine.open(&export)?;
    assert_eq!(engine.info().retained, capture_count);
    for file in &recording.files {
        let mut reader = etherscope_core::file::CaptureReader::open(Path::new(file))?;
        let mut count = 0;
        while reader.next_packet()?.is_some() {
            count += 1;
        }
        assert!(count > 0);
    }
    let report = serde_json::json!({"driver":device,"packets":capture_count,"queueDropped":"0","driverDropped":info.driver_dropped,"stopMs":stop_ms,"httpMessages":analysis.messages,"locateIndex":locate,"pcapngReopen":true,"recording":recording,"passed":true});
    std::fs::write(
        dir.join("native-http.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
