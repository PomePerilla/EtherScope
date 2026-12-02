# Packet Meridian 3.0.0-preview.2

Packet Meridian is the Rust and Tauri preview of EtherScope. The desktop interface has a three-pane packet inspector, a traffic timeline with protocol tracks, and TCP and application analysis. The traffic view distinguishes full capture statistics from the raw packets still retained.

## Build on Windows

Install the Rust toolchain pinned in `rust-toolchain.toml`, Node.js 24.15 or later in the 24.x series, the MSVC C++ build tools and the Edge WebView2 Runtime. Npcap is required for live capture; offline files work without it. Run these commands from the repository root:

```powershell
npm ci --prefix desktop
npm --prefix desktop run build
cargo test --workspace --exclude etherscope-preview --locked
cargo build --release -p etherscope-preview --locked
./target/release/etherscope-preview.exe --open samples/overview-local-traffic.pcap
```

Run the frontend tests from `desktop` with `npx --no-install vitest run --no-file-parallelism`. The preview uses its own settings directory and provides read-only import of old preferences.

See the [timeline guide](../docs/Packet-Meridian-流量时间导航.md), [brand specification](../docs/Packet-Meridian-品牌规范.md), and [migration notes](../docs/Rust迁移实施.md).
