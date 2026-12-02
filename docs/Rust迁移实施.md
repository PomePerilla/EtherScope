# EtherScope 3.0.0-preview.1 迁移记录

基线提交：`14fea5b9daaba76884d222d4b5593707608c0961`（v2.3.0）。Rust 核心、Tauri 2、React / TypeScript；Windows 优先，Linux 构建和离线测试。现有 C++ 程序仅作为独立参考，不链接进新程序。

## 验收清单

| 子系统 | v2.3.0 行为入口 | Rust 验收 |
|---|---|---|
| 数据身份 | SourceContext、Packet、ApplicationMessage | 来源与数据／分析代数、稳定消息／字段键；同号对象隔离 |
| 帧与网络层 | core_tests、synthetic-protocols、synthetic-ipv6 | Ethernet、单 VLAN、ARP、IPv4/IPv6、ICMP/ICMPv6、TCP/UDP、选项、校验和和字段字节范围 |
| 文件 | file_tests、verify_capture_interop | PCAP/PCAPNG 读写、接口元数据、精度和大小端、截断、异常长度、原子保存 |
| 过滤 | core_tests、application_tests | MAC/IP、方向、协议、ICMP、表达式类型与三值逻辑、无效草稿 |
| 会话与重组 | tcp_tests、stream_tests | 会话身份、序号回绕、重复、重叠、冲突、缺口、预算及取消 |
| 应用 | application_tests、incremental_application_tests | DNS、HTTP/1、HTTP/2/HPACK、持续更新和资源受限 |
| TLS | tls_tests、verify_tls_interop、verify_tls_suites | 现有全部套件、恢复会话、KeyUpdate、密钥变更、认证失败、精确明文 |
| 捕获 | capture_probe、native_acceptance | Npcap 延迟加载、接口、BPF、队列、计数未知、开始停止 |
| 导出与录制 | recording_tests、ui_tests | 后台取消、原子替换、滚动文件、收尾、字节与顺序完整 |
| 主工作区 | ui_tests、workspace_tests | 三窗格、快捷键、复制、筛选历史、查找、定位返回、教学与诊断 |
| 分析窗口 | application_service_tests、ui_tests | 右／底停靠、标签、独立系统窗口、来源绑定和阅读位置 |
| 设置与安装 | verify_package、verify_native_window | 独立预览、只读导入、窗口恢复、安装／升级／卸载 |

## 实施顺序与状态

1. 行为基线与工程：已建立独立 C++ JSONL 参考器，33 个样本报文的摘要与完整字段树逐项一致。
2. 主窗口及两个独立分析窗口资源门槛：基础界面已通过，合计峰值 194.918 MiB；完整界面仍须重新测量。
3. Rust 基础引擎与差异验证：已接入解析、文件、过滤、会话、重组、真实捕获、后台保存及滚动录制，继续补充覆盖。
4. Rust 应用分析：DNS、HTTP/1、HTTP/2/HPACK、TLS 1.2/1.3 已接入；正在完成长时间增量状态与索引管理。
5. 工作区、安装、平台及性能验收：已走通三窗格、筛选撤回、反复停靠与独立窗口、主题和语言切换。已完成时间轴工作区检查点及 Linux 原生构建检查点；完整持续负载、最新 Linux 复跑与安装验收继续进行。

资源门槛为同机 Release 可见窗口，合计宿主与应用所属 WebView 子进程私有内存不超过 256 MiB。先测三个窗口与真实文件回放，门槛通过后继续完整迁移。旧版验收记录保持原样；新证据写入独立目录。

## 已执行证据（2026-11-18）

- `output/evidence/3.0.0-preview.1/baseline/decoder-differences.json`：两个 PCAP，33 个完整字段树一致；早期未完整实现的差异记录保留。
- `file-interop/verification.json`：复用独立 PCAPNG 脚本，4 条记录、2 个节、3 个接口、纳秒精度及导出重开通过。
- `tls-interop/verification.json`：6 个 Python/OpenSSL 独立端点案例，包括恢复会话与 HTTP/2；逐包增量和一次性解密的明文字节一致。
- `tests/fixtures/tls/keyupdate.txt`：旧版测试生成器与 OpenSSL 产生的固定测试密钥和加密记录；Rust 覆盖三个 TLS 1.3 套件、KeyUpdate、单字节更新、认证失败及字段／来源范围。
- `native-capture/native-http.json`：真实 Npcap 回环、BPF、本机 HTTP、分析定位、录制及 PCAPNG 往返通过；该次 11 包，队列丢弃 0，停止 43 ms。
- `workspace-ui/workspace-check.json` 和对应 PNG：实际 Tauri 嵌入资源窗口的文件、停靠 HTTP、系统浮动窗口、筛选撤回、英文及浅色主题流程。
- `output/3.0-bounded-inputs.log`：12,000 组生成帧／文件／应用输入及 30,000 组 Unicode 表达式输入通过有界性与不崩溃检查。
- `output/3.0-streaming-application.log`：3,200 轮 HTTP 请求／响应跨序号回绕与输入缓存淘汰、乱序和未完整消息身份保持通过。
- `output/3.0-component-tests.log`：5 个串行组件回归覆盖字段重排、重复字段、分页、原始字节文本选区及展开状态。
- `ae-workbench/checkpoint.json`、`ae-workbench/验证记录.md`：时间轴、真实时间定位、选区 AND 筛选、撤回、标记、协议轨道、命令面板及统计已接入；37 个 Rust 核心／捕获／引擎测试、18 个前端测试、9 组原生操作通过。
- `ae-workbench/timeline-ui.json`：54 项内容视口及栅格密度检查通过；三个原生窗口尺寸在本机 150% DPI 下通过。停靠空间不足时保持三窗格并自动浮动，反复切换保留消息选择。
- `ae-workbench/resource-check-layout/resource-gate.json`：60 秒、10,000 条静态保留数据、三个可见原生窗口及 42 次交互；峰值私有内存 228.05 MiB，主窗口心跳 P99 1.60 ms，所有窗口最大 4.40 ms，关闭 31 ms。
- `output/3.0-ae-engine.log` 与 `output/3.0-ae-all-tests.log`：恢复 64 MiB 原始帧保留容量；私有只读映射的内容、覆盖失效和释放检查通过。
- `linux-checkpoint/build-and-tests.log`：隔离的 Alpine / WHPX 虚拟机完成核心与离线测试、Tauri Release 原生构建；时间轴和最新存储改动纳入下一次复跑。
- `output/preview/3.0.0-preview.1-ae/`：独立可运行预览及启动入口，ZIP 3.48 MiB、EXE 10.96 MiB；清单、CRC、SHA-256 与生产模式启动通过。

默认硬件 WebView 配置曾测得 391.742 MiB，软件渲染单独配置为 263.730 MiB，均未通过。采用同一可信应用站点共享渲染进程及软件渲染后基础门槛通过；未关闭沙箱或站点隔离。此结果不替代最终持续分析负载验收。

预览使用 `%LOCALAPPDATA%/EtherScope-Rust-Preview`，测试通过 `ETHERSCOPE_PREVIEW_SETTINGS`、`ETHERSCOPE_WEBVIEW_DATA` 使用独立目录；旧 INI 导入只读。当前未创建发布或标签，v2.3.0 的源码构建入口和下载附件保持原样。

时间轴工作区的设计、动作及资源约束参见 [AE风格工作区设计.md](AE风格工作区设计.md)。接下来先执行可见且持续更新的应用分析负载，再收拢剩余功能对照、设置和安装验收。


## Carbon 工作区（2026-11-19）

报文页负责筛选和三窗格排查，流量总览负责时间变化与运行性能。分析从工具栏打开，统计、诊断和其他设置从更多菜单打开。开始与停止共享同一位置。底部状态区汇总捕获、录制、文件任务与丢弃计数。布局和键盘验收使用 [工作区契约](etherScope-workbench-contract.json)。

前端使用 Carbon Gray 100 / Gray 10 的语义颜色，32px 主控件及 24px 数据行。IBM Plex Sans 2.0.0 和 IBM Plex Mono 2.5.0 的 Latin1 WOFF2 来自 IBM 官方 npm 包，预览包附 SIL OFL。继续使用现有 React、虚拟表格与 Canvas。

验证记录位于 `output/evidence/3.0.0-preview.1/carbon-workbench/验证记录.md`。
