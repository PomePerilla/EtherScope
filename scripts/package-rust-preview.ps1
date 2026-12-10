param([string]$OutputDirectory,[string]$ArchiveName="Packet-Meridian-3.0.0-preview.2-Preview-Windows-x64.zip")
$ErrorActionPreference='Stop'
$previewProject=Split-Path -Parent $PSScriptRoot
if(-not $OutputDirectory){$OutputDirectory=Join-Path $previewProject 'output/preview/3.0.0-preview.2-packet-meridian'}
$previewExe=Join-Path $previewProject 'target/release/etherscope-preview.exe'
if(-not(Test-Path -LiteralPath $previewExe)){throw 'Build the Release preview first.'}
$previewDirectory=[IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $previewDirectory | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $previewDirectory 'samples') | Out-Null
Copy-Item -LiteralPath $previewExe -Destination (Join-Path $previewDirectory 'Packet-Meridian.exe')
foreach($previewSample in @('synthetic-protocols.pcap','synthetic-ipv6.pcap','overview-local-traffic.pcap')){
    Copy-Item -LiteralPath (Join-Path $previewProject ('samples/'+$previewSample)) -Destination (Join-Path $previewDirectory ('samples/'+$previewSample))
}
$previewBrandDirectory = Join-Path $previewDirectory 'brand'
New-Item -ItemType Directory -Force -Path $previewBrandDirectory | Out-Null
$previewBrandSource = Join-Path $previewProject 'desktop/src/assets/packet-meridian'
foreach($asset in @('mark-light.svg','mark-dark.svg','mark-mono.svg','mark-mono-inverse.svg','lockup-light.svg','lockup-dark.svg')){
    Copy-Item -LiteralPath (Join-Path $previewBrandSource $asset) -Destination $previewBrandDirectory
}
Copy-Item -LiteralPath (Join-Path $previewProject 'desktop/src-tauri/icons/packet-meridian.ico') -Destination $previewBrandDirectory
Copy-Item -LiteralPath (Join-Path $previewProject 'docs/Packet-Meridian-品牌规范.md') -Destination (Join-Path $previewBrandDirectory '品牌规范.md')
$licenseDirectory = Join-Path $previewDirectory 'licenses'
New-Item -ItemType Directory -Force -Path $licenseDirectory | Out-Null
foreach($license in @('IBMPlexSans-OFL.txt','IBMPlexMono-OFL.txt')){
    Copy-Item -LiteralPath (Join-Path $previewProject "desktop/src/assets/plex/$license") -Destination (Join-Path $licenseDirectory $license)
}
Copy-Item -LiteralPath (Join-Path $previewProject 'desktop/node_modules/@carbon/react/LICENSE') -Destination (Join-Path $licenseDirectory 'Carbon-Apache-2.0.txt')
@'
@echo off
setlocal
set "PACKET_MERIDIAN_SETTINGS=%~dp0settings"
set "ETHERSCOPE_WEBVIEW_DATA=%~dp0webview"
start "" "%~dp0Packet-Meridian.exe"
'@ | Set-Content -LiteralPath (Join-Path $previewDirectory '启动预览.cmd') -Encoding ascii
@'
@echo off
setlocal
set "PACKET_MERIDIAN_SETTINGS=%~dp0settings"
set "ETHERSCOPE_WEBVIEW_DATA=%~dp0webview"
start "" "%~dp0Packet-Meridian.exe" --open "%~dp0samples\overview-local-traffic.pcap"
'@ | Set-Content -LiteralPath (Join-Path $previewDirectory '查看示例.cmd') -Encoding ascii
@'
# Packet Meridian · 3.0.0-preview.2

网络报文分析。双击「启动预览.cmd」启动，或双击「查看示例.cmd」打开 90 秒合成 PCAP。预览在本目录的 settings 和 webview 中保存设置及缓存。

运行环境为 Windows x64 和 Microsoft Edge WebView2。实时捕获使用 Npcap。可直接打开 PCAP 和 PCAPNG 文件。

「捕获」提供网卡选择、报文列表、筛选、字段与字节，并可导出 PCAP 或 PCAPNG。「流量」默认在同一时间尺下显示汇总波形和协议轨道；汇总支持折线、面积和柱状，指定本地参照 192.0.2.1 后可区分上下行。触摸板双指横滑可平移，捏合可在指针位置缩放。也可按住 Shift 拖动或使用底部全程导航条。点击「查看对应报文」返回捕获页。「会话」支持 TCP 重组与应用分析，可在独立窗口中打开。

在捕获页按 Ctrl+F 搜索摘要、协议字段或原始字节。字节支持 UTF-8 和十六进制。Enter 开始，F3 和 Shift+F3 在结果之间移动，Esc 关闭。

从左栏「工具 → 录制」启用滚动录制。选择「仅录制匹配报文」时，启动捕获会固定当时已应用的显示筛选。录制结果以 PCAPNG 保存。

左栏「文件」集中提供最近打开和当前录制目录。进入 TCP 会话的「流字节」后，重组完成会自动显示对应方向的数据。

「设置 → 导入旧版设置」支持 preferences.json 和 INI。从标题栏打开「快捷键」。

'@ | Set-Content -LiteralPath (Join-Path $previewDirectory 'README.md') -Encoding utf8
$previewZip=Join-Path (Split-Path -Parent $previewDirectory) $ArchiveName
@'
import hashlib,json,sys,zipfile
from pathlib import Path
root,archive=map(Path,sys.argv[1:])
files=['Packet-Meridian.exe','启动预览.cmd','查看示例.cmd','README.md','samples/synthetic-protocols.pcap','samples/synthetic-ipv6.pcap','samples/overview-local-traffic.pcap','licenses/IBMPlexSans-OFL.txt','licenses/IBMPlexMono-OFL.txt','licenses/Carbon-Apache-2.0.txt']
files.extend(['brand/'+name for name in ('mark-light.svg','mark-dark.svg','mark-mono.svg','mark-mono-inverse.svg','lockup-light.svg','lockup-dark.svg','packet-meridian.ico','品牌规范.md')])
sums={name:hashlib.sha256((root/name).read_bytes()).hexdigest() for name in files}
(root/'SHA256SUMS.txt').write_text(''.join(f'{value}  {name}\n' for name,value in sums.items()),encoding='utf-8')
files.append('SHA256SUMS.txt')
with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as out:
    for name in files:out.write(root/name,name)
with zipfile.ZipFile(archive) as check:
    assert set(check.namelist())==set(files)
    assert check.testzip() is None
    for name,digest in sums.items():assert hashlib.sha256(check.read(name)).hexdigest()==digest
report={'directory':str(root),'archive':str(archive),'archiveBytes':archive.stat().st_size,'archiveSha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'executableBytes':(root/files[0]).stat().st_size,'files':sums,'passed':True}
(root/'package-check.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
sys.stdout.reconfigure(encoding='utf-8');print(json.dumps(report,ensure_ascii=False))
'@ | python - $previewDirectory $previewZip
if($LASTEXITCODE){throw 'Preview package verification failed'}
