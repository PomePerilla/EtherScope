param([string]$Capture,[switch]$ResourceGate)
$ErrorActionPreference='Stop'
$previewRoot=Split-Path -Parent $PSScriptRoot
$previewExe=Join-Path $previewRoot 'target/release/etherscope-preview.exe'
if(-not(Test-Path -LiteralPath $previewExe)){throw 'Build first: scripts/build-rust.ps1 -Release'}
if(-not $Capture){$Capture=Join-Path $previewRoot 'samples/synthetic-protocols.pcap'}
$previewArgs=@('--open',(Resolve-Path -LiteralPath $Capture).Path)
if($ResourceGate){
    $env:ETHERSCOPE_GATE_EVIDENCE=Join-Path $previewRoot 'output/evidence/3.0.0-preview.1/manual-gate'
    $env:ETHERSCOPE_WEBVIEW_DATA=Join-Path $env:ETHERSCOPE_GATE_EVIDENCE 'webview-profile'
    $previewArgs+='--resource-gate'
}
& $previewExe @previewArgs
