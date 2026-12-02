param([switch]$Test,[switch]$Release,[string]$Proxy)
$ErrorActionPreference='Stop'
$tauriRoot=Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'rust-env.ps1')
if($Proxy){$env:HTTPS_PROXY=$Proxy;$env:HTTP_PROXY=$Proxy;$env:npm_config_proxy=$Proxy;$env:npm_config_https_proxy=$Proxy}
Push-Location $tauriRoot
try{
    if(-not(Test-Path 'desktop/node_modules')){& npm.cmd ci --prefix desktop --no-audit --no-fund;if($LASTEXITCODE){throw 'Frontend dependency install failed'}}
    & npm.cmd --prefix desktop run build
    if($LASTEXITCODE){throw 'Frontend build failed'}
    if($Test){
        & cargo test --workspace --exclude etherscope-preview --locked
        if($LASTEXITCODE){throw 'Rust tests failed'}
    }
    $tauriOptions=@('build','-p','etherscope-preview','--locked')
    if($Release){$tauriOptions+='--release'}
    & cargo @tauriOptions
    if($LASTEXITCODE){throw 'Tauri build failed'}
}finally{Pop-Location}
