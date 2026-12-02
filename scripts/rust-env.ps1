$ErrorActionPreference='Stop'
$rustProject=Split-Path -Parent $PSScriptRoot
$env:CARGO_HOME=Join-Path $rustProject '.tools/rust/cargo'
$env:RUSTUP_HOME=Join-Path $rustProject '.tools/rust/rustup'
$env:CARGO_TARGET_DIR=Join-Path $rustProject 'target'
$env:CARGO_HTTP_MULTIPLEXING='false'
$env:PATH=(Join-Path $env:CARGO_HOME 'bin')+';'+$env:PATH
$rustSetup=Join-Path $rustProject '.tools/msvc/setup_x64.bat'
if(Test-Path -LiteralPath $rustSetup){
    $rustLines=& cmd.exe /d /c ('call "{0}" >nul && set' -f $rustSetup)
    if($LASTEXITCODE){throw 'MSVC setup failed'}
    foreach($rustLine in $rustLines){if($rustLine -match '^([^=]+)=(.*)$'){[Environment]::SetEnvironmentVariable($Matches[1],$Matches[2],'Process')}}
}
