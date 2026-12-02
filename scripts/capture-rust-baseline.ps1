$ErrorActionPreference='Stop'
$baselineRoot=Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'rust-env.ps1')
$baselineOut=Join-Path $baselineRoot 'output/evidence/3.0.0-preview.1/baseline'
New-Item -ItemType Directory -Path $baselineOut -Force | Out-Null
$baselineExe=Join-Path $baselineOut 'migration-oracle.exe'
$baselineObject=Join-Path $baselineOut 'migration-oracle.obj'
& cl.exe /nologo /std:c++20 /EHsc /utf-8 /MD ("/I"+(Join-Path $baselineRoot 'src')) (Join-Path $baselineRoot 'tests/migration_oracle.cpp') ("/Fo"+$baselineObject) (Join-Path $baselineRoot 'build/msvc-release/etherscope_core.lib') /link ("/OUT:"+$baselineExe)
if($LASTEXITCODE){throw 'Reference exporter build failed'}
$env:PYTHONIOENCODING='utf-8'
@'
from pathlib import Path
import subprocess,json,hashlib
root=Path.cwd();out=root/'output/evidence/3.0.0-preview.1/baseline'
samples=[]
for path in sorted((root/'samples').glob('*.pcap')):
    value=subprocess.check_output([str(out/'migration-oracle.exe'),str(path)],encoding='utf-8')
    rows=[json.loads(line) for line in value.splitlines()]
    (out/(path.stem+'.jsonl')).write_text(value,encoding='utf-8')
    samples.append({'file':path.name,'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'packets':len(rows)})
(out/'baseline.json').write_text(json.dumps({'commit':'14fea5b9daaba76884d222d4b5593707608c0961','samples':samples,'test_only_cpp_oracle':True},indent=2),encoding='utf-8')
print(samples)
'@ | python -
if($LASTEXITCODE){throw 'Reference export failed'}
