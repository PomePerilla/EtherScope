"""Native WebView benchmark. Only the locally started preview and its children are measured."""
from pathlib import Path
import argparse, json, os, subprocess, sys, time
from verify_tauri_resources import tree_private, windows, USER

def run(root, kind):
    scripts=Path(__file__).resolve().parent
    output=root/kind
    output.mkdir(parents=True,exist_ok=True)
    period='1' if kind=='large' else '100'
    subprocess.run([sys.executable,scripts/'overview-load-fixture.py',output/'input.pcap','--period',period],check=True)
    port=9227 if kind=="ordinary" else 9228
    env=dict(os.environ,ETHERSCOPE_GATE_EVIDENCE=str(output),ETHERSCOPE_PREVIEW_SETTINGS=str(output/'settings'),ETHERSCOPE_WEBVIEW_DATA=str(output/'webview-profile'),ETHERSCOPE_WEBVIEW_ARGS=f'--disable-gpu --disable-gpu-compositing --process-per-site --renderer-process-limit=1 --enable-low-end-device-mode --js-flags=--optimize-for-size --remote-debugging-address=127.0.0.1 --remote-debugging-port={port}')
    host=subprocess.Popen([scripts.parent/'target/release/etherscope-preview.exe','--ui-test'],env=env)
    samples=[]
    peak_tree=[]
    try:
        with (output/'driver.log').open('w',encoding='utf-8') as log:
            driver=subprocess.Popen(['node',scripts/'check-tauri-overview-load.mjs',output,str(port)],stdout=log,stderr=log)
            start=time.monotonic()
            while driver.poll() is None and time.monotonic()-start<115:
                current=tree_private(host.pid)
                if sum(p['private_bytes'] for p in current)>sum(p['private_bytes'] for p in peak_tree):peak_tree=current
                samples.append([round(time.monotonic()-start,2),sum(p['private_bytes'] for p in current)])
                time.sleep(.25)
            if driver.poll() is None: driver.terminate();driver.wait()
    finally:
        for hwnd,_ in windows(host.pid):USER.PostMessageW(hwnd,0x10,0,0)
        host.wait(timeout=20)
    result=json.loads((output/'load.json').read_text(encoding='utf-8'))
    integrity={}
    if result.get('recording'):
        for name,paths,first in [('recording',result['recording']['files'],0),('export',[output/'retained.pcap'],50000)]:
            integrity[name]=subprocess.run([sys.executable,scripts/'overview-load-fixture.py',*paths,'--period',period,'--verify','--first',str(first)]).returncode==0
    latency=[]
    for label in ('main','application'):
        f=output/(label+'-ui.json')
        if f.exists():latency.append(json.loads(f.read_text(encoding='utf-8')))
    peak=max(b for _,b in samples)
    summary={'kind':kind,'sampledPeakMiB':round(peak/1048576,2),'ui':latency,'memoryBudgetMiB':None,'peakTree':peak_tree,'integrity':integrity,'samples':samples,'passed':bool(result['passed'] and len(latency)==2 and all(s['heartbeatP99Ms']<=10 and s['heartbeatMaxMs']<=250 for s in latency) and len(integrity)==2 and all(integrity.values()))}
    (output/'acceptance.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    print(kind,summary['passed'],summary['sampledPeakMiB'],result.get('failure'),flush=True)
    return summary['passed']

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('output',type=Path)
    parser.add_argument('kinds',nargs='+',choices=['ordinary','large'])
    a=parser.parse_args()
    sys.exit(0 if all([run(a.output.resolve(),kind) for kind in a.kinds]) else 1)
