"""Compare new decoder against the independent v2.3.0 reference, without masking gaps."""
from pathlib import Path
import argparse,json,subprocess

parser=argparse.ArgumentParser();parser.add_argument('--inspector',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
args=parser.parse_args();root=Path(__file__).resolve().parent.parent
reference=root/'output/evidence/3.0.0-preview.1/baseline';reports=[]
for path in sorted((root/'samples').glob('*.pcap')):
    old=[json.loads(line) for line in (reference/(path.stem+'.jsonl')).read_text(encoding='utf-8').splitlines()]
    output=subprocess.check_output([str(args.inspector.resolve()),str(path)],encoding='utf-8')
    new=[json.loads(line) for line in output.splitlines()]
    differences=[]
    if len(old)!=len(new):differences.append({'field':'packet_count','old':len(old),'new':len(new)})
    for expected,actual in zip(old,new):
        for field in ('id','protocol','source','destination','summary','error','timestampNs','length','fields'):
            if expected[field]!=actual[field]:differences.append({'id':expected['id'],'field':field})
    reports.append({'capture':path.name,'packets':len(new),'equal':not differences,'differences':differences})
args.output.parent.mkdir(parents=True,exist_ok=True)
args.output.write_text(json.dumps({'stage':'resource-gate foundation','passed':all(r['equal'] for r in reports),'cases':reports},indent=2,ensure_ascii=False),encoding='utf-8')
print(json.dumps([{'capture':r['capture'],'equal':r['equal'],'differences':len(r['differences'])} for r in reports]))
raise SystemExit(0 if all(r['equal'] for r in reports) else 1)
