"""Measure all private bytes in an isolated preview process tree and native windows."""
import argparse
import ctypes as c
from ctypes import wintypes as w
import json
import os
from pathlib import Path
import subprocess
import sys
import time

sys.stdout.reconfigure(encoding='utf-8')

KERNEL=c.WinDLL('kernel32',use_last_error=True)
USER=c.WinDLL('user32',use_last_error=True)
PSAPI=c.WinDLL('psapi',use_last_error=True)
class ProcessEntry(c.Structure):
    _fields_=[('size',w.DWORD),('usage',w.DWORD),('pid',w.DWORD),('heap',c.c_size_t),('module',w.DWORD),('threads',w.DWORD),('parent',w.DWORD),('priority',w.LONG),('flags',w.DWORD),('exe',w.WCHAR*260)]
class Memory(c.Structure):
    _fields_=[('size',w.DWORD),('faults',w.DWORD)]+[(name,c.c_size_t) for name in ['peak_working','working','peak_paged','paged','peak_nonpaged','nonpaged','pagefile','peak_pagefile','private']]
KERNEL.CreateToolhelp32Snapshot.argtypes=[w.DWORD,w.DWORD];KERNEL.CreateToolhelp32Snapshot.restype=w.HANDLE
KERNEL.Process32FirstW.argtypes=[w.HANDLE,c.POINTER(ProcessEntry)]
KERNEL.Process32NextW.argtypes=[w.HANDLE,c.POINTER(ProcessEntry)]
KERNEL.OpenProcess.argtypes=[w.DWORD,w.BOOL,w.DWORD];KERNEL.OpenProcess.restype=w.HANDLE
KERNEL.CloseHandle.argtypes=[w.HANDLE]
PSAPI.GetProcessMemoryInfo.argtypes=[w.HANDLE,c.POINTER(Memory),w.DWORD]
CALLBACK=c.WINFUNCTYPE(w.BOOL,w.HWND,w.LPARAM)
USER.EnumWindows.argtypes=[CALLBACK,w.LPARAM]
USER.GetWindowThreadProcessId.argtypes=[w.HWND,c.POINTER(w.DWORD)]
USER.GetWindowTextW.argtypes=[w.HWND,w.LPWSTR,c.c_int]
USER.IsWindowVisible.argtypes=[w.HWND]
USER.PostMessageW.argtypes=[w.HWND,w.UINT,w.WPARAM,w.LPARAM]

def processes():
    snapshot=KERNEL.CreateToolhelp32Snapshot(2,0)
    if snapshot==c.c_void_p(-1).value:raise c.WinError(c.get_last_error())
    try:
        item=ProcessEntry();item.size=c.sizeof(item);items={}
        active=KERNEL.Process32FirstW(snapshot,c.byref(item))
        while active:
            items[item.pid]=(item.parent,item.exe)
            active=KERNEL.Process32NextW(snapshot,c.byref(item))
        return items
    finally:KERNEL.CloseHandle(snapshot)

def tree_private(root):
    all_processes=processes();owned={root}
    while True:
        added={pid for pid,(parent,_) in all_processes.items() if parent in owned}
        if added<=owned:break
        owned|=added
    rows=[]
    for pid in owned:
        handle=KERNEL.OpenProcess(0x410,False,pid)
        if not handle:
            if c.get_last_error()==87:continue
            raise c.WinError(c.get_last_error())
        try:
            memory=Memory();memory.size=c.sizeof(memory)
            if PSAPI.GetProcessMemoryInfo(handle,c.byref(memory),memory.size):
                rows.append({'pid':pid,'name':all_processes.get(pid,(0,''))[1],'private_bytes':memory.private})
        finally:KERNEL.CloseHandle(handle)
    return rows

def windows(pid):
    result=[]
    @CALLBACK
    def visit(hwnd,_):
        owner=w.DWORD();USER.GetWindowThreadProcessId(hwnd,c.byref(owner))
        if owner.value==pid and USER.IsWindowVisible(hwnd):
            text=c.create_unicode_buffer(512);USER.GetWindowTextW(hwnd,text,len(text))
            if 'EtherScope' in text.value or 'Packet Meridian' in text.value:result.append((hwnd,text.value))
        return True
    USER.EnumWindows(visit,0);return result

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--exe',type=Path,required=True);parser.add_argument('--capture',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);parser.add_argument('--seconds',type=int,default=60);parser.add_argument('--window-count',type=int,default=3);parser.add_argument('--interactions',action='store_true');parser.add_argument('--memory-budget-mib',type=int,help='Optional private memory threshold; samples are always reported')
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    evidence=args.output.resolve();env=os.environ.copy();env['ETHERSCOPE_GATE_EVIDENCE']=str(evidence);env['ETHERSCOPE_WEBVIEW_DATA']=str(evidence/'webview-profile');env['ETHERSCOPE_PREVIEW_SETTINGS']=str(evidence/'settings')
    if args.interactions:
        env['ETHERSCOPE_WEBVIEW_ARGS']='--disable-gpu --disable-gpu-compositing --process-per-site --renderer-process-limit=1 --remote-debugging-address=127.0.0.1 --remote-debugging-port=9224'
    log=(evidence/'runtime.log').open('w',encoding='utf-8')
    process=subprocess.Popen([str(args.exe.resolve()),'--resource-gate','--open',str(args.capture.resolve())],env=env,cwd=args.exe.resolve().parent,stdout=log,stderr=log)
    driver_log=(evidence/'interaction-runtime.log').open('w',encoding='utf-8') if args.interactions else None
    driver=subprocess.Popen(['node',str(Path(__file__).with_name('exercise-tauri-workbench.mjs').resolve()),str(evidence),str(max(5,args.seconds-8))],stdout=driver_log,stderr=driver_log,cwd=Path(__file__).resolve().parent.parent) if args.interactions else None
    start=time.monotonic();samples=[];peak=[];max_windows=0;stop_ms=None;forced=False;failure=None
    try:
        while time.monotonic()-start<args.seconds:
            if process.poll() is not None:raise RuntimeError(f'Preview exited during resource measurement: {process.returncode}')
            current=tree_private(process.pid);total=sum(p['private_bytes'] for p in current)
            sample={'elapsed_ms':round((time.monotonic()-start)*1000),'private_bytes':total,'processes':len(current)};samples.append(sample)
            if not peak or total>sum(p['private_bytes'] for p in peak):peak=current
            max_windows=max(max_windows,len(windows(process.pid)))
            time.sleep(.1)
    except Exception as error:
        failure=str(error)
    finally:
        stop_start=time.monotonic()
        for hwnd,_ in windows(process.pid):USER.PostMessageW(hwnd,0x10,0,0)
        try:process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            forced=True
            for item in reversed(tree_private(process.pid)):
                subprocess.run(['taskkill','/PID',str(item['pid']),'/T','/F'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        stop_ms=round((time.monotonic()-stop_start)*1000);log.close()
        if driver:
            try:driver.wait(timeout=5)
            except subprocess.TimeoutExpired:driver.terminate();driver.wait(timeout=5)
            driver_log.close()
    ui={}
    for path in evidence.glob('*-ui.json'):
        ui[path.stem]=json.loads(path.read_text(encoding='utf-8'))
    peak_bytes=sum(p['private_bytes'] for p in peak)
    interaction_path=evidence/'interactions.json'
    interactions=json.loads(interaction_path.read_text(encoding='utf-8')) if interaction_path.exists() else None
    result={'kind':'release_visible_tauri_resource_gate','scope':'Static 10,000-packet retained source; visible analysis and optional UI interactions. Not a 1,000 packet/s capture load.','seconds':args.seconds,'capture':str(args.capture.resolve()),'browser_args':env.get('ETHERSCOPE_WEBVIEW_ARGS',''),'peak_private_bytes':peak_bytes,'budget_bytes':args.memory_budget_mib*1048576 if args.memory_budget_mib is not None else None,'peak_processes':peak,'visible_windows':max_windows,'stop_ms':stop_ms,'forced_close':forced,'failure':failure,'exit_code':process.returncode,'ui':ui,'samples':samples,'interactions':interactions,
        'passed':failure is None and (args.memory_budget_mib is None or peak_bytes<=args.memory_budget_mib*1048576) and max_windows>=args.window_count and not forced and stop_ms<=1000 and (not args.interactions or (driver.returncode==0 and interactions and interactions['passed'])) and len(ui)>=args.window_count and all(v['total']==10000 and v['heartbeatSamples']>100 and v['heartbeatP99Ms']<=10 and v['heartbeatMaxMs']<=250 for v in ui.values())}
    (evidence/'resource-gate.json').write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding='utf-8')
    print(json.dumps({k:v for k,v in result.items() if k not in ('samples','peak_processes','ui')},ensure_ascii=False))
    raise SystemExit(0 if result['passed'] else 1)

if __name__=='__main__':main()
