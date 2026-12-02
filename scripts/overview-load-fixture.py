"""Generate or verify the offline HTTP workload used by the desktop benchmark."""
from pathlib import Path
import argparse
import struct

HEADER = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
BASE = 1700000000

def records(period):
    client, server = bytes([192,0,2,1]), bytes([192,0,2,2])
    mac_a, mac_b = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")
    request = b"GET /keep HTTP/1.1\r\nHost: persistent.example\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    seq = [99,499]
    for i in range(60000):
        side = 1 if i == 1 or (i >= 3 and i % 2 == 0) else 0
        payload = b""
        flags = (2,18,16)[i] if i<3 else 24
        if i>=3:
            payload = response if side else request + (b"X-Padding: "+b"p"*6000+b"\r\n" if ((i-3)//2)%period==0 else b"") + b"\r\n"
        src,dst = (server,client) if side else (client,server)
        eth = (mac_a+mac_b if side else mac_b+mac_a)+b"\x08\x00"
        ip = struct.pack("!BBHHHBBH4s4s",69,0,40+len(payload),i,0,64,6,0,src,dst)
        ports = (80,50000) if side else (50000,80)
        tcp = struct.pack("!HHIIBBHHH",*ports,seq[side],seq[1-side] if flags!=2 else 0,80,flags,65535,0,0)
        frame = (eth+ip+tcp+payload).ljust(64,b"\0")
        seq[side] += len(payload) + int(bool(flags & 2))
        yield (BASE+i//1000,(i%1000)*1000,len(frame),len(frame)), frame

def check(paths, period, first, end):
    expected = records(period)
    for _ in range(first): next(expected)
    count = 0
    for path in paths:
        with open(path,"rb") as f:
            global_header = struct.unpack("<IHHIIII", f.read(24))
            magic = global_header[0]
            assert magic in (0xa1b2c3d4, 0xa1b23c4d) and global_header[-1] == 1
            while header:=f.read(16):
                sec,sub,n,wire = struct.unpack("<IIII",header)
                info,frame=next(expected)
                fraction = info[1] * (1000 if magic == 0xa1b23c4d else 1)
                assert (sec,sub,n,wire)==(info[0],fraction,info[2],info[3]) and f.read(n)==frame,(path,count)
                count+=1
    assert count==end-first,(count,end-first)
    print("Verified",count,"ordered frames")
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("file",nargs="+",type=Path)
    p.add_argument("--period",type=int,required=True)
    p.add_argument("--verify",action="store_true")
    p.add_argument("--first",type=int,default=0)
    p.add_argument("--end",type=int,default=60000)
    a=p.parse_args()
    if a.verify: check(a.file,a.period,a.first,a.end)
    else:
        with a.file[0].open("wb") as f:
            f.write(HEADER)
            for info,frame in records(a.period):
                f.write(struct.pack("<IIII",*info));f.write(frame)
