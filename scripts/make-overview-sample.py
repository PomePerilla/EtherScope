"""Deterministic offline traffic for the overview preview, using documentation addresses."""
import math
import struct
from pathlib import Path

def checksum(buf):
    words=struct.unpack(f'!{(len(buf)+1)//2}H',buf+b'\0'*(len(buf)%2))
    total=sum(words)
    while total >> 16: total=(total&65535)+(total>>16)
    return (~total)&65535

def generate(path):
    local,remote=bytes([192,0,2,1]),bytes([198,51,100,53])
    mac1,mac2=bytes.fromhex('020000000001'),bytes.fromhex('020000000002')
    counter=0
    with path.open('wb') as f:
        f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for t in range(90):
            up=2+int(19*math.sin(t*.09)**4)+ (14 if 31<=t<=36 else 0)
            down=1+int(13*math.sin(t*.112+.8)**6)+(19 if 64<=t<=70 else 0)
            for i in range(up+down):
                incoming=i>=up
                src,dst=(remote,local) if incoming else (local,remote)
                dns=i==0 or i==up
                qname=b'\x07preview\x07example\x00'+struct.pack('!HH',1,1)
                if dns:
                    payload=struct.pack('!6H',t,0x8180 if incoming else 0x100,1,int(incoming),0,0)+qname
                    if incoming:payload+=struct.pack('!HHHIH4s',0xc00c,1,1,60,4,bytes([192,0,2,20]))
                    ports=(53,53000) if incoming else (53000,53)
                else:
                    payload=bytes([i%256])*(40+(i*11+t*5)%128)
                    ports=(7400,50000) if incoming else (50000,7400)
                n=8+len(payload)
                udp=struct.pack('!4H',*ports,n,0)+payload
                udp=udp[:6]+struct.pack('!H',checksum(src+dst+struct.pack('!BBH',0,17,n)+udp) or 65535)+payload
                ip=struct.pack('!BBHHHBBH4s4s',69,0,20+n,counter,0,64,17,0,src,dst)
                ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
                frame=(mac1+mac2 if incoming else mac2+mac1)+b'\x08\x00'+ip+udp
                f.write(struct.pack('<IIII',1700000000+t,i*1000000//(up+down),len(frame),len(frame)));f.write(frame)
                counter+=1
    print(counter,'frames,',path.stat().st_size,'bytes')
if __name__=='__main__':
    generate(Path(__file__).resolve().parents[1]/'samples'/'overview-local-traffic.pcap')
