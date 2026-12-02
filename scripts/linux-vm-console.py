"""Serial control of the disposable, project-local Linux acceptance VM."""
import argparse,socket,time,sys
sys.stdout.reconfigure(encoding='utf-8')
p=argparse.ArgumentParser();p.add_argument('command',nargs='?',default='');p.add_argument('--login',action='store_true');p.add_argument('--seconds',type=float,default=20);a=p.parse_args()
s=socket.create_connection(('127.0.0.1',4444),timeout=5);s.settimeout(.25)
def read_for(seconds):
 out=b'';end=time.monotonic()+seconds
 while time.monotonic()<end:
  try:
   data=s.recv(65536)
   if not data:break
   out+=data
  except socket.timeout:pass
 return out
s.sendall(b'\r');initial=read_for(.5)
if a.login:s.sendall(b'root\r');initial+=read_for(.7)
if a.command:
 marker='__ETHER_SCOPE_COMMAND_DONE__'
 s.sendall((a.command+'; printf "\\n'+marker+'%s\\n" "$?"\r').encode())
 end=time.monotonic()+a.seconds;out=b''
 while time.monotonic()<end:
  chunk=read_for(.25);out+=chunk
  if (marker.encode()+b'0\r\n') in out or (marker.encode()+b'1\r\n') in out:break
 print(out.decode(errors='replace'))
else:print(initial.decode(errors='replace'))
s.close()
