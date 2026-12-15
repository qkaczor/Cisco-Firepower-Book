#!/usr/bin/env python3
"""Offline companion packet generator. No sockets or packet transmission. Requires cryptography."""
import struct as st, socket, hashlib, io, zlib, binascii, json
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
ROOT=Path(__file__).resolve().parent; OUT=ROOT/'resources'; BASE=1797253200

def ck(b):
 if len(b)%2:b+=b'\0'
 s=sum(st.unpack('!%dH'%(len(b)//2),b))
 while s>>16:s=(s&65535)+(s>>16)
 return (~s)&65535

def ipv4(src,dst,proto,payload,ident=1,ttl=64):
 ip=st.pack('!BBHHHBBH4s4s',69,0,20+len(payload),ident,0x4000,ttl,proto,0,socket.inet_aton(src),socket.inet_aton(dst));return ip[:10]+st.pack('!H',ck(ip))+ip[12:]+payload

def eth(ip,rev=False):
 a,b=bytes.fromhex('020000000001'),bytes.fromhex('020000000002');return (a+b if rev else b+a)+b'\x08\x00'+ip

def tcp(src,dst,sp,dp,seq,ack,flags,data,ident):
 t=st.pack('!HHIIBBHHH',sp,dp,seq,ack,80,flags,65535,0,0)+data
 p=socket.inet_aton(src)+socket.inet_aton(dst)+st.pack('!BBH',0,6,len(t));t=t[:16]+st.pack('!H',ck(p+t))+t[18:];return ipv4(src,dst,6,t,ident)

def write(path,frames):
 path.parent.mkdir(parents=True,exist_ok=True)
 with path.open('wb') as f:
  f.write(st.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
  for us,p in frames:f.write(st.pack('<IIII',BASE+us//1000000,us%1000000,len(p),len(p))+p)
 return path

def stream(a,b,sp,dp,exchanges,base=0):
 s=[100000,900000];f=[]
 def emit(d,flags,data=b''):
  src,dst=(a,b) if d==0 else (b,a);p,q=(sp,dp) if d==0 else (dp,sp);seq=s[d];ack=s[1-d] if flags&16 else 0
  f.append((base+len(f)*20000,eth(tcp(src,dst,p,q,seq,ack,flags,data,len(f)+1),d==1)));s[d]+=len(data)+bool(flags&1)+bool(flags&2)
 emit(0,2);emit(1,18);emit(0,16)
 for d,p in exchanges:emit(d,24,p);emit(1-d,16)
 emit(0,17);emit(1,16);emit(1,17);emit(0,16);return f

def ospf(src,rid,neighbor,ident):
 # OSPFv2 Hello, null authentication, point-to-point example (mask zero).
 payload=st.pack('!4sHBBI4s4s',b'\0'*4,10,2,0,40,b'\0'*4,b'\0'*4)+socket.inet_aton(neighbor)
 h=st.pack('!BBH4s4sHH8s',2,1,24+len(payload),socket.inet_aton(rid),b'\0'*4,0,0,b'\0'*8)
 v=h[:12]+st.pack('!H',ck(h[:16]+payload))+h[14:]+payload
 assert ck(v[:16]+v[24:])==0
 # multicast Ethernet destination for 224.0.0.5
 return bytes.fromhex('01005e0000050200000000010800')+ipv4(src,'224.0.0.5',89,v,ident,1)

def bgp(typ,p=b''):return b'\xff'*16+st.pack('!HB',19+len(p),typ)+p

def openmsg(asn,rid):return bgp(1,st.pack('!BHH4sB',4,asn,90,socket.inet_aton(rid),0))

def icmp(typ,seq):
 x=st.pack('!BBHHH',typ,0,0,0x4321,seq)+b'Cisco Firepower lab echo';return x[:2]+st.pack('!H',ck(x))+x[4:]

def make_png():
 def chunk(t,x):return st.pack('!I',len(x))+t+x+st.pack('!I',binascii.crc32(t+x)&0xffffffff)
 return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',st.pack('!IIBBBBB',2,2,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(b'\0\xa3\x21\x36\xff\xff\xff\0\xff\xff\xff\xa3\x21\x36'))+chunk(b'IEND',b'')

def main():
 root=OUT/'Lab-05-Routing';write(root/'ospf_hello.pcap',[(0,ospf('10.2.2.12','192.0.2.12','192.0.2.212',1)),(100000,ospf('10.2.2.212','192.0.2.212','192.0.2.12',2))]);
 # BGP OPEN and KEEPALIVE, then one well-formed UPDATE from 65412.
 attrs=b'\x40\x01\x01\x00'+b'\x40\x02\x04\x02\x01'+st.pack('!H',65412)+b'\x40\x03\x04'+socket.inet_aton('198.51.100.212')
 upd=bgp(2,b'\0\0'+st.pack('!H',len(attrs))+attrs+b'\x18\xcb\x00\x71')
 write(root/'bgp_open_update.pcap',stream('198.51.100.12','198.51.100.212',49179,179,[(0,openmsg(64550,'192.0.2.12')),(1,openmsg(65412,'192.0.2.212')),(0,bgp(4)),(1,bgp(4)),(1,upd)]))
 root=OUT/'Lab-11-File-Inspection';root.mkdir(parents=True,exist_ok=True); samples=[('picture.txt',make_png()),('notes.png',b'Harmless plain text training sample.\n')];flows=[]
 for i,(name,body) in enumerate(samples):
  (root/name).write_bytes(body);req=f'GET /{name} HTTP/1.1\r\nHost: files.lab.test\r\nConnection: close\r\n\r\n'.encode();resp=b'HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: close\r\n\r\n'+body
  flows+=stream('192.0.2.10','203.0.113.20',52000+i,80,[(0,req),(1,resp)],i*1000000)
 write(root/'file_type_mismatch_http.pcap',flows)
 (root/'file_hashes.txt').write_text('\n'.join(f'{hashlib.sha256(b).hexdigest()}  {n}' for n,b in samples)+'\n')
 root=OUT/'Lab-16-IPsec-VPN';root.mkdir(parents=True,exist_ok=True)
 # RFC 4106 AES-GCM ESP with explicit lab-only keys, not negotiated by IKE.
 clear=[];outer=[];keys=[]
 for d in [0,1]:
  a,b=('10.2.2.21','10.3.2.21') if not d else ('10.3.2.21','10.2.2.21');oa,ob=('198.51.100.12','203.0.113.12') if not d else ('203.0.113.12','198.51.100.12')
  inner=ipv4(a,b,1,icmp(8 if not d else 0,1),d+1);clear.append((d*20000,eth(inner,d==1)));spi=0x10010001+d;seq=1;key=bytes(range(16*d,16*d+16));salt=bytes.fromhex('a1b2c3d4') if not d else bytes.fromhex('a5b6c7d8');iv=st.pack('!Q',1);aad=st.pack('!II',spi,seq);pad=(-len(inner)-2)%4;plain=inner+bytes(range(1,pad+1))+bytes([pad,4]);ct=AESGCM(key).encrypt(salt+iv,plain,aad);assert AESGCM(key).decrypt(salt+iv,ct,aad)==plain;outer.append((d*20000+1000,eth(ipv4(oa,ob,50,aad+iv+ct,d+1),d==1)));keys.append({'spi':f'0x{spi:08x}','source':oa,'destination':ob,'aes_key':key.hex(),'salt':salt.hex(),'authentication_tag_bytes':16})
 write(root/'clear_icmp.pcap',clear);write(root/'esp_tunnel.pcap',outer);(root/'lab_only_esp_keys.json').write_text(json.dumps(keys,indent=2)+'\n')
 root=OUT/'Lab-17-High-Availability';frames=[]
 for i in range(1,9):
  frames.append(((i-1)*1000000,eth(ipv4('192.0.2.10','203.0.113.20',1,icmp(8,i),i))))
  if i not in (4,5):frames.append(((i-1)*1000000+20000,eth(ipv4('203.0.113.20','192.0.2.10',1,icmp(0,i),100+i),True)))
 write(root/'echo_gap.pcap',frames)
 # Verify wire lengths, IP checksums and transport checksums from saved bytes.
 checks=[]
 for f in sorted(OUT.rglob('*.pcap')):
  b=f.read_bytes();pos=24;n=0;assert st.unpack_from('<IHHIIII',b)==(0xa1b2c3d4,2,4,0,0,65535,1)
  while pos<len(b):
   sec,us,k,orig=st.unpack_from('<IIII',b,pos);pos+=16;frame=b[pos:pos+k];pos+=k;assert k==orig==len(frame) and us<1000000 and frame[12:14]==b'\x08\x00';ip=frame[14:34];seg=frame[34:];assert ck(ip)==0 and st.unpack_from('!H',ip,2)[0]==len(frame)-14
   if ip[9]==6:assert ck(ip[12:20]+st.pack('!BBH',0,6,len(seg))+seg)==0
   if ip[9]==1:assert ck(seg)==0
   if ip[9]==89:assert ck(seg[:16]+seg[24:])==0
   n+=1
  assert pos==len(b);checks.append(f'{f.relative_to(OUT)} | {n} frames | SHA256 {hashlib.sha256(b).hexdigest()} | wire checks PASS')
 (OUT/'new_capture_validation.txt').write_text('\n'.join(checks)+'\n');print('\n'.join(checks))
if __name__=='__main__':main()
