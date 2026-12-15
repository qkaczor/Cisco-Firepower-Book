#!/usr/bin/env python3
"""Deterministic offline NAT illustrations. Writes PCAPs, never transmits packets."""
import struct, socket, hashlib, csv
from pathlib import Path
ROOT=Path(__file__).resolve().parent; OUT=ROOT/'pcaps'; OUT.mkdir(exist_ok=True)
BASE=1797253200
MAC={'inside':(bytes.fromhex('020000000021'),bytes.fromhex('020000000011')),'outside':(bytes.fromhex('020000000031'),bytes.fromhex('020000000012'))}
REQ=b'GET /nat-check HTTP/1.1\r\nHost: nat.example.test\r\nConnection: close\r\n\r\n'; BODY=b'NAT training response\n'; RESP=b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: '+str(len(BODY)).encode()+b'\r\nConnection: close\r\n\r\n'+BODY
# Each tuple specifies initiator IP/port and responder IP/port on that link.
SPECS={
 'A_dynamic_pat': [('10.2.2.21',49152,'203.0.113.20',80,'198.51.100.12',49152,'203.0.113.20',80),('10.2.2.22',49152,'203.0.113.20',80,'198.51.100.12',49153,'203.0.113.20',80)],
 'B_static_pat': [('203.0.113.30',51000,'10.2.2.21',8080,'203.0.113.30',51000,'198.51.100.12',18080)],
 'C_identity_nat': [('10.2.2.21',49152,'192.0.2.20',80,'10.2.2.21',49152,'192.0.2.20',80)],
 'D_missing_return': [('203.0.113.30',51001,'10.2.2.21',8080,'203.0.113.30',51001,'198.51.100.12',18080)]}
def checksum(b):
 if len(b)%2:b+=b'\0'
 n=sum(struct.unpack('!%dH'%(len(b)//2),b))
 while n>>16:n=(n&65535)+(n>>16)
 return (~n)&65535

def events(case,i):
 c,s=10000+i*100000,50000+i*100000
 if case.startswith('D'):
  return [(0,2,c,0,b''),(1,18,s,c+1,b''),(0,2,c,0,b''),(1,18,s,c+1,b'')]
 q=[]
 def emit(d,flags,data=b''):
  nonlocal c,s
  q.append((d,flags,c if d==0 else s,(s if d==0 else c) if flags&16 else 0,data))
  delta=len(data)+bool(flags&2)+bool(flags&1)
  if d==0:c+=delta
  else:s+=delta
 emit(0,2);emit(1,18);emit(0,16);emit(0,24,REQ);emit(1,16);emit(1,24,RESP);emit(0,16);emit(1,17);emit(0,16);emit(0,17);emit(1,16)
 return q

def packet(tup,side,inbound,e,id):
 d,flags,seq,ack,payload=e; src,sp,dst,dp=tup
 if d:src,sp,dst,dp=dst,dp,src,sp
 sb,db=socket.inet_aton(src),socket.inet_aton(dst)
 # direction of first packet on physical link; return packets invert it
 ingress=(side=='outside')==inbound if d==0 else (side=='outside')!=inbound
 ttl=64 if ingress else 63
 tcp=struct.pack('!HHIIBBHHH',sp,dp,seq,ack,80,flags,65535,0,0)+payload
 tcp=tcp[:16]+struct.pack('!H',checksum(sb+db+struct.pack('!BBH',0,6,len(tcp))+tcp))+tcp[18:]
 ip=struct.pack('!BBHHHBBH4s4s',69,0,20+len(tcp),id,0x4000,ttl,6,0,sb,db)
 ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
 # MAC endpoints denote host/adjacent next hop vs firewall interface.
 peer,fw=MAC[side]
 return (fw+peer if ingress else peer+fw)+b'\x08\x00'+ip+tcp,ingress

def write(path,frames):
 with path.open('wb') as f:
  f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
  for us,p in sorted(frames):
   f.write(struct.pack('<IIII',BASE+us//1000000,us%1000000,len(p),len(p)));f.write(p)

def read(path):
 b=path.read_bytes();assert struct.unpack_from('<IHHIIII',b)==(0xa1b2c3d4,2,4,0,0,65535,1);pos=24; rows=[]
 while pos<len(b):
  sec,us,n,orig=struct.unpack_from('<IIII',b,pos);pos+=16;assert us<1000000 and n==orig and pos+n<=len(b)
  f=b[pos:pos+n];pos+=n;assert f[12:14]==b'\x08\x00';ip=f[14:34];tcp=f[34:];assert ip[0]==69 and ip[9]==6 and checksum(ip)==0 and struct.unpack_from('!H',ip,2)[0]==len(f)-14
  assert checksum(ip[12:20]+struct.pack('!BBH',0,6,len(tcp))+tcp)==0
  sp,dp,seq,ack,off,flags,win,cs,urg=struct.unpack_from('!HHIIBBHHH',tcp);assert off==80
  rows.append(dict(time=(sec-BASE)*1000000+us,src=socket.inet_ntoa(ip[12:16]),dst=socket.inet_ntoa(ip[16:20]),sp=sp,dp=dp,seq=seq,ack=ack,flags=flags,ttl=ip[8],payload=tcp[20:],ident=struct.unpack_from('!H',ip,4)[0]))
 assert pos==len(b) and all(a['time']<=c['time'] for a,c in zip(rows,rows[1:]));return rows

def main():
 report=['Synthetic offline packets only; no FTD/FMC or Wireshark execution.','PCAP parsing, IPv4/TCP checksums, tuple mapping, paired timing/TTL and sequence/ACK checks:']
 for case,flows in SPECS.items():
  frames={'inside':[],'outside':[]}; expected={}; inbound=case.startswith(('B','D'))
  for i,spec in enumerate(flows):
   for j,e in enumerate(events(case,i)):
    ident=1+i*100+j; base=(i*5+j*20)*1000 if not case.startswith("D") else [0,20000,1000000,1020000][j]
    for side,tup in [('inside',spec[:4]),('outside',spec[4:])]:
     if case.startswith('D') and side=='outside' and e[0]==1:continue
     frame,ing=packet(tup,side,inbound,e,ident);frames[side].append((base+(0 if ing else 1000),frame));expected[(side,ident)]=(tup,e,ing)
  data={}
  for side,packets in frames.items():
   path=OUT/f'{case}_{side}.pcap';write(path,packets);rows=read(path);assert len(rows)==len(packets);data[side]={r['ident']:r for r in rows}
   for r in rows:
    tup,e,ing=expected[side,r['ident']];d,fl,seq,ack,payload=e; a,b,c,z=tup
    assert (r['src'],r['sp'],r['dst'],r['dp'])==((c,z,a,b) if d else tup)
    assert (r['flags'],r['seq'],r['ack'],r['payload'],r['ttl'])==(fl,seq,ack,payload,64 if ing else 63)
   report.append(f'{path.name}: PASS; {len(rows)} frames; SHA256={hashlib.sha256(path.read_bytes()).hexdigest()}')
   # independent per-flow TCP state validation of complete sessions
   if not case.startswith('D'):
    for i in range(len(flows)):
     rr=[r for r in rows if (r['ident']-1)//100==i]; state={}; payloads=[b'',b'']; syn=fin=0; origin=(rr[0]['src'],rr[0]['sp'])
     for r in rr:
      d=int((r['src'],r['sp'])!=origin);fl=r['flags']
      if d in state:assert r['seq']==state[d]
      if fl&16:assert r['ack']==state[1-d]
      state[d]=r['seq']+len(r['payload'])+bool(fl&2)+bool(fl&1);payloads[d]+=r['payload'];syn+=bool(fl&2);fin+=bool(fl&1)
     assert syn==fin==2 and payloads==[REQ,RESP]
  a,b=data['inside'],data['outside'];missing=set(a)-set(b)
  assert not set(b)-set(a) and missing==({2,4} if case.startswith('D') else set())
  for ident in set(a)&set(b):
   x,y=a[ident],b[ident];assert all(x[k]==y[k] for k in ('seq','ack','flags','payload')) and abs(x['ttl']-y['ttl'])==1 and abs(x['time']-y['time'])==1000
  if case.startswith('D'):
   assert [a[k]['flags'] for k in sorted(a)]==[2,18,2,18] and a[1]['seq']==a[3]['seq'] and a[2]['seq']==a[4]['seq'] and a[2]['ack']==a[1]['seq']+1
  report.append(f'{case}: paired correlation PASS; unmatched inside IDs {sorted(missing)}')
 assert SPECS['A_dynamic_pat'][0][5]!=SPECS['A_dynamic_pat'][1][5]
 (ROOT/'validation.txt').write_text('\n'.join(report)+'\n');print('\n'.join(report))
if __name__=='__main__':main()
