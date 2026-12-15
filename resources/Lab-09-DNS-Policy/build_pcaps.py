#!/usr/bin/env python3
"""Offline DNS training fixtures. No network transmission; requires dnspython and OpenSSL CLI."""
import ssl, struct, socket, subprocess, tempfile, pathlib, hashlib
from itertools import count
import dns.message, dns.rrset, dns.rcode, dns.flags
ROOT=pathlib.Path(__file__).resolve().parent
OUT=ROOT/'pcaps'; OUT.mkdir(exist_ok=True)
CLIENT='192.0.2.10'; SERVER='198.51.100.20'
def csum(b):
 if len(b)%2:b+=b'\0'
 s=sum(struct.unpack('!%dH'%(len(b)//2),b))
 while s>>16:s=(s&65535)+(s>>16)
 return (~s)&65535
class Flow:
 def __init__(self,port):
  self.port=port; self.seq=[1000,9000]; self.frames=[]; self.id=count(1)
 def send(self,d,flags,payload=b''):
  src,dst=(CLIENT,SERVER) if d==0 else (SERVER,CLIENT); sp,dp=(49152,self.port) if d==0 else (self.port,49152)
  s,dstb=socket.inet_aton(src),socket.inet_aton(dst)
  ack=self.seq[1-d] if flags&16 else 0
  tcp=struct.pack('!HHIIBBHHH',sp,dp,self.seq[d],ack,80,flags,65535,0,0)
  tcheck=csum(s+dstb+struct.pack('!BBH',0,6,len(tcp)+len(payload))+tcp+payload)
  tcp=tcp[:16]+struct.pack('!H',tcheck)+tcp[18:]
  ip=struct.pack('!BBHHHBBH4s4s',69,0,20+len(tcp)+len(payload),next(self.id),0x4000,64,6,0,s,dstb)
  ip=ip[:10]+struct.pack('!H',csum(ip))+ip[12:]
  mac=[bytes.fromhex('020000000010'),bytes.fromhex('020000000020')]
  self.frames.append(mac[1-d]+mac[d]+b'\x08\x00'+ip+tcp+payload)
  self.seq[d]+=len(payload)+bool(flags&2)+bool(flags&1)
 def start(self):self.send(0,2);self.send(1,18);self.send(0,16)
 def data(self,d,data):
  for off in range(0,len(data),1200): self.send(d,24,data[off:off+1200]);self.send(1-d,16)
 def finish(self):self.send(0,17);self.send(1,16);self.send(1,17);self.send(0,16)
 def save(self,name):
  p=OUT/name
  with p.open('wb') as f:
   f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
   for i,frame in enumerate(self.frames): f.write(struct.pack('<IIII',1797253200+i//100,(i%100)*10000,len(frame),len(frame)));f.write(frame)
  return p


def query(name,typ,ident):
 return dns.message.make_query(name,typ,id=ident)
def response(q,answer=None,nx=False,soa=False):
 r=dns.message.make_response(q);r.flags|=dns.flags.RA
 if nx:r.set_rcode(dns.rcode.NXDOMAIN)
 if answer:r.answer.append(dns.rrset.from_text(q.question[0].name,60,'IN',q.question[0].rdtype,answer))
 if soa:r.authority.append(dns.rrset.from_text('lab.test.',60,'IN','SOA','ns.lab.test. hostmaster.lab.test. 1 3600 600 86400 60'))
 return r

def udp_packet(msg,rev,port,ident,side,ttl):
 src,dst=(SERVER,CLIENT) if rev else (CLIENT,SERVER);sp,dp=(53,port) if rev else (port,53)
 sb,db=socket.inet_aton(src),socket.inet_aton(dst);wire=msg.to_wire()
 udp=struct.pack('!HHHH',sp,dp,8+len(wire),0)+wire
 udp=udp[:6]+struct.pack('!H',csum(sb+db+struct.pack('!BBH',0,17,len(udp))+udp) or 65535)+udp[8:]
 ip=struct.pack('!BBHHHBBH4s4s',69,0,20+len(udp),ident,0x4000,ttl,17,0,sb,db)
 ip=ip[:10]+struct.pack('!H',csum(ip))+ip[12:]
 peer,fw=(bytes.fromhex('020000000010'),bytes.fromhex('020000000011')) if side=='inside' else (bytes.fromhex('020000000020'),bytes.fromhex('020000000021'))
 incoming=(side=='inside' and not rev) or (side=='outside' and rev)
 return (fw+peer if incoming else peer+fw)+b'\x08\x00'+ip+udp

def write(name,frames):
 path=OUT/name
 with path.open('wb') as f:
  f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
  for us,p in sorted(frames):f.write(struct.pack('<IIII',1797253200+us//1000000,us%1000000,len(p),len(p)));f.write(p)
 return path

def records(p):
 b=p.read_bytes();assert struct.unpack_from('<IHHIIII',b)==(0xa1b2c3d4,2,4,0,0,65535,1);pos=24;last=(0,0)
 while pos<len(b):
  sec,us,n,orig=struct.unpack_from('<IIII',b,pos);pos+=16;assert us<1000000 and n==orig and pos+n<=len(b) and (sec,us)>=last;last=(sec,us)
  frame=b[pos:pos+n];pos+=n;ip=frame[14:34];seg=frame[34:];assert frame[12:14]==b'\x08\x00' and ip[0]==69 and csum(ip)==0 and struct.unpack_from('!H',ip,2)[0]==len(frame)-14
  proto=ip[9];assert csum(ip[12:20]+struct.pack('!BBH',0,proto,len(seg))+seg)==0
  yield proto,seg
 assert pos==len(b)

def udp_fixtures():
 # normal NXDOMAIN from resolver, contrasted with a synthetic policy response.
 baseline=[('portal.lab.test.','A','203.0.113.80',False),('portal.lab.test.','AAAA','2001:db8::80',False),('missing.lab.test.','A',None,True)]
 policy=[('portal.lab.test.','A','203.0.113.80','allow'),('monitor.lab.test.','A','203.0.113.81','monitor'),('blocked.lab.test.','A',None,'nxdomain'),('drop.lab.test.','A',None,'drop'),('sinkhole.lab.test.','A','203.0.113.199','sink'),('sinkhole.lab.test.','AAAA','2001:db8::199','sink')]
 frames=[];expected=[]
 for i,(name,typ,addr,nx) in enumerate(baseline):
  q=query(name,typ,0x1000+i);r=response(q,addr,nx,soa=nx);port=50000+i
  for j,m in enumerate([q,r]):frames.append((i*100000+j*20000,udp_packet(m,j,port,2*i+j+1,'inside',64)));expected.append((port,m.to_wire(),bool(j)))
 paths=[write('A_baseline_dns.pcap',frames)];exp=[expected]
 inside=[];outside=[];ei=[];eo=[]
 for i,(name,typ,addr,action) in enumerate(policy):
  q=query(name,typ,0x2000+i);port=51000+i;t=i*1000000
  def emit(side,msg,rev,dt,ttl):
   frames,ex=(inside,ei) if side=='inside' else (outside,eo);frames.append((t+dt,udp_packet(msg,rev,port,10*i+dt//1000+1,side,ttl)));ex.append((port,msg.to_wire(),bool(rev)))
  emit('inside',q,0,0,64)
  if action in ('allow','monitor'):
   emit('outside',q,0,1000,63);r=response(q,addr);emit('outside',r,1,20000,64);emit('inside',r,1,21000,63)
  elif action=='drop':emit('inside',q,0,500000,64)
  else:emit('inside',response(q,addr,action=='nxdomain'),1,1000,64)
 paths.extend([write('B_policy_inside.pcap',inside),write('B_policy_outside.pcap',outside)]);exp.extend([ei,eo])
 for path,expected in zip(paths,exp):
  rows=[]
  for proto,seg in records(path):
   assert proto==17;sp,dp,l,check=struct.unpack_from('!HHHH',seg);assert l==len(seg) and check
   m=dns.message.from_wire(seg[8:]);rev=bool(m.flags&dns.flags.QR);assert (sp==53 if rev else dp==53);rows.append((dp if rev else sp,seg[8:],rev))
  assert rows==expected
 # explicit policy invariants on decoded wire values
 assert len(eo)==4 and {dns.message.from_wire(w).question[0].name.to_text() for _,w,_ in eo}=={'portal.lab.test.','monitor.lab.test.'}
 assert len(ei)==12 and len([1 for _,w,r in ei if r and dns.message.from_wire(w).rcode()==3])==1
 assert [rr.to_text() for _,w,r in ei if r for rr in dns.message.from_wire(w).answer if rr.name.to_text()=='sinkhole.lab.test.']==['sinkhole.lab.test. 60 IN A 203.0.113.199','sinkhole.lab.test. 60 IN AAAA 2001:db8::199']
 return paths

def tls_fixture(kind,cert,key):
 # Real TLS via OpenSSL MemoryBIO, synthetic TCP. DoH uses valid HTTP/1.1 POST wire format.
 q=query('portal.lab.test.','A',0 if kind=='DoH' else 0x3000).to_wire(); r=response(dns.message.from_wire(q),'203.0.113.80').to_wire()
 if kind=='DoT':
  request=struct.pack('!H',len(q))+q;reply=struct.pack('!H',len(r))+r;port=853;alpn=None
 else:
  request=b'POST /dns-query HTTP/1.1\r\nHost: resolver.lab.test\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: '+str(len(q)).encode()+b'\r\nConnection: close\r\n\r\n'+q
  reply=b'HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: '+str(len(r)).encode()+b'\r\nConnection: close\r\n\r\n'+r;port=443;alpn='http/1.1'
 sctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);sctx.load_cert_chain(cert,key)
 cctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);cctx.load_verify_locations(cert)
 for ctx in (sctx,cctx):
  ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
  if alpn:ctx.set_alpn_protocols([alpn])
 log=OUT/(kind+'_keys.log');log.unlink(missing_ok=True);cctx.keylog_filename=str(log)
 ci,co,si,so=[ssl.MemoryBIO() for _ in range(4)];c=cctx.wrap_bio(ci,co,server_hostname='resolver.lab.test');s=sctx.wrap_bio(si,so,server_side=True)
 f=Flow(port);f.start()
 def transfer(d):
  a,b=(co,si) if d==0 else (so,ci);data=a.read()
  if data:f.data(d,data);b.write(data)
 done=[False,False]
 for _ in range(30):
  for d,o in enumerate([c,s]):
   if not done[d]:
    try:o.do_handshake();done[d]=True
    except (ssl.SSLWantReadError,ssl.SSLWantWriteError):pass
   transfer(d)
  if all(done):break
 assert all(done) and c.version()==s.version()=='TLSv1.3' and c.selected_alpn_protocol()==alpn
 c.write(request);transfer(0);assert s.read(65535)==request
 s.write(reply);transfer(1);assert c.read(65535)==reply
 for _ in range(4):
  for d,o in enumerate([c,s]):
   try:o.unwrap()
   except (ssl.SSLWantReadError,ssl.SSLWantWriteError):pass
   transfer(d)
 f.finish();p=f.save(('C_' if kind=='DoT' else 'D_')+kind+'.pcap')
 seq={};syn=fin=0;streams=[bytearray(),bytearray()]
 for proto,tcp in records(p):
  assert proto==6;sp,dp,sn,ack,off,fl,*_=struct.unpack_from('!HHIIBBHHH',tcp);assert off==80;d=int(sp!=49152)
  assert (sp,dp)==((port,49152) if d else (49152,port))
  if d in seq:assert sn==seq[d]
  if fl&16:assert ack==seq[1-d]
  seq[d]=sn+len(tcp[20:])+bool(fl&2)+bool(fl&1);syn+=bool(fl&2);fin+=bool(fl&1);streams[d].extend(tcp[20:])
 assert syn==fin==2 and log.stat().st_size>100 and b'resolver.lab.test' in streams[0] and q not in streams[0] and r not in streams[1]
 for stream in streams:
  i=0
  while i<len(stream):
   typ,major,minor,n=struct.unpack_from('!BBBH',stream,i);assert typ in (20,21,22,23) and major==3 and n>0;i+=5+n
  assert i==len(stream)
 return p

if __name__=='__main__':
 paths=udp_fixtures()
 with tempfile.TemporaryDirectory() as td:
  cert=pathlib.Path(td)/'cert.pem';key=pathlib.Path(td)/'key.pem'
  subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','365','-subj','/CN=resolver.lab.test','-addext','subjectAltName=DNS:resolver.lab.test','-keyout',str(key),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  paths.extend([tls_fixture('DoT',cert,key),tls_fixture('DoH',cert,key)])
 report=['PASS: PCAP read-back; IPv4, UDP and TCP checksums; DNS message parsing and policy pair invariants; TLS record framing, TCP sequence/ACK and OpenSSL plaintext roundtrip for DoT/DoH.','Synthetic Ethernet/IP/transport; real OpenSSL TLS exchange; no real FTD/FMC or Wireshark/tshark execution.','Plain DNS fixtures deterministic; TLS keys, handshake and encrypted PCAPs intentionally vary per generation.']
 for p in paths:report.append(f'{p.name}: {sum(1 for _ in records(p))} frames; SHA256={hashlib.sha256(p.read_bytes()).hexdigest()}')
 for p in sorted(OUT.glob('*.log')):report.append(f'{p.name}: SHA256={hashlib.sha256(p.read_bytes()).hexdigest()}')
 (ROOT/'validation.txt').write_text('\n'.join(report)+'\n');print('\n'.join(report))
