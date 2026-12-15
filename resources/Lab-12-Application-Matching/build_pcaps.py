import ssl, struct, socket, subprocess, tempfile, pathlib, hashlib, csv
from itertools import count
ROOT=pathlib.Path(__file__).parent
OUT=ROOT/'pcaps'; OUT.mkdir(exist_ok=True)
CLIENT='192.0.2.10'; SERVER='198.51.100.20'
REQ=b'GET /training/status HTTP/1.1\r\nHost: portal.example.test\r\nUser-Agent: Firepower-Training/1.0\r\nConnection: close\r\n\r\n'
BODY=b'Application identification lab\n'
RESP=b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: '+str(len(BODY)).encode()+b'\r\nConnection: close\r\n\r\n'+BODY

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

def plain(port):
 f=Flow(port);f.start();f.data(0,REQ);f.data(1,RESP);f.finish();return f.save(f'http_tcp{port}.pcap')

def tls(ver,cert,key):
 sctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);sctx.load_cert_chain(cert,key)
 cctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);cctx.load_verify_locations(cert);cctx.check_hostname=True
 for ctx in (sctx,cctx):ctx.minimum_version=ctx.maximum_version=ver;ctx.set_alpn_protocols(['http/1.1'])
 name='tls12' if ver==ssl.TLSVersion.TLSv1_2 else 'tls13'
 log=OUT/(name+'_keys.log');log.unlink(missing_ok=True);cctx.keylog_filename=str(log)
 ci,co,si,so=[ssl.MemoryBIO() for _ in range(4)]
 c=cctx.wrap_bio(ci,co,server_hostname='portal.example.test');s=sctx.wrap_bio(si,so,server_side=True)
 f=Flow(443);f.start()
 def transfer(d):
  a,b=(co,si) if d==0 else (so,ci)
  data=a.read()
  if data:f.data(d,data);b.write(data)
  return len(data)
 done=[False,False]
 for _ in range(30):
  for d,o in enumerate([c,s]):
   if not done[d]:
    try:o.do_handshake();done[d]=True
    except (ssl.SSLWantReadError,ssl.SSLWantWriteError):pass
   transfer(d)
  if all(done):break
 assert all(done) and c.version()==s.version() and c.selected_alpn_protocol()=='http/1.1'
 c.write(REQ);transfer(0);assert s.read(65535)==REQ
 s.write(RESP);transfer(1);assert c.read(65535)==RESP
 # TLS close_notify in both directions, then synthetic TCP FIN exchange.
 for _ in range(4):
  for d,o in enumerate([c,s]):
   try:o.unwrap()
   except (ssl.SSLWantReadError,ssl.SSLWantWriteError):pass
   transfer(d)
 f.finish();p=f.save(name+'_https.pcap');assert log.stat().st_size>100
 print(name,c.version(), 'HTTP request and response decrypted and verified in OpenSSL')
 return p

def validate(p):
 raw=p.read_bytes();assert struct.unpack_from('<IHHIIII',raw)==(0xa1b2c3d4,2,4,0,0,65535,1)
 off=24;frames=0;payloads=[bytearray(),bytearray()];expected={};syn=fin=0
 while off<len(raw):
  _,us,n,orig=struct.unpack_from('<IIII',raw,off);off+=16;assert us<1000000 and n==orig
  frame=raw[off:off+n];off+=n;ip=frame[14:34];tcp=frame[34:];assert len(frame)==n and frame[12:14]==b'\x08\x00';assert csum(ip)==0 and struct.unpack_from('!H',ip,2)[0]==len(frame)-14
  assert csum(ip[12:20]+struct.pack('!BBH',0,6,len(tcp))+tcp)==0
  sp,dp,seq,ack,_,flags,*_=struct.unpack_from('!HHIIBBHHH',tcp);d=int(sp!=49152)
  if d in expected:assert seq==expected[d]
  if flags&16:assert ack==expected[1-d]
  expected[d]=seq+len(tcp[20:])+bool(flags&2)+bool(flags&1);syn+=bool(flags&2);fin+=bool(flags&1);payloads[d].extend(tcp[20:]);frames+=1
 assert off==len(raw) and syn==2 and fin==2
 if p.name.startswith('http_'): assert payloads==[REQ,RESP]
 else:
  for payload in payloads:
   i=0
   while i<len(payload):
    t,major,minor,n=struct.unpack_from('!BBBH',payload,i);assert t in (20,21,22,23) and major==3 and n>0;i+=5+n
   assert i==len(payload)
  assert b'portal.example.test' in payloads[0] and REQ not in payloads[0] and BODY not in payloads[1]
 return frames

if __name__=='__main__':
 with tempfile.TemporaryDirectory() as td:
  cert=pathlib.Path(td)/'cert.pem';key=pathlib.Path(td)/'key.pem'
  subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','365','-subj','/CN=portal.example.test','-addext','subjectAltName=DNS:portal.example.test','-keyout',str(key),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  paths=[plain(80),plain(8080),tls(ssl.TLSVersion.TLSv1_2,cert,key),tls(ssl.TLSVersion.TLSv1_3,cert,key)]
 with (ROOT/'validation.txt').open('w') as f:
  f.write('Offline generation and independent PCAP structural validation\nTCP/IP checksums, sequence/ACK continuity, handshake/FIN, TLS record framing, cleartext HTTP and SNI checks: PASS\nTLS plaintext verified by actual OpenSSL client/server MemoryBIO exchanges: PASS\nNo actual FTD, FMC, packet capture interface or Wireshark/tshark execution.\n')
  for p in paths:
   msg=f'{p.name}: {validate(p)} frames, SHA256={hashlib.sha256(p.read_bytes()).hexdigest()}';print(msg);f.write(msg+'\n')
