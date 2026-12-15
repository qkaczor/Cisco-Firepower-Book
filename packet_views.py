#!/usr/bin/env python3
"""Packet Analysis View: read PCAP bytes, no Wireshark emulation or network transmission.
Supports the Ethernet/IPv4 fixtures shipped with this book. DNS uses dnspython.
Outputs compact illustrations and an offline selectable packet viewer.
"""
import struct as s, socket, hashlib, json, html, re, shutil
from pathlib import Path
from PIL import Image,ImageDraw,ImageFont
import dns.message,dns.flags,dns.rcode,dns.rdatatype
ROOT=Path(__file__).resolve().parent; R=ROOT/'resources'; V=R/'Packet-Analysis-Views'; V.mkdir(parents=True,exist_ok=True)

def decode(frame):
 if len(frame)<34 or frame[12:14]!=b'\x08\x00':raise ValueError('Expected Ethernet/IPv4')
 ip=frame[14:]; ih=(ip[0]&15)*4; iplen=s.unpack_from('!H',ip,2)[0]; data=ip[ih:iplen]; src=socket.inet_ntoa(ip[12:16]);dst=socket.inet_ntoa(ip[16:20]);p=ip[9]; offset=14+ih
 mac=lambda b:':'.join(f'{x:02x}' for x in b)
 lines=[f'Ethernet II: {mac(frame[6:12])} -> {mac(frame[:6])}',f'IPv4: {src} -> {dst}; TTL {ip[8]}; ID {s.unpack_from("!H",ip,4)[0]}']
 proto={6:'TCP',17:'UDP',1:'ICMP',89:'OSPF',50:'ESP'}.get(p,f'IP/{p}');info=''; highlight=(offset,offset+min(8,len(data)));sp=dp=None; payload=b''
 if p==6:
  sp,dp,seq,ack=s.unpack_from('!HHII',data);h=(data[12]>>4)*4;fl=data[13];payload=data[h:]; flags=','.join(n for bit,n in [(2,'SYN'),(16,'ACK'),(8,'PSH'),(1,'FIN'),(4,'RST'),(32,'URG'),(64,'ECE'),(128,'CWR')] if fl&bit)
  info=f'{sp} > {dp} [{flags}] Len={len(payload)}'; lines+=[f'TCP: {sp} -> {dp}; flags [{flags}]',f'  Sequence (raw): {seq}; Acknowledgment (raw): {ack}',f'  Payload: {len(payload)} bytes; window {s.unpack_from("!H",data,14)[0]}'];highlight=(offset,offset+4)
  if payload.startswith((b'GET ',b'POST ',b'HTTP/1.')):
   proto='HTTP';info=payload.split(b'\r\n',1)[0].decode('ascii','replace');lines.append('HTTP: '+info)
   head,sep,body=payload.partition(b'\r\n\r\n')
   if sep:
    for line in head.split(b'\r\n')[1:]:
     if line.lower().startswith((b'host:',b'content-type:',b'content-length:')):lines.append('  '+line.decode('ascii','replace'))
    if body:
     lines.append(f'  Body {len(body)} bytes; prefix {body[:8].hex(" ")}');highlight=(offset+h+len(head)+4,offset+h+len(head)+4+min(8,len(body)))
    else:highlight=(offset+h,offset+h+min(16,len(payload)))
  elif len(payload)>=19 and payload[:16]==b'\xff'*16 and (sp==179 or dp==179):
   proto='BGP'; ln,typ=s.unpack_from('!HB',payload,16);typname={1:'OPEN',2:'UPDATE',3:'NOTIFICATION',4:'KEEPALIVE'}.get(typ,str(typ));info=f'{typname} ({ln} bytes)';lines.append(f'BGP: {typname}; message length {ln}')
   if typ==1:
    ver,asn,hold,rid,opt=s.unpack_from('!BHH4sB',payload,19);lines.append(f'  Version {ver}; My AS {asn}; Hold {hold}s; ID {socket.inet_ntoa(rid)}')
   if typ==2:
    w=s.unpack_from('!H',payload,19)[0];a=s.unpack_from('!H',payload,21+w)[0];nlri=payload[23+w+a:ln]
    if len(nlri)==4 and nlri[0]==24:lines.append(f'  NLRI: {socket.inet_ntoa(nlri[1:]+b"\0")}/24; attributes {a} bytes')
   highlight=(offset+h+16,offset+h+19)
  elif len(payload)>=5 and payload[0] in (20,21,22,23) and payload[1]==3 and payload[2] in (1,2,3,4):
   # Only decode the first TLS record header at a packet boundary. Do not claim reassembly or decryption.
   typ={20:'ChangeCipherSpec',21:'Alert',22:'Handshake',23:'Application Data'}[payload[0]];ln=s.unpack_from('!H',payload,3)[0];proto='TLS';info=f'{typ}, record len={ln}';lines.append(f'TLS record: {typ}; legacy version 0x{payload[1:3].hex()}; length {ln}')
   if payload[0]==22 and len(payload)>=9:
    hs={1:'ClientHello',2:'ServerHello',11:'Certificate',12:'ServerKeyExchange',14:'ServerHelloDone',16:'ClientKeyExchange'}.get(payload[5],str(payload[5]));lines.append(f'  Handshake type: {hs} (first header in frame)');info=hs
   highlight=(offset+h,offset+h+5)
   if payload[0]==22 and len(payload)>=45 and payload[5]==1:
    # Parse complete early ClientHello extensions only, even when a later extension is split.
    try:
     q=9+2+32;q+=1+payload[q];q+=2+int.from_bytes(payload[q:q+2],'big');q+=1+payload[q]
     extlen=int.from_bytes(payload[q:q+2],'big');q+=2;end=min(q+extlen,len(payload));sni=None;versions=None
     while q+4<=end:
      et,ln=s.unpack_from('!HH',payload,q);q+=4
      if q+ln>end:break
      ext=payload[q:q+ln]
      if et==0 and len(ext)>=5 and ext[2]==0:
       nn=int.from_bytes(ext[3:5],'big')
       if nn<=len(ext)-5:sni=ext[5:5+nn].decode('ascii','replace');highlight=(offset+h+q+5,offset+h+q+5+nn)
      if et==43 and len(ext)>=3 and ext[0]+1<=len(ext):versions=', '.join('0x'+ext[j:j+2].hex() for j in range(1,1+ext[0],2))
      q+=ln
     if sni:lines.append('  SNI: '+sni+' (cleartext hostname)')
     if versions:lines.append('  Offered versions: '+versions+'; not negotiated result')
    except (IndexError,ValueError,s.error):pass
 elif p==17:
  sp,dp,ln,_=s.unpack_from('!HHHH',data);lines.append(f'UDP: {sp} -> {dp}; length {ln}');info=f'{sp} > {dp} Len={ln-8}'
  if sp==53 or dp==53:
   m=dns.message.from_wire(data[8:ln]);proto='DNS';resp=bool(m.flags&dns.flags.QR);name=m.question[0].name.to_text();qtype=dns.rdatatype.to_text(m.question[0].rdtype);rc=dns.rcode.to_text(m.rcode());info=f'{"Reply" if resp else "Query"} 0x{m.id:04x} {qtype} {name}';lines.extend([f'DNS: ID 0x{m.id:04x}; {"response" if resp else "query"}; RCODE {rc}',f'  Question: {name} {qtype}',f'  Flags 0x{m.flags:04x}; answers {sum(len(rr) for rr in m.answer)}'])
   if m.answer:
    r=m.answer[0];lines.append(f'  Answer: {r[0].to_text()}  (TTL {r.ttl}s)');info+=' '+r[0].to_text()
   elif resp:info+=' '+rc
   highlight=(offset+8,offset+12)
 elif p==1:
  typ,code,check,ident,seq=s.unpack_from('!BBHHH',data);info=f'Echo {"request" if typ==8 else "reply" if typ==0 else typ}, seq={seq}';lines.append(f'ICMP: type {typ}, code {code}; ID 0x{ident:04x}; sequence {seq}');highlight=(offset+4,offset+8)
 elif p==89:
  ver,typ,ln,rid,area,chk,auth=s.unpack_from('!BBH4s4sHH',data);info=f'Hello; router ID {socket.inet_ntoa(rid)}' if typ==1 else f'Type {typ}';lines+=[f'OSPFv{ver}: type {typ}; router ID {socket.inet_ntoa(rid)}',f'  Area {socket.inet_ntoa(area)}; length {ln}; auth type {auth}']
  if typ==1:
   mask,interval,opt,pri,dead,dr,bdr=s.unpack_from('!4sHBBI4s4s',data,24);lines.append(f'  Hello {interval}s; Dead {dead}s; neighbor {socket.inet_ntoa(data[44:48])}')
  highlight=(offset+4,offset+8)
 elif p==50:
  spi,seq=s.unpack_from('!II',data);info=f'SPI=0x{spi:08x}, Seq={seq}';lines+=[f'ESP: SPI 0x{spi:08x}; sequence {seq}',f'  Following bytes: encrypted payload / IV / integrity data',f'  Explicit IV (fixture): {data[8:16].hex(" ")}'];highlight=(offset,offset+8)
 return dict(src=src,dst=dst,proto=proto,info=info,details=lines,highlight=highlight,raw=frame.hex(),sp=sp,dp=dp)

def read(f):
 b=f.read_bytes();assert s.unpack_from('<IHHIIII',b)==(0xa1b2c3d4,2,4,0,0,65535,1);pos=24; rows=[];t0=None
 while pos<len(b):
  sec,us,n,orig=s.unpack_from('<IIII',b,pos);pos+=16;frame=b[pos:pos+n];pos+=n;assert n==orig==len(frame);t=sec*1000000+us;t0=t if t0 is None else t0
  r=decode(frame);r.update(n=len(rows)+1,time=round((t-t0)/1e6,6),length=n);rows.append(r)
 assert pos==len(b);return rows

def compact(s,n):return s if len(s)<=n else s[:n-1]+'…'
MONO='/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf'; SANS='/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'; BOLD='/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'
def render(path,rows,sel,out,focus=None):
 r=rows[sel-1];start=max(0,min(sel-3,len(rows)-5));show=rows[start:start+5];W=1440; rowh=37; detailh=32; mono=ImageFont.truetype(MONO,24);small=ImageFont.truetype(MONO,23);bold=ImageFont.truetype(BOLD,26);sans=ImageFont.truetype(SANS,25);mini=ImageFont.truetype(SANS,20)
 lines=r['details']; H=90+42+37+len(show)*rowh+20+40+len(lines)*detailh+20+42+4*34+54
 im=Image.new('RGB',(W,H),'white');d=ImageDraw.Draw(im); burg='#E4EDF2'; pale='#EDF2F5';blue='#DCEAF5';text='#192A38';edge='#D1D5DB'
 def rect(y,h,c):d.rectangle((0,y,W-1,y+h),fill=c)
 def label(x,y,t,font=mono,fill=text):d.text((x,y),t,font=font,fill=fill)
 rect(0,83,burg);label(20,9,'PACKET ANALYSIS VIEW',bold,'#283B48');label(20,43,path.name,mini,'#283B48');label(1060,14,'PCAP-derived view',mini,'#283B48');label(1060,43,'Not Wireshark GUI',mini,'#283B48');y=90
 rect(y,40,pale);label(20,y+4,'1  Packet list  |  selected frame '+str(sel),bold);y+=42
 # explicit column sizes; information compacted; full values are in offline viewer.
 cols=[16,91,245,485,725,849,961]; names=['No.','Time (s)','Source','Destination','Proto','Len','Information']
 rect(y,35,'#E9EDF1')
 for x,t in zip(cols,names):label(x,y+5,t,small)
 y+=37
 for rr in show:
  rect(y,rowh-1,blue if rr['n']==sel else '#F5F5F5' if rr['n']%2==0 else 'white')
  vals=[str(rr['n']),f'{rr["time"]:.4f}',rr['src'],rr['dst'],rr['proto'],str(rr['length']),compact(rr['info'],32)]
  for x,t in zip(cols,vals):label(x,y+6,t,small)
  y+=rowh
 y+=20;rect(y,38,pale);label(20,y+4,'2  Packet details  |  frame '+str(sel),bold);y+=42
 for line in lines:label(26,y+1,compact(line,95),mono);y+=detailh
 y+=20;rect(y,38,pale);label(20,y+4,'3  Packet bytes  |  highlighted field, absolute frame offsets',bold);y+=42
 raw=bytes.fromhex(r['raw']);a,b=r['highlight'];base=max(0,(a//16-1)*16);base=min(base,max(0,((len(raw)-1)//16-3)*16))
 for off in range(base,min(len(raw),base+64),16):
  chunk=raw[off:off+16];label(22,y,f'{off:04x}',small, '#526170');x0=112;cw=14 # font width about 13.25; 3 chars per byte
  for i,val in enumerate(chunk):
   x=x0+i*40
   if a<=off+i<b:d.rectangle((x-2,y-2,x+29,y+27),fill='#F8D38F')
   label(x,y,f'{val:02x}',small)
  label(795,y,''.join(chr(v) if 32<=v<127 else '.' for v in chunk),small)
  y+=34
 # footer is anchored at bottom independent of last hex count
 label(20,H-40,'Decoded directly from the supplied synthetic capture. Full frames in offline viewer.',mini,'#526170');d.rectangle((0,0,W-1,H-1),outline=edge,width=2);im.save(out,dpi=(300,300))

def main():
 # Preserve existing packs as originally delivered, including generator and notes.
 sets={'Lab-06-NAT-PAT':'lab06','Lab-09-DNS-Policy':'lab09','Lab-12-Application-Matching':'lab12'}
 for lab,src in sets.items():
  dest=R/lab;dest.mkdir(exist_ok=True)
  if (dest/'pcaps').is_dir():continue
  # same directory shape as original generators
  shutil.copytree(Path('/mnt/data')/(src+'_work')/'pcaps',dest/'pcaps',dirs_exist_ok=True)
  for n in ('README.txt','build_pcaps.py','validation.txt','lab.test.zone'):
   f=Path('/mnt/data')/(src+'_work')/n
   if f.exists():shutil.copy2(f,dest/n)
  if (Path('/mnt/data')/(src+'_work')/'dns_lists').exists():shutil.copytree(Path('/mnt/data')/(src+'_work')/'dns_lists',dest/'dns_lists',dirs_exist_ok=True)
 allfiles={str(f.relative_to(R)):read(f) for f in sorted(R.rglob('*.pcap'))}; assert len(allfiles)==23
 # selected frames derived by semantic predicates; choose distinctive evidence for print.
 specs=[('05_ospf','ospf_hello.pcap',lambda x:x['proto']=='OSPF'),('05_bgp','bgp_open_update.pcap',lambda x:x['proto']=='BGP' and x['info'].startswith('UPDATE')),('06_pat_inside','A_dynamic_pat_inside.pcap',lambda x:x['sp']==49152 and x['src']=='10.2.2.22'),('06_pat_outside','A_dynamic_pat_outside.pcap',lambda x:x['sp']==49153 and x['src']=='198.51.100.12'),('06_static_pat','B_static_pat_outside.pcap',lambda x:x['dp']==18080),('09_dns','B_policy_inside.pcap',lambda x:x['proto']=='DNS' and '203.0.113.199' in x['info']),('09_dot','C_DoT.pcap',lambda x:x['proto']=='TLS' and x['info']=='ClientHello'),('09_doh','D_DoH.pcap',lambda x:x['proto']=='TLS' and x['info']=='ClientHello'),('11_file','file_type_mismatch_http.pcap',lambda x:any('89 50 4e 47' in y for y in x['details'])),('12_http','http_tcp8080.pcap',lambda x:x['proto']=='HTTP' and x['info'].startswith('GET')),('12_tls12','tls12_https.pcap',lambda x:x['proto']=='TLS' and x['info']=='ClientHello'),('12_tls','tls13_https.pcap',lambda x:x['proto']=='TLS' and x['info']=='ClientHello'),('16_esp','esp_tunnel.pcap',lambda x:x['proto']=='ESP'),('17_gap','echo_gap.pcap',lambda x:'request, seq=5' in x['info']),('18_return','D_missing_return_inside.pcap',lambda x:x['proto']=='TCP' and '[SYN,ACK]' in x['info'])]
 manifest=[]
 for label,filename,predicate in specs:
  key=next(k for k in allfiles if k.endswith('/'+filename));rows=allfiles[key];selected=next(x for x in rows if predicate(x));out=V/(label+'.png');render(Path(key),rows,selected['n'],out);manifest.append(dict(figure=out.name,pcap=key,frame=selected['n'],description=selected['info'],sha256=hashlib.sha256((R/key).read_bytes()).hexdigest()))
 (V/'figure_manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
 # Fully offline HTML. Text is from PCAP; no external assets, no network requests.
 data=json.dumps(allfiles,separators=(',',':')).replace('</','<\\/')
 page='''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Cisco Firepower — Packet Analysis View</title><style>body{font:15px system-ui,sans-serif;margin:24px;color:#192a38;background:#fff}h1{color:#526A7A;font-size:26px}h2{font-size:17px;background:#E4EDF2;padding:10px}select,input{font:inherit;padding:8px;max-width:100%}table{border-collapse:collapse;width:100%;font-size:13px;font-family:monospace}th,td{text-align:left;padding:7px;border-bottom:1px solid #ddd}tbody tr{cursor:pointer}tbody tr:nth-child(even){background:#f5f5f5}tbody tr.selected{background:#dceaf5!important}tbody tr:hover{outline:2px solid #526A7A}pre{white-space:pre-wrap;background:#f5f5f5;padding:12px;line-height:1.55}mark{background:#F8D38F}.scroll{overflow:auto;max-height:420px}button{padding:7px}small{color:#526170}</style><h1>Packet Analysis View</h1><p>Read-only, offline, decoded from the companion Ethernet/IPv4 PCAP files. This is a limited teaching decoder, not a Wireshark screenshot or substitute for protocol reassembly, decryption or FTD event validation.</p><label>Capture <select id="capture"></select></label> <label>Filter text <input id="filter" placeholder="DNS, IP, port, frame info"></label><p id="status"></p><h2>1. Packet List</h2><div class="scroll"><table><thead><tr><th>No.</th><th>Time (s)</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Length</th><th>Information</th></tr></thead><tbody id="rows"></tbody></table></div><h2>2. Packet Details</h2><pre id="details"></pre><h2>3. Packet Bytes (absolute offset)</h2><pre id="bytes"></pre><small>Amber marks the field selected by the teaching decoder. Times are relative to the first recorded frame. Sequence and ACK values are raw, not Wireshark-relative.</small><script>const captures=DATA;const c=document.getElementById('capture'),f=document.getElementById('filter'),body=document.getElementById('rows');let chosen=0;for(const k of Object.keys(captures)){const o=document.createElement('option');o.textContent=k;o.value=k;c.append(o)}function select(r,tr){chosen=r.n;for(const x of body.rows)x.classList.toggle('selected',x===tr);document.getElementById('details').textContent='Frame '+r.n+' | '+r.length+' bytes\\n'+r.details.join('\\n');const b=r.raw.match(/../g)||[],pre=document.getElementById('bytes');pre.replaceChildren();for(let i=0;i<b.length;i+=16){pre.append(document.createTextNode(i.toString(16).padStart(4,'0')+'  '));for(let j=i;j<Math.min(i+16,b.length);j++){const el=document.createElement(j>=r.highlight[0]&&j<r.highlight[1]?'mark':'span');el.textContent=b[j]+' ';pre.append(el)}let a=b.slice(i,i+16).map(h=>{const x=parseInt(h,16);return x>=32&&x<127?String.fromCharCode(x):'.'}).join('');pre.append(document.createTextNode(' '.repeat(3*(16-Math.min(16,b.length-i)))+'  '+a+'\\n'))}}function show(){body.replaceChildren();const all=captures[c.value],q=f.value.toLowerCase();const found=all.filter(r=>[r.n,r.src,r.dst,r.proto,r.info,r.sp,r.dp,...r.details].join(' ').toLowerCase().includes(q));document.getElementById('status').textContent=found.length+' of '+all.length+' frames';let pick=null;for(const r of found){const tr=document.createElement('tr');for(const v of [r.n,r.time.toFixed(6),r.src,r.dst,r.proto,r.length,r.info]){const td=document.createElement('td');td.textContent=v;tr.append(td)}tr.onclick=()=>select(r,tr);tr.tabIndex=0;tr.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();select(r,tr)}};body.append(tr);if(!pick||r.n===chosen)pick=[r,tr]}if(pick)select(...pick);else{document.getElementById('details').textContent='No matching frames';document.getElementById('bytes').textContent=''}}c.onchange=()=>{chosen=0;f.value='';show()};f.oninput=show;show()</script></html>'''.replace('DATA',data,1)
 (R/'Packet_Analysis_Viewer.html').write_text(page)
 print('Parsed',len(allfiles),'PCAPs',sum(len(r) for r in allfiles.values()),'frames; generated',len(manifest),'figures')
 for x in manifest:print(x['figure'],x['frame'],x['description'])
if __name__=='__main__':main()
