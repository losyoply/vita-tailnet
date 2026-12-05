//! Single-owner IPv4 direct carrier. Same socket for Disco and WireGuard.
//! The native WireGuard manager, not this transport, authenticates payloads.
//! No threads, no native route modifications, no endpoint advertisement yet.
use std::{collections::VecDeque,io,net::{SocketAddr,UdpSocket},time::{Duration,Instant}};
use ts_disco::{CallMeMaybe,Encrypted,Endpoint,Header,Packet,Ping,Plaintext,Pong,keys::{DiscoPrivateKey,DiscoPublicKey}};
use vt_transport::{Datagram,TransportAddr,MAX_WIRE};
use crate::direct_probe::{ProbeTarget,valid_endpoint,random,ping_bytes};

const TTL:Duration=Duration::from_millis(6500);
const INTERVAL:Duration=Duration::from_secs(2);
// Bounded per-peer ciphertext queue; allow a small burst from the shared
// UDP socket without increasing the 12-receive per-tick work budget.
const CAP:usize=if cfg!(feature="resident-burst-queue"){16}else{4};
#[derive(Clone,Copy,Debug,Default)]
pub struct Stats{pub pings:u32,pub pongs:u32,pub tx:u32,pub rx:u32,pub rejected:u32,pub fallback:u32,pub ambiguous:u32,pub dropped:u32,pub tx_payload:u32,pub rx_payload:u32}
struct Path{addr:SocketAddr,ping:Option<([u8;12],Instant)>,pong:Option<Instant>,blocked:Option<Instant>}
impl Path{fn rx_fresh(&self,now:Instant)->bool{self.pong.is_some_and(|t|now.saturating_duration_since(t)<TTL)}fn fresh(&self,now:Instant)->bool{self.rx_fresh(now)&&!self.blocked.is_some_and(|t|now.saturating_duration_since(t)<TTL)}}
struct Lane{node:[u8;32],key:DiscoPublicKey,paths:Vec<Path>,queue:VecDeque<Datagram>}
pub enum Sent{Direct,Relay,Ambiguous}
struct StunRound{at:Instant,pending:Vec<(SocketAddr,[u8;12])>,found:Vec<SocketAddr>}
pub struct DirectData{socket:UdpSocket,secret:DiscoPrivateKey,node:[u8;32],lanes:Vec<Option<Lane>>,epoch:u64,draining:bool,stats:Stats,cursor:usize,cmm_rx:[Option<Instant>;5],stun:Option<StunRound>,resume_probe:bool,#[cfg(feature="test-direct-loss")] fixture_loss:bool}
impl DirectData{
 pub fn open(secret:DiscoPrivateKey,node:[u8;32],targets:&[Option<ProbeTarget>])->io::Result<Self>{
  if targets.is_empty()||targets.len()>5||node==[0;32]{return Err(io::Error::other("direct lane count"))}
  let socket=UdpSocket::bind("0.0.0.0:0")?;socket.set_nonblocking(true)?;
  let lanes=targets.iter().map(|t|{let t=t.as_ref()?;if t.node==node||t.node==[0;32]||t.disco==[0;32]||t.disco==secret.public_key().0||targets.iter().flatten().filter(|p|p.node==t.node||p.disco==t.disco).count()!=1{return None}
   let mut paths:Vec<Path>=Vec::new();for &addr in t.endpoints.iter().take(16){if valid_endpoint(addr)&&!paths.iter().any(|p|p.addr==addr){paths.push(Path{addr,ping:None,pong:None,blocked:None});}}
   Some(Lane{node:t.node,key:DiscoPublicKey(t.disco),paths,queue:VecDeque::with_capacity(CAP)})}).collect();
  Ok(Self{socket,secret,node,lanes,epoch:0,draining:false,stats:Stats::default(),cursor:0,cmm_rx:[None;5],stun:None,resume_probe:false,#[cfg(feature="test-direct-loss")] fixture_loss:false})
 }
 pub fn bind_epoch(&mut self,e:u64)->bool{if self.epoch!=0||e==0{return false}self.epoch=e;true}
 pub fn stats(&self)->Stats{self.stats}
 /// Read-only path hint. A fresh Disco Pong is not proof of WG payload
 /// delivery; callers must separately verify decrypted packet delivery.
 pub fn path_ready(&self,lane:usize)->bool{if self.draining||self.resume_probe||self.epoch==0{return false}let now=Instant::now();self.lanes.get(lane).and_then(|l|l.as_ref()).is_some_and(|l|l.paths.iter().any(|p|p.fresh(now)&&self.match_path(p.addr,now)==Some(lane)))}
 /// Keep the UDP socket, peer identities and candidate endpoints. Revoke
 /// only pre-wake path proofs, outstanding discovery transactions and old
 /// ciphertext. No native or application payload IO during this phase.
 pub fn begin_resume_probe(&mut self)->bool{
  if self.draining||self.epoch==0{return false}
  self.resume_probe=true;self.stun=None;self.cmm_rx=[None;5];
  for l in self.lanes.iter_mut().flatten(){
   self.stats.dropped=self.stats.dropped.saturating_add(l.queue.len() as u32);l.queue.clear();
   for p in &mut l.paths{p.ping=None;p.pong=None;p.blocked=None;}
  }true
 }
 /// Only the caller's independently checked resume commit can end probe
 /// mode. Unvalidated lanes continue to use DERP, not a stale UDP grant.
 pub fn finish_resume_probe(&mut self)->bool{
  if self.draining||!self.resume_probe{return false}self.resume_probe=false;true
 }
 /// Each lane with known candidate addresses needs a fresh authenticated
 /// Pong. No candidates is not a positive health result.
 pub fn resume_paths_verified(&self)->bool{
  if !self.resume_probe||self.draining{return false}
  let now=Instant::now();let mut lanes=self.lanes.iter().flatten().filter(|l|!l.paths.is_empty()).peekable();
  lanes.peek().is_some()&&lanes.all(|l|l.paths.iter().any(|p|p.fresh(now)))
 }
 /// Replace candidate addresses on the same authenticated lane. Never
 /// inherit path validation or queued ciphertext from a changed list.
 pub fn replace_endpoints(&mut self,lane:usize,node:[u8;32],key:[u8;32],eps:&[SocketAddr])->bool{
  if self.draining||self.epoch==0||eps.len()>16{return false}
  let Some(l)=self.lanes.get_mut(lane).and_then(|x|x.as_mut())else{return false};
  if l.node!=node||l.key.0!=key{return false}
  let mut paths=Vec::new();
  for &addr in eps{if valid_endpoint(addr)&&!paths.iter().any(|p:&Path|p.addr==addr){paths.push(Path{addr,ping:None,pong:None,blocked:None});}}
  self.stats.dropped=self.stats.dropped.saturating_add(l.queue.len() as u32);
  l.queue.clear();l.paths=paths;
  true
 }
 /// Build a bounded encrypted CallMeMaybe for the exact selected lane.
 pub fn call_me_maybe(&self,lane:usize,eps:&[SocketAddr])->io::Result<Option<Vec<u8>>>{
  if self.draining||self.epoch==0||eps.is_empty()||eps.len()>5||eps.iter().any(|a|!valid_endpoint(*a)){return Ok(None)}let Some(l)=self.lanes.get(lane).and_then(|l|l.as_ref())else{return Ok(None)};
  let mut b=Packet::<Plaintext>::vec_for_message(CallMeMaybe::size_for_endpoint_count(eps.len()));let p=Packet::<Plaintext>::init_from_bytes::<CallMeMaybe>(&mut b,|m|{for(i,a)in eps.iter().enumerate(){m.endpoints[i]=Endpoint::from_socket_addr(*a);}}).map_err(|_|io::Error::other("cmm encoding"))?;
  p.encrypt_in_place(&self.secret,&l.key,random::<{Header::NONCE_LEN}>()?).map_err(|_|io::Error::other("cmm encryption"))?;Ok(Some(b))
 }
 /// DERP-authenticated lane plus Disco authentication are both required.
 /// CMM addresses are candidates only. Only matched UDP Pongs prove paths.
 pub fn receive_cmm(&mut self,lane:usize,bytes:&mut[u8])->bool{
  if self.draining||self.epoch==0||bytes.len()>512||lane>=self.lanes.len(){return false}let now=Instant::now();if self.cmm_rx[lane].is_some_and(|t|now.saturating_duration_since(t)<Duration::from_secs(5)){return false}
  let Some(l)=self.lanes[lane].as_mut()else{return false};let Ok(p)=Packet::<Encrypted>::from_encrypted_bytes_mut(bytes)else{return false};if p.header().sender_pub()!=l.key{return false}let Ok(p)=p.decrypt_in_place(&self.secret)else{return false};if p.version()!=Some(0){return false}let Some(m)=p.as_msg::<CallMeMaybe>()else{return false};if m.endpoints.is_empty()||m.endpoints.len()>16{return false}
  let mut any=false;for e in &m.endpoints{let a=e.socket_addr();if !valid_endpoint(a){continue}if let Some(p)=l.paths.iter_mut().find(|p|p.addr==a){if !p.fresh(now){p.ping=None;}any=true;}else if l.paths.len()<16{l.paths.push(Path{addr:a,ping:None,pong:None,blocked:None});any=true;}}
  if any{self.cmm_rx[lane]=Some(now);}any
 }
 /// Initial bounded STUN exchange on the *actual* Disco/WG socket, before
 /// native activation. Never opens a second socket or logs public addresses.
 pub fn discover_stun(&mut self,servers:&[SocketAddr],mut stop:impl FnMut()->bool,mut report:impl FnMut(u32,u32))->io::Result<Vec<SocketAddr>>{
  use crate::stun::{encode_binding_request,matched_ipv4_response};
  if self.epoch!=0||self.draining{return Err(io::Error::other("STUN before bind only"))}
  let at=Instant::now();let mut pending=Vec::new();let mut found=Vec::new();
  for &server in servers.iter().take(5){if stop(){return Ok(found)}if pending.iter().any(|(s,_)|*s==server){continue}let tx=random::<12>()?;let b=encode_binding_request(&tx);if self.socket.send_to(&b,server).is_ok_and(|n|n==b.len()){pending.push((server,tx));}}
  report(72,pending.len() as u32);let mut b=[0;1536];let mut count=0;let mut replies=0;
  while !pending.is_empty()&&at.elapsed()<Duration::from_millis(1800)&&!stop()&&count<128{
   match self.socket.recv_from(&mut b){Ok((n,src))=>{count+=1;if pending.iter().any(|(s,_)|*s==src){replies+=1;}if let Some((i,addr))=pending.iter().enumerate().find_map(|(i,(server,tx))|matched_ipv4_response(&b[..n],src,*server,tx).map(|a|(i,a))){pending.remove(i);if !found.contains(&addr){found.push(addr);}}else if b[..n].starts_with(&Header::MAGIC){self.disco(&mut b[..n],src,Instant::now())?;}},Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::TimedOut)=>std::thread::sleep(Duration::from_millis(2)),Err(e)=>return Err(e)}
 }report(73,replies);Ok(found)
 }
 /// Active-session refresh uses the existing nonblocking receive pump.
 /// No DNS, sleeping, extra sockets, or native route changes here.
 pub fn start_stun_refresh(&mut self,servers:&[SocketAddr])->io::Result<Option<usize>>{
  if self.epoch==0||self.draining||self.stun.is_some(){return Ok(None)}
  let mut round=StunRound{at:Instant::now(),pending:Vec::new(),found:Vec::new()};
  for &server in servers.iter().take(5){
   if !server.is_ipv4()||round.pending.iter().any(|(s,_)|*s==server){continue}
   let tx=random::<12>()?;let b=crate::stun::encode_binding_request(&tx);
   if self.socket.send_to(&b,server).is_ok_and(|n|n==b.len()){round.pending.push((server,tx));}
  }
  let n=round.pending.len();self.stun=Some(round);Ok(Some(n))
 }
 pub fn take_stun_refresh(&mut self)->Option<Vec<SocketAddr>>{
  if self.draining{return None}
  if self.stun.as_ref().is_some_and(|r|r.pending.is_empty()||r.at.elapsed()>=Duration::from_millis(1800)){return self.stun.take().map(|r|r.found)}
  None
 }
 fn accept_stun_refresh(&mut self,b:&[u8],src:SocketAddr,now:Instant){
  let Some(r)=self.stun.as_mut()else{return};
  if now.saturating_duration_since(r.at)>=Duration::from_millis(1800){return}
  if let Some((i,addr))=r.pending.iter().enumerate().find_map(|(i,(server,tx))|crate::stun::matched_ipv4_response(b,src,*server,tx).map(|a|(i,a))){
   r.pending.remove(i);if !r.found.contains(&addr){r.found.push(addr);}
  }
 }
 #[cfg(feature="test-direct-loss")]
 pub fn test_lose_underlay(&mut self){self.fixture_loss=true;}
 #[cfg(feature="test-direct-loss")]
 pub fn test_paths_expired(&self)->bool{let now=Instant::now();self.lanes.iter().flatten().all(|l|l.paths.iter().all(|p|!p.fresh(now)))}
 pub fn begin_drain(&mut self){self.draining=true;self.stun=None;}
 /// Metadata changed: old discovery grants are no longer usable. No
 /// ciphertext from the old endpoint table may enter the new one.
 pub fn invalidate(&mut self){self.begin_drain();for l in self.lanes.iter_mut().flatten(){self.stats.dropped=self.stats.dropped.saturating_add(l.queue.len() as u32);l.queue.clear();l.paths.clear();}}
 pub fn admitted_empty(&self)->bool{self.lanes.iter().flatten().all(|l|l.queue.is_empty())}
 fn match_path(&self,addr:SocketAddr,now:Instant)->Option<usize>{let mut it=self.lanes.iter().enumerate().filter(|(_,l)|l.as_ref().is_some_and(|l|l.paths.iter().any(|p|p.addr==addr&&p.rx_fresh(now))));let(i,_)=it.next()?;if it.next().is_some(){None}else{Some(i)}}
 fn disco(&mut self,b:&mut[u8],src:SocketAddr,now:Instant)->io::Result<()>{
  if !valid_endpoint(src){return Ok(())}
  let Ok(p)=Packet::<Encrypted>::from_encrypted_bytes_mut(b)else{return Ok(())};let key=p.header().sender_pub();
  let Some(l)=self.lanes.iter_mut().flatten().find(|l|l.key==key)else{return Ok(())};let Ok(p)=p.decrypt_in_place(&self.secret)else{return Ok(())};
  if let Some(pong)=p.as_msg::<Pong>(){let tx=pong.tx_id;if let Some(path)=l.paths.iter_mut().find(|p|p.addr==src&&p.ping.is_some_and(|(t,at)|t==tx&&now.saturating_duration_since(at)<TTL)){path.pong=Some(now);path.ping=None;self.stats.pongs=self.stats.pongs.saturating_add(1);}return Ok(())}
  if let Some(ping)=p.as_msg::<Ping>(){let tx=ping.tx_id;if ping.node_key.0!=l.node{return Ok(())}
   // A known peer's authenticated Ping may reveal a NAT-mapped source.
   // It is still only a candidate until our own Pong matches it.
   if !l.paths.iter().any(|p|p.addr==src)&&l.paths.len()<16{l.paths.push(Path{addr:src,ping:None,pong:None,blocked:None});}
   let mut out=Packet::<Plaintext>::vec_for_message(Pong::size());let p=Packet::<Plaintext>::init_from_bytes::<Pong>(&mut out,|p|{p.tx_id=tx;p.src=Endpoint::from_socket_addr(src);}).map_err(|_|io::Error::other("disco pong"))?;
   p.encrypt_in_place(&self.secret,&key,random::<{Header::NONCE_LEN}>()?).map_err(|_|io::Error::other("disco pong encryption"))?;let _=self.socket.send_to(&out,src);
  }Ok(())
 }
 /// Bounded work per tick. Avoid starving the established DERP path.
 pub fn poll(&mut self)->io::Result<()>{if self.draining{return Ok(())}
  #[cfg(feature="test-direct-loss")]
  if self.fixture_loss{return Ok(())}
  let now=Instant::now();
  // At most two new probes per tick, rotate across lanes.
  let mut budget=2;
  for off in 0..self.lanes.len(){let i=(self.cursor+off)%self.lanes.len();if let Some(l)=self.lanes[i].as_mut(){for p in &mut l.paths{if budget==0{break}if p.ping.is_some_and(|(_,t)|now.saturating_duration_since(t)<INTERVAL)||p.pong.is_some_and(|t|now.saturating_duration_since(t)<INTERVAL){continue}
   let tx=random::<12>()?;let b=ping_bytes(&self.secret,self.node,l.key,tx)?;p.ping=Some((tx,now));budget-=1;
   if self.socket.send_to(&b,p.addr).is_ok_and(|n|n==b.len()){self.stats.pings=self.stats.pings.saturating_add(1);}
  }}}
  self.cursor=(self.cursor+1)%self.lanes.len();let mut b=[0u8;1536];
  for _ in 0..12{let(n,src)=match self.socket.recv_from(&mut b){Ok(x)=>x,Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::TimedOut)=>break,Err(e)=>return Err(e)};
   if crate::stun::looks_like_stun(&b[..n]){self.accept_stun_refresh(&b[..n],src,Instant::now());continue}
   if b[..n].starts_with(&Header::MAGIC){self.disco(&mut b[..n],src,now)?;continue}
   if self.epoch==0||self.resume_probe{continue}let Some(i)=self.match_path(src,now)else{self.stats.rejected=self.stats.rejected.saturating_add(1);continue};let l=self.lanes[i].as_mut().unwrap();
   // Only valid WG wire shapes; queue carries ciphertext and the exact
   // native lane identity. Invalid MAC/index is rejected in C.
   if l.queue.len()==CAP{self.stats.dropped=self.stats.dropped.saturating_add(1);continue}
   if let Ok(d)=Datagram::new(self.epoch,l.node,TransportAddr::Udp(src),&b[..n]){l.queue.push_back(d);self.stats.rx=self.stats.rx.saturating_add(1);if b[..4]==[4,0,0,0]&&n>32{self.stats.rx_payload=self.stats.rx_payload.saturating_add(1);}}else{self.stats.rejected=self.stats.rejected.saturating_add(1);}
  }Ok(())
 }
 pub fn send(&mut self,lane:usize,b:&[u8])->Sent{
  // Handshakes remain on DERP for the initial data-plane experiment.
  // No duplicated ciphertext, including ambiguous short UDP writes.
  if self.draining||self.resume_probe||self.epoch==0||b.get(..4)!=Some(&[4,0,0,0]){return Sent::Relay}
  let now=Instant::now();let Some(addr)=self.lanes.get(lane).and_then(|l|l.as_ref()).and_then(|l|l.paths.iter().find(|p|p.fresh(now)).map(|p|p.addr))else{return Sent::Relay};
  if self.match_path(addr,now)!=Some(lane){return Sent::Relay}
  // Only in the explicit fault-injection build: model a successful local
  // UDP send whose datagram is lost on the underlay. Never count it as TX.
  #[cfg(feature="test-direct-loss")]
  if self.fixture_loss{return Sent::Ambiguous}
  match self.socket.send_to(b,addr){Ok(n) if n==b.len()=>{self.stats.tx=self.stats.tx.saturating_add(1);if n>32{self.stats.tx_payload=self.stats.tx_payload.saturating_add(1);}Sent::Direct},Ok(_)=>{self.stats.ambiguous=self.stats.ambiguous.saturating_add(1);self.block(lane,addr,now);Sent::Ambiguous},Err(_)=>{self.stats.fallback=self.stats.fallback.saturating_add(1);self.block(lane,addr,now);Sent::Relay}}
 }
 fn block(&mut self,lane:usize,addr:SocketAddr,now:Instant){if let Some(p)=self.lanes[lane].as_mut().and_then(|l|l.paths.iter_mut().find(|p|p.addr==addr)){p.blocked=Some(now);}}
 pub fn receive(&mut self,lane:usize,out:&mut[u8])->Option<usize>{if self.resume_probe{return None}let q=&mut self.lanes.get_mut(lane)?.as_mut()?.queue;let d=q.front()?;if d.epoch!=self.epoch||out.len()<MAX_WIRE{return None}let d=q.pop_front()?;let n=d.bytes().len();out[..n].copy_from_slice(d.bytes());Some(n)}
}

#[cfg(test)]mod tests{
 use super::*;
 #[test]fn cmm_binds_derp_lane_and_disco_key_and_never_validates_path(){
  let a=DiscoPrivateKey::from_bytes([9;32]);let b=DiscoPrivateKey::from_bytes([10;32]);let akey=a.public_key().0;let bkey=b.public_key().0;
  let mut x=DirectData::open(a,[1;32],&[Some(ProbeTarget{node:[2;32],disco:bkey,endpoints:vec![]})]).unwrap();let mut y=DirectData::open(b,[2;32],&[Some(ProbeTarget{node:[1;32],disco:akey,endpoints:vec![]})]).unwrap();assert!(x.bind_epoch(1)&&y.bind_epoch(1));let ep="1.2.3.4:41641".parse().unwrap();let pkt=x.call_me_maybe(0,&[ep]).unwrap().unwrap();assert!(!y.receive_cmm(1,&mut pkt.clone()));let mut bad=pkt.clone();*bad.last_mut().unwrap()^=1;assert!(!y.receive_cmm(0,&mut bad));assert!(y.receive_cmm(0,&mut pkt.clone()));assert!(!y.receive_cmm(0,&mut pkt.clone()));assert_eq!(y.lanes[0].as_ref().unwrap().paths.len(),1);assert!(y.match_path(ep,Instant::now()).is_none());y.begin_drain();assert!(y.call_me_maybe(0,&[ep]).unwrap().is_none());assert!(!y.receive_cmm(0,&mut pkt.clone()));
 }
 #[test]fn stun_reuses_data_socket(){
  let mut d=DirectData::open(DiscoPrivateKey::from_bytes([9;32]),[1;32],&[None]).unwrap();let port=d.socket.local_addr().unwrap().port();
  let server=UdpSocket::bind("127.0.0.1:0").unwrap();server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();let addr=server.local_addr().unwrap();
  let h=std::thread::spawn(move||{let mut req=[0;20];let(n,src)=server.recv_from(&mut req).unwrap();assert_eq!(n,20);assert_eq!(src.port(),port);let mut r=vec![1,1,0,12];let cookie=crate::stun::MAGIC_COOKIE.to_be_bytes();r.extend_from_slice(&cookie);r.extend_from_slice(&req[8..20]);r.extend_from_slice(&[0,32,0,8,0,1]);r.extend_from_slice(&(45678u16^0x2112).to_be_bytes());for (a,b) in [1,2,3,4].into_iter().zip(cookie){r.push(a^b);}server.send_to(&r,src).unwrap();});
  assert_eq!(d.discover_stun(&[addr],||false,|_,_|{}).unwrap(),vec!["1.2.3.4:45678".parse::<SocketAddr>().unwrap()]);h.join().unwrap();assert_eq!(d.socket.local_addr().unwrap().port(),port);assert!(d.bind_epoch(7));assert!(d.discover_stun(&[addr],||false,|_,_|{}).is_err());
 }
 fn fixture()->(DirectData,UdpSocket){let a=UdpSocket::bind("127.0.0.1:0").unwrap();a.set_nonblocking(true).unwrap();let b=UdpSocket::bind("127.0.0.1:0").unwrap();b.set_read_timeout(Some(Duration::from_secs(1))).unwrap();let now=Instant::now();let lane=Lane{node:[2;32],key:DiscoPublicKey([3;32]),paths:vec![Path{addr:b.local_addr().unwrap(),ping:None,pong:Some(now),blocked:None}],queue:VecDeque::with_capacity(CAP)};let mut d=DirectData{socket:a,secret:DiscoPrivateKey::from_bytes([9;32]),node:[1;32],lanes:vec![Some(lane)],epoch:0,draining:false,stats:Stats::default(),cursor:0,cmm_rx:[None;5],stun:None,resume_probe:false,#[cfg(feature="test-direct-loss")] fixture_loss:false};assert!(d.bind_epoch(7));assert!(!d.bind_epoch(8));(d,b)}
 #[test]fn wake_reuses_socket_but_not_old_path_proofs(){
  let(mut d,b)=fixture();let port=d.socket.local_addr().unwrap();let addr=b.local_addr().unwrap();let now=Instant::now();
  let mut frame=[0u8;64];frame[0]=4;
  assert!(matches!(d.send(0,&frame),Sent::Direct));assert!(d.begin_resume_probe());
  assert_eq!(d.socket.local_addr().unwrap(),port);assert_eq!(d.epoch,7);assert!(d.match_path(addr,now).is_none());
  assert!(matches!(d.send(0,&frame),Sent::Relay));
  // Simulate freshly authenticated path proof while the payload gate is closed.
  d.lanes[0].as_mut().unwrap().paths[0].pong=Some(Instant::now());
  assert!(matches!(d.send(0,&frame),Sent::Relay));
  b.send_to(&frame,port).unwrap();d.poll().unwrap();assert!(d.admitted_empty());
  assert!(d.finish_resume_probe());assert!(matches!(d.send(0,&frame),Sent::Direct));
  assert!(d.begin_resume_probe());assert!(d.finish_resume_probe());assert!(matches!(d.send(0,&frame),Sent::Relay));
 }
 #[test]fn outbound_block_does_not_revoke_proven_inbound_path(){
  let(mut d,b)=fixture();let addr=b.local_addr().unwrap();let port=d.socket.local_addr().unwrap();let now=Instant::now();let mut frame=[0u8;64];frame[0]=4;
  assert!(d.path_ready(0));d.block(0,addr,now);assert!(!d.path_ready(0));assert!(matches!(d.send(0,&frame),Sent::Relay));assert_eq!(d.match_path(addr,now),Some(0));b.send_to(&frame,port).unwrap();let at=Instant::now();let mut out=[0;MAX_WIRE];loop{d.poll().unwrap();if d.receive(0,&mut out)==Some(64){break}assert!(at.elapsed()<Duration::from_secs(1));std::thread::sleep(Duration::from_millis(1));}assert_eq!(&out[..64],&frame);
  d.invalidate();assert!(!d.path_ready(0));assert!(d.match_path(addr,now).is_none());
 }
 #[test]fn refresh_interleaves_data_and_checks_source_tx_and_expiry(){
  let(mut d,peer)=fixture();let server=UdpSocket::bind("127.0.0.1:0").unwrap();server.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
  let addr=server.local_addr().unwrap();assert_eq!(d.start_stun_refresh(&[addr,addr]).unwrap(),Some(1));assert_eq!(d.start_stun_refresh(&[addr]).unwrap(),None);
  let mut req=[0;20];let(n,src)=server.recv_from(&mut req).unwrap();assert_eq!(n,20);assert_eq!(src,d.socket.local_addr().unwrap());
  let mut r=vec![1,1,0,12];let cookie=crate::stun::MAGIC_COOKIE.to_be_bytes();r.extend_from_slice(&cookie);r.extend_from_slice(&req[8..20]);r.extend_from_slice(&[0,32,0,8,0,1]);r.extend_from_slice(&(45678u16^0x2112).to_be_bytes());for (a,b) in [1,2,3,4].into_iter().zip(cookie){r.push(a^b);}
  let mut wrong=r.clone();wrong[8]^=1;d.accept_stun_refresh(&wrong,addr,Instant::now());d.accept_stun_refresh(&r,peer.local_addr().unwrap(),Instant::now());assert!(d.take_stun_refresh().is_none());
  let mut frame=[0;64];frame[0]=4;peer.send_to(&frame,src).unwrap();server.send_to(&r,src).unwrap();
  let at=Instant::now();let mut got=None;while at.elapsed()<Duration::from_secs(1){d.poll().unwrap();if let Some(v)=d.take_stun_refresh(){got=Some(v);break}std::thread::sleep(Duration::from_millis(1));}
  assert_eq!(got,Some(vec!["1.2.3.4:45678".parse().unwrap()]));let mut out=[0;MAX_WIRE];assert_eq!(d.receive(0,&mut out),Some(64));
  assert_eq!(d.start_stun_refresh(&[addr]).unwrap(),Some(1));d.stun.as_mut().unwrap().at=Instant::now()-Duration::from_secs(2);assert_eq!(d.take_stun_refresh(),Some(vec![]));
  assert_eq!(d.start_stun_refresh(&[addr]).unwrap(),Some(1));d.begin_drain();assert!(d.stun.is_none());assert_eq!(d.start_stun_refresh(&[addr]).unwrap(),None);
 }
 #[test]fn endpoint_replacement_requires_same_identity_and_fresh_probe(){
  let(mut d,b)=fixture();let old=b.local_addr().unwrap();let new="192.168.1.50:5555".parse().unwrap();
  let mut frame=[0;64];frame[0]=4;assert!(matches!(d.send(0,&frame),Sent::Direct));
  assert!(!d.replace_endpoints(0,[2;32],[8;32],&[new]));
  assert_eq!(d.match_path(old,Instant::now()),Some(0));
  assert!(d.replace_endpoints(0,[2;32],[3;32],&[new,new]));assert_eq!(d.lanes[0].as_ref().unwrap().paths.len(),1);
  assert!(d.match_path(old,Instant::now()).is_none());assert!(d.match_path(new,Instant::now()).is_none());
  assert!(matches!(d.send(0,&frame),Sent::Relay));
  assert!(d.replace_endpoints(0,[2;32],[3;32],&[]));assert!(d.lanes[0].as_ref().unwrap().paths.is_empty());
  d.begin_drain();assert!(!d.replace_endpoints(0,[2;32],[3;32],&[new]));
 }
 #[test]fn changed_endpoint_rejects_replayed_pong_and_requires_new_transaction(){
  let a=DiscoPrivateKey::from_bytes([9;32]);let b=DiscoPrivateKey::from_bytes([10;32]);
  let akey=a.public_key();let bkey=b.public_key().0;
  let old="192.168.1.40:41641".parse().unwrap();let new="192.168.1.40:41642".parse().unwrap();
  let mut d=DirectData::open(a,[1;32],&[Some(ProbeTarget{node:[2;32],disco:bkey,endpoints:vec![old]})]).unwrap();assert!(d.bind_epoch(7));
  let now=Instant::now();
  let pong=|tx:[u8;12]|{
   let mut bytes=Packet::<Plaintext>::vec_for_message(Pong::size());
   let p=Packet::<Plaintext>::init_from_bytes::<Pong>(&mut bytes,|p|{p.tx_id=tx;p.src=Endpoint::from_socket_addr(new);}).unwrap();
   p.encrypt_in_place(&b,&akey,random::<{Header::NONCE_LEN}>().unwrap()).unwrap();bytes
  };
  d.lanes[0].as_mut().unwrap().paths[0].ping=Some(([1;12],now));
  let stale=pong([1;12]);d.disco(&mut stale.clone(),old,now).unwrap();assert_eq!(d.match_path(old,now),Some(0));
  assert!(d.replace_endpoints(0,[2;32],bkey,&[new]));
  d.disco(&mut stale.clone(),new,now).unwrap();assert!(d.match_path(new,now).is_none());
  d.lanes[0].as_mut().unwrap().paths[0].ping=Some(([2;12],now));
  d.disco(&mut stale.clone(),new,now).unwrap();assert!(d.match_path(new,now).is_none());
  let fresh=pong([2;12]);d.disco(&mut fresh.clone(),old,now).unwrap();assert!(d.match_path(new,now).is_none());
  d.disco(&mut fresh.clone(),new,now).unwrap();assert_eq!(d.match_path(new,now),Some(0));assert!(d.match_path(old,now).is_none());
  assert_eq!(d.stats.pongs,2);
 }
 // Explicit local-interface fixture: real UDP sockets and encrypted
 // Disco exchanges, without changing the host's network or routing.
 #[test]
 #[ignore = "requires VT_TEST_IPV4 set to a local non-loopback IPv4 address"]
 fn actual_udp_port_migration_reprobes_and_resumes(){
  use std::net::{IpAddr,Ipv4Addr};
  let ip:Ipv4Addr=std::env::var("VT_TEST_IPV4").unwrap().parse().unwrap();
  assert!(valid_endpoint(SocketAddr::new(IpAddr::V4(ip),1)));
  let local=|d:&DirectData|SocketAddr::new(IpAddr::V4(ip),d.socket.local_addr().unwrap().port());
  let a=DiscoPrivateKey::from_bytes([9;32]);let b=DiscoPrivateKey::from_bytes([10;32]);let ak=a.public_key().0;let bk=b.public_key().0;
  let mut x=DirectData::open(a,[1;32],&[Some(ProbeTarget{node:[2;32],disco:bk,endpoints:vec![]})]).unwrap();assert!(x.bind_epoch(7));
  let mut old=DirectData::open(b,[2;32],&[Some(ProbeTarget{node:[1;32],disco:ak,endpoints:vec![local(&x)]})]).unwrap();assert!(old.bind_epoch(8));
  let old_addr=local(&old);assert!(x.replace_endpoints(0,[2;32],bk,&[old_addr]));
  let prove=|x:&mut DirectData,y:&mut DirectData,addr:SocketAddr|{
   let at=Instant::now();while at.elapsed()<Duration::from_secs(3){x.poll().unwrap();y.poll().unwrap();if x.match_path(addr,Instant::now())==Some(0)&&y.match_path(local(x),Instant::now())==Some(0){return}std::thread::sleep(Duration::from_millis(2));}panic!("fresh UDP discovery did not complete")
  };
  prove(&mut x,&mut old,old_addr);
  let mut frame=[0u8;64];frame[0]=4;frame[63]=11;
  assert!(matches!(x.send(0,&frame),Sent::Direct));
  let at=Instant::now();let mut out=[0u8;MAX_WIRE];loop{old.poll().unwrap();if old.receive(0,&mut out)==Some(64){assert_eq!(&out[..64],&frame);break}assert!(at.elapsed()<Duration::from_secs(1));std::thread::sleep(Duration::from_millis(2));}
  // Keep the old socket allocated so the new port cannot be reused.
  let mut new=DirectData::open(DiscoPrivateKey::from_bytes([10;32]),[2;32],&[Some(ProbeTarget{node:[1;32],disco:ak,endpoints:vec![local(&x)]})]).unwrap();assert!(new.bind_epoch(9));
  let new_addr=local(&new);assert_ne!(new_addr,old_addr);
  assert!(x.replace_endpoints(0,[2;32],bk,&[new_addr]));assert!(matches!(x.send(0,&frame),Sent::Relay));
  assert!(x.match_path(old_addr,Instant::now()).is_none());
  prove(&mut x,&mut new,new_addr);assert!(x.match_path(old_addr,Instant::now()).is_none());
  frame[63]=22;assert!(matches!(x.send(0,&frame),Sent::Direct));
  let at=Instant::now();loop{new.poll().unwrap();if new.receive(0,&mut out)==Some(64){assert_eq!(&out[..64],&frame);break}assert!(at.elapsed()<Duration::from_secs(1));std::thread::sleep(Duration::from_millis(2));}
  old.poll().unwrap();assert!(old.receive(0,&mut out).is_none());
 }
 #[test]fn actual_udp_and_drain(){let(mut d,b)=fixture();let mut frame=[0;64];frame[0]=4;frame[63]=42;assert!(matches!(d.send(0,&frame),Sent::Direct));let mut out=[0;MAX_WIRE];let(n,src)=b.recv_from(&mut out).unwrap();assert_eq!(&out[..n],&frame);assert_eq!(src,d.socket.local_addr().unwrap());for _ in 0..CAP+2{b.send_to(&frame,src).unwrap();}let at=Instant::now();while (d.stats.rx+d.stats.dropped)<(CAP+2) as u32&&at.elapsed()<Duration::from_secs(1){d.poll().unwrap();std::thread::sleep(Duration::from_millis(1));}assert_eq!(d.stats.rx,CAP as u32);assert_eq!(d.stats.dropped,2);assert_eq!(d.stats.tx_payload,1);assert_eq!(d.stats.rx_payload,CAP as u32);d.begin_drain();assert!(matches!(d.send(0,&frame),Sent::Relay));b.send_to(&frame,src).unwrap();d.poll().unwrap();for _ in 0..CAP{let n=d.receive(0,&mut out).unwrap();assert_eq!(&out[..n],&frame);}assert!(d.admitted_empty());assert!(d.receive(0,&mut out).is_none());}
 #[cfg(feature="resident-burst-queue")]
 #[test]fn burst_queue_absorbs_full_poll_batch_in_order(){let(mut d,b)=fixture();let src=d.socket.local_addr().unwrap();for i in 0..12{let mut frame=[0;64];frame[0]=4;frame[63]=i;b.send_to(&frame,src).unwrap();}let at=Instant::now();while d.stats.rx<12&&at.elapsed()<Duration::from_secs(1){d.poll().unwrap();std::thread::sleep(Duration::from_millis(1));}assert_eq!(d.stats.rx,12);assert_eq!(d.stats.dropped,0);let mut out=[0;MAX_WIRE];for i in 0..12{assert_eq!(d.receive(0,&mut out),Some(64));assert_eq!(out[63],i);}assert!(d.admitted_empty());}
 #[test]fn expiry_ambiguity_and_invalidation(){let(mut d,b)=fixture();let now=Instant::now();let addr=b.local_addr().unwrap();let mut frame=[0;64];frame[0]=4;assert_eq!(d.match_path(addr,now),Some(0));let other=Lane{node:[4;32],key:DiscoPublicKey([5;32]),paths:vec![Path{addr,ping:None,pong:Some(now),blocked:None}],queue:VecDeque::new()};d.lanes.push(Some(other));assert!(matches!(d.send(0,&frame),Sent::Relay));d.lanes.pop();d.lanes[0].as_mut().unwrap().paths[0].pong=Some(now-TTL);assert!(matches!(d.send(0,&frame),Sent::Relay));d.lanes[0].as_mut().unwrap().paths[0].pong=Some(now);d.block(0,addr,now);assert!(matches!(d.send(0,&frame),Sent::Relay));d.invalidate();assert!(d.admitted_empty());assert!(d.match_path(addr,now).is_none());}
}
