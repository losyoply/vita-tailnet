//! Host-only lifecycle owner. OS events are injected by the test; no actual
//! interface monitor or power hook, and relay is explicitly a local fixture.
use super::*;
use ts_derp::{conn::local_fixture::LocalRelay,frame::{read_frame,write_frame,FrameType}};
use std::net::TcpStream;

struct Workers {
 epoch:u64, router:Router, relay:LocalRelay, server:TcpStream,
 hs:MagicSocket, hc:ts_magicsock::MagicSocketCtl, hr:vita_chan::Receiver<NonDiscoPacket>,
 rs:MagicSocket, rc:ts_magicsock::MagicSocketCtl, rr:vita_chan::Receiver<NonDiscoPacket>,
 hp:ts_disco::keys::DiscoPublicKey, rp:ts_disco::keys::DiscoPublicKey,
}
impl Workers{
 fn new(epoch:u64,h:[u8;32],a:[u8;32],b:[u8;32])->Self{
  let hd=DiscoPrivateKey::random();let rd=DiscoPrivateKey::random();let hp=hd.public_key();let rp=rd.public_key();
  let(ht,hr)=vita_chan::bounded(8);let(rt,rr)=vita_chan::bounded(8);
  let(hs,hc)=MagicSocket::bind("127.0.0.1:0".parse().unwrap(),hd,NodePublicKey::from(h),ht).unwrap();
  let(rs,rc)=MagicSocket::bind("127.0.0.1:0".parse().unwrap(),rd,NodePublicKey::from(a),rt).unwrap();
  let(relay,server)=LocalRelay::new(1).unwrap();let mut router=Router::new();router.sync(epoch,true);router.register(epoch,a,1).unwrap();router.register(epoch,b,1).unwrap();
  Self{epoch,router,relay,server,hs,hc,hr,rs,rc,rr,hp,rp}
 }
 fn stop(mut self){self.hc.shutdown();self.rc.shutdown();self.relay.shutdown();drop(self.hs);drop(self.rs);
  assert!(self.hc.send_to(self.rc.local_addr(),&[4;32]).is_err());assert!(self.relay.send(derp([1;32]),&[4;32]).is_err());}
 fn discover(&mut self,h:[u8;32],a:[u8;32])->u64{
  assert!(self.hc.alive_endpoint(&a).is_none());self.hc.upsert_peer(a,self.rp,vec![self.rc.local_addr()]);self.rc.upsert_peer(h,self.hp,vec![self.hc.local_addr()]);
  let t=Instant::now();while self.hc.alive_endpoint(&a).is_none(){assert!(t.elapsed()<Duration::from_secs(8));std::thread::sleep(Duration::from_millis(20));}
  let n=t.elapsed().as_millis() as u64;self.router.observe(self.epoch,a,n,&self.hc).unwrap();n
 }
 fn relay_roundtrip(&mut self,l:&mut Link,a:[u8;32],tag:u8){
  let p=packet(HUB,A,tag);l.send(&p,derp(a)).unwrap();let d=l.take();assert_eq!(self.router.dispatch(&d,0,&self.hc,&self.relay),Ok(derp(a)));
  let(ty,body)=read_frame(&mut self.server).unwrap();assert_eq!(ty,FrameType::SendPacket);assert_eq!(&body[..32],&a);assert_eq!(&body[32..],d.bytes());assert_eq!(remote_recv(0,&body[32..]),(2,p.to_vec()));
  let p=packet(A,HUB,tag);let w=remote_send(0,&p);let mut body=a.to_vec();body.extend_from_slice(&w);write_frame(&mut self.server,FrameType::RecvPacket,&body).unwrap();
  let(path,wire)=self.relay.recv_with_timeout(Duration::from_secs(2)).unwrap().unwrap();assert_eq!(path,derp(a));push(l,a,path,&wire);assert_eq!(l.recv().unwrap().bytes(),p);
 }
 fn direct_roundtrip(&mut self,l:&mut Link,a:[u8;32],now:u64,tag:u8){
  let p=packet(HUB,A,tag);l.send(&p,derp(a)).unwrap();let d=l.take();assert_eq!(self.router.dispatch(&d,now,&self.hc,&self.relay),Ok(TransportAddr::Udp(self.rc.local_addr())));
  let(src,w)=self.rr.recv_timeout(Duration::from_secs(2)).unwrap();assert_eq!(src,self.hc.local_addr());assert_eq!(remote_recv(0,&w),(2,p.to_vec()));
  let p=packet(A,HUB,tag);let w=remote_send(0,&p);self.rc.send_to(self.hc.local_addr(),&w).unwrap();let(src,w)=self.hr.recv_timeout(Duration::from_secs(2)).unwrap();push(l,a,TransportAddr::Udp(src),&w);assert_eq!(l.recv().unwrap().bytes(),p);
 }
}
struct Owner{workers:Option<Workers>,sleeping:bool,network:bool,h:[u8;32],a:[u8;32],b:[u8;32]}
impl Owner{
 fn sync(&mut self,l:&mut Link){l.sync();if self.workers.as_ref().is_some_and(|w|!ready()||w.epoch!=l.epoch){self.workers.take().unwrap().stop();}
  if ready()&&self.workers.is_none(){self.workers=Some(Workers::new(l.epoch,self.h,self.a,self.b));}}
 fn power(&mut self,l:&mut Link,sleeping:bool){self.sleeping=sleeping;self.apply(l);}
 fn network(&mut self,l:&mut Link,available:bool){self.network=available;self.apply(l);}
 fn apply(&mut self,l:&mut Link){assert_eq!(unsafe{cfg_sleep((self.sleeping||!self.network) as i32)},0);self.sync(l);}
 fn enable(&mut self,l:&mut Link,on:bool){assert_eq!(unsafe{cfg_enable(on as i32)},0);self.sync(l);}
}
pub(super) fn run(l:&mut Link,h:[u8;32],a:[u8;32],b:[u8;32]){
 let mut o=Owner{workers:None,sleeping:false,network:true,h,a,b};o.sync(l);
 let w=o.workers.as_mut().unwrap();w.relay_roundtrip(l,a,110);let now=w.discover(h,a);w.direct_roundtrip(l,a,now,111);
 let old_epoch=l.epoch;let old_wire=remote_send(0,&packet(A,HUB,112));push(l,a,derp(a),&old_wire);l.send(&packet(HUB,A,113),derp(a)).unwrap();
 o.power(l,true);assert!(o.workers.is_none());assert!(!ready());assert!(l.rx.pop().is_none()&&l.tx.pop().is_none());
 o.network(l,false);o.power(l,false);assert!(o.workers.is_none());o.network(l,true);assert!(ready());assert_ne!(l.epoch,old_epoch);
 assert_eq!(l.rx.push(Datagram::new(old_epoch,a,derp(a),&old_wire).unwrap()),Err(BridgeError::Stale));push(l,a,derp(a),&old_wire);assert!(l.recv().is_err());
 unsafe{cfg_test_advance(1000)};inbound(l,0,a,derp(a));inbound(l,1,b,derp(b));
 let w=o.workers.as_mut().unwrap();w.relay_roundtrip(l,a,114);let now=w.discover(h,a);w.direct_roundtrip(l,a,now,115);
 // Network switch while awake must discard old workers and routes too.
 let old=l.epoch;o.network(l,false);assert!(o.workers.is_none());o.network(l,true);assert_ne!(old,l.epoch);
 unsafe{cfg_test_advance(1000)};inbound(l,0,a,derp(a));inbound(l,1,b,derp(b));o.workers.as_mut().unwrap().relay_roundtrip(l,a,116);
 o.power(l,true);o.enable(l,false);o.power(l,false);assert!(!ready()&&o.workers.is_none());o.network(l,false);o.network(l,true);assert!(o.workers.is_none());
 o.enable(l,true);unsafe{cfg_test_advance(1000)};inbound(l,0,a,derp(a));inbound(l,1,b,derp(b));o.workers.as_mut().unwrap().relay_roundtrip(l,a,117);
 o.workers.take().unwrap().stop();
 println!("PASS: lifecycle owner stopped/recreated UDP and relay workers, actual DERP framed ciphertext roundtrips, fresh Disco after wake, stale epoch/data rejected, manual off persists");
}
