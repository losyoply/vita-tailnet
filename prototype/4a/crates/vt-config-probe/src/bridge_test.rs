//! Host-only test harness. Rust queues carry ciphertext, plaintext stays on C side
//! except for the test fixture and assertion boundary.
use super::*;
use vt_transport::{Bridge,BridgeError,Datagram,TransportAddr,MAX_WIRE,CAPACITY};
use vt_transport::{Transport,WgError};
use vt_transport::route::{Router,RouteError};
use std::{sync::Mutex,time::{Duration,Instant}};
use ts_magicsock::{MagicSocket,NonDiscoPacket};
use ts_disco::keys::{DiscoPrivateKey,NodePublicKey};
mod lifecycle;
mod native_derp;
#[derive(Default)] struct MockRelay(Mutex<Option<(TransportAddr,Vec<u8>)>>);
impl Transport for MockRelay {
 fn send(&self,addr:TransportAddr,bytes:&[u8])->Result<(),WgError>{let mut slot=self.0.lock().unwrap();if slot.is_some(){return Err(WgError::Transport("mock full".into()))}*slot=Some((addr,bytes.to_vec()));Ok(())}
 fn recv_with_timeout(&self,_:Duration)->Result<Option<(TransportAddr,Vec<u8>)>,WgError>{Ok(self.0.lock().unwrap().take())}
}
#[repr(C)] struct Event{epoch:u64,kind:u32,ip:u32,len:u32,key:[u8;32],bytes:[u8;MAX_WIRE]}
impl Event{fn new()->Self{Self{epoch:0,kind:0,ip:0,len:0,key:[0;32],bytes:[0;MAX_WIRE]}}fn bytes(&self)->&[u8]{&self.bytes[..self.len as usize]}}
extern "C"{
 fn cfg_epoch()->u64;
 fn cfg_sleep(sleeping:i32)->i32;
 fn cfg_poll_wire(ip:u32,epoch:u64,out:*mut Event)->i32;
 fn cfg_send_ip(p:*const u8,len:usize,epoch:u64,out:*mut Event)->i32;
 fn cfg_receive_wire(key:*const u8,p:*const u8,len:usize,epoch:u64,out:*mut Event)->i32;
 fn cfg_remote_init(slot:u32,ip:u32,secret:*const u8)->i32;
 fn cfg_remote_close();
 fn cfg_remote_start(slot:u32,out:*mut u8,cap:usize,len:*mut usize)->i32;
 fn cfg_remote_recv(slot:u32,p:*const u8,n:usize,out:*mut u8,cap:usize,len:*mut usize,kind:*mut i32)->i32;
 fn cfg_remote_send(slot:u32,p:*const u8,n:usize,out:*mut u8,cap:usize,len:*mut usize)->i32;
 fn cfg_test_advance(ms:u32);
}
struct Link{rx:Bridge,tx:Bridge,epoch:u64}
impl Link{
 fn new()->Self{Self{rx:Bridge::new(),tx:Bridge::new(),epoch:0}}
 fn sync(&mut self){self.epoch=unsafe{cfg_epoch()};let on=ready();self.rx.sync_epoch(self.epoch,on);self.tx.sync_epoch(self.epoch,on);}
 fn frame(&self,key:[u8;32],path:TransportAddr,wire:&[u8])->Datagram{Datagram::new(self.epoch,key,path,wire).unwrap()}
 fn emit(&mut self,e:&Event,path:TransportAddr){assert_eq!(e.epoch,self.epoch);assert_eq!(e.kind,1);let d=self.frame(e.key,path,e.bytes());self.tx.push(d).unwrap();}
 fn recv(&mut self)->Result<Event,i32>{self.sync();if self.tx.is_full(){return Err(-1)}let d=self.rx.pop().ok_or(-2)?;let mut e=Event::new();let rc=unsafe{cfg_receive_wire(d.peer.as_ptr(),d.bytes().as_ptr(),d.bytes().len(),d.epoch,&mut e)};if rc!=0{return Err(rc)}if e.kind==1{self.emit(&e,d.path);}Ok(e)}
 fn poll(&mut self,ip:u32,path:TransportAddr){self.sync();assert!(!self.tx.is_full());let mut e=Event::new();assert_eq!(unsafe{cfg_poll_wire(ip,self.epoch,&mut e)},0);if e.kind==1{self.emit(&e,path);}}
 fn send(&mut self,p:&[u8],path:TransportAddr)->Result<(),i32>{self.sync();if self.tx.is_full(){return Err(-1)}let mut e=Event::new();let rc=unsafe{cfg_send_ip(p.as_ptr(),p.len(),self.epoch,&mut e)};if rc!=0{return Err(rc)}self.emit(&e,path);Ok(())}
 fn take(&mut self)->Datagram{self.sync();self.tx.pop().unwrap()}
}
fn derp(key:[u8;32])->TransportAddr{TransportAddr::Derp{region:1,peer_pubkey:key}}
fn udp_path()->TransportAddr{TransportAddr::Udp("127.0.0.1:51820".parse().unwrap())}
fn remote_start(slot:u32)->Vec<u8>{let mut b=[0;MAX_WIRE];let mut n=0;assert_eq!(unsafe{cfg_remote_start(slot,b.as_mut_ptr(),b.len(),&mut n)},0);b[..n].to_vec()}
fn remote_recv(slot:u32,p:&[u8])->(i32,Vec<u8>){let mut b=[0;MAX_WIRE];let(mut n,mut kind)=(0,0);assert_eq!(unsafe{cfg_remote_recv(slot,p.as_ptr(),p.len(),b.as_mut_ptr(),b.len(),&mut n,&mut kind)},0);(kind,b[..n].to_vec())}
fn remote_send(slot:u32,p:&[u8])->Vec<u8>{let mut b=[0;MAX_WIRE];let mut n=0;assert_eq!(unsafe{cfg_remote_send(slot,p.as_ptr(),p.len(),b.as_mut_ptr(),b.len(),&mut n)},0);b[..n].to_vec()}
fn packet(src:u32,dst:u32,tag:u8)->[u8;32]{let mut p=[0;32];p[0]=0x45;p[3]=32;p[8]=64;p[9]=17;p[12..16].copy_from_slice(&src.to_be_bytes());p[16..20].copy_from_slice(&dst.to_be_bytes());p[20..22].copy_from_slice(&1025u16.to_be_bytes());p[22..24].copy_from_slice(&1026u16.to_be_bytes());p[25]=12;p[31]=tag;let mut s:u32=p[..20].chunks_exact(2).map(|b|u16::from_be_bytes([b[0],b[1]])as u32).sum();while s>>16!=0{s=(s&65535)+(s>>16)}p[10..12].copy_from_slice(&(!(s as u16)).to_be_bytes());p}
fn push(l:&mut Link,key:[u8;32],path:TransportAddr,wire:&[u8]){let d=l.frame(key,path,wire);l.rx.push(d).unwrap();}
fn inbound(l:&mut Link,slot:u32,key:[u8;32],path:TransportAddr){let w=remote_start(slot);push(l,key,path,&w);assert_eq!(l.recv().unwrap().kind,1);let r=l.take();assert_eq!(r.peer,key);let(k,ka)=remote_recv(slot,r.bytes());assert_eq!(k,1);push(l,key,path,&ka);assert_eq!(l.recv().unwrap().kind,0);}
fn local_routes(l:&mut Link,hkey:[u8;32],a:[u8;32],b:[u8;32]){
 let hd=DiscoPrivateKey::random();let ad=DiscoPrivateKey::random();let hp=hd.public_key();let ap=ad.public_key();
 let (ht,hr)=vita_chan::bounded::<NonDiscoPacket>(8);let(at,ar)=vita_chan::bounded::<NonDiscoPacket>(8);
 let (_hs,hctl)=MagicSocket::bind("127.0.0.1:0".parse().unwrap(),hd,NodePublicKey::from(hkey),ht).unwrap();
 let (_as,actl)=MagicSocket::bind("127.0.0.1:0".parse().unwrap(),ad,NodePublicKey::from(a),at).unwrap();
 let mut router=Router::new();router.sync(l.epoch,true);router.register(l.epoch,a,1).unwrap();router.register(l.epoch,b,2).unwrap();let relay=MockRelay::default();
 let p=packet(HUB,A,100);l.send(&p,derp(a)).unwrap();let d=l.take();
 // Actual adapter must report missing DERP map, not silent success.
 let (real_relay,real_ctl)=ts_derp::transport::DerpTransport::new([0;32],[0;32],1);
 assert_eq!(router.dispatch(&d,0,&hctl,&real_relay),Err(RouteError::RelayFailed));real_ctl.shutdown();
 assert_eq!(router.dispatch(&d,0,&hctl,&relay),Ok(derp(a)));let (_,w)=relay.recv_with_timeout(Duration::ZERO).unwrap().unwrap();assert_eq!(remote_recv(0,&w),(2,p.to_vec()));
 hctl.upsert_peer(a,ap,vec![actl.local_addr()]);actl.upsert_peer(hkey,hp,vec![hctl.local_addr()]);
 let start=Instant::now();while hctl.alive_endpoint(&a).is_none(){assert!(start.elapsed()<Duration::from_secs(8),"Disco validation timeout");std::thread::sleep(Duration::from_millis(20));}
 let now=start.elapsed().as_millis() as u64;router.observe(l.epoch,a,now,&hctl).unwrap();let direct=TransportAddr::Udp(actl.local_addr());
 let p=packet(HUB,A,101);l.send(&p,derp(a)).unwrap();let d=l.take();assert_eq!(router.dispatch(&d,now,&hctl,&relay),Ok(direct));
 let (src,w)=ar.recv_timeout(Duration::from_secs(2)).unwrap();assert_eq!(src,hctl.local_addr());assert_eq!(w,d.bytes());assert_eq!(remote_recv(0,&w),(2,p.to_vec()));
 let p=packet(A,HUB,102);let w=remote_send(0,&p);assert_eq!(actl.send_to(hctl.local_addr(),&w).unwrap(),w.len());let (src,w)=hr.recv_timeout(Duration::from_secs(2)).unwrap();assert_eq!(src,actl.local_addr());push(l,a,TransportAddr::Udp(src),&w);assert_eq!(l.recv().unwrap().bytes(),p);
 // Simulate discovery loss by removing the validated peer from MagicSocket.
 hctl.remove_peer(&a);router.observe(l.epoch,a,now+1,&hctl).unwrap();let p=packet(HUB,A,103);l.send(&p,direct).unwrap();let d=l.take();assert_eq!(router.dispatch(&d,now+1,&hctl,&relay),Ok(derp(a)));let (_,w)=relay.recv_with_timeout(Duration::ZERO).unwrap().unwrap();assert_eq!(remote_recv(0,&w),(2,p.to_vec()));
 let p=packet(HUB,B,104);l.send(&p,derp(b)).unwrap();let d=l.take();let path=TransportAddr::Derp{region:2,peer_pubkey:b};assert_eq!(router.dispatch(&d,now+1,&hctl,&relay),Ok(path));let (got,w)=relay.recv_with_timeout(Duration::ZERO).unwrap().unwrap();assert_eq!(got,path);assert_eq!(remote_recv(1,&w),(2,p.to_vec()));
 router.sync(l.epoch+1,false);assert_eq!(router.dispatch(&d,now+1,&hctl,&relay),Err(RouteError::Offline));hctl.shutdown();actl.shutdown();
 println!("PASS: actual Disco Ping/Pong and UDP loopback with C ciphertext; mock DERP fallback, peer-specific region, missing real DERP map rejected");
}
pub fn run(){
 native_derp::run();
 let (secret,hkey)=keypair();let (sa,a)=keypair();let (sb,b)=keypair();init(&secret,hkey);let _guard=Guard;
 let mut map=fixture(a,b);map.packet_filter=Some(PacketFilter::Rules(vec![FilterRule{src_ips:vec![cidr(A,32),cidr(B,32)],dst_ports:vec![NetPortRange{ip:cidr(HUB,32),port_first:1026,port_last:1026}],ip_protocols:vec![17]}]));
 let grants=[(A,17,1026),(B,17,1026)];apply(&map,1,hkey,&grants).unwrap();assert_eq!(unsafe{cfg_enable(1)},0);
 assert_eq!(unsafe{cfg_remote_init(0,A,sa.as_ptr())},0);assert_eq!(unsafe{cfg_remote_init(1,B,sb.as_ptr())},0);
 let mut l=Link::new();l.sync();let pa=udp_path();let pb=derp(b);
 let ai=remote_start(0);push(&mut l,b,pb,&ai);assert!(l.recv().is_err());push(&mut l,a,pa,&ai);assert_eq!(l.recv().unwrap().kind,1);
 let r=l.take();assert_eq!(r.peer,a);let(k,ka)=remote_recv(0,r.bytes());assert_eq!(k,1);push(&mut l,a,pa,&ka);assert_eq!(l.recv().unwrap().kind,0);
 l.poll(B,pb);let i=l.take();let(k,r)=remote_recv(1,i.bytes());assert_eq!(k,1);push(&mut l,a,pa,&r);assert!(l.recv().is_err());push(&mut l,b,pb,&r);assert_eq!(l.recv().unwrap().kind,1);let k=l.take();assert_eq!(remote_recv(1,k.bytes()).0,0);
 println!("PASS: bidirectional handshake via Rust queues, mismatched initiation/response identity rejected before session change");
 for (slot,ip,key,path) in [(0,A,a,pa),(1,B,b,pb)]{for tag in 0..16{let p=packet(HUB,ip,tag);l.send(&p,path).unwrap();let w=l.take();assert_eq!(w.peer,key);assert_ne!(w.bytes(),p);assert_eq!(remote_recv(slot,w.bytes()),(2,p.to_vec()));let p=packet(ip,HUB,tag);let w=remote_send(slot,&p);let wrong=if slot==0{b}else{a};push(&mut l,wrong,derp(wrong),&w);assert!(l.recv().is_err());push(&mut l,key,path,&w);let e=l.recv().unwrap();assert_eq!(e.kind,2);assert_eq!(e.key,key);assert_eq!(e.bytes(),p);}}
 println!("PASS: 64 encrypted data packets across two peers, wrong claimed data identity rejected without consuming valid packet");
 local_routes(&mut l,hkey,a,b);
 lifecycle::run(&mut l,hkey,a,b);
 for i in 0..CAPACITY{l.send(&packet(HUB,A,i as u8),pa).unwrap();}assert!(l.send(&packet(HUB,A,99),pa).is_err());
 let w=remote_send(0,&packet(A,HUB,90));push(&mut l,a,pa,&w);assert!(l.recv().is_err());
 for i in 0..CAPACITY{let d=l.take();assert_eq!(remote_recv(0,d.bytes()),(2,packet(HUB,A,i as u8).to_vec()));}assert_eq!(l.recv().unwrap().kind,2);
 for i in 0..CAPACITY{let w=remote_send(0,&packet(A,HUB,i as u8));push(&mut l,a,pa,&w);}let w=remote_send(0,&packet(A,HUB,99));let d=l.frame(a,pa,&w);assert_eq!(l.rx.push(d),Err(BridgeError::Full));for i in 0..CAPACITY{assert_eq!(l.recv().unwrap().bytes(),packet(A,HUB,i as u8));}
 println!("PASS: RX/TX fixed capacity, FIFO and backpressure before consuming C event");
 let old_epoch=l.epoch;let old_wire=remote_send(0,&packet(A,HUB,66));push(&mut l,a,pa,&old_wire);l.send(&packet(HUB,A,67),pa).unwrap();assert_eq!(unsafe{cfg_sleep(1)},0);l.sync();assert!(l.rx.pop().is_none()&&l.tx.pop().is_none());assert_eq!(unsafe{cfg_sleep(0)},0);l.sync();assert_ne!(l.epoch,old_epoch);let old=Datagram::new(old_epoch,a,pa,&old_wire).unwrap();assert_eq!(l.rx.push(old),Err(BridgeError::Stale));let mut e=Event::new();assert_ne!(unsafe{cfg_receive_wire(a.as_ptr(),old_wire.as_ptr(),old_wire.len(),old_epoch,&mut e)},0);assert_eq!(e.kind,0);push(&mut l,a,pa,&old_wire);assert!(l.recv().is_err());
 unsafe{cfg_test_advance(1000)};inbound(&mut l,0,a,pa);let w=remote_send(0,&packet(A,HUB,88));push(&mut l,a,pa,&w);l.send(&packet(HUB,A,89),pa).unwrap();
 map.packet_filter=Some(PacketFilter::Rules(vec![]));apply(&map,2,hkey,&[]).unwrap();l.sync();assert!(l.rx.pop().is_none()&&l.tx.pop().is_none());push(&mut l,a,pa,&w);assert!(l.recv().is_err());assert!(l.send(&packet(HUB,A,90),pa).is_err());
 println!("PASS: sleep/wake and policy update invalidate queued frames; stale ciphertext and epoch rejected");
 unsafe{cfg_remote_close()};println!("3-C bridge integration passed (host FFI, no live transport)");
}
