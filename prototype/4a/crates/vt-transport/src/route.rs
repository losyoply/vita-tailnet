//! Serialized per-peer path policy. A send result means local enqueue only.
//! Caller must synchronize epoch and obtain fresh Disco evidence after rebind.
use super::{Datagram,DirectPathHint,Transport,TransportAddr};
use std::{io,net::SocketAddr};
pub const PEERS:usize=5;
const COOLDOWN_MS:u64=5000;
const OBSERVATION_MS:u64=10000;
pub trait DirectSender {fn send_udp(&self,addr:SocketAddr,bytes:&[u8])->io::Result<usize>;}
#[derive(Debug,PartialEq,Eq)] pub enum RouteError {Offline,Stale,UnknownPeer,Invalid,Full,NoPath,Backpressure,RelayFailed}
#[derive(Clone,Copy)] struct Peer {key:[u8;32],region:u16,direct:Option<(SocketAddr,u64)>,blocked:Option<(SocketAddr,u64)>}
pub struct Router {epoch:u64,online:bool,now:u64,peers:[Option<Peer>;PEERS]}
impl Router {
 pub fn new()->Self{Self{epoch:0,online:false,now:0,peers:[None;PEERS]}}
 /// Lifecycle owner must tear down old transport workers and queues separately.
 pub fn sync(&mut self,epoch:u64,online:bool){if self.epoch!=epoch||self.online!=online{self.peers=[None;PEERS];self.epoch=epoch;self.online=online;}}
 fn gate(&mut self,epoch:u64,now:u64)->Result<(),RouteError>{if !self.online{return Err(RouteError::Offline)}if self.epoch!=epoch||now<self.now{return Err(RouteError::Stale)}self.now=now;Ok(())}
 fn peer(&mut self,key:[u8;32])->Result<&mut Peer,RouteError>{self.peers.iter_mut().flatten().find(|p|p.key==key).ok_or(RouteError::UnknownPeer)}
 pub fn register(&mut self,epoch:u64,key:[u8;32],region:u16)->Result<(),RouteError>{self.gate(epoch,self.now)?;if key==[0;32]{return Err(RouteError::Invalid)}if let Ok(p)=self.peer(key){p.region=region;return Ok(())}let slot=self.peers.iter_mut().find(|p|p.is_none()).ok_or(RouteError::Full)?;*slot=Some(Peer{key,region,direct:None,blocked:None});Ok(())}
 pub fn remove(&mut self,key:[u8;32]){for p in &mut self.peers{if p.is_some_and(|x|x.key==key){*p=None}}}
 /// Direct UDP source is only a candidate lane, never authentication.
 /// The C WireGuard manager still checks the claimed peer and receiver
 /// index. Ambiguous, expired or failed paths must not be guessed.
 pub fn ingress_peer(&mut self,epoch:u64,addr:SocketAddr,now:u64)->Result<[u8;32],RouteError>{
  self.gate(epoch,now)?;let mut key=None;
  for p in self.peers.iter().flatten(){if p.direct.is_some_and(|(a,t)|a==addr&&now<t)&&!p.blocked.is_some_and(|(a,t)|a==addr&&now<t){if key.replace(p.key).is_some(){return Err(RouteError::Invalid)}}}
  key.ok_or(RouteError::NoPath)
 }
 /// Only the trusted owner of the current discovery worker supplies this
 /// observation. An advertised address alone is not evidence of liveness.
 pub fn observe(&mut self,epoch:u64,key:[u8;32],now:u64,oracle:&impl DirectPathHint)->Result<(),RouteError>{self.gate(epoch,now)?;let p=self.peer(key)?;p.direct=oracle.alive_endpoint(&key).filter(|a|a.is_ipv4()&&a.port()!=0&&!a.ip().is_unspecified()&&!a.ip().is_multicast()).map(|a|(a,now.saturating_add(OBSERVATION_MS)));Ok(())}
 /// Async send failures can be reported by the worker owner. This affects
 /// future frames only; an already queued frame is never blindly duplicated.
 pub fn direct_failed(&mut self,epoch:u64,key:[u8;32],addr:SocketAddr,now:u64)->Result<(),RouteError>{self.gate(epoch,now)?;let p=self.peer(key)?;if p.direct.is_some_and(|(a,_)|a==addr){p.blocked=Some((addr,now.saturating_add(COOLDOWN_MS)));}Ok(())}
 pub fn dispatch(&mut self,d:&Datagram,now:u64,direct:&impl DirectSender,relay:&impl Transport)->Result<TransportAddr,RouteError>{
  self.gate(d.epoch,now)?;let p=self.peer(d.peer)?;
  if let Some((addr,until))=p.direct{if now<until&&!p.blocked.is_some_and(|(a,t)|a==addr&&now<t){
   match direct.send_udp(addr,d.bytes()){
    Ok(n) if n==d.bytes().len()=>return Ok(TransportAddr::Udp(addr)),
    Err(e) if e.kind()==io::ErrorKind::WouldBlock=>return Err(RouteError::Backpressure),
    // A short send is ambiguous; never retransmit this frame automatically.
    Ok(_)=>{p.blocked=Some((addr,now.saturating_add(COOLDOWN_MS)));return Err(RouteError::Backpressure)},
    Err(_)=>{p.blocked=Some((addr,now.saturating_add(COOLDOWN_MS)));}
   }
  }}
  if p.region==0{return Err(RouteError::NoPath)}let dst=TransportAddr::Derp{region:p.region,peer_pubkey:p.key};relay.send(dst,d.bytes()).map_err(|_|RouteError::RelayFailed)?;Ok(dst)
 }
}

#[cfg(test)] mod tests{
 use super::*;use crate::WgError;use std::{cell::Cell,sync::Mutex,time::Duration};
 struct Oracle(Option<SocketAddr>);impl DirectPathHint for Oracle{fn alive_endpoint(&self,_:&[u8;32])->Option<SocketAddr>{self.0}}
 struct Direct(Cell<u8>);impl DirectSender for Direct{fn send_udp(&self,_:SocketAddr,b:&[u8])->io::Result<usize>{match self.0.get(){0=>Ok(b.len()),1=>Err(io::ErrorKind::NetworkUnreachable.into()),2=>Err(io::ErrorKind::WouldBlock.into()),_=>Ok(1)}}}
 #[derive(Default)]struct Relay{sent:Mutex<Vec<TransportAddr>>,fail:bool}impl Transport for Relay{fn send(&self,a:TransportAddr,_:&[u8])->Result<(),WgError>{if self.fail{return Err(WgError::Transport("offline".into()))}self.sent.lock().unwrap().push(a);Ok(())}fn recv_with_timeout(&self,_:Duration)->Result<Option<(TransportAddr,Vec<u8>)>,WgError>{Ok(None)}}
 fn frame(e:u64,k:[u8;32])->Datagram{let mut b=[0;32];b[0]=4;Datagram::new(e,k,TransportAddr::Derp{region:1,peer_pubkey:k},&b).unwrap()}
 #[test]fn ingress_requires_unique_fresh_lane(){let mut r=Router::new();r.sync(1,true);let a="192.168.1.2:41641".parse().unwrap();for k in 1..=5{r.register(1,[k;32],1).unwrap();}assert_eq!(r.ingress_peer(1,a,0),Err(RouteError::NoPath));r.observe(1,[1;32],0,&Oracle(Some(a))).unwrap();assert_eq!(r.ingress_peer(1,a,1),Ok([1;32]));r.observe(1,[5;32],2,&Oracle(Some(a))).unwrap();assert_eq!(r.ingress_peer(1,a,2),Err(RouteError::Invalid));r.remove([5;32]);assert_eq!(r.ingress_peer(1,a,3),Ok([1;32]));r.direct_failed(1,[1;32],a,4).unwrap();assert_eq!(r.ingress_peer(1,a,4),Err(RouteError::NoPath));assert_eq!(r.ingress_peer(1,a,10000),Err(RouteError::NoPath));r.sync(2,true);assert_eq!(r.ingress_peer(1,a,10001),Err(RouteError::Stale));assert_eq!(r.ingress_peer(2,a,10001),Err(RouteError::NoPath));}
 #[test]fn fallback_recovery_and_isolation(){let a=[1;32];let b=[2;32];let addr="127.0.0.1:1234".parse().unwrap();let addr2="127.0.0.1:1235".parse().unwrap();let mut r=Router::new();let d=Direct(Cell::new(0));let relay=Relay::default();r.sync(7,true);r.register(7,a,1).unwrap();r.register(7,b,2).unwrap();for k in 3..=5{r.register(7,[k;32],3).unwrap();}assert_eq!(r.register(7,[6;32],3),Err(RouteError::Full));
 let fa=frame(7,a);let fb=frame(7,b);assert_eq!(r.dispatch(&fa,0,&d,&relay),Ok(TransportAddr::Derp{region:1,peer_pubkey:a}));r.observe(7,a,0,&Oracle(Some(addr))).unwrap();assert_eq!(r.dispatch(&fa,0,&d,&relay),Ok(TransportAddr::Udp(addr)));r.observe(7,b,0,&Oracle(Some(addr2))).unwrap();d.0.set(1);assert_eq!(r.dispatch(&fa,1,&d,&relay),Ok(TransportAddr::Derp{region:1,peer_pubkey:a}));d.0.set(0);assert_eq!(r.dispatch(&fb,2,&d,&relay),Ok(TransportAddr::Udp(addr2)));assert_eq!(r.dispatch(&fa,5000,&d,&relay),Ok(TransportAddr::Derp{region:1,peer_pubkey:a}));r.observe(7,a,5001,&Oracle(Some(addr))).unwrap();assert_eq!(r.dispatch(&fa,5001,&d,&relay),Ok(TransportAddr::Udp(addr)));r.observe(7,a,5002,&Oracle(None)).unwrap();assert_eq!(r.dispatch(&fa,5002,&d,&relay),Ok(TransportAddr::Derp{region:1,peer_pubkey:a}));r.observe(7,a,5003,&Oracle(Some(addr))).unwrap();assert_eq!(r.dispatch(&fa,15003,&d,&relay),Ok(TransportAddr::Derp{region:1,peer_pubkey:a}));}
 #[test]fn lifecycle_backpressure_and_missing_relay(){let a=[1;32];let addr="127.0.0.1:1234".parse().unwrap();let mut r=Router::new();let d=Direct(Cell::new(2));let relay=Relay::default();r.sync(3,true);r.register(3,a,0).unwrap();let f=frame(3,a);assert_eq!(r.dispatch(&f,0,&d,&relay),Err(RouteError::NoPath));r.register(3,a,1).unwrap();r.observe(3,a,0,&Oracle(Some(addr))).unwrap();assert_eq!(r.dispatch(&f,0,&d,&relay),Err(RouteError::Backpressure));d.0.set(3);assert_eq!(r.dispatch(&f,1,&d,&relay),Err(RouteError::Backpressure));assert!(relay.sent.lock().unwrap().is_empty());r.sync(4,false);assert_eq!(r.dispatch(&f,2,&d,&relay),Err(RouteError::Offline));r.sync(5,true);r.register(5,a,1).unwrap();assert_eq!(r.dispatch(&f,2,&d,&relay),Err(RouteError::Stale));assert_eq!(r.observe(3,a,2,&Oracle(Some(addr))),Err(RouteError::Stale));let f=frame(5,a);let bad=Relay{fail:true,..Default::default()};assert_eq!(r.dispatch(&f,2,&d,&bad),Err(RouteError::RelayFailed));r.observe(5,a,2,&Oracle(Some(addr))).unwrap();d.0.set(0);r.direct_failed(5,a,addr,3).unwrap();assert_eq!(r.dispatch(&f,3,&d,&relay),Ok(TransportAddr::Derp{region:1,peer_pubkey:a}));r.remove(a);assert_eq!(r.dispatch(&f,4,&d,&relay),Err(RouteError::UnknownPeer));}
}
