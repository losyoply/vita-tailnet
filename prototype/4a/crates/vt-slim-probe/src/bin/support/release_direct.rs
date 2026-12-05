//! Selected-peer path owner. Direct endpoints are only hints until Disco
//! proof; WireGuard and native ACLs still authenticate all payloads.
use std::{net::SocketAddr,time::{Duration,Instant}};
use ts_control::map::DirectPeerCandidate;
use ts_derp::{DerpTls,native_bridge::NativeRelaySet};
use ts_magicsock::{direct_data::{DirectData,Sent},direct_probe::ProbeTarget};
use ts_disco::keys::DiscoPrivateKey;
pub struct Paths{direct:Option<DirectData>,applied:Vec<Option<DirectPeerCandidate>>,eps:Vec<SocketAddr>,cmm:Option<Instant>,cursor:[bool;5],forced:bool}
impl Paths{
 pub fn new(secret:DiscoPrivateKey,node:[u8;32],candidates:Vec<Option<DirectPeerCandidate>>)->Self{let targets:Vec<_>=candidates.iter().map(|p|p.as_ref().map(|p|ProbeTarget{node:p.node_key,disco:p.disco_key,endpoints:p.endpoints.clone()})).collect();Self{direct:DirectData::open(secret,node,&targets).ok(),applied:candidates,eps:vec![],cmm:None,cursor:[false;5],forced:false}}
 pub fn discover(&mut self,servers:&[SocketAddr],mut live:impl FnMut()->bool)->Vec<SocketAddr>{self.eps=self.direct.as_mut().and_then(|d|d.discover_stun(servers,||!live(),|_,_|{}).ok()).unwrap_or_default();self.eps.clone()}
 pub fn bind(&mut self,epoch:u64){if self.direct.as_mut().is_some_and(|d|!d.bind_epoch(epoch)){self.direct=None;}}
 pub fn reconcile(&mut self,next:&[Option<DirectPeerCandidate>]){if self.applied==next{return}if let Some(d)=self.direct.as_mut(){let ok=self.applied.len()==next.len()&&self.applied.iter().zip(next).enumerate().all(|(i,(a,b))|match(a,b){(None,None)=>true,(Some(a),Some(b)) if a.node_key==b.node_key&&a.disco_key==b.disco_key=>a==b||d.replace_endpoints(i,b.node_key,b.disco_key,&b.endpoints),_=>false});if !ok{d.invalidate();self.direct=None;}}self.applied=next.to_vec();}
 pub fn poll(&mut self,r:&mut NativeRelaySet<DerpTls>,epoch:u64)->Result<(),()>{if let Some(d)=self.direct.as_mut(){if d.poll().is_err(){d.invalidate();self.direct=None;r.enable_disco(false);return Ok(())}if let Some((lane,mut bytes))=r.receive_disco(epoch).map_err(|_|())?{d.receive_cmm(lane,&mut bytes);}if self.cmm.is_none_or(|t|t.elapsed()>=Duration::from_secs(5)){self.cmm=Some(Instant::now());for i in 0..self.applied.len(){if let Ok(Some(b))=d.call_me_maybe(i,&self.eps){r.send_disco(epoch,i,&b).map_err(|_|())?}}}}Ok(())}
 pub fn ready(&self)->bool{self.direct.as_ref().is_some_and(|d|(0..self.applied.len()).all(|i|d.path_ready(i)))}
 /// Changing local transmit preference does not imply the remote peer
 /// changed its return path. Keep both authenticated receivers alive.
 /// The same WireGuard replay window checks both carriers.
 pub fn prefer_relay(&mut self){self.forced=true;}
 pub fn force_relay(&mut self,r:&mut NativeRelaySet<DerpTls>){self.forced=true;if let Some(mut d)=self.direct.take(){d.invalidate()}r.enable_disco(false)}
 // Return actual local ciphertext submission path, not a path prediction.
 // Ambiguous sends are never replayed over DERP or acknowledged as sent.
 pub fn send(&mut self,r:&mut NativeRelaySet<DerpTls>,epoch:u64,lane:usize,p:&[u8])->Result<bool,()>{if !self.forced{if let Some(d)=self.direct.as_mut(){match d.send(lane,p){Sent::Direct=>return Ok(true),Sent::Ambiguous=>return Err(()),Sent::Relay=>{}}}}r.send(epoch,lane,p).map_err(|_|())?;Ok(false)}
 pub fn recv(&mut self,r:&mut NativeRelaySet<DerpTls>,epoch:u64,lane:usize,out:&mut[u8])->Result<Option<(usize,bool)>,()>{self.cursor[lane]=!self.cursor[lane];if self.cursor[lane]{if let Some(n)=self.direct.as_mut().and_then(|d|d.receive(lane,out)){return Ok(Some((n,true)))}}if let Some(n)=r.receive(epoch,lane,out).map_err(|_|())?{return Ok(Some((n,false)))}Ok(self.direct.as_mut().and_then(|d|d.receive(lane,out)).map(|n|(n,true)))}
}
