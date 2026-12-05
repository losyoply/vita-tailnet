//! BG78: independent authenticated WireGuard lane per selected peer,
//! shared verified regional DERP streams. Bounded two-device fixture;
//! the plan/transport capacity is five. No private keys cross native IPC.
use std::{io,net::Ipv4Addr,time::{Duration,Instant}};
use boringtun::{noise::{Tunn,TunnResult},x25519::{StaticSecret,PublicKey}};
use rand_core::{OsRng,RngCore};
use ts_control::{Http2Conn,NodePublic,NodePrivate,DiscoPublic,native_session::PeerSelection};
use ts_derp::{DerpNodeAddr,DerpTls,native_bridge::{NativeRelaySet,ResumeHealth}};
#[cfg(feature="bg-release-direct-pilot")]
#[path="release_direct.rs"] mod release_direct;
#[cfg(feature="bg-release-managed-pilot")]
#[path="managed83.rs"] mod managed83;
type Error=Box<dyn std::error::Error>;
const CAP:usize=1456;
extern "C" {fn vt_fresh_peer_live()->i32;fn vt_fp_multi_start(p:*const u8,n:u32)->i32;fn vt_fp_multi_tick()->i32;fn vt_fp_multi_take(lane:u32,p:*mut u8,cap:u32)->i32;fn vt_fp_multi_ack(lane:u32)->i32;fn vt_fp_multi_put(lane:u32,p:*const u8,n:u32)->i32;fn vt_fp_multi_finish(expected:i32)->i32;fn vt_fp_multi_error(code:u32);}
fn err(s:&str)->Error{io::Error::other(s).into()}
fn live()->bool{unsafe{vt_fresh_peer_live()==1}}
fn stage(code:u32){extern "C"{fn vt_fp_multi_stage(code:u32);}unsafe{vt_fp_multi_stage(code)}}
fn report(s:&str)->Result<(),Error>{super::vita::log(s,false)?;Ok(())}
fn send(relay:&mut NativeRelaySet<DerpTls>,epoch:u64,lane:usize,p:&[u8])->Result<(),Error>{if !live(){return Err(err("session revoked"))}relay.send(epoch,lane,p).map_err(|_|err("relay send"))}
struct Lane{tunnel:Tunn,peer:Ipv4Addr,ready:bool,pending:Option<Vec<u8>>}
fn new_lane(secret:&[u8;32],key:&[u8;32],peer:Ipv4Addr,lane:usize)->Lane{Lane{tunnel:Tunn::new(StaticSecret::from(*secret),PublicKey::from(*key),None,Some(25),0x564700+lane as u32,None),peer,ready:false,pending:None}}
struct Cleanup(bool);impl Drop for Cleanup{fn drop(&mut self){if self.0{unsafe{vt_fp_multi_finish(0);}}}}
pub fn run(conn:&mut Http2Conn,node:&NodePublic,secret:&NodePrivate,disco:&DiscoPublic,logid:&str,control:Ipv4Addr,#[cfg(feature="bg-release-direct-pilot")] disco_private:ts_disco::keys::DiscoPrivateKey)->Result<(),Error>{
 stage(1);
 let (_,mut session)=ts_control::map::diagnostic_open_network_session(conn,node,disco,"vita-tailnet-test",logid,|_|Ok(()))?;
 #[cfg(feature="bg-release-managed-pilot")]
 let choice=managed83::choose(&mut session,conn,node,live)?;
 let full=session.network_relay_plan()?;
 #[cfg(not(feature="bg-release-managed-pilot"))]
 let mut choice=PeerSelection::default();
 // Explicit diagnostic target addresses (the user's two lab Macs).
 // Resolve current authenticated identities; never admit an arbitrary
 // device or silently substitute a different peer if either is absent.
 #[cfg(not(feature="bg-release-managed-pilot"))]
 for ip in [Ipv4Addr::new(100,67,7,47),Ipv4Addr::new(100,71,232,120)]{
  let p=full.network.peers.iter().find(|p|p.grant.peer()==ip).ok_or_else(||err("fixture peer missing"))?;
  choice.set(&full.network,p.grant.key(),true).map_err(|_|err("selection rejected"))?;
 }
 let plan=full.selected(&choice)?;let count=plan.network.peers.len();if count!=choice.len()||count==0||count>5||count!=plan.relays.len()||(!cfg!(feature="bg-release-managed-pilot")&&count!=2){return Err(err("selected lane mismatch"))}stage(2);
 let mut targets=Vec::new();for (p,r) in plan.network.peers.iter().zip(&plan.relays){let r=r.as_ref().ok_or_else(||err("selected relay missing"))?;targets.push((p.grant.key(),DerpNodeAddr{region_id:r.region_id,name:String::new(),hostname:r.hostname.clone(),ipv4:String::new(),ipv6:String::new(),derp_port:443}));}
 let mut prepared=ts_derp::network_connect::connect_selected(&targets,&secret.0,&node.0,ts_control::control_stream::public_roots(),||live()&&session.poll_network_complete(conn,node,Duration::from_millis(5)).is_ok()&&session.network_relay_plan().and_then(|p|p.selected(&choice)).is_ok_and(|p|p==plan))?;
 stage(3);let home=prepared.announce_home()?;ts_control::map::diagnostic_report_home(conn,node,disco,"vita-tailnet-test",logid,home)?;
 #[cfg(feature="bg-release-direct-pilot")]
 let (mut paths,latest)={
  let candidates=session.direct_candidates_for(&plan,&choice)?;
  if disco_private.public_key().0!=disco.0{return Err(err("disco identity mismatch"))}
  let mut p=release_direct::Paths::new(disco_private,node.0,candidates.clone());let mut servers=session.stun_candidates();
  let mut eps=p.discover(&servers,live);
  if eps.is_empty()&&live(){use std::net::ToSocketAddrs;for h in ts_magicsock::netcheck::PUBLIC_STUN_FALLBACKS.iter().take(2){if let Ok(mut addrs)=h.to_socket_addrs(){if let Some(a)=addrs.find(|a|a.is_ipv4()){if !servers.contains(&a){servers.push(a)}}}}eps=p.discover(&servers,live);}
  if !eps.is_empty()&&live(){ts_control::map::diagnostic_report_endpoints(conn,node,disco,"vita-tailnet-test",logid,home,&eps)?;stage(6);}
  (p,std::cell::RefCell::new(candidates))
 };
 let mut nonce=[0u8;16];OsRng.try_fill_bytes(&mut nonce).map_err(|_|err("random unavailable"))?;
 let wire=plan.network.encode_vtd3(nonce,control,prepared.endpoints()).map_err(|_|err("native plan rejected"))?;
 let epoch=u64::from_le_bytes(nonce[..8].try_into().unwrap());if epoch==0{return Err(err("zero epoch"))}
 let mut relay=prepared.bind(epoch).map_err(|_|err("relay bind"))?;
 #[cfg(feature="bg-release-direct-pilot")]
 {paths.bind(epoch);relay.enable_disco(true);}
 let mut current=||{
  #[cfg(feature="bg-release-managed-pilot")]
  if !managed83::wanted(){return false}
  if !live(){stage(81);return false}
  if let Err(e)=session.poll_network_complete(conn,node,Duration::from_millis(5)){stage(82);let _=report(&format!("MANAGED_CONTROL_REFRESH_FAILED {e}"));return false}
  let next=match session.network_relay_plan().and_then(|p|p.selected(&choice)){Ok(p)=>p,Err(_)=>{stage(83);return false}};
  let ok=next==plan;
  if !ok{stage(84);}
  #[cfg(feature="bg-release-direct-pilot")]
  if ok{match session.direct_candidates_for(&plan,&choice){Ok(c)=>*latest.borrow_mut()=c,Err(_)=>return false}}
  ok};
 let regions:std::collections::BTreeSet<_>=targets.iter().map(|(_,r)|r.region_id).collect();
 for region in regions{if !current(){return Err(err("map revoked"))}let mut ping=[0u8;8];OsRng.try_fill_bytes(&mut ping).map_err(|_|err("random unavailable"))?;relay.begin_region_resume(epoch,region,ping).map_err(|_|err("relay ping"))?;let at=Instant::now();loop{if !current()||at.elapsed()>=Duration::from_secs(8){return Err(err("relay pong deadline"))}match relay.poll_region_resume(epoch,region).map_err(|_|err("relay poll"))?{ResumeHealth::Healthy=>break,ResumeHealth::Failed=>return Err(err("relay failed")),ResumeHealth::Pending=>{}}}if relay.finish_region_resume(epoch,region).map_err(|_|err("relay pong"))?!=ResumeHealth::Healthy{return Err(err("relay pong absent"))}}
 report("DERP_PONG_MATCH ")?;stage(4);
 let mut lanes:Vec<_>=plan.network.peers.iter().enumerate().map(|(i,p)|new_lane(&secret.0,&p.grant.key(),p.grant.peer(),i)).collect();
 let mut out=[0u8;CAP];let mut cipher=[0u8;CAP];let mut plain=[0u8;1280];
 for (i,l) in lanes.iter_mut().enumerate(){if !current(){return Err(err("map revoked"))}match l.tunnel.format_handshake_initiation(&mut out,false){TunnResult::WriteToNetwork(p)=>send(&mut relay,epoch,i,p)?,_=>return Err(err("handshake initiation"))}}
 let at=Instant::now();let mut timers=Instant::now();while lanes.iter().any(|l|!l.ready){if !current()||at.elapsed()>=Duration::from_secs(20){return Err(err("handshake deadline"))}relay.poll(epoch).map_err(|_|err("relay poll"))?;for (i,l) in lanes.iter_mut().enumerate(){if let Some(n)=relay.receive(epoch,i,&mut cipher).map_err(|_|err("relay receive"))?{match l.tunnel.decapsulate(None,&cipher[..n],&mut out){TunnResult::WriteToNetwork(p)=>send(&mut relay,epoch,i,p)?,_=>{}}}if !l.ready&&l.tunnel.time_since_last_handshake().is_some(){l.ready=true;report("BG_WIRE_HANDSHAKE")?;}}
  if timers.elapsed()>=Duration::from_millis(250){timers=Instant::now();for(i,l)in lanes.iter_mut().enumerate(){if let TunnResult::WriteToNetwork(p)=l.tunnel.update_timers(&mut out){send(&mut relay,epoch,i,p)?}}}
 }
 #[cfg(feature="bg-release-direct-pilot")]
 {let at=Instant::now();while at.elapsed()<Duration::from_secs(12){if !current(){return Err(err("map revoked during discovery"))}paths.reconcile(&latest.borrow());relay.poll(epoch).map_err(|_|err("relay discovery poll"))?;paths.poll(&mut relay,epoch).map_err(|_|err("direct discovery poll"))?;if paths.ready(){stage(7);break;}}}
 stage(5);if !current(){return Err(err("map revoked before routes"))}let mut cleanup=Cleanup(true);
 #[cfg(feature="bg-release-direct-pilot")]
 let mut path_counts=[[0u32;6];5];
 #[cfg(feature="bg-release-direct-pilot")]
 let mut switched=false;
 let result=(||->Result<(),u32>{if unsafe{vt_fp_multi_start(wire.as_ptr(),wire.len() as u32)}!=0{return Err(1)}
  #[cfg(feature="bg-release-managed-pilot")]
  managed83::online(plan.network.own);
  let started=Instant::now();let mut timer=Instant::now();let mut cursor=0;
  while cfg!(feature="bg-release-resident-pilot")||started.elapsed()<Duration::from_secs(if cfg!(feature="bg-release-managed-pilot"){300}else if cfg!(feature="bg-release-repeat-pilot"){540}else{100}){
   #[cfg(feature="bg-release-managed-pilot")]
   if !managed83::wanted(){return Ok(())}
   if !current(){return Err(2)}
   #[cfg(feature="bg-release-direct-pilot")]
   {extern "C"{fn vt_fp_direct_phase()->i32;fn vt_fp_direct_switch();}paths.reconcile(&latest.borrow());if unsafe{vt_fp_direct_phase()}==1{
    #[cfg(feature="bg-release-dual-path-pilot")] paths.prefer_relay();
    #[cfg(not(feature="bg-release-dual-path-pilot"))] paths.force_relay(&mut relay);
    switched=true;unsafe{vt_fp_direct_switch()}}}
   match unsafe{vt_fp_multi_tick()}{1=>return Ok(()),0=>{},_=>return Err(3)}
   relay.poll(epoch).map_err(|_|4u32)?;
   #[cfg(feature="bg-release-direct-pilot")]
   paths.poll(&mut relay,epoch).map_err(|_|16u32)?;
   for off in 0..count{let i=(cursor+off)%count;let l=&mut lanes[i];if !live(){return Err(2)}
    if let Some(p)=l.pending.take(){match unsafe{vt_fp_multi_put(i as u32,p.as_ptr(),p.len() as u32)}{0|2=>{},1=>{l.pending=Some(p);},_=>return Err(5)}}
    if l.pending.is_none(){
     #[cfg(feature="bg-release-direct-pilot")]
     let packet=paths.recv(&mut relay,epoch,i,&mut cipher).map_err(|_|6u32)?;
     #[cfg(not(feature="bg-release-direct-pilot"))]
     let packet=relay.receive(epoch,i,&mut cipher).map_err(|_|6u32)?.map(|n|(n,false));
     if let Some((n,_direct))=packet{match l.tunnel.decapsulate(None,&cipher[..n],&mut out){TunnResult::WriteToNetwork(p)=>send(&mut relay,epoch,i,p).map_err(|_|7u32)?,TunnResult::WriteToTunnelV4(p,src) if src==l.peer=>{let rc=unsafe{vt_fp_multi_put(i as u32,p.as_ptr(),p.len() as u32)};
      #[cfg(feature="bg-release-managed-pilot")]
      if rc==0{managed83::path(i,_direct);}
      #[cfg(feature="bg-release-direct-pilot")]
      if rc==0||rc==1{path_counts[i][if _direct{1}else{3}]+=1;if switched&&!_direct{path_counts[i][5]+=1;}}
      match rc{0|2=>{},1=>l.pending=Some(p.to_vec()),_=>return Err(8)}},_=>{}}}}
    let n=unsafe{vt_fp_multi_take(i as u32,plain.as_mut_ptr(),plain.len() as u32)};if n<0||n as usize>plain.len(){return Err(9)}if n>0{let p=match l.tunnel.encapsulate(&plain[..n as usize],&mut out){TunnResult::WriteToNetwork(p) if p.len()>=32&&p[..4]==[4,0,0,0]=>p,_=>return Err(10)};
     #[cfg(feature="bg-release-direct-pilot")]
     {if !live(){return Err(2)}let direct=paths.send(&mut relay,epoch,i,p).map_err(|_|11u32)?;path_counts[i][if direct{0}else{2}]+=1;if switched&&!direct{path_counts[i][4]+=1;}}
     #[cfg(not(feature="bg-release-direct-pilot"))]
     send(&mut relay,epoch,i,p).map_err(|_|11u32)?;
     let at=Instant::now();loop{if !current(){return Err(2)}match unsafe{vt_fp_multi_ack(i as u32)}{0=>break,1 if at.elapsed()<Duration::from_secs(5)=>std::thread::sleep(Duration::from_millis(3)),_=>return Err(12)}}}
   }
   cursor=(cursor+1)%count;if timer.elapsed()>=Duration::from_millis(250){timer=Instant::now();for(i,l)in lanes.iter_mut().enumerate(){match l.tunnel.update_timers(&mut out){TunnResult::WriteToNetwork(p)=>send(&mut relay,epoch,i,p).map_err(|_|13u32)?,TunnResult::Done=>{},_=>return Err(14)}}}
  }Err(15)
 })();if let Err(code)=result{unsafe{vt_fp_multi_error(code)}}
 #[cfg(feature="bg-release-direct-pilot")]
 {extern "C"{fn vt_fp_direct_report(lane:u32,metric:u32,count:u32);}for(i,counts)in path_counts[..count].iter().enumerate(){for(j,&v)in counts.iter().enumerate(){unsafe{vt_fp_direct_report(i as u32,(j+1) as u32,v)}}}paths.force_relay(&mut relay);}
 relay.stop();let clean=unsafe{vt_fp_multi_finish(i32::from(result.is_ok()))};cleanup.0=false;if result.is_err()||clean!=0{return Err(err("multi native transfer failed"))}report("BG_MULTI_DATA_PASS")?;conn.drop_stream();Ok(())
}
