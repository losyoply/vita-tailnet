//! VTD3 foreground candidate. Preinstalled matching core required.
//! No diagnostic UDP socket and no data-plane lifetime cap.
use std::{ffi::c_void,io,net::Ipv4Addr,time::{Duration,Instant}};
use rand_core::{OsRng,RngCore};
use ts_control::{Http2Conn,NodePrivate,NodePublic,DiscoPublic,map::{DiagnosticSession,NetworkRelayPlan},native_session::PeerSelection};
use ts_derp::{DerpTls,DerpNodeAddr,native_bridge::NativeRelaySet};
#[cfg(feature="bg-retained-network-repair")]
#[path="retained_transport.rs"]
mod retained_transport;
type Error=Box<dyn std::error::Error>;
type Send=unsafe extern "C" fn(*mut c_void,u32,*const u8,usize)->i32;
type Recv=unsafe extern "C" fn(*mut c_void,u32,*mut u8,usize,*mut usize)->i32;
#[repr(C)]
#[derive(Clone,Copy)]
struct Entry{
 abi:u32,size:u32,start:Option<unsafe extern "C" fn(*const u8,u32)->i32>,
 tick:Option<unsafe extern "C" fn()->i32>,bind:Option<unsafe extern "C" fn(*mut c_void,Send,Recv,*mut u64)->i32>,
 step:Option<unsafe extern "C" fn()->i32>,stop:Option<unsafe extern "C" fn()->i32>,
 finish:Option<unsafe extern "C" fn()->i32>,drain:Option<unsafe extern "C" fn(u32)->i32>,
 #[cfg(feature="bg-resume-finish-diag")]
 observe:Option<unsafe extern "C" fn(u32)>,
 #[cfg(feature="bg-retained-network-repair")]
 resume:Option<unsafe extern "C" fn(u32)->i32>,
 #[cfg(feature="bg-retained-resume-commit")]
 sync:Option<unsafe extern "C" fn(u32)->i32>,
}
extern "C"{fn sceKernelLoadStartModule(path:*const u8,args:u32,argp:*const c_void,flags:i32,opt:*const c_void,status:*mut i32)->i32;}
std::thread_local!{static ENTRY:std::cell::Cell<Option<Entry>>=const{std::cell::Cell::new(None)};}
fn err(s:&str)->Error{io::Error::other(s).into()}
fn load()->Result<Entry,Error>{
 if let Some(e)=ENTRY.with(|x|x.get()){return Ok(e)}
 #[cfg(feature="bg-retained-resume-commit")]
 let (abi,path)=(0x5654443c,b"ux0:app/VTBG00003/vt_dynamic_sleep.suprx\0".as_slice());
 #[cfg(all(feature="bg-retained-network-repair",not(feature="bg-retained-resume-commit")))]
 let (abi,path)=(0x5654443b,b"ux0:app/VTBG00003/vt_dynamic_sleep.suprx\0".as_slice());
 #[cfg(all(feature="bg-system-sleep-admission",not(feature="bg-retained-network-repair")))]
 let (abi,path)=(0x5654443a,b"ux0:app/VTBG00003/vt_dynamic_sleep.suprx\0".as_slice());
 #[cfg(all(feature="bg-resume-finish-diag",not(feature="bg-system-sleep-admission")))]
 let (abi,path)=(0x56544439,b"ux0:app/VTBG00003/vt_dynamic_resume_diag.suprx\0".as_slice());
 #[cfg(all(feature="bg-rebase-preview",not(feature="bg-resume-finish-diag")))]
 let (abi,path)=(0x56544438,b"ux0:app/VTBG00003/vt_dynamic_rebase.suprx\0".as_slice());
 #[cfg(all(feature="bg-quiet-wait-preview",not(feature="bg-rebase-preview")))]
 let (abi,path)=(0x56544437,b"ux0:app/VTBG00003/vt_dynamic_quiet.suprx\0".as_slice());
 #[cfg(all(feature="bg-abort-auto-preview",not(feature="bg-quiet-wait-preview")))]
 let (abi,path)=(0x56544436,b"ux0:app/VTBG00003/vt_dynamic_retry.suprx\0".as_slice());
 #[cfg(all(feature="bg-native-data",not(feature="bg-abort-auto-preview")))]
 let (abi,path)=(0x56544435,b"ux0:app/VTBG00003/vt_dynamic_user.suprx\0".as_slice());
 #[cfg(not(feature="bg-native-data"))]
 let (abi,path)=(0x56544434,b"ux0:app/VTNM00002/vt_dynamic_user.suprx\0".as_slice());
 let mut e=Entry{abi,size:std::mem::size_of::<Entry>() as u32,start:None,tick:None,bind:None,step:None,stop:None,finish:None,drain:None,
 #[cfg(feature="bg-resume-finish-diag")]
 observe:Some(vt_resume_stage_for_monitor),
 #[cfg(feature="bg-retained-network-repair")]
 resume:None,
 #[cfg(feature="bg-retained-resume-commit")]
 sync:None};
 let ep=&mut e as *mut Entry;let mut result=-1;
 let rc=unsafe{sceKernelLoadStartModule(path.as_ptr(),std::mem::size_of_val(&ep) as u32,(&ep as *const *mut Entry).cast(),0,std::ptr::null(),&mut result)};
 if rc<0||result!=0||e.abi!=abi||e.size as usize!=std::mem::size_of::<Entry>()||e.start.is_none()||e.tick.is_none()||e.bind.is_none()||e.step.is_none()||e.stop.is_none()||e.finish.is_none()||e.drain.is_none(){return Err(err("matching native helper required"))}
 #[cfg(feature="bg-retained-network-repair")]
 if e.resume.is_none(){return Err(err("retained network repair helper required"))}
 #[cfg(feature="bg-retained-resume-commit")]
 if e.sync.is_none(){return Err(err("retained channel sync helper required"))}
 ENTRY.with(|x|x.set(Some(e)));Ok(e)
}
struct Carrier{relay:Option<NativeRelaySet<DerpTls>>,epoch:u64,count:usize,
 #[cfg(feature="bg-test-direct-data")] direct:Option<ts_magicsock::direct_data::DirectData>,
 #[cfg(feature="bg-test-direct-data")] prefer_direct:[bool;5],
 #[cfg(feature="bg-test-direct-data")] relay_payload_tx:u32,
 #[cfg(feature="bg-test-direct-data")] relay_payload_rx:u32,
 #[cfg(feature="bg-test-handshake-loss")] loss_lane:usize,
}
/// Shadow-only, same-owner transport inspection. The kernel has verified
/// the resident descriptor and routes and opened a short probe window.
/// No native payload pump or owner renewal; ordinary retirement follows.
#[cfg(all(feature="bg-resident-resume-probe",not(feature="bg-retained-network-repair")))]
fn resume_transport_probe(c:&mut Carrier,conn:&mut Http2Conn,session:&mut DiagnosticSession,node:&NodePublic,choice:&PeerSelection,plan:&NetworkRelayPlan,targets:&[([u8;32],DerpNodeAddr)]){
 use ts_derp::native_bridge::ResumeHealth;
 const CONTROL:u32=1;const DERP:u32=2;const DIRECT:u32=4;
 extern "C"{fn vt_session_probe_done(checked:u32,healthy:u32)->i32;}
 let mut checked=0;let mut healthy=0;
 // Check old h2 stream and reconcile any available authenticated map.
 // A matching map here is not authority to reopen the kernel session.
 checked|=CONTROL;
 if conn.probe_resume(Duration::from_millis(900)).is_ok()&&session.poll_network_complete(conn,node,Duration::from_millis(10)).is_ok()&&session.network_relay_plan().and_then(|p|p.selected(choice)).is_ok_and(|p|p==*plan){healthy|=CONTROL;}
 if healthy&CONTROL!=0 {
  if let Some(relay)=c.relay.as_mut(){
   let regions:std::collections::BTreeSet<_>=targets.iter().map(|(_,r)|r.region_id).collect();
   let mut pending=Vec::new();let mut all_ok=!regions.is_empty();checked|=DERP;
   for region in regions{
    let mut token=[0;8];if OsRng.try_fill_bytes(&mut token).is_ok()&&relay.begin_region_resume(c.epoch,region,token).is_ok(){pending.push(region)}else{all_ok=false;}
   }
   if let Some(d)=c.direct.as_mut(){if d.begin_resume_probe(){checked|=DIRECT;}}
   let at=Instant::now();
   while at.elapsed()<Duration::from_millis(1800)&&!explicit_stop_request(){
    pending.retain(|&r|match relay.poll_region_resume(c.epoch,r){Ok(ResumeHealth::Healthy)=>relay.finish_region_resume(c.epoch,r)!=Ok(ResumeHealth::Healthy),Ok(ResumeHealth::Pending)=>true,_=>{all_ok=false;false}});
    if let Some(d)=c.direct.as_mut(){if checked&DIRECT!=0&&d.poll().is_ok()&&d.resume_paths_verified(){healthy|=DIRECT;}}
    if pending.is_empty()&&(checked&DIRECT==0||healthy&DIRECT!=0){break}
    pause();
   }
   for r in pending{let _=relay.finish_region_resume(c.epoch,r);all_ok=false;}
   if all_ok{healthy|=DERP;}
  }
 }
 // Use only generation-bound telemetry. In shadow mode do not call
 // finish_resume_probe on DirectData or reopen packet admission.
 let _=unsafe{vt_session_probe_done(checked,healthy)};
}
#[cfg(feature="bg-test-direct-data")]
fn report_direct(d:&ts_magicsock::direct_data::DirectData){extern "C"{fn vt_test_direct_report(stage:u32,value:u32);}let s=d.stats();for (i,v) in [s.pings,s.pongs,s.tx,s.rx,s.rejected,s.fallback,s.ambiguous,s.dropped,s.tx_payload,s.rx_payload].into_iter().enumerate(){unsafe{vt_test_direct_report(52+i as u32,v)}}}
#[cfg(feature="bg-test-direct-data")]
fn report_path(stage:u32,value:u32){extern "C"{fn vt_test_direct_report(stage:u32,value:u32);}unsafe{vt_test_direct_report(stage,value)}}
// Fixed codes only: do not export raw server frames, keys or error strings.
#[cfg(feature="bg-test-stun-refresh")]
fn control_failure(e:&ts_control::ControlError)->u32{
 use ts_control::ControlError::*;
 match e{
  Io(_)=>1,Transport(_)=>2,Json(_)=>3,MapConnectionLost(_)=>4,MapFrameTooLarge{..}=>5,
  StreamBody{class,reason,remote}=>0x10000000|((*class as u32)<<24)|((*remote as u32)<<23)|(*reason&0xffff),
  MapDecode(s)=>match s.as_str(){
   "BODY_EOF"=>6,"NETWORK_MAP_NOT_READY"=>7,"BUFFER_CAP"=>8,
   "NATIVE_PEERS_UNSUPPORTED"=>9,"NATIVE_FRAME_UNSUPPORTED"=>10,
   "NATIVE_FILTER_UNSUPPORTED"=>11,"NATIVE_PEERS_INVALID_PEER"=>12,
   "PENDING_FRAME_DEADLINE"=>15,
   _=>13,
  },_=>14,
 }
}
#[cfg(feature="bg-test-stun-refresh")]
fn plan_difference(old:&NetworkRelayPlan,new:&NetworkRelayPlan)->u32{
 let mut bits=0;
 if old.network.generation!=new.network.generation{bits|=1;}
 if old.network.own!=new.network.own||old.network.own_key!=new.network.own_key{bits|=2;}
 if old.network.peers.len()!=new.network.peers.len(){bits|=4;}
 for (a,b) in old.network.peers.iter().zip(&new.network.peers){
  if a.grant.key()!=b.grant.key()||a.grant.peer()!=b.grant.peer()||a.grant.own()!=b.grant.own(){bits|=8;}
  if a.inbound!=b.inbound{bits|=16;}
  if a.home_region!=b.home_region{bits|=32;}
 }
 if old.relays!=new.relays{bits|=64;}
 bits
}
// Test-only deterministic transport loss for a single selected laboratory
// peer. Never compiled into the ordinary background child.
#[cfg(feature="bg-test-handshake-loss")]
fn test_loss_report(direction:u32){extern "C"{fn vt_test_loss_report(direction:u32);}unsafe{vt_test_loss_report(direction)}}
unsafe extern "C" fn send(v:*mut c_void,i:u32,p:*const u8,n:usize)->i32{
 if v.is_null()||p.is_null()||!(32..=1456).contains(&n){return -1}
 let c=unsafe{&mut *v.cast::<Carrier>()};if i as usize>=c.count{return -1}
 let bytes=unsafe{std::slice::from_raw_parts(p,n)};
 #[cfg(feature="bg-test-direct-data")]
 if let Some(d)=c.direct.as_mut(){use ts_magicsock::direct_data::Sent;match d.send(i as usize,bytes){Sent::Direct|Sent::Ambiguous=>return 0,Sent::Relay=>{}}}
 #[cfg(feature="bg-test-handshake-loss")]
 if i as usize==c.loss_lane&&matches!(bytes.get(..4),Some([1,0,0,0]|[2,0,0,0]|[3,0,0,0])){test_loss_report(1);return 0}
 if c.relay.as_mut().is_some_and(|r|r.send(c.epoch,i as usize,bytes).is_ok()){
  #[cfg(feature="bg-test-direct-data")]
  if n>32&&bytes.get(..4)==Some(&[4,0,0,0]){c.relay_payload_tx=c.relay_payload_tx.saturating_add(1);}
  0}else{-1}
}
unsafe extern "C" fn recv(v:*mut c_void,i:u32,p:*mut u8,n:usize,z:*mut usize)->i32{
 if v.is_null()||p.is_null()||z.is_null()||n!=1456{return -1}
 unsafe{*z=0};let c=unsafe{&mut *v.cast::<Carrier>()};if i as usize>=c.count{return -1}
 #[cfg(feature="bg-test-direct-data")]
 {let lane=i as usize;c.prefer_direct[lane]=!c.prefer_direct[lane];if c.prefer_direct[lane]{if let Some(len)=c.direct.as_mut().and_then(|d|d.receive(lane,unsafe{std::slice::from_raw_parts_mut(p,n)})){unsafe{*z=len};return 0}}}
 match c.relay.as_mut().map(|r|r.receive(c.epoch,i as usize,unsafe{std::slice::from_raw_parts_mut(p,n)})){
  Some(Ok(Some(len)))=>{
   #[cfg(feature="bg-test-direct-data")]
   if len>32&&unsafe{std::slice::from_raw_parts(p,len)}.get(..4)==Some(&[4,0,0,0]){c.relay_payload_rx=c.relay_payload_rx.saturating_add(1);}
   #[cfg(feature="bg-test-handshake-loss")]
   if i as usize==c.loss_lane{let b=unsafe{std::slice::from_raw_parts_mut(p,n)};if matches!(b.get(..4),Some([1,0,0,0]|[2,0,0,0]|[3,0,0,0])){b.fill(0);test_loss_report(2);return 1}}
   unsafe{*z=len};0},Some(Ok(None))=>{
    #[cfg(feature="bg-test-direct-data")]
    if let Some(len)=c.direct.as_mut().and_then(|d|d.receive(i as usize,unsafe{std::slice::from_raw_parts_mut(p,n)})){unsafe{*z=len};return 0}
    1},_=>-1
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Event{Preparing,Active,Stopping}
fn pause(){std::thread::sleep(Duration::from_millis(1))}
#[cfg(feature="bg-resume-preview")]
unsafe extern "C" fn vt_resume_stage_for_monitor(n:u32){extern "C"{fn vt_resume_stage(n:u32);}unsafe{vt_resume_stage(n)}}
#[cfg(feature="bg-test-stop-reason")]
#[path="stop_reason.rs"]
mod stop_reason;
#[cfg(feature="bg-test-stop-reason")]
fn explicit_stop_request()->bool{
 extern "C"{fn vtBackgroundShouldStop()->i32;}
 unsafe{vtBackgroundShouldStop()==1}
}
#[cfg(feature="bg-retained-resume-commit")]
fn interrupted_by_wake()->bool{
 extern "C"{fn vt_session_wake_pending()->u32;}
 unsafe{vt_session_wake_pending()!=0}
}
#[cfg(feature="bg-underlay-monitor")]
#[path="underlay_state.rs"]
mod underlay_state;
#[cfg(feature="bg-underlay-monitor")]
fn underlay_state()->underlay_state::State{
 extern "C"{fn sceNetCtlInetGetState(state:*mut i32)->i32;}
 let mut state=-1;
 let rc=unsafe{sceNetCtlInetGetState(&mut state)};
 underlay_state::classify(rc,state)
}
pub fn run(conn:&mut Http2Conn,session:&mut DiagnosticSession,node:&NodePublic,secret:&NodePrivate,control:Ipv4Addr,disco:&DiscoPublic,logid:&str,choice:&PeerSelection,plan:&NetworkRelayPlan,#[cfg(feature="bg-test-direct-data")] disco_private:ts_disco::keys::DiscoPrivateKey,#[cfg(feature="bg-test-stun")] advertised:&mut Option<u16>,mut ui:impl FnMut(Event)->io::Result<()>,mut stop:impl FnMut()->bool)->Result<(),Error>{
 let count=plan.network.peers.len();
 if count==0||count>5||count!=plan.relays.len(){return Err(err("no selected peers"))}
 #[cfg(feature="bg-test-handshake-loss")]
 let loss_lane=plan.network.peers.iter().position(|p|p.grant.peer()==Ipv4Addr::new(100,67,7,47)).ok_or_else(||err("test peer not selected"))?;
 let mut targets=Vec::new();
 for (p,r) in plan.network.peers.iter().zip(&plan.relays){
  let r=r.as_ref().ok_or_else(||err("selected peer has no verified relay"))?;
  targets.push((p.grant.key(),DerpNodeAddr{region_id:r.region_id,name:String::new(),hostname:r.hostname.clone(),ipv4:String::new(),ipv6:String::new(),derp_port:443}));
 }
 ui(Event::Preparing)?;
 let same=|s:&DiagnosticSession|s.network_relay_plan().and_then(|p|p.selected(choice)).is_ok_and(|p|p==*plan);
 let mut prepared=ts_derp::network_connect::connect_selected(&targets,&secret.0,&node.0,ts_control::control_stream::public_roots(),||{
   !stop()&&session.poll_network(conn,node,Duration::from_millis(10)).is_ok()&&same(session)
 })?;
 let home=prepared.announce_home()?;
 ts_control::map::diagnostic_report_home(conn,node,disco,"vita-tailnet-test",logid,home)?;
 // A/B performance experiment: shorten only the authenticated control
 // wait, never skip the current-map check or any native safety check.
 let control_wait=if cfg!(feature="bg-fast-control-poll"){1}else{5};
 #[cfg(feature="bg-retained-resume-commit")]
 let installed_endpoints=prepared.endpoints().to_vec();
 #[cfg(feature="bg-retained-resume-commit")]
 let mut active_plan=plan.clone();
 #[cfg(feature="bg-retained-resume-commit")]
 let recovered=std::cell::Cell::new(false);
 #[cfg(all(feature="bg-retained-resume-commit",feature="bg-test-direct-data"))]
 let resume_private=ts_disco::keys::DiscoPrivateKey::from_bytes(*disco_private.as_bytes());
 #[cfg(feature="bg-test-direct-data")]
 let candidates=session.direct_candidates_for(plan,choice).ok();
 #[cfg(feature="bg-test-direct-data")]
 let mut direct=if disco_private.public_key().0==disco.0{candidates.as_ref().and_then(|p|{use ts_magicsock::direct_probe::ProbeTarget;let t:Vec<_>=p.iter().map(|x|x.as_ref().map(|p|ProbeTarget{node:p.node_key,disco:p.disco_key,endpoints:p.endpoints.clone()})).collect();ts_magicsock::direct_data::DirectData::open(disco_private,node.0,&t).ok()})}else{None};
 #[cfg(feature="bg-test-stun")]
 let mut cmm_endpoints=Vec::new();
 #[cfg(feature="bg-test-stun-refresh")]
 let mut refresh_servers=Vec::new();
 #[cfg(feature="bg-test-stun")]
 if let Some(d)=direct.as_mut(){
  // Prefer official map targets. The two existing public STUN fallbacks
  // were independently verified on the laboratory Mac. They receive only
  // a standard binding request, never the node/disco identity or WG data.
  let servers=session.stun_candidates();report_path(68,servers.len() as u32);
  #[cfg(feature="bg-test-stun-refresh")]
  {refresh_servers=servers.clone();}
  let mut eps=d.discover_stun(&servers,&mut stop,report_path).unwrap_or_default();
  #[cfg(feature="bg-test-stun-fallback")]
  if eps.is_empty()&&!stop(){use std::net::ToSocketAddrs;let mut fallback=Vec::new();for h in ts_magicsock::netcheck::PUBLIC_STUN_FALLBACKS.iter().take(2){if stop(){break}if let Ok(mut a)=h.to_socket_addrs(){if let Some(v)=a.find(|v|v.is_ipv4()){if !fallback.contains(&v){fallback.push(v);}}}}report_path(74,fallback.len() as u32);eps=d.discover_stun(&fallback,&mut stop,report_path).unwrap_or_default();
   #[cfg(feature="bg-test-stun-refresh")]
   if !fallback.is_empty(){refresh_servers=fallback;}
  }
  report_path(69,eps.len() as u32);if !eps.is_empty()&&!stop(){*advertised=Some(home);let ok=ts_control::map::diagnostic_report_endpoints(conn,node,disco,"vita-tailnet-test",logid,home,&eps).is_ok();report_path(70,ok as u32);if ok{cmm_endpoints=eps;}}
 }
 #[cfg(feature="bg-test-direct-data")]
 let direct_stale=std::cell::Cell::new(false);
 #[cfg(feature="bg-test-endpoint-reconcile")]
 let latest=std::cell::RefCell::new(candidates.clone());
 #[cfg(feature="bg-test-endpoint-reconcile")]
 let mut applied=candidates.clone();
 #[cfg(feature="bg-test-relay-retire")]
 let ready=std::cell::Cell::new(false);
 #[cfg(feature="bg-test-relay-retire")]
 let retirement=std::cell::RefCell::new(None::<NetworkRelayPlan>);
 #[cfg(feature="bg-abort-auto-preview")]
 let retry_transport=std::cell::Cell::new(false);
 #[cfg(feature="bg-control-loss-fixture")]
 let bound_since=std::cell::Cell::new(None::<Instant>);
 #[cfg(feature="bg-multi-control-loss-fixture")]
 let fixture_aborted=std::cell::Cell::new(false);
 #[cfg(feature="bg-underlay-monitor")]
 let last_underlay=std::cell::Cell::new(None::<Instant>);
 let mut current=|_carrier:Option<&mut Carrier>|{
  #[cfg(feature="bg-system-sleep-admission")]
  {
   extern "C"{fn vt_session_wake_changed()->u32;}
   let wake=unsafe{vt_session_wake_changed()};
   if wake!=0{
    #[cfg(feature="bg-retained-resume-commit")]
    if wake==2&&ready.get()&&!explicit_stop_request()&&retirement.borrow().is_none(){
     extern "C"{fn vt_session_probe_event()->i32;fn vt_session_network_verified()->i32;fn vt_session_transport_live(w:u32)->i32;fn vt_session_transport_begin(w:u32)->i32;fn vt_session_transport_commit(w:u32)->i32;fn vt_session_transport_abort(w:u32)->i32;fn vt_session_probe_done(checked:u32,healthy:u32)->i32;}
     let w=unsafe{vt_session_probe_event()};
     if w>=0{
      let w=w as u32;
      let attempt=(||->Result<(),Error>{
       let e=load()?;
       let rc=unsafe{e.resume.unwrap()(w)};report_path(126,rc as u32);
       if unsafe{vt_session_network_verified()}!=1{return Err(err("retained routes not verified"))}report_path(127,1);
       let c=_carrier.ok_or_else(||err("no bound carrier"))?;
       let at=Instant::now();loop{let rc=unsafe{e.sync.unwrap()(w)};if rc==0{break}if rc!=1||at.elapsed()>=Duration::from_secs(12)||explicit_stop_request(){return Err(err("retained channel sync failed"))}pause();}
       report_path(128,1);
       // Drop old network owners before publishing a new socket incarnation.
       session.revoke();conn.retire_transport()?;
       if let Some(mut r)=c.relay.take(){r.stop();}
       c.direct.take();
       if unsafe{vt_session_transport_begin(w)}!=1{return Err(err("old transport worker still owns IO"))}report_path(129,1);
       let lease=||(unsafe{vt_session_transport_live(w)==1})&&!explicit_stop_request();
       let replacement=retained_transport::prepare(control,node,secret,disco,logid,choice,&active_plan,&targets,&installed_endpoints,c.epoch,lease)?;
       let fresh_candidates=replacement.session.direct_candidates_for(&replacement.plan,choice).ok();
       let identities=candidates.as_ref().zip(fresh_candidates.as_ref()).is_some_and(|(a,b)|a.len()==b.len()&&a.iter().zip(b).all(|(x,y)|match(x,y){(Some(x),Some(y))=>x.node_key==y.node_key&&x.disco_key==y.disco_key,(None,None)=>true,_=>false}));
       if identities&&resume_private.public_key().0==disco.0&&lease(){
        use ts_magicsock::direct_probe::ProbeTarget;
        let t:Vec<_>=fresh_candidates.as_ref().unwrap().iter().map(|x|x.as_ref().map(|p|ProbeTarget{node:p.node_key,disco:p.disco_key,endpoints:p.endpoints.clone()})).collect();
        c.direct=ts_magicsock::direct_data::DirectData::open(ts_disco::keys::DiscoPrivateKey::from_bytes(*resume_private.as_bytes()),node.0,&t).ok().and_then(|mut d|if d.bind_epoch(c.epoch){Some(d)}else{None});
       }
       *latest.borrow_mut()=fresh_candidates;
       active_plan=replacement.plan;*conn=replacement.conn;*session=replacement.session;c.relay=Some(replacement.relay);
       direct_stale.set(c.direct.is_none());c.prefer_direct=[false;5];
       if let Some(r)=c.relay.as_mut(){r.enable_disco(c.direct.is_some());}
       report_path(130,1);
       if unsafe{vt_session_transport_commit(w)}!=1{return Err(err("retained payload commit failed"))}
       recovered.set(true);report_path(131,1);Ok(())
      })();
      if attempt.is_ok(){return true}
      let _=unsafe{vt_session_probe_done(0,0)};let _=unsafe{vt_session_transport_abort(w)};report_path(132,1);
     }
    }
    #[cfg(all(feature="bg-retained-network-repair",not(feature="bg-retained-resume-commit")))]
    if wake==2{
     extern "C"{fn vt_session_probe_event()->i32;fn vt_session_network_verified()->i32;fn vt_session_probe_done(checked:u32,healthy:u32)->i32;}
     let w=unsafe{vt_session_probe_event()};
     if w>=0{if let Some(f)=load().ok().and_then(|e|e.resume){report_path(126,unsafe{f(w as u32)} as u32);}else{let _=unsafe{vt_session_probe_done(0,0)};}}
     report_path(127,unsafe{vt_session_network_verified()} as u32);
    }
    #[cfg(all(feature="bg-resident-resume-probe",not(feature="bg-retained-network-repair")))]
    if wake==2{if let Some(c)=_carrier{resume_transport_probe(c,conn,session,node,choice,plan,&targets)}else{extern "C"{fn vt_session_probe_done(checked:u32,healthy:u32)->i32;}let _=unsafe{vt_session_probe_done(0,0)};}}
    direct_stale.set(true);report_path(111,2);
    if ready.get()&&retirement.borrow().is_none()&&!explicit_stop_request(){retry_transport.set(true);}
    return false
   }
  }
  #[cfg(feature="bg-retained-resume-commit")]
  let plan=&active_plan;
  #[cfg(feature="bg-retained-resume-commit")]
  let same=|s:&DiagnosticSession|s.network_relay_plan().and_then(|p|p.selected(choice)).is_ok_and(|p|p==*plan);
  #[cfg(feature="bg-resume-preview")]
  {
   extern "C"{fn vt_session_power_changed()->u32;fn vt_resume_stage(n:u32);}
   unsafe{vt_resume_stage(1);}
   if ready.get()&&unsafe{vt_session_power_changed()}!=0{
    report_path(111,1);direct_stale.set(true);
    if retirement.borrow().is_none()&&!explicit_stop_request(){retry_transport.set(true);}
    return false
   }
  }
  #[cfg(feature="bg-underlay-monitor")]
  if ready.get()&&last_underlay.get().is_none_or(|at|at.elapsed()>=Duration::from_millis(100)){
   last_underlay.set(Some(Instant::now()));
   match underlay_state(){
    underlay_state::State::Ready=>{},
    underlay_state::State::Offline=>{
     report_path(102,1);direct_stale.set(true);
     if retirement.borrow().is_none()&&!explicit_stop_request(){retry_transport.set(true);}
     return false
    },
    underlay_state::State::Unknown=>{
     report_path(102,2);direct_stale.set(true);return false
    },
   }
  }
  #[cfg(feature="bg-control-loss-fixture")]
  if bound_since.get().is_some_and(|at|at.elapsed()>=Duration::from_secs(15)){
   #[cfg(not(feature="bg-multi-control-loss-fixture"))]
   {
   static ONCE:std::sync::atomic::AtomicBool=std::sync::atomic::AtomicBool::new(false);
   if !ONCE.swap(true,std::sync::atomic::Ordering::AcqRel){
    report_path(99,1);conn.test_abort_connection();
   }
   }
   #[cfg(feature="bg-multi-control-loss-fixture")]
   {
    static ATTEMPTS:std::sync::atomic::AtomicU32=std::sync::atomic::AtomicU32::new(0);
    if !fixture_aborted.replace(true){
     if let Ok(n)=ATTEMPTS.fetch_update(std::sync::atomic::Ordering::AcqRel,std::sync::atomic::Ordering::Acquire,|n|if n<3{Some(n+1)}else{None}){
      report_path(99,n+1);conn.test_abort_connection();
     }
    }
   }
  }
  #[cfg(feature="bg-resume-preview")]
  unsafe{vt_resume_stage_for_monitor(2);}
  #[cfg(feature="bg-complete-map-preview")]
  let update=session.poll_network_complete(conn,node,Duration::from_millis(control_wait));
  #[cfg(not(feature="bg-complete-map-preview"))]
  let update=session.poll_network(conn,node,Duration::from_millis(control_wait));
  #[cfg(feature="bg-test-stun-refresh")]
  if let Err(e)=&update{report_path(80,control_failure(e));}
  #[cfg(feature="bg-abort-auto-preview")]
  if let Err(e)=&update{
   // Scheduling hint only. A new authenticated map is mandatory.
   // Do not retry malformed maps, policy changes, or auth errors.
   if ready.get()&&retirement.borrow().is_none()&&matches!(e,ts_control::ControlError::Io(_)|ts_control::ControlError::StreamBody{..}|ts_control::ControlError::MapConnectionLost(_)){
    retry_transport.set(true);
   }
  }
  #[cfg(feature="bg-test-relay-retire")]
  if ready.get()&&update.is_ok(){
   if let Ok(new)=session.network_relay_plan().and_then(|p|p.selected(choice)){
    let pending=retirement.borrow().clone();
    if pending.is_some()||new!=*plan{
     // Do not poll new carrier frames after detecting a change. The old
     // carrier is retained only for bounded native retirement of already
     // admitted ciphertext. Any further non-endpoint update aborts.
     let identities=session.direct_candidates_for(&new,choice).is_ok_and(|n|
      candidates.as_ref().is_some_and(|o|o.len()==n.len()&&o.iter().zip(&n).all(|(a,b)|match(a,b){
       (Some(a),Some(b))=>a.node_key==b.node_key&&a.disco_key==b.disco_key,
       (None,None)=>true,_=>false,
      })));
     if identities&&pending.as_ref().map_or_else(||plan.relay_retirement_compatible(&new),|p|*p==new){
      if pending.is_none(){report_path(89,plan_difference(plan,&new));*retirement.borrow_mut()=Some(new);}
      return true
     }
     direct_stale.set(true);report_path(90,1);return false
    }
   }
  }
  let ok=update.is_ok()&&same(session);
  #[cfg(feature="bg-retained-resume-commit")]
  if ready.get()&&interrupted_by_wake(){return true}
  #[cfg(feature="bg-test-stun-refresh")]
  if update.is_ok()&&!ok{
   match session.network_relay_plan().and_then(|p|p.selected(choice)){
    Ok(p)=>report_path(81,plan_difference(plan,&p)),
    Err(e)=>report_path(80,control_failure(&e)),
   }
  }
  #[cfg(all(feature="bg-test-direct-data",not(feature="bg-test-endpoint-reconcile")))]
  if !ok||!session.direct_candidates_for(plan,choice).is_ok_and(|p|Some(p)==candidates){direct_stale.set(true);}
  #[cfg(feature="bg-test-endpoint-reconcile")]
  {
   if !ok{direct_stale.set(true);}else{
    match (&candidates,session.direct_candidates_for(plan,choice)){
     (Some(old),Ok(new)) if old.len()==new.len()&&old.iter().zip(&new).all(|(a,b)|match(a,b){
      (Some(a),Some(b))=>a.node_key==b.node_key&&a.disco_key==b.disco_key,
      (None,None)=>true,_=>false,
     })=>{*latest.borrow_mut()=Some(new);},
     _=>direct_stale.set(true),
    }
   }
  }
  ok
 };
 if stop()||!current(None){return Err(err("selected map changed before start"))}
 #[cfg(feature="bg-test-direct-data")]
 if let Some(d)=direct.as_mut(){if direct_stale.get()||d.poll().is_err(){d.invalidate();}}
 let mut nonce=[0;16];OsRng.try_fill_bytes(&mut nonce).map_err(|_|err("random unavailable"))?;
 let req=plan.network.encode_vtd3(nonce,control,prepared.endpoints()).map_err(|_|err("VTD3 plan invalid"))?;
 let e=load()?;if !current(None){return Err(err("map changed before native start"))}
 let rc=unsafe{e.start.unwrap()(req.as_ptr(),req.len() as u32)};
 if rc!=0{return Err(err("native start failed"))}
 let mut c=Box::new(Carrier{relay:None,epoch:0,count,
  #[cfg(feature="bg-test-direct-data")] direct,
  #[cfg(feature="bg-test-direct-data")] prefer_direct:[false;5],
  #[cfg(feature="bg-test-direct-data")] relay_payload_tx:0,
  #[cfg(feature="bg-test-direct-data")] relay_payload_rx:0,
  #[cfg(feature="bg-test-handshake-loss")] loss_lane,
 });let cp=(&mut *c as *mut Carrier).cast::<c_void>();
 #[cfg(feature="bg-test-stop-reason")]
 let mut reason=None;
 let outcome=(||->Result<(),Error>{
  let at=Instant::now();
  loop{
   if at.elapsed()>=Duration::from_secs(25)||!current(None){return Err(err("native setup timeout/map"))}
   let p=unsafe{e.tick.unwrap()()};if p==4{break}if !(1..=3).contains(&p){return Err(err("native setup"))}pause();
  }
  let at=Instant::now();
  loop{
   if at.elapsed()>=Duration::from_secs(5)||!current(None)||unsafe{e.tick.unwrap()()}!=4{return Err(err("native bind timeout/map"))}
   let rc=unsafe{e.bind.unwrap()(cp,send,recv,&mut c.epoch)};
   if rc==0&&c.epoch!=0{break}if rc!=2{return Err(err("native bind"))}pause();
  }
  c.relay=Some(prepared.bind(c.epoch).map_err(|_|err("relay bind"))?);
  #[cfg(feature="bg-test-cmm")]
  c.relay.as_mut().unwrap().enable_disco(true);
  #[cfg(feature="bg-test-cmm")]
  let(mut cmm_at,mut cmm_tx,mut cmm_rx)=(None::<Instant>,0u32,0u32);
  #[cfg(feature="bg-test-stun-refresh")]
  let(mut refresh_at,mut refresh_valid_at)=(Instant::now(),Instant::now());
  #[cfg(feature="bg-test-direct-data")]
  if let Some(d)=c.direct.as_mut(){if !d.bind_epoch(c.epoch)||direct_stale.get(){d.invalidate();}}
  #[cfg(feature="bg-test-relay-retire")]
  ready.set(true);
  #[cfg(feature="bg-control-loss-fixture")]
  bound_since.set(Some(Instant::now()));
  #[cfg(feature="bg-test-direct-data")]
  let mut direct_report_at=Instant::now();
  #[cfg(feature="bg-test-direct-loss")]
  let (loss_start,mut loss,mut expired)=(Instant::now(),false,false);
  #[cfg(feature="bg-test-stun")]
  let stun_start=Instant::now();
  #[cfg(feature="bg-test-handshake-loss")]
  let fixture_start=Instant::now();
  let mut announced=false;
  loop{
   if !current(Some(&mut c)){return Err(err("native data map/tick"))}
   #[cfg(feature="bg-retained-resume-commit")]
   if interrupted_by_wake(){continue}
   #[cfg(feature="bg-retained-resume-commit")]
   if recovered.replace(false){
    cmm_endpoints.clear();cmm_at=None;refresh_at=Instant::now()-Duration::from_secs(15);refresh_valid_at=Instant::now();
    applied=latest.borrow().clone();
   }
   #[cfg(feature="bg-abort-reuse-fixture")]
   if announced&&stun_start.elapsed()>=Duration::from_secs(15)&&!stop()&&{
    #[cfg(feature="bg-abort-auto-fixture")]
    {static ONCE:std::sync::atomic::AtomicBool=std::sync::atomic::AtomicBool::new(false);!ONCE.swap(true,std::sync::atomic::Ordering::AcqRel)}
    #[cfg(not(feature="bg-abort-auto-fixture"))]
    {true}
   }{
    // Test-only: stop the userland transport without the graceful
    // drain, with no fake control frame or old-session authorization.
    #[cfg(feature="bg-abort-auto-fixture")]
    retry_transport.set(true);
    report_path(97,1);return Err(err("controlled transport abort"))
   }
   #[cfg(feature="bg-test-stop-reason")]
   {
    let requested=stop();
    if requested&&!explicit_stop_request(){
     reason=Some(stop_reason::Reason::Fault);
     #[cfg(feature="bg-quiet-wait-preview")]
     {retry_transport.set(true);return Err(err("native stopped unexpectedly"))}
     #[cfg(not(feature="bg-quiet-wait-preview"))]
     break
    }
    let limit=if cfg!(feature="bg-test-same-owner-fixture"){20}else if cfg!(feature="bg-test-endurance"){300}else{120};
    let expired=!cfg!(feature="bg-resident-preview")&&stun_start.elapsed()>=Duration::from_secs(limit);
    if let Some(r)=stop_reason::choose(requested,retirement.borrow().is_some(),expired){reason=Some(r);break}
   }
   #[cfg(all(feature="bg-test-relay-retire",not(feature="bg-test-stop-reason")))]
   if retirement.borrow().is_some(){break}
   #[cfg(feature="bg-test-endpoint-reconcile")]
   if !direct_stale.get() {
    let snapshot=latest.borrow();
    if *snapshot!=applied {
     if let (Some(old),Some(new),Some(d))=(&applied,&*snapshot,c.direct.as_mut()){
      for (i,(a,b)) in old.iter().zip(new).enumerate(){
       if a!=b {
        if let Some(b)=b {
         if d.replace_endpoints(i,b.node_key,b.disco_key,&b.endpoints){report_path(88,(i+1) as u32);}else{direct_stale.set(true);break}
        }else{direct_stale.set(true);break}
       }
      }
     }else{direct_stale.set(true);}
     applied=snapshot.clone();
    }
   }
   #[cfg(feature="bg-test-endpoint-reconcile")]
   if direct_stale.get(){if let Some(d)=c.direct.as_mut(){d.invalidate();}}
   #[cfg(feature="bg-resume-preview")]
   unsafe{vt_resume_stage_for_monitor(3);}
   let tick=unsafe{e.tick.unwrap()()};
   #[cfg(feature="bg-resident-resume-probe")]
   if tick==9{continue}
   if tick!=4{
    #[cfg(feature="bg-quiet-wait-preview")]
    if !explicit_stop_request(){retry_transport.set(true);}
    #[cfg(feature="bg-test-stun-refresh")]
    report_path(82,tick as u32);
    return Err(err("native data map/tick"))
   }
   #[cfg(feature="bg-resume-preview")]
   unsafe{vt_resume_stage_for_monitor(4);}
   #[cfg(feature="bg-test-direct-data")]
   if let Some(d)=c.direct.as_mut(){if direct_stale.get(){d.invalidate();}else if d.poll().is_err(){d.begin_drain();}if direct_report_at.elapsed()>=Duration::from_secs(3){report_direct(d);report_path(62,c.relay_payload_tx);report_path(63,c.relay_payload_rx);direct_report_at=Instant::now();}}
   #[cfg(feature="bg-test-direct-loss")]
   if let Some(d)=c.direct.as_mut(){if !loss&&loss_start.elapsed()>=Duration::from_secs(20){report_path(64,d.stats().tx_payload);report_path(65,d.stats().rx_payload);d.test_lose_underlay();loss=true;report_path(66,1);}if loss&&!expired&&d.test_paths_expired(){expired=true;report_path(67,1);}}
   #[cfg(feature="bg-resume-preview")]
   unsafe{vt_resume_stage_for_monitor(5);}
   let relay_poll=c.relay.as_mut().unwrap().poll(c.epoch);
   #[cfg(feature="bg-retained-resume-commit")]
   if interrupted_by_wake(){continue}
   relay_poll.map_err(|_e|{
    #[cfg(feature="bg-quiet-wait-preview")]
    if !explicit_stop_request()&&retirement.borrow().is_none(){retry_transport.set(true);}
    #[cfg(feature="bg-test-stun-refresh")]
    report_path(83,1);
    err("relay poll")
   })?;
   #[cfg(feature="bg-test-cmm")]
   if let Some(d)=c.direct.as_mut(){
    let relay=c.relay.as_mut().unwrap();
    if direct_stale.get(){relay.enable_disco(false);}else{
     #[cfg(feature="bg-test-stun-refresh")]
     {
      // Refresh via the data socket without blocking the native pump.
      // No synchronous HTTP map request in the active loop.
      if refresh_at.elapsed()>=Duration::from_secs(15){
       refresh_at=Instant::now();
       if let Ok(Some(n))=d.start_stun_refresh(&refresh_servers){report_path(77,n as u32);}
      }
      if let Some(mut eps)=d.take_stun_refresh(){
       eps.sort_unstable();cmm_endpoints.sort_unstable();
       report_path(78,eps.len() as u32);
       if !eps.is_empty(){refresh_valid_at=Instant::now();if eps!=cmm_endpoints{cmm_endpoints=eps;cmm_at=None;report_path(79,1);}}
      }
      if refresh_valid_at.elapsed()>=Duration::from_secs(35)&&!cmm_endpoints.is_empty(){cmm_endpoints.clear();report_path(79,0);}
     }
     // One bounded control frame per tick; selected DERP lane is checked
     // again by the Disco decryptor. Never pass discovery frames to C.
     if let Some((lane,mut bytes))=relay.receive_disco(c.epoch).map_err(|_|{
      #[cfg(feature="bg-test-stun-refresh")]
      report_path(83,2);
      err("disco relay receive")
     })?{if d.receive_cmm(lane,&mut bytes){cmm_rx=cmm_rx.saturating_add(1);report_path(76,cmm_rx);}}
     if cmm_at.is_none_or(|at|at.elapsed()>=Duration::from_secs(15)){
      cmm_at=Some(Instant::now());for lane in 0..count{if let Ok(Some(bytes))=d.call_me_maybe(lane,&cmm_endpoints){relay.send_disco(c.epoch,lane,&bytes).map_err(|_|{
       #[cfg(feature="bg-test-stun-refresh")]
       report_path(83,3);
       err("disco relay send")
      })?;cmm_tx=cmm_tx.saturating_add(1);report_path(75,cmm_tx);}}
     }
    }
   }
   #[cfg(feature="bg-resume-preview")]
   unsafe{vt_resume_stage_for_monitor(6);}
   let step=unsafe{e.step.unwrap()()};
   #[cfg(feature="bg-resident-resume-probe")]
   if step==9{continue}
   if step!=0{
    #[cfg(feature="bg-quiet-wait-preview")]
    if !explicit_stop_request(){retry_transport.set(true);}
    #[cfg(feature="bg-test-stun-refresh")]
    report_path(84,step as u32);
    return Err(err("native pump"))
   }
   if !announced{ui(Event::Active)?;announced=true;}
   #[cfg(feature="bg-test-handshake-loss")]
   if fixture_start.elapsed()>=Duration::from_secs(30){break}
   #[cfg(feature="bg-test-direct-loss")]
   if loss_start.elapsed()>=Duration::from_secs(90){break}
   #[cfg(all(feature="bg-test-stun",not(feature="bg-test-stop-reason")))]
   if stun_start.elapsed()>=Duration::from_secs(if cfg!(feature="bg-test-endpoint-soak"){120}else{60}){break}
   #[cfg(not(feature="bg-test-stop-reason"))]
   if stop(){break}
   pause();
  }
  ui(Event::Stopping)?;
  #[cfg(feature="bg-test-cmm")]
  c.relay.as_mut().unwrap().enable_disco(false);
  #[cfg(feature="bg-test-direct-data")]
  if let Some(d)=c.direct.as_mut(){d.begin_drain();}
  #[cfg(feature="bg-rebase-preview")]
  if stop_reason::discard_requested(reason,explicit_stop_request()){
   // Existing outer cleanup stops both carriers and requests DC_STOP.
   // No DC_DRAIN_ACK, no claim of software or firmware queue drain.
   // Success still requires the independent kernel retirement proof.
   if !current(None){return Err(err("explicit stop map/tick"))}
   return Ok(())
  }
  if !current(None)||unsafe{e.drain.unwrap()(1)}!=0{return Err(err("drain start"))}
  let at=Instant::now();
  loop{
   if at.elapsed()>=Duration::from_secs(7)||!current(None){return Err(err("drain timeout/map"))}
   #[cfg(feature="bg-test-stop-reason")]
   if explicit_stop_request(){reason=Some(stop_reason::Reason::Requested);}
   #[cfg(feature="bg-test-endpoint-reconcile")]
   if *latest.borrow()!=applied{direct_stale.set(true);}
   #[cfg(feature="bg-test-direct-data")]
   if direct_stale.get(){if let Some(d)=c.direct.as_mut(){d.invalidate();}}
   match unsafe{e.tick.unwrap()()}{
    4=>{if unsafe{e.step.unwrap()()}!=0{return Err(err("drain pump"))}},
    8=>{
     #[cfg(feature="bg-test-direct-data")]
     if let Some(d)=c.direct.as_ref(){if !d.admitted_empty(){return Err(err("direct admitted queue"))}}
     if !c.relay.as_ref().is_some_and(|r|r.admitted_empty())||unsafe{e.drain.unwrap()(2)}!=0{return Err(err("drain ack"))}return Ok(())},
    _=>return Err(err("drain phase")),
   }
   pause();
  }
 })();
 #[cfg(all(feature="bg-resident-resume-probe",not(feature="bg-retained-resume-commit")))]
 {
  extern "C"{fn vt_session_wake_pending()->u32;}
  // A sleep may interrupt a transport call after the top-of-loop check.
  // Inspect the existing carrier before dropping it, but never treat
  // this shadow path as recovery of an ambiguous native operation.
  if outcome.is_err()&&ready.get()&&!explicit_stop_request()&&unsafe{vt_session_wake_pending()}!=0{let _=current(Some(&mut c));}
 }
 #[cfg(feature="bg-system-sleep-admission")]
 {
  extern "C"{fn vt_wait_wake_ready()->i32;}
  if unsafe{vt_wait_wake_ready()}<0{
   // No destructor traffic or cleanup on a missing/invalid admission
   // ABI. Process exit is not proof of native restoration.
   let _=Box::into_raw(c);return Err(err("wake gate unavailable"))
  }
 }
 #[cfg(feature="bg-test-stun-refresh")]
 report_path(85,outcome.is_ok() as u32);
 #[cfg(feature="bg-test-direct-data")]
 if let Some(d)=c.direct.take(){report_direct(&d);report_path(62,c.relay_payload_tx);report_path(63,c.relay_payload_rx);drop(d);}
 // Never free an opaque callback context before the helper has retired.
 if let Some(r)=c.relay.as_mut(){r.stop()}
 #[cfg(feature="bg-resume-preview")]
 unsafe{vt_resume_stage_for_monitor(7);}
 let rc=unsafe{e.stop.unwrap()()};
 let at=Instant::now();let mut restored=0;
 #[cfg(feature="bg-resume-preview")]
 unsafe{vt_resume_stage_for_monitor(8);}
 while at.elapsed()<Duration::from_secs(if cfg!(feature="bg-quiet-wait-preview"){615}else{18}){
  #[cfg(feature="bg-system-sleep-admission")]
  {
   extern "C"{fn vt_wait_wake_ready()->i32;}
   if unsafe{vt_wait_wake_ready()}<0{break}
  }
  let f=unsafe{e.finish.unwrap()()};if f!=0{restored=f;break}pause();
 }
 #[cfg(feature="bg-test-stun-refresh")]
 {report_path(86,rc as u32);report_path(87,restored as u32);}
 #[cfg(feature="bg-test-stop-reason")]
 report_path(92,stop_reason::completed(reason,outcome.is_ok()&&restored==1&&rc==0) as u32);
 #[cfg(feature="bg-abort-auto-preview")]
 if retry_transport.get()&&outcome.is_err()&&restored==1&&rc==0&&!explicit_stop_request(){report_path(98,1);}
 if restored<=0{let _=Box::into_raw(c);return Err(err("native restoration unconfirmed"))}
 if restored!=1||rc!=0{return Err(err("native cleanup incomplete"))}
 #[cfg(feature="bg-test-relay-retire")]
 if outcome.is_ok()&&retirement.borrow().is_some(){report_path(91,1);}
 outcome
}
