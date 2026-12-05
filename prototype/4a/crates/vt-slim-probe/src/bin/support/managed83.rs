//! Actual authenticated catalogue and explicit selection from the PSV
//! supervisor. No fixture addresses or implicit all-peer selection.
use std::{io,net::Ipv4Addr,time::{Duration,Instant}};
use ts_control::{Http2Conn,NodePublic,map::DiagnosticSession,native_session::PeerSelection};
#[repr(C)]
#[derive(Clone,Copy)]
struct UiPeer{key:[u8;32],name:[u8;64],ip:u32,selected:u32,path:u32}
const _:()=assert!(std::mem::size_of::<UiPeer>()==108);
extern "C"{fn vt83_catalog(p:*const UiPeer,n:u32)->i32;fn vt83_selection(keys:*mut u8,cap:u32)->i32;fn vt83_wanted()->i32;fn vt83_online(ip:u32);}
extern "C"{fn vt83_path(lane:u32,direct:u32);}
pub fn wanted()->bool{unsafe{vt83_wanted()==1}}
pub fn online(ip:Ipv4Addr){unsafe{vt83_online(u32::from(ip))}}
pub fn path(lane:usize,direct:bool){unsafe{vt83_path(lane as u32,u32::from(direct))}}
pub fn choose(session:&mut DiagnosticSession,conn:&mut Http2Conn,node:&NodePublic,live:impl Fn()->bool)->Result<PeerSelection,Box<dyn std::error::Error>>{
 let started=Instant::now();let mut previous=Vec::<([u8;32],Ipv4Addr,String)>::new();let mut published=false;
 while live()&&(cfg!(feature="bg-release-resident-pilot")||started.elapsed()<Duration::from_secs(120)){
  let full=session.network_relay_plan()?;let mut list=Vec::new();
  // A first UI candidate supports 32 visible peers. Reject an oversized
  // catalogue explicitly rather than silently omitting selected devices.
  if full.network.peers.len()>32{return Err(io::Error::other("catalogue capacity").into())}
  for p in &full.network.peers{let k=p.grant.key();let ip=p.grant.peer();let name=session.network_display_name(k).unwrap_or_else(||ip.to_string());list.push((k,ip,name));}
  if !published||previous!=list{let rows:Vec<_>=list.iter().map(|(key,ip,name)|{let mut row=UiPeer{key:*key,name:[0;64],ip:u32::from(*ip),selected:0,path:0};let b=name.as_bytes();let n=b.len().min(63);row.name[..n].copy_from_slice(&b[..n]);row}).collect();if unsafe{vt83_catalog(rows.as_ptr(),rows.len() as u32)}!=0{return Err(io::Error::other("catalogue publication failed").into())}previous=list;published=true;}
  let mut keys=[0u8;160];let count=unsafe{vt83_selection(keys.as_mut_ptr(),160)};if count<0||count>5{return Err(io::Error::other("selection unavailable").into())}
  if count>0{let mut selection=PeerSelection::default();for k in keys[..count as usize*32].chunks_exact(32){selection.set(&full.network,k.try_into().unwrap(),true).map_err(|_|io::Error::other("selected identity no longer present"))?;}if selection.len()!=count as usize{return Err(io::Error::other("selection duplicate").into())}return Ok(selection)}
  session.poll_network_complete(conn,node,Duration::from_millis(50))?;
 }
 Err(io::Error::other("selection wait ended").into())
}
