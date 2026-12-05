//! Build-only candidate: the background owns the existing selected-peer
//! native transport. Never silently choose peers or use the old helper ABI.
use std::{io,net::Ipv4Addr,path::Path,time::{Duration,Instant}};
use ts_control::{Http2Conn,NodePublic,NodePrivate,DiscoPublic,peer_preferences};
#[path="network_data.rs"]
mod network_data;
extern "C" {fn vtBackgroundStatus()->i32;fn vtBackgroundShouldStop()->i32;}
type Error=Box<dyn std::error::Error>;
fn stop()->bool{
    let status=unsafe{vtBackgroundStatus()} as u32;
    if status>>24!=0x43{return true}
    match status&15{0|4=>cfg!(any(feature="bg-test-same-owner-fixture",feature="bg-resident-preview"))&&(unsafe{vtBackgroundShouldStop()})==1,1|2|3=>(unsafe{vtBackgroundShouldStop()})!=0,_=>true}
}
pub fn run(conn:&mut Http2Conn,node:&NodePublic,key:&NodePrivate,disco:&DiscoPublic,logid:&str,control:Ipv4Addr,#[cfg(any(feature="bg-test-direct-discovery",feature="bg-test-direct-data"))] disco_private:ts_disco::keys::DiscoPrivateKey)->Result<(),Error>{
    let raw=unsafe{vtBackgroundStatus()} as u32;
    if raw>>24!=0x43||!matches!(raw&15,0|4){return Err(io::Error::other("native core unavailable or not idle").into())}
    let (_,mut session)=ts_control::map::diagnostic_open_network_session(conn,node,disco,"vita-tailnet-test",logid,|_|Ok(()))?;
    let at=Instant::now();
    let plan=loop{
        if let Ok(p)=session.network_relay_plan(){break p}
        if at.elapsed()>=Duration::from_secs(20)||stop(){return Err(io::Error::other("network catalogue unavailable").into())}
        session.poll_network(conn,node,Duration::from_millis(20))?;
    };
    let choice=peer_preferences::load(Path::new("ux0:data/vita-tailnet"),&plan.network)?.ok_or_else(||io::Error::other("saved selection required"))?;
    if choice.is_empty(){return Err(io::Error::other("no saved selected peers").into())}
    let selected=plan.selected(&choice)?;
    // Probe before route installation; close the ephemeral socket before
    // the ordinary DERP runtime. No direct data or endpoint advertisement.
    #[cfg(feature="bg-test-direct-discovery")]
    {
        use ts_magicsock::direct_probe::{ProbeTarget,probe};
        extern "C"{fn vt_test_discovery_report(stage:u32,value:u32);}
        let report=|stage:u32,value:u32|unsafe{vt_test_discovery_report(stage,value)};
        if disco_private.public_key().0!=disco.0{return Err(io::Error::other("disco identity mismatch").into())}
        if let Ok(candidates)=session.direct_candidates_for(&selected,&choice){
            let targets:Vec<_>=candidates.into_iter().map(|p|p.map(|p|ProbeTarget{node:p.node_key,disco:p.disco_key,endpoints:p.endpoints})).collect();
            report(45,targets.iter().flatten().count() as u32);
            report(46,targets.iter().flatten().map(|p|p.endpoints.len() as u32).sum());
            match probe(&disco_private,node.0,&targets,stop){Ok(r)=>{report(47,r.sent);report(48,r.matched);report(49,r.lanes);report(50,r.rejected);},Err(e)=>report(51,e.raw_os_error().unwrap_or(-1) as u32)}
        }else{report(51,u32::MAX);}
        drop(disco_private);
    }
    #[cfg(feature="bg-test-stun")]
    let mut advertised=None;
    let result=network_data::run(conn,&mut session,node,key,control,disco,logid,&choice,&selected,#[cfg(feature="bg-test-direct-data")] disco_private,#[cfg(feature="bg-test-stun")] &mut advertised,|event|super::vita::log(match event{network_data::Event::Preparing=>"BG_NATIVE_PREPARING",network_data::Event::Active=>"BG_NATIVE_ACTIVE",network_data::Event::Stopping=>"BG_NATIVE_STOPPING"},false),stop);
    #[cfg(feature="bg-test-stun")]
    if let Some(region)=advertised{extern "C"{fn vt_test_direct_report(stage:u32,value:u32);}let ok=ts_control::map::diagnostic_report_endpoints(conn,node,disco,"vita-tailnet-test",logid,region,&[]).is_ok();unsafe{vt_test_direct_report(71,ok as u32);}}
    conn.drop_stream();result
}
