//! Reconnect only the authenticated transport, with the existing route
//! contract and peer selection. Never calls a native start/stop/route API.
//! Caller must hold the separate transport lease and keep payload paused.
use std::{io,net::Ipv4Addr,time::{Duration,Instant}};
use ts_control::{Http2Conn,NodePrivate,NodePublic,DiscoPublic,map::{DiagnosticSession,NetworkRelayPlan},native_session::PeerSelection};
use ts_derp::{DerpTls,DerpNodeAddr,native_bridge::NativeRelaySet};
type Error=Box<dyn std::error::Error>;
fn bad(s:&str)->Error{io::Error::other(s).into()}

pub(super) struct Replacement {
    pub conn:Http2Conn,
    pub session:DiagnosticSession,
    pub plan:NetworkRelayPlan,
    pub relay:NativeRelaySet<DerpTls>,
    pub home:u16,
}

/// Stage a complete replacement, without committing it or modifying the
/// previous carrier. Drop all staged resources on any failure. A changed
/// map/endpoint requires separate network-plane reconciliation.
pub(super) fn prepare(
    control:Ipv4Addr,
    node:&NodePublic,secret:&NodePrivate,disco:&DiscoPublic,logid:&str,
    choice:&PeerSelection,plan:&NetworkRelayPlan,targets:&[([u8;32],DerpNodeAddr)],
    installed_endpoints:&[Ipv4Addr],epoch:u64,mut lease:impl FnMut()->bool,
)->Result<Replacement,Error>{
    if epoch==0||!lease(){return Err(bad("transport lease unavailable"))}
    if targets.len()!=plan.network.peers.len()||targets.len()!=plan.relays.len()||targets.is_empty()||
       targets.iter().zip(plan.network.peers.iter().zip(&plan.relays)).any(|((key,target),(peer,relay))|
           *key!=peer.grant.key()||!relay.as_ref().is_some_and(|r|r.region_id==target.region_id&&r.hostname==target.hostname&&target.derp_port==443)){
        return Err(bad("retained target contract mismatch"))
    }
    let mut conn=super::super::super::vita::reopen_retained_control(node,disco,logid,control)?;
    if !lease(){return Err(bad("transport lease expired"))}
    let (_,mut session)=ts_control::map::diagnostic_open_network_session(&mut conn,node,disco,"vita-tailnet-test",logid,|_|Ok(()))?;
    let same=|s:&DiagnosticSession|s.network_relay_plan().and_then(|p|p.selected(choice)).is_ok_and(|p|plan.retained_resources_compatible(&p));
    let at=Instant::now();
    loop{
        if !lease()||at.elapsed()>=Duration::from_secs(20){return Err(bad("fresh network map unavailable"))}
        // A complete but different authenticated map is not retryable
        // under the retained plan. Incomplete initial frames may arrive.
        if session.network_relay_plan().is_ok(){if !same(&session){return Err(bad("retained map changed"))}break}
        session.poll_network_complete(&mut conn,node,Duration::from_millis(20))?;
    }
    let mut prepared=ts_derp::network_connect::connect_selected(targets,&secret.0,&node.0,ts_control::control_stream::public_roots(),||{
        lease()&&session.poll_network_complete(&mut conn,node,Duration::from_millis(10)).is_ok()&&same(&session)
    })?;
    if !lease()||!prepared.matches_retained_endpoints(installed_endpoints)||!same(&session){return Err(bad("retained relay route contract changed"))}
    let home=prepared.announce_home()?;
    if !lease(){return Err(bad("transport lease expired"))}
    ts_control::map::diagnostic_report_home(&mut conn,node,disco,"vita-tailnet-test",logid,home)?;
    session.poll_network_complete(&mut conn,node,Duration::from_millis(10))?;
    let fresh=session.network_relay_plan()?.selected(choice)?;
    if !lease()||!plan.retained_resources_compatible(&fresh){return Err(bad("retained map invalidated"))}
    let relay=prepared.bind(epoch).map_err(|_|bad("retained relay bind failed"))?;
    if !lease(){return Err(bad("transport lease expired"))}
    Ok(Replacement{conn,session,plan:fresh,relay,home})
}
