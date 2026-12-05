//! Native provisioning model, not a syscall or route installer.
//! Only a trusted authenticated control-stream owner may call apply_frame.
//! Selected address is a lookup constraint, never a source of a peer key.
use crate::{NodePublic,native_policy::{NativePolicy,PeerGrant,PolicyError,PortRange}};
use serde_json::Value;
use std::{collections::{BTreeMap,BTreeSet},net::{Ipv4Addr,Ipv6Addr}};
const CAP:usize=4096;const FRAME_CAP:usize=2*1024*1024;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Peer{key:[u8;32],ip:Option<Ipv4Addr>,home_region:u16}
fn tail(ip:Ipv4Addr)->bool{u32::from(ip)&0xffc00000==0x64400000}
fn key(v:&Value)->Result<[u8;32],PolicyError>{let s=v.get("Key").and_then(Value::as_str).ok_or(PolicyError::Malformed)?;if !s.starts_with("nodekey:")||s.len()!=72{return Err(PolicyError::Malformed)}let k=NodePublic::from_nodekey_str(s).map_err(|_|PolicyError::Malformed)?.0;if k==[0;32]{Err(PolicyError::InvalidPeer)}else{Ok(k)}}
fn assigned(v:&Value)->Result<Option<Ipv4Addr>,PolicyError>{
    let a=v.get("Addresses").and_then(Value::as_array).ok_or(PolicyError::Malformed)?;if a.len()>16{return Err(PolicyError::Capacity)}let mut result=None;
    for value in a {let s=value.as_str().ok_or(PolicyError::Malformed)?;let(a,b)=s.split_once('/').ok_or(PolicyError::Malformed)?;
        if let Ok(ip)=a.parse::<Ipv4Addr>(){if b!="32"||!tail(ip)||result.replace(ip).is_some(){return Err(PolicyError::InvalidPeer)}}
        else if a.parse::<Ipv6Addr>().is_err()||b!="128"{return Err(PolicyError::InvalidPeer)}
    }Ok(result)
}
fn id(v:&Value,name:&str)->Result<i64,PolicyError>{v.get(name).and_then(Value::as_i64).filter(|n|*n>0).ok_or(PolicyError::Malformed)}
fn array<'a>(v:&'a Value,name:&str)->Result<Option<&'a Vec<Value>>,PolicyError>{match v.get(name){None|Some(Value::Null)=>Ok(None),Some(a)=>a.as_array().map(Some).ok_or(PolicyError::Malformed)}}
pub struct NativeSession{own_key:[u8;32],own:Option<Ipv4Addr>,target:Option<Ipv4Addr>,peers:BTreeMap<i64,Peer>,policy:NativePolicy,dead:bool,stage:&'static str}
impl NativeSession{
    pub fn new(own:NodePublic,target:Ipv4Addr)->Result<Self,PolicyError>{if !tail(target){return Err(PolicyError::InvalidPeer)}let mut s=Self::new_network(own)?;s.target=Some(target);Ok(s)}
    pub fn new_network(own:NodePublic)->Result<Self,PolicyError>{if own.0==[0;32]{return Err(PolicyError::InvalidPeer)}Ok(Self{own_key:own.0,own:None,target:None,peers:BTreeMap::new(),policy:NativePolicy::default(),dead:false,stage:"FRAME"})}
    pub fn stage(&self)->&'static str{self.stage}
    pub fn revoke(&mut self){self.dead=true;self.peers.clear();self.own=None;self.policy.revoke()}
    pub fn apply_frame(&mut self,bytes:&[u8])->Result<(),PolicyError>{
        if self.dead{return Err(PolicyError::Offline)}
        self.stage="FRAME";
        let r=(|| {
            if bytes.len()>FRAME_CAP{return Err(PolicyError::Capacity)}
            let v:Value=serde_json::from_slice(bytes).map_err(|_|PolicyError::Malformed)?;
            self.apply_inner(&v)
        })();if r.is_err(){self.revoke()}r
    }
    pub(crate) fn apply_parsed(&mut self,v:&Value,frame_len:usize)->Result<(),PolicyError>{
        if self.dead{return Err(PolicyError::Offline)}
        self.stage="FRAME";
        let r=if frame_len>FRAME_CAP{Err(PolicyError::Capacity)}else{self.apply_inner(v)};
        if r.is_err(){self.revoke()}r
    }
    fn apply_inner(&mut self,v:&Value)->Result<(),PolicyError>{
        self.stage="FRAME";
        let obj=v.as_object().ok_or(PolicyError::Malformed)?;
        if v.get("KeepAlive")==Some(&Value::Bool(true)){if obj.keys().any(|k|k!="KeepAlive"){return Err(PolicyError::Unsupported)}return Ok(())}
        self.stage="SELF";
        if let Some(n)=v.get("Node").filter(|x|!x.is_null()){if key(n)?!=self.own_key{return Err(PolicyError::InvalidPeer)}let ip=assigned(n)?.ok_or(PolicyError::InvalidPeer)?;if Some(ip)==self.target||self.own.is_some_and(|o|o!=ip){return Err(PolicyError::InvalidPeer)}self.own=Some(ip)}
        if self.own.is_none(){return Err(PolicyError::InvalidPeer)}
        self.stage="PEERS";
        let full=array(&v,"Peers")?;let changed=array(&v,"PeersChanged")?;let removed=array(&v,"PeersRemoved")?;
        if full.is_some()&&(changed.is_some_and(|a|!a.is_empty())||removed.is_some_and(|a|!a.is_empty())){return Err(PolicyError::Malformed)}
        if full.is_some(){self.peers.clear()}
        let mut touched=BTreeSet::new();
        if let Some(a)=full.or(changed){if a.len()>CAP{return Err(PolicyError::Capacity)}for n in a{let id=id(n,"ID")?;if !touched.insert(id){return Err(PolicyError::Malformed)}self.peers.insert(id,Peer{key:key(n)?,ip:assigned(n)?,home_region:crate::map::peer_home_region(n)});}}
        if let Some(a)=removed{if a.len()>CAP{return Err(PolicyError::Capacity)}for x in a{let i=x.as_i64().filter(|i|*i>0).ok_or(PolicyError::Malformed)?;if !touched.insert(i){return Err(PolicyError::Malformed)}self.peers.remove(&i);}}
        // Until the sparse identity schema is fully implemented, any patch
        // beyond explicitly harmless metadata terminates this session.
        if let Some(a)=array(&v,"PeersChangedPatch")?{if a.len()>CAP{return Err(PolicyError::Capacity)}for x in a{let i=id(x,"NodeID")?;if !self.peers.contains_key(&i)||!x.as_object().ok_or(PolicyError::Malformed)?.keys().all(|k|matches!(k.as_str(),"NodeID"|"Endpoints"|"LastSeen"|"Online")){return Err(PolicyError::Unsupported)}}}
        if self.peers.len()>CAP{return Err(PolicyError::Capacity)}let mut keys=BTreeSet::new();let mut ips=BTreeSet::new();for p in self.peers.values(){if p.key==self.own_key||!keys.insert(p.key)||p.ip.is_some_and(|ip|Some(ip)==self.own||!ips.insert(ip)){return Err(PolicyError::InvalidPeer)}}
        // Only an exact endpoint-only frame can leave the authorization
        // generation intact. All other frames keep the original behavior.
        #[cfg(feature="endpoint-only-refresh")]
        if obj.len()==1 {
            if let Some(a)=array(v,"PeersChangedPatch")? {
                if !a.is_empty()&&a.iter().all(|p|p.as_object().is_some_and(|m|m.len()==2&&m.contains_key("NodeID")&&m.contains_key("Endpoints"))) {
                    let mut ids=BTreeSet::new();
                    for p in a {
                        if !ids.insert(id(p,"NodeID")?){return Err(PolicyError::Malformed)}
                        let eps=p["Endpoints"].as_array().ok_or(PolicyError::Malformed)?;
                        if eps.len()>256{return Err(PolicyError::Capacity)}
                        if eps.iter().any(|e|!e.as_str().is_some_and(|s|s.parse::<std::net::SocketAddr>().is_ok())){return Err(PolicyError::Malformed)}
                    }
                    return Ok(())
                }
            }
        }
        self.stage="FILTER";self.policy.apply_parsed(v)
    }
    pub fn grant(&self)->Result<PeerGrant,PolicyError>{if self.dead{return Err(PolicyError::Offline)}let target=self.target.ok_or(PolicyError::InvalidPeer)?;let p=self.peers.values().find(|p|p.ip==Some(target)).ok_or(PolicyError::InvalidPeer)?;self.policy.bind_verified(self.own.ok_or(PolicyError::InvalidPeer)?,target,p.key,self.own_key)}
    pub fn inbound(&self,g:&PeerGrant,src:Ipv4Addr,dst:Ipv4Addr,proto:u8,port:u16)->Result<(),PolicyError>{let current=self.grant()?;if current!=*g{return Err(PolicyError::Stale)}self.policy.inbound(g,src,dst,proto,port)}
    /// Narrow projection: only explicitly requested inbound service ports
    /// that the current destination-side policy allows. C rule capacity 8.
    /// No guessed reverse/outbound rules and no broad port ranges.
    pub fn native_plan(&self,requested:&[(u8,u16)])->Result<NativePlan,PolicyError>{
        if requested.len()>8{return Err(PolicyError::Capacity)}let g=self.grant()?;let mut rules=BTreeSet::new();for &(proto,port) in requested{self.inbound(&g,g.peer(),g.own(),proto,port)?;rules.insert((proto,port));}
        Ok(NativePlan{grant:g,own_key:self.own_key,rules:rules.into_iter().collect()})
    }
    /// All assigned IPv4 peers with their exact local inbound permissions.
    /// No selected device or port parameter. No subnet/exit-node routes.
    /// The consumer must provision enough transport lanes before installing.
    pub fn network_plan(&self)->Result<NetworkPlan,PolicyError>{
        if self.dead{return Err(PolicyError::Offline)}
        let own=self.own.ok_or(PolicyError::InvalidPeer)?;
        let mut peers=Vec::new();
        for p in self.peers.values(){
            let Some(ip)=p.ip else{continue};
            let grant=self.policy.bind_verified(own,ip,p.key,self.own_key)?;
            let inbound=self.policy.inbound_ranges(&grant)?;
            peers.push(NetworkPeer{grant,inbound,home_region:p.home_region});
        }
        peers.sort_by_key(|p|p.grant.peer());
        Ok(NetworkPlan{own,own_key:self.own_key,generation:self.policy.generation(),peers})
    }
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct NetworkPeer { pub grant:PeerGrant, pub inbound:Vec<PortRange>,pub home_region:u16 }
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct NetworkPlan { pub own:Ipv4Addr,pub own_key:[u8;32],pub generation:u64,pub peers:Vec<NetworkPeer> }
pub const MAX_NETWORK_PEERS:usize=5;

/// Local device choices, separate from the authoritative map. Choices
/// never grant permissions. Use exact current public identities, not IPs
/// that could be reassigned. No automatic replacement of removed devices.
#[derive(Clone,Debug,Default,PartialEq,Eq)]
pub struct PeerSelection{keys:BTreeSet<[u8;32]>}
impl PeerSelection{
    /// Small tailnets need no manual selection; larger ones show the
    /// device picker with no implicit choices.
    pub fn initial(plan:&NetworkPlan)->Self{
        if plan.peers.len()<=MAX_NETWORK_PEERS{
            Self{keys:plan.peers.iter().map(|p|p.grant.key()).collect()}
        }else{Self::default()}
    }
    pub fn contains(&self,key:&[u8;32])->bool{self.keys.contains(key)}
    pub fn len(&self)->usize{self.keys.len()}
    pub fn is_empty(&self)->bool{self.keys.is_empty()}
    pub fn reconcile(&mut self,plan:&NetworkPlan){
        self.keys.retain(|key|plan.peers.iter().any(|p|p.grant.key()==*key));
    }
    pub fn set(&mut self,plan:&NetworkPlan,key:[u8;32],selected:bool)->Result<(),PolicyError>{
        self.reconcile(plan);
        if !selected{self.keys.remove(&key);return Ok(())}
        if !plan.peers.iter().any(|p|p.grant.key()==key){return Err(PolicyError::InvalidPeer)}
        if !self.keys.contains(&key)&&self.len()>=MAX_NETWORK_PEERS{return Err(PolicyError::Capacity)}
        self.keys.insert(key);Ok(())
    }
    /// A new generation always carries the current grants, not cached ACLs.
    /// Empty selections are valid control-plane state, not a live data path.
    pub fn project(&self,plan:&NetworkPlan)->NetworkPlan{
        NetworkPlan{own:plan.own,own_key:plan.own_key,generation:plan.generation,
            peers:plan.peers.iter().filter(|p|self.contains(&p.grant.key())).cloned().collect()}
    }
}
impl NetworkPlan{
    /// VTD3 adds an exact list of connected IPv4 relay endpoints to the
    /// VTD2 public peer plan. The addresses come from authenticated live
    /// TLS sockets, not DNS predictions. Canonical order and zero padding
    /// keep the C and Rust boundaries deterministic.
    pub fn encode_vtd3(&self,nonce:[u8;16],control:Ipv4Addr,relays:&[Ipv4Addr])->Result<Vec<u8>,PolicyError>{
        if relays.is_empty()||relays.len()>MAX_NETWORK_PEERS||relays.iter().any(|r|r.is_unspecified()||tail(*r)){
            return Err(PolicyError::InvalidPeer)
        }
        let sorted:BTreeSet<_>=relays.iter().copied().collect();
        if sorted.len()>self.peers.len(){return Err(PolicyError::InvalidPeer)}
        let mut b=self.encode_vtd2(nonce,control,*sorted.first().unwrap())?;
        b[..4].copy_from_slice(b"VTD3");
        b.extend_from_slice(&(sorted.len() as u32).to_be_bytes());
        for ip in &sorted{b.extend_from_slice(&ip.octets());}
        for _ in sorted.len()..MAX_NETWORK_PEERS{b.extend_from_slice(&[0;4]);}
        Ok(b)
    }
    /// Versioned, public-only VTD2 provisioning record. The current ARM
    /// candidate reserves five remote lanes (six devices including Vita)
    /// and 32 canonical ranges per lane.
    /// Reject overflow instead of silently provisioning a partial policy.
    pub fn encode_vtd2(&self,nonce:[u8;16],control:Ipv4Addr,relay:Ipv4Addr)->Result<Vec<u8>,PolicyError>{
        if nonce[..8].iter().all(|&x|x==0)||self.generation==0||self.generation==u64::MAX||
            !tail(self.own)||self.own_key==[0;32]||control.is_unspecified()||relay.is_unspecified()||tail(control)||tail(relay){
            return Err(PolicyError::InvalidPeer)
        }
        if self.peers.is_empty()||self.peers.len()>MAX_NETWORK_PEERS{return Err(PolicyError::Capacity)}
        let mut b=Vec::with_capacity(76+self.peers.len()*52);
        b.extend_from_slice(b"VTD2");b.extend_from_slice(&nonce);b.extend_from_slice(&self.generation.to_le_bytes());
        b.extend_from_slice(&self.own.octets());b.extend_from_slice(&control.octets());b.extend_from_slice(&relay.octets());
        b.extend_from_slice(&self.own_key);b.extend_from_slice(&(self.peers.len() as u16).to_be_bytes());b.extend_from_slice(&[0,0]);
        let mut previous=None;let mut keys=BTreeSet::new();
        for p in &self.peers{
            let g=p.grant;
            if g.own()!=self.own||g.generation()!=self.generation||g.key()==self.own_key||!keys.insert(g.key())||!tail(g.peer())||
                g.peer()==self.own||previous.is_some_and(|x|x>=g.peer()){return Err(PolicyError::InvalidPeer)}
            previous=Some(g.peer());
            if p.inbound.len()>32{return Err(PolicyError::Capacity)}
            b.extend_from_slice(&g.peer().octets());b.extend_from_slice(&g.key());b.extend_from_slice(&(p.inbound.len() as u16).to_be_bytes());b.extend_from_slice(&[0,0]);
            let mut last:Option<PortRange>=None;
            for &r in &p.inbound{
                if !matches!(r.protocol,6|17)||r.first==0||r.first>r.last||last.is_some_and(|p|p.protocol>r.protocol||(p.protocol==r.protocol&&u32::from(p.last)+1>=u32::from(r.first))){return Err(PolicyError::Malformed)}
                b.extend_from_slice(&[r.protocol,0]);b.extend_from_slice(&r.first.to_be_bytes());b.extend_from_slice(&r.last.to_be_bytes());last=Some(r);
            }
        }
        Ok(b)
    }
}
/// Opaque, single-generation data. No private key or address source override.
pub struct NativePlan{grant:PeerGrant,own_key:[u8;32],rules:Vec<(u8,u16)>}
impl NativePlan{pub fn grant(&self)->PeerGrant{self.grant}pub fn own_key(&self)->[u8;32]{self.own_key}pub fn rules(&self)->&[(u8,u16)]{&self.rules}}

#[cfg(test)]mod tests{
    use super::*;
    fn addr(s:&str)->Ipv4Addr{s.parse().unwrap()}
    fn node(k:u8,ip:&str)->Value{serde_json::json!({"Key":NodePublic([k;32]).to_nodekey_string(),"Addresses":[format!("{ip}/32")]})}
    fn peer(i:i64,k:u8,ip:&str)->Value{let mut n=node(k,ip);n["ID"]=serde_json::json!(i);n}
    fn initial()->Value{serde_json::json!({"Node":node(1,"100.64.1.1"),"PeersChanged":[peer(2,2,"100.64.1.2")],"PacketFilter":[{"SrcIPs":["100.64.1.2/32"],"DstPorts":[{"IP":"100.64.1.1/32","Ports":{"First":21,"Last":21}}],"IPProto":[6]}]})}
    fn session()->NativeSession{NativeSession::new(NodePublic([1;32]),addr("100.64.1.2")).unwrap()}
    fn apply(s:&mut NativeSession,v:Value)->Result<(),PolicyError>{s.apply_frame(&serde_json::to_vec(&v).unwrap())}
    #[test]fn exact_identity_and_policy_projection(){let mut s=session();apply(&mut s,initial()).unwrap();let plan=s.native_plan(&[(6,21)]).unwrap();assert_eq!(plan.grant().key(),[2;32]);assert_eq!(plan.own_key(),[1;32]);assert_eq!(plan.rules(),&[(6,21)]);assert!(s.native_plan(&[(17,21)]).is_err());assert!(s.native_plan(&[(6,22)]).is_err());}
    #[test]fn removal_rekey_and_stale_plan(){let mut s=session();apply(&mut s,initial()).unwrap();let g=s.grant().unwrap();apply(&mut s,serde_json::json!({"PeersChanged":[peer(2,3,"100.64.1.2")]})).unwrap();assert_eq!(s.grant().unwrap().key(),[3;32]);assert_eq!(s.inbound(&g,g.peer(),g.own(),6,21),Err(PolicyError::Stale));apply(&mut s,serde_json::json!({"PeersRemoved":[2]})).unwrap();assert!(s.grant().is_err());}
    #[test]fn duplicate_ip_and_key_fail_closed(){for p in [peer(3,3,"100.64.1.2"),peer(3,2,"100.64.1.3"),peer(3,4,"100.64.1.1")]{let mut s=session();apply(&mut s,initial()).unwrap();assert_eq!(apply(&mut s,serde_json::json!({"PeersChanged":[p]})),Err(PolicyError::InvalidPeer));assert_eq!(s.grant(),Err(PolicyError::Offline));}}
    #[test]fn own_key_and_address_not_replaceable(){let mut s=session();apply(&mut s,initial()).unwrap();assert_eq!(apply(&mut s,serde_json::json!({"Node":node(1,"100.64.1.9")})),Err(PolicyError::InvalidPeer));let mut s=session();let mut v=initial();v["Node"]=node(9,"100.64.1.1");assert!(apply(&mut s,v).is_err());}
    #[test]fn sparse_identity_patch_fails_closed(){let mut s=session();apply(&mut s,initial()).unwrap();assert_eq!(apply(&mut s,serde_json::json!({"PeersChangedPatch":[{"NodeID":2,"Key":NodePublic([3;32]).to_nodekey_string()}]})),Err(PolicyError::Unsupported));assert!(s.grant().is_err());}
    #[cfg(feature="endpoint-only-refresh")]
    #[test]fn endpoint_only_preserves_grant_but_mixed_frames_revoke(){
        let mut s=session();apply(&mut s,initial()).unwrap();let g=s.grant().unwrap();
        for eps in [serde_json::json!(["1.2.3.4:1234"]),serde_json::json!([])]{
            apply(&mut s,serde_json::json!({"PeersChangedPatch":[{"NodeID":2,"Endpoints":eps}]})).unwrap();
            assert_eq!(s.grant().unwrap(),g);assert!(s.inbound(&g,g.peer(),g.own(),6,21).is_ok());
        }
        apply(&mut s,serde_json::json!({"PeersChangedPatch":[{"NodeID":2,"Endpoints":[]}],"PacketFilter":[]})).unwrap();
        assert_ne!(s.grant().unwrap(),g);assert!(s.native_plan(&[(6,21)]).is_err());
        for patch in [
            serde_json::json!([{"NodeID":999,"Endpoints":[]}]),
            serde_json::json!([{"NodeID":2,"Endpoints":["bad"]}]),
            serde_json::json!([{"NodeID":2,"Endpoints":[]},{"NodeID":2,"Endpoints":[]}]),
            serde_json::json!([{"NodeID":2,"Endpoints":[],"DiscoKey":"bad"}]),
        ] {
            let mut s=session();apply(&mut s,initial()).unwrap();
            assert!(apply(&mut s,serde_json::json!({"PeersChangedPatch":patch})).is_err());assert!(s.grant().is_err());
        }
    }
    #[test]fn policy_reset_invalidates_old_plan(){let mut s=session();apply(&mut s,initial()).unwrap();let g=s.grant().unwrap();apply(&mut s,serde_json::json!({"PacketFilters":{"*":null}})).unwrap();assert!(s.native_plan(&[(6,21)]).is_err());assert_eq!(s.inbound(&g,g.peer(),g.own(),6,21),Err(PolicyError::Stale));}
    #[test]fn no_grant_from_subnet_or_keepalive(){let mut s=session();let mut v=initial();v["PeersChanged"][0]["Addresses"]=serde_json::json!(["100.64.1.2/24"]);assert!(apply(&mut s,v).is_err());let mut s=session();apply(&mut s,initial()).unwrap();assert!(apply(&mut s,serde_json::json!({"KeepAlive":true,"PeersRemoved":[2]})).is_err());}
}
