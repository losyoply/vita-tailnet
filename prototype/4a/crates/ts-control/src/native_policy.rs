//! Conservative IPv4 policy projection for native socket integration.
//! Inputs must come from the authenticated control stream. Not an IPC or
//! live route installer. No key material beyond public peer identifiers.
//! Unknown policy syntax is rejected rather than widened.
use std::{collections::BTreeMap,net::Ipv4Addr};
use serde_json::Value;

const MAX_CHUNKS:usize=64;
const MAX_RULES:usize=4096;
const MAX_TERMS:usize=4096;
const MAX_FRAME:usize=2*1024*1024;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum PolicyError{Malformed,Unsupported,Capacity,Stale,Offline,Denied,InvalidPeer}
impl PolicyError{pub fn code(self)->&'static str{match self{Self::Malformed=>"MALFORMED",Self::Unsupported=>"UNSUPPORTED",Self::Capacity=>"CAPACITY",Self::Stale=>"STALE",Self::Offline=>"OFFLINE",Self::Denied=>"DENIED",Self::InvalidPeer=>"INVALID_PEER"}}}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Prefix{first:u32,last:u32}
impl Prefix{
    fn contains(self,ip:Ipv4Addr)->bool{(self.first..=self.last).contains(&u32::from(ip))}
}
fn prefix(v:&Value)->Result<Option<Prefix>,PolicyError>{
    let s=v.as_str().ok_or(PolicyError::Malformed)?;
    if s=="*"{return Ok(Some(Prefix{first:0,last:u32::MAX}))}
    if let Some((a,b))=s.split_once('-'){
        if let (Ok(a),Ok(b))=(a.parse::<Ipv4Addr>(),b.parse::<Ipv4Addr>()){let first=u32::from(a);let last=u32::from(b);if first>last{return Err(PolicyError::Malformed)}return Ok(Some(Prefix{first,last}))}
        if let (Ok(a),Ok(b))=(a.parse::<std::net::Ipv6Addr>(),b.parse::<std::net::Ipv6Addr>()){return if a<=b{Ok(None)}else{Err(PolicyError::Malformed)}}
        return Err(PolicyError::Unsupported)
    }
    let (a,b)=s.split_once('/').unwrap_or((s,if s.contains(':'){"128"}else{"32"}));
    let bits=b.parse::<u8>().map_err(|_|PolicyError::Malformed)?;
    if let Ok(ip)=a.parse::<Ipv4Addr>(){if bits>32{return Err(PolicyError::Malformed)}let mask=if bits==0{0}else{u32::MAX<<(32-bits)};let first=u32::from(ip)&mask;return Ok(Some(Prefix{first,last:first|!mask}))}
    if a.parse::<std::net::Ipv6Addr>().is_ok()&&bits<=128{return Ok(None)}
    // Capability source matching and legacy nonempty SrcBits are not approximated.
    Err(PolicyError::Unsupported)
}
#[derive(Clone,Debug,PartialEq,Eq)]
struct Rule{src:Vec<Prefix>,dst:Vec<(Prefix,u16,u16)>,tcp:bool,udp:bool}
fn keys(v:&Value,allowed:&[&str])->Result<(),PolicyError>{
    if !v.as_object().ok_or(PolicyError::Malformed)?.keys().all(|k|allowed.contains(&k.as_str())){return Err(PolicyError::Unsupported)}Ok(())
}
fn arr(v:Option<&Value>)->Result<&[Value],PolicyError>{v.and_then(Value::as_array).map(Vec::as_slice).ok_or(PolicyError::Malformed)}
fn number(v:Option<&Value>)->Result<u16,PolicyError>{v.and_then(Value::as_u64).and_then(|n|u16::try_from(n).ok()).ok_or(PolicyError::Malformed)}
fn parse_rules(v:&Value)->Result<Vec<Rule>,PolicyError>{
    let rules=arr(Some(v))?;if rules.len()>MAX_RULES{return Err(PolicyError::Capacity)}let mut out=Vec::new();
    for r in rules{
        keys(r,&["SrcIPs","DstPorts","IPProto","CapGrant","SrcBits"])?;
        if let Some(bits)=r.get("SrcBits").filter(|v|!v.is_null()){if !arr(Some(bits))?.is_empty(){return Err(PolicyError::Unsupported)}}
        // Official CapGrant rules grant application capabilities, not packet
        // admission. Never convert them into a network permission.
        if let Some(c)=r.get("CapGrant").filter(|v|!v.is_null()){
            if !arr(Some(c))?.is_empty(){if r.get("DstPorts").is_some_and(|v|!v.is_null()){return Err(PolicyError::Malformed)}continue}
        }
        let a=arr(r.get("SrcIPs"))?;
        let b=match r.get("DstPorts"){None|Some(Value::Null)=>continue,Some(v)=>arr(Some(v))?};
        if a.len()>MAX_TERMS||b.len()>MAX_TERMS{return Err(PolicyError::Capacity)}
        let mut src=Vec::new();for p in a{if p.as_str().is_some_and(|s|s.starts_with("cap:")&&s.len()>4){continue}if let Some(p)=prefix(p)?{src.push(p)}}
        let mut dst=Vec::new();for d in b{
            keys(d,&["IP","Ports","Bits"])?;if d.get("Bits").is_some_and(|v|!v.is_null()){return Err(PolicyError::Unsupported)}let ip=prefix(d.get("IP").ok_or(PolicyError::Malformed)?)?;let ports=d.get("Ports").ok_or(PolicyError::Malformed)?;keys(ports,&["First","Last"])?;
            let first=number(ports.get("First"))?;let last=number(ports.get("Last"))?;if first>last{return Err(PolicyError::Malformed)}if let Some(ip)=ip{dst.push((ip,first,last))}
        }
        let (tcp,udp)=match r.get("IPProto"){
            None|Some(Value::Null)=>(true,true),Some(v)=>{let a=arr(Some(v))?;if a.len()>256{return Err(PolicyError::Capacity)}let mut t=false;let mut u=false;for n in a{match n.as_u64(){Some(6)=>t=true,Some(17)=>u=true,Some(n) if n<=255=>{},_=>return Err(PolicyError::Malformed)}}if a.is_empty(){(true,true)}else{(t,u)}}
        };
        out.push(Rule{src,dst,tcp,udp});
    }Ok(out)
}

/// Own and peer IPv4 addresses must be exact assigned CGNAT /32s from
/// verified Node/Addresses, not subnet AllowedIPs or user-provided routes.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct PeerGrant{own:Ipv4Addr,peer:Ipv4Addr,key:[u8;32],generation:u64,session:[u8;16]}
/// Canonical union of destination-side permissions, never an inferred
/// outbound grant. A port range represents every allowed port exactly.
#[derive(Clone,Copy,Debug,PartialEq,Eq,PartialOrd,Ord)]
pub struct PortRange { pub protocol:u8, pub first:u16, pub last:u16 }
impl PeerGrant{
    pub fn own(&self)->Ipv4Addr{self.own}pub fn peer(&self)->Ipv4Addr{self.peer}pub fn key(&self)->[u8;32]{self.key}pub fn generation(&self)->u64{self.generation}
    /// Compare only identity and authenticated session, not validity.
    /// Never use this to authorize new traffic or renew a stale grant.
    pub(crate) fn same_session_identity(&self,b:&Self)->bool{
        self.own==b.own&&self.peer==b.peer&&self.key==b.key&&self.session==b.session
    }
}
fn tail(ip:Ipv4Addr)->bool{u32::from(ip)&0xffc00000==0x64400000}

/// Control-session lifetime. Call revoke() before closing/replacing a map
/// stream or publishing a changed peer/identity. No persisted grants.
pub struct NativePolicy{chunks:BTreeMap<String,Vec<Rule>>,generation:u64,ready:bool,dead:bool,session:[u8;16]}
impl Default for NativePolicy{
    fn default()->Self{use rand_core::{OsRng,RngCore};let mut session=[0;16];let dead=OsRng.try_fill_bytes(&mut session).is_err()||session==[0;16];Self{chunks:BTreeMap::new(),generation:0,ready:false,dead,session}}
}
impl NativePolicy{
    pub fn generation(&self)->u64{self.generation}
    pub fn revoke(&mut self){self.chunks.clear();self.ready=false;self.dead=true;}
    /// Every non-keepalive authenticated frame invalidates prior handles.
    /// PacketFilter replaces base, PacketFilters updates named chunks, null
    /// deletes a chunk, and a null "*" resets all chunks before updates.
    pub fn apply_frame(&mut self,frame:&[u8])->Result<(),PolicyError>{
        if self.dead{return Err(PolicyError::Offline)}
        let result=(|| {
            if frame.len()>MAX_FRAME{return Err(PolicyError::Capacity)}
            let v:Value=serde_json::from_slice(frame).map_err(|_|PolicyError::Malformed)?;
            self.apply_inner(&v)
        })();if result.is_err(){self.revoke()}result
    }
    // Internal only: caller already checked the original frame size and
    // parsed the authenticated JSON. Never expose a second trust boundary.
    pub(crate) fn apply_parsed(&mut self,v:&Value)->Result<(),PolicyError>{
        if self.dead{return Err(PolicyError::Offline)}
        let r=self.apply_inner(v);if r.is_err(){self.revoke()}r
    }
    fn apply_inner(&mut self,v:&Value)->Result<(),PolicyError>{
        if !v.is_object(){return Err(PolicyError::Malformed)}
        if v.get("KeepAlive")==Some(&Value::Bool(true)){return Ok(())}
        self.generation=self.generation.checked_add(1).ok_or(PolicyError::Stale)?;
        if let Some(p)=v.get("PacketFilter").filter(|x|!x.is_null()){self.chunks.insert("base".into(),parse_rules(p)?);self.ready=true}
        if let Some(p)=v.get("PacketFilters").filter(|x|!x.is_null()){
            let chunks=p.as_object().ok_or(PolicyError::Malformed)?;if chunks.len()>MAX_CHUNKS{return Err(PolicyError::Capacity)}
            if let Some(reset)=chunks.get("*"){if !reset.is_null(){return Err(PolicyError::Malformed)}self.chunks.clear();self.ready=true}
            for (name,rules) in chunks{if name=="*"{continue}if name.is_empty()||name.len()>128{return Err(PolicyError::Malformed)}if rules.is_null(){self.chunks.remove(name);}else{self.chunks.insert(name.clone(),parse_rules(rules)?);}}
            // Fresh stream with named chunks starts from an empty base.
            self.ready=true;
        }
        let count=self.chunks.values().map(Vec::len).sum::<usize>();let terms=self.chunks.values().flatten().map(|r|r.src.len()+r.dst.len()).sum::<usize>();
        if self.chunks.len()>MAX_CHUNKS||count>MAX_RULES||terms>MAX_TERMS{return Err(PolicyError::Capacity)}Ok(())
    }
    /// Caller has already verified unique selected peer identity in this
    /// exact authenticated map frame. No route or traffic is granted here.
    pub fn bind_verified(&self,own:Ipv4Addr,peer:Ipv4Addr,key:[u8;32],own_key:[u8;32])->Result<PeerGrant,PolicyError>{
        if !self.ready||self.dead{return Err(PolicyError::Offline)}
        if !tail(own)||!tail(peer)||own==peer||key==[0;32]||own_key==[0;32]||key==own_key{return Err(PolicyError::InvalidPeer)}
        Ok(PeerGrant{own,peer,key,generation:self.generation,session:self.session})
    }
    /// Destination-side permission only. Never use the local inbound
    /// filter to infer a remote node's outbound permissions.
    pub fn inbound(&self,g:&PeerGrant,src:Ipv4Addr,dst:Ipv4Addr,protocol:u8,port:u16)->Result<(),PolicyError>{
        if !self.ready||self.dead{return Err(PolicyError::Offline)}if g.generation!=self.generation||g.session!=self.session{return Err(PolicyError::Stale)}
        if src!=g.peer||dst!=g.own||port==0||!matches!(protocol,6|17){return Err(PolicyError::Denied)}
        if self.chunks.values().flatten().any(|r|(if protocol==6{r.tcp}else{r.udp})&&r.src.iter().any(|p|p.contains(src))&&r.dst.iter().any(|(p,a,b)|p.contains(dst)&&(*a..=*b).contains(&port))){Ok(())}else{Err(PolicyError::Denied)}
    }
    pub fn inbound_ranges(&self,g:&PeerGrant)->Result<Vec<PortRange>,PolicyError>{
        if !self.ready||self.dead{return Err(PolicyError::Offline)}
        if g.generation!=self.generation||g.session!=self.session{return Err(PolicyError::Stale)}
        let mut ranges=Vec::new();
        for r in self.chunks.values().flatten().filter(|r|r.src.iter().any(|p|p.contains(g.peer))){
            for (prefix,first,last) in &r.dst{
                if !prefix.contains(g.own)||*last==0{continue}
                for protocol in [6,17]{
                    if (protocol==6&&r.tcp)||(protocol==17&&r.udp){
                        ranges.push(PortRange{protocol,first:(*first).max(1),last:*last});
                    }
                }
            }
        }
        ranges.sort_unstable();
        let mut merged:Vec<PortRange>=Vec::new();
        for r in ranges{
            if let Some(previous)=merged.last_mut(){
                if previous.protocol==r.protocol&&u32::from(r.first)<=u32::from(previous.last)+1{
                    previous.last=previous.last.max(r.last);continue
                }
            }
            merged.push(r);
        }
        Ok(merged)
    }
}

#[cfg(test)]mod tests{
    use super::*;
    fn ips()->(Ipv4Addr,Ipv4Addr){("100.123.233.39".parse().unwrap(),"100.67.7.47".parse().unwrap())}
    fn bind(p:&NativePolicy)->PeerGrant{let(a,b)=ips();p.bind_verified(a,b,[2;32],[1;32]).unwrap()}
    fn allowed(p:&NativePolicy,g:&PeerGrant,proto:u8,port:u16)->Result<(),PolicyError>{let(a,b)=ips();p.inbound(g,b,a,proto,port)}
    fn rule()->Value{serde_json::json!({"SrcIPs":["100.67.7.0/24","fd7a:115c:a1e0::/48"],"DstPorts":[{"IP":"100.123.233.39/32","Ports":{"First":21,"Last":22}}],"IPProto":[6]})}
    fn frame(p:&mut NativePolicy,v:Value)->Result<(),PolicyError>{p.apply_frame(&serde_json::to_vec(&v).unwrap())}
    #[test]fn exact_scope_and_ports(){let mut p=NativePolicy::default();frame(&mut p,serde_json::json!({"PacketFilter":[rule()]})).unwrap();let g=bind(&p);assert_eq!(allowed(&p,&g,6,21),Ok(()));assert_eq!(allowed(&p,&g,6,22),Ok(()));for(proto,port)in [(17,21),(6,23),(1,21),(6,0)]{assert_eq!(allowed(&p,&g,proto,port),Err(PolicyError::Denied))}let(a,b)=ips();assert_eq!(p.inbound(&g,a,b,6,21),Err(PolicyError::Denied));}
    #[test]fn official_range_and_capability_rules(){let mut p=NativePolicy::default();let v=serde_json::json!({"PacketFilter":[{"SrcIPs":["*"],"CapGrant":[{"Dsts":["100.64.0.0/10"],"CapMap":{}}]},{"SrcIPs":["cap:example"],"DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]},{"SrcIPs":["100.67.7.46-100.67.7.47","fd7a::1-fd7a::2"],"SrcBits":null,"DstPorts":[{"IP":"100.123.233.38-100.123.233.39","Bits":null,"Ports":{"First":49364,"Last":49364}}],"IPProto":[17]}]});frame(&mut p,v).unwrap();let g=bind(&p);assert_eq!(allowed(&p,&g,17,49364),Ok(()));assert_eq!(allowed(&p,&g,6,49364),Err(PolicyError::Denied));assert_eq!(allowed(&p,&g,17,49365),Err(PolicyError::Denied));let q=p.bind_verified(g.own(),"100.67.7.48".parse().unwrap(),[3;32],[1;32]).unwrap();assert_eq!(p.inbound(&q,q.peer(),q.own(),17,49364),Err(PolicyError::Denied));}
    #[test]fn named_deletion_reset_and_base_replacement(){let mut p=NativePolicy::default();frame(&mut p,serde_json::json!({"PacketFilter":[rule()],"PacketFilters":{"extra":[rule()]}})).unwrap();let g=bind(&p);frame(&mut p,serde_json::json!({"PacketFilter":[]})).unwrap();assert_eq!(allowed(&p,&g,6,21),Err(PolicyError::Stale));assert_eq!(allowed(&p,&bind(&p),6,21),Ok(()));frame(&mut p,serde_json::json!({"PacketFilters":{"extra":null}})).unwrap();assert_eq!(allowed(&p,&bind(&p),6,21),Err(PolicyError::Denied));frame(&mut p,serde_json::json!({"PacketFilters":{"new":[rule()]}})).unwrap();frame(&mut p,serde_json::json!({"PacketFilters":{"*":null}})).unwrap();assert_eq!(allowed(&p,&bind(&p),6,21),Err(PolicyError::Denied));}
    #[test]fn malformed_update_revokes_entire_session(){let mut p=NativePolicy::default();frame(&mut p,serde_json::json!({"PacketFilter":[rule()]})).unwrap();let g=bind(&p);let mut bad=rule();bad["SrcCaps"]=serde_json::json!(["example"]);assert_eq!(frame(&mut p,serde_json::json!({"PacketFilters":{"extra":[bad]}})),Err(PolicyError::Unsupported));assert_eq!(allowed(&p,&g,6,21),Err(PolicyError::Offline));assert_eq!(frame(&mut p,serde_json::json!({"PacketFilter":[rule()]})),Err(PolicyError::Offline));}
    #[test]fn keepalive_and_peer_delta(){let mut p=NativePolicy::default();frame(&mut p,serde_json::json!({"PacketFilter":[rule()]})).unwrap();let g=bind(&p);frame(&mut p,serde_json::json!({"KeepAlive":true})).unwrap();assert_eq!(allowed(&p,&g,6,21),Ok(()));frame(&mut p,serde_json::json!({"PeersRemoved":[123]})).unwrap();assert_eq!(allowed(&p,&g,6,21),Err(PolicyError::Stale));p.revoke();assert_eq!(allowed(&p,&g,6,21),Err(PolicyError::Offline));}
    #[test]fn missing_policy_and_invalid_address(){let mut p=NativePolicy::default();let(a,b)=ips();assert_eq!(p.bind_verified(a,b,[2;32],[1;32]),Err(PolicyError::Offline));frame(&mut p,serde_json::json!({"PacketFilter":[]})).unwrap();assert_eq!(p.bind_verified(a,a,[2;32],[1;32]),Err(PolicyError::InvalidPeer));assert_eq!(p.bind_verified(a,"192.168.0.1".parse().unwrap(),[2;32],[1;32]),Err(PolicyError::InvalidPeer));assert_eq!(p.bind_verified(a,b,[1;32],[1;32]),Err(PolicyError::InvalidPeer));}
    #[test]fn capacity_revokes(){let mut p=NativePolicy::default();frame(&mut p,serde_json::json!({"PacketFilter":[rule()]})).unwrap();let g=bind(&p);assert_eq!(p.apply_frame(&vec![0;MAX_FRAME+1]),Err(PolicyError::Capacity));assert_eq!(allowed(&p,&g,6,21),Err(PolicyError::Offline));}
    #[test]fn new_session_never_accepts_old_grant(){let mut a=NativePolicy::default();let mut b=NativePolicy::default();let f=serde_json::json!({"PacketFilter":[rule()]});frame(&mut a,f.clone()).unwrap();frame(&mut b,f).unwrap();let g=bind(&a);assert_eq!(a.generation(),b.generation());assert_eq!(allowed(&b,&g,6,21),Err(PolicyError::Stale));}
}
