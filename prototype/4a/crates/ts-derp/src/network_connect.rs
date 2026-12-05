//! Prepare the selected peers' authenticated regional TLS streams before
//! modifying any native route. The caller supplies the verified map.
use std::{collections::{BTreeMap,BTreeSet},io::{self,Read,Write},net::{Ipv4Addr,IpAddr},sync::Arc,time::Duration};
use crate::{DerpNodeAddr,NodeKeyBytes,DerpTls,handshake::dial_and_handshake_shared,native_bridge::{NativeRelaySet,NativeError}};
use rustls::RootCertStore;
type Error=Box<dyn std::error::Error>;
fn invalid()->Error{io::Error::new(io::ErrorKind::InvalidInput,"invalid selected relay plan").into()}
pub struct PreparedRegions<S>{
    keys:Vec<NodeKeyBytes>,
    regions:Vec<(u16,S,Vec<NodeKeyBytes>)>,
    endpoints:Vec<Ipv4Addr>,
}
impl<S:Read+Write> PreparedRegions<S>{
    pub fn endpoints(&self)->&[Ipv4Addr]{&self.endpoints}
    /// Only reuse an installed route contract when the authenticated dial
    /// produced exactly its old endpoint set. No route mutation here.
    pub fn matches_retained_endpoints(&self,expected:&[Ipv4Addr])->bool{
        !expected.is_empty()&&expected.len()==self.endpoints.len()&&
        expected.iter().enumerate().all(|(i,ip)|!expected[..i].contains(ip)&&self.endpoints.contains(ip))
    }
    pub fn bind(self,epoch:u64)->Result<NativeRelaySet<S>,NativeError>{NativeRelaySet::new(epoch,&self.keys,self.regions)}
    /// Deterministic first authenticated region is the initial home.
    /// No RTT optimization claim. Keep all prepared connections alive.
    pub fn announce_home(&mut self)->Result<u16,Error>{
        let (region,stream,_)=self.regions.first_mut().ok_or_else(invalid)?;
        crate::frame::write_note_preferred(stream,true)?;stream.flush()?;Ok(*region)
    }
}
fn prepare<S:Read+Write>(selected:&[(NodeKeyBytes,DerpNodeAddr)],mut dial:impl FnMut(&DerpNodeAddr)->Result<(S,Ipv4Addr),Error>)->Result<PreparedRegions<S>,Error>{
    if selected.is_empty()||selected.len()>5{return Err(invalid())}
    let mut keys=Vec::new();
    let mut grouped:BTreeMap<u16,(&DerpNodeAddr,Vec<NodeKeyBytes>)>=BTreeMap::new();
    for (key,node) in selected{
        if *key==[0;32]||keys.contains(key)||node.region_id==0||node.hostname.is_empty()||node.derp_port!=443{return Err(invalid())}
        keys.push(*key);
        let (first,lanes)=grouped.entry(node.region_id).or_insert((node,vec![]));
        if first.hostname!=node.hostname{return Err(invalid())}
        lanes.push(*key);
    }
    let mut regions=Vec::new();let mut endpoints=BTreeSet::new();
    for (region,(node,lanes)) in grouped{
        let (stream,ip)=dial(node)?;
        let octets=ip.octets();
        if ip.is_unspecified()||(octets[0]==100&&octets[1]&192==64){return Err(invalid())}
        endpoints.insert(ip);regions.push((region,stream,lanes));
    }
    Ok(PreparedRegions{keys,regions,endpoints:endpoints.into_iter().collect()})
}
/// Real TLS connector. It does not perform a diagnostic peer echo or
/// require peer activity. Routes remain untouched until all streams exist.
pub fn connect_selected(selected:&[(NodeKeyBytes,DerpNodeAddr)],secret:&NodeKeyBytes,public:&NodeKeyBytes,roots:Arc<RootCertStore>,mut current:impl FnMut()->bool)->Result<PreparedRegions<DerpTls>,Error>{
    prepare(selected,|node|{
        if !current(){return Err(io::Error::other("selected map changed").into())}
        let d=dial_and_handshake_shared(node,secret,public,roots.clone())?;
        let ip=match d.tls.sock.peer_addr()?.ip(){IpAddr::V4(ip)=>ip,_=>return Err(invalid())};
        d.tls.sock.set_read_timeout(Some(Duration::from_millis(5)))?;
        d.tls.sock.set_write_timeout(Some(Duration::from_millis(100)))?;
        if !current(){return Err(io::Error::other("selected map changed").into())}
        Ok((d.tls,ip))
    })
}
#[cfg(test)]
mod tests{
 use super::*;
 use std::io::Cursor;
 fn node(r:u16)->DerpNodeAddr{DerpNodeAddr{region_id:r,name:String::new(),hostname:format!("derp{r}.tailscale.com"),ipv4:String::new(),ipv6:String::new(),derp_port:443}}
 #[test]
 fn selected_regions_dial_once_and_bind(){
    let peers=vec![([1;32],node(20)),([2;32],node(1)),([3;32],node(20)),([4;32],node(3)),([5;32],node(1))];
    let mut called=vec![];
    let p=prepare(&peers,|n|{called.push(n.region_id);Ok((Cursor::new(Vec::<u8>::new()),Ipv4Addr::new(192,0,2,n.region_id as u8)))}).unwrap();
    assert_eq!(called,vec![1,3,20]);assert_eq!(p.endpoints().len(),3);
    assert!(p.bind(42).unwrap().active());
 }
 #[test]
 fn invalid_or_incomplete_dial_never_produces_plan(){
    let peers=vec![([1;32],node(20)),([2;32],node(1))];
    let mut count=0;
    assert!(prepare(&peers,|n|{count+=1;if n.region_id==20{return Err(invalid())}Ok((Cursor::new(Vec::<u8>::new()),Ipv4Addr::new(192,0,2,1)))}).is_err());
    assert_eq!(count,2);
    let duplicate=vec![([1;32],node(20)),([1;32],node(1))];
    assert!(prepare::<Cursor<Vec<u8>>>(&duplicate,|_|panic!("must reject before dial")).is_err());
    assert!(prepare(&peers,|_|Ok((Cursor::new(Vec::<u8>::new()),Ipv4Addr::new(100,64,0,1)))).is_err());
 }
 #[test]
 fn retained_endpoint_contract(){
    let peers=vec![([1;32],node(20)),([2;32],node(1))];
    let a=Ipv4Addr::new(192,0,2,1);let b=Ipv4Addr::new(192,0,2,20);
    let p=prepare(&peers,|n|Ok((Cursor::new(Vec::<u8>::new()),Ipv4Addr::new(192,0,2,n.region_id as u8)))).unwrap();
    assert!(p.matches_retained_endpoints(&[a,b]));assert!(p.matches_retained_endpoints(&[b,a]));
    assert!(!p.matches_retained_endpoints(&[a]));assert!(!p.matches_retained_endpoints(&[a,a]));
    assert!(!p.matches_retained_endpoints(&[a,Ipv4Addr::new(192,0,2,21)]));
    assert!(!p.matches_retained_endpoints(&[]));
 }
}
