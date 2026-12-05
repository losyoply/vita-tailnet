//! Offline, fail-closed IPv4 /32 and exact-port subset, not full Tailscale ACL.
use ts_control::{AllowedIp,FilterRule,NetMap,NetPortRange,PacketFilter,PeerSnapshot,NodePrivate};
use x25519_dalek::{PublicKey,StaticSecret};
use rand_core::OsRng;
use zeroize::Zeroizing;
use std::net::Ipv4Addr;
mod bridge_test;
const HUB:u32=0x64400001;const A:u32=0x64400002;const B:u32=0x64400003;const C:u32=0x64400004;
const IN:u8=1;const OUT:u8=2;
#[repr(C)] #[derive(Clone,Copy,Default,PartialEq,Eq)]
struct Rule{direction:u8,protocol:u8,port:u16}
#[repr(C)] #[derive(Clone,Copy,Default)]
struct Peer{ip:u32,key:[u8;32],count:u32,rules:[Rule;8]}
#[repr(C)] #[derive(Clone,Copy,Default)]
struct Snapshot{generation:u64,ip:u32,count:u32,peers:[Peer;2]}
extern "C"{
 fn cfg_init(ip:u32,secret:*const u8,pubkey:*mut u8)->i32;
 fn cfg_apply(s:*const Snapshot)->i32;
 fn cfg_revoke(generation:u64)->i32;
 fn cfg_enable(enabled:i32)->i32;
 fn cfg_allowed(peer:u32,direction:u8,protocol:u8,port:u16)->i32;
 fn cfg_peer_count()->i32;
 fn cfg_ready()->i32;
 fn cfg_handshake_probe(peer:u32)->i32;
 fn cfg_test_old_packet(peer:u32,secret:*const u8,out:*mut u8,cap:usize,len:*mut usize)->i32;
 fn cfg_test_receive(wire:*const u8,len:usize)->i32;
 fn cfg_close();
}
struct Guard;impl Drop for Guard{fn drop(&mut self){unsafe{cfg_close()}}}
fn tail(ip:u32)->bool{ip&0xffc00000==0x64400000}
fn exact(ips:&[AllowedIp])->Result<u32,&'static str>{
 if ips.len()!=1||ips[0].prefix!=32{return Err("only a single IPv4 /32 is supported")}
 let ip=u32::from(ips[0].addr);if !tail(ip){return Err("not a tailnet IP")};Ok(ip)
}
fn contains(net:&AllowedIp,ip:u32)->Result<bool,&'static str>{
 if net.prefix>32{return Err("invalid prefix")}
 let mask=if net.prefix==0{0}else{u32::MAX<<(32-net.prefix)};
 Ok(u32::from(net.addr)&mask==ip&mask)
}
fn append(p:&mut Peer,r:Rule)->Result<(),&'static str>{
 if p.rules[..p.count as usize].contains(&r){return Ok(())}
 if p.count==8{return Err("too many exact-port rules")}
 p.rules[p.count as usize]=r;p.count+=1;Ok(())
}
fn compile(map:&NetMap,gen:u64,our_key:[u8;32],outbound:&[(u32,u8,u16)])->Result<Snapshot,&'static str>{
 let ip=exact(&map.our_addrs)?;
 let Some(PacketFilter::Rules(filter))=&map.packet_filter else{return Err("missing policy")};
 if map.peers.len()>2{return Err("peer cap")}
 // Validate all received rules, even if they do not match the current peers.
 for r in filter{for src in &r.src_ips{contains(src,ip)?;}for dst in &r.dst_ports{contains(&dst.ip,ip)?;if dst.port_first>dst.port_last{return Err("invalid port range")}}}
 let mut s=Snapshot{generation:gen,ip,..Snapshot::default()};
 let mut peers:Vec<_>=map.peers.iter().collect();peers.sort_by_key(|(_,p)|p.node_id);
 for (key,p) in peers{
   let pi=exact(&p.allowed_ips)?;
   if *key!=p.node_key||*key==[0;32]||*key==our_key||pi==ip||s.peers[..s.count as usize].iter().any(|q|q.ip==pi){return Err("invalid peer identity")}
   let mut cp=Peer{ip:pi,key:*key,..Peer::default()};
   // Tailscale packet filter is applied to inbound traffic. Do not treat it
   // as an outbound grant. Only TCP/UDP supported by the C prototype.
   for f in filter{
     if !f.src_ips.iter().any(|n|contains(n,pi).unwrap_or(false)){continue}
     for d in &f.dst_ports{
       if !contains(&d.ip,ip)?{continue}
       for proto in [6,17]{
         if !f.ip_protocols.is_empty()&&!f.ip_protocols.contains(&proto){continue}
         // Port zero is unsupported; do not widen a range or truncate a grant.
         for port in d.port_first.max(1)..=d.port_last{append(&mut cp,Rule{direction:IN,protocol:proto,port})?;}
       }
     }
   }
   for &(dst,proto,port) in outbound{if dst==pi{if ![6,17].contains(&proto)||port==0{return Err("invalid local outbound grant")};append(&mut cp,Rule{direction:OUT,protocol:proto,port})?;}}
   s.peers[s.count as usize]=cp;s.count+=1;
 }
 Ok(s)
}
fn apply(map:&NetMap,gen:u64,key:[u8;32],outbound:&[(u32,u8,u16)])->Result<(),&'static str>{
 match compile(map,gen,key,outbound){Ok(s)=>if unsafe{cfg_apply(&s)}==0{Ok(())}else{Err("C rejected snapshot")},Err(e)=>{unsafe{cfg_revoke(gen)};Err(e)}}
}
fn cidr(ip:u32,prefix:u8)->AllowedIp{AllowedIp{addr:Ipv4Addr::from(ip),prefix}}
fn peer(id:i64,ip:u32,key:[u8;32])->PeerSnapshot{PeerSnapshot{node_id:id,node_key:key,disco_key:None,name:format!("test-{id}"),allowed_ips:vec![cidr(ip,32)],home_derp:1,online:true,endpoints:vec![],last_seen:None,key_expiry:None}}
fn keypair()->(Zeroizing<[u8;32]>,[u8;32]){let s=StaticSecret::random_from_rng(OsRng);let p=PublicKey::from(&s).to_bytes();(Zeroizing::new(s.to_bytes()),p)}
fn fixture(a:[u8;32],b:[u8;32])->NetMap{
 let mut m=NetMap::default();m.our_addrs=vec![cidr(HUB,32)];m.peers.insert(a,peer(1,A,a));m.peers.insert(b,peer(2,B,b));
 m.packet_filter=Some(PacketFilter::Rules(vec![FilterRule{src_ips:vec![cidr(A,32)],dst_ports:vec![NetPortRange{ip:cidr(HUB,32),port_first:21,port_last:21}],ip_protocols:vec![6]}]));m
}
fn allowed(ip:u32,d:u8,p:u8,port:u16)->bool{unsafe{cfg_allowed(ip,d,p,port)==1}}
fn ready()->bool{unsafe{cfg_ready()==1}}
fn init(secret:&[u8;32],expected:[u8;32]){
 let mut actual=[0;32];assert_eq!(unsafe{cfg_init(HUB,secret.as_ptr(),actual.as_mut_ptr())},0);assert_eq!(actual,expected);
}
fn main(){
 bridge_test::run();
 assert_eq!(std::mem::size_of::<Rule>(),4);assert_eq!(std::mem::size_of::<Snapshot>(),160);
 let (secret,public)=keypair();let node=NodePrivate(*secret);let (a_secret,a)=keypair();let (_,b)=keypair();let (_,new_a)=keypair();
 init(&node.0,public);let _guard=Guard;assert!(!ready());assert_eq!(unsafe{cfg_enable(1)},0);assert!(!ready());
 let mut m=fixture(a,b);let out=[(B,17,1026)];
 apply(&m,1,public,&out).unwrap();assert!(ready());assert_eq!(unsafe{cfg_peer_count()},2);
 assert!(allowed(A,IN,6,21));assert!(!allowed(A,IN,17,21));assert!(!allowed(B,IN,6,21));assert!(!allowed(A,OUT,6,21));assert!(allowed(B,OUT,17,1026));assert!(!allowed(B,OUT,17,1027));
 let mut stale_wire=[0;1456];let mut stale_len=0;
 assert_eq!(unsafe{cfg_test_old_packet(A,a_secret.as_ptr(),stale_wire.as_mut_ptr(),stale_wire.len(),&mut stale_len)},0);assert!(stale_len>32);
 println!("PASS: identical Rust NodePrivate / C Noise public key, gated activation and inbound/local outbound subset");
 let old=compile(&m,1,public,&out).unwrap();
 m.peers.remove(&a);m.peers.insert(new_a,peer(3,A,new_a));m.packet_filter=Some(PacketFilter::Rules(vec![]));
 apply(&m,2,public,&[]).unwrap();assert!(ready());assert!(!allowed(A,IN,6,21));assert!(!allowed(B,OUT,17,1026));assert_ne!(unsafe{cfg_apply(&old)},0);assert!(!allowed(A,IN,6,21));
 assert_ne!(unsafe{cfg_test_receive(stale_wire.as_ptr(),stale_len)},0);
 m.peers.remove(&new_a);apply(&m,3,public,&out).unwrap();assert_eq!(unsafe{cfg_peer_count()},1);assert_ne!(unsafe{cfg_handshake_probe(A)},0);
 println!("PASS: peer key replacement/removal, permission revocation, stale generation rejected");
 m.packet_filter=None;assert!(apply(&m,4,public,&out).is_err());assert!(!ready());assert_eq!(unsafe{cfg_peer_count()},0);assert!(!allowed(B,OUT,17,1026));assert_ne!(unsafe{cfg_handshake_probe(B)},0);
 m=fixture(a,b);apply(&m,5,public,&out).unwrap();assert!(ready());
 let mut bad=compile(&m,6,public,&out).unwrap();bad.peers[1].ip=bad.peers[0].ip;assert_ne!(unsafe{cfg_apply(&bad)},0);assert!(!ready());assert_eq!(unsafe{cfg_peer_count()},0);
 apply(&m,7,public,&out).unwrap();assert!(ready());
 m.peers.insert([9;32],peer(4,C,[9;32]));assert!(apply(&m,8,public,&out).is_err());assert!(!ready());
 m=fixture(a,b);m.peers.get_mut(&a).unwrap().allowed_ips.push(cidr(0,0));assert!(apply(&m,9,public,&out).is_err());assert!(!ready());
 m=fixture(a,b);let Some(PacketFilter::Rules(f))=&mut m.packet_filter else{unreachable!()};f[0].dst_ports[0].port_last=40;
 assert!(apply(&m,10,public,&out).is_err());assert!(!ready());
 println!("PASS: missing policy, invalid C snapshot, excessive peers, subnet/exit route and unrepresentable port range fail closed");
 m=fixture(a,b);assert_eq!(unsafe{cfg_enable(0)},0);apply(&m,11,public,&out).unwrap();assert!(!ready());assert!(!allowed(A,IN,6,21));assert_ne!(unsafe{cfg_handshake_probe(A)},0);
 assert_eq!(unsafe{cfg_enable(1)},0);assert!(ready());assert!(allowed(A,IN,6,21));
 unsafe{cfg_close()};let (new_secret,new_public)=keypair();assert_ne!(new_public,public);init(&new_secret,new_public);assert!(!ready());assert_eq!(unsafe{cfg_peer_count()},0);apply(&m,1,new_public,&out).unwrap();assert!(!ready());assert_eq!(unsafe{cfg_enable(1)},0);assert!(ready());
 println!("PASS: manual-off preserved across update, new node identity after explicit teardown requires reactivation");
 println!("3-B config probe passed (offline fixture, no real account or keys stored)");
}
