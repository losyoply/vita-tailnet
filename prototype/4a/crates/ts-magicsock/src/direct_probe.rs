//! Bounded, single-owner Disco path discovery. No WireGuard transmission,
//! route mutation, background thread, or trust in an advertised address.
use std::{io,net::{SocketAddr,UdpSocket},time::{Duration,Instant}};
use rand_core::{OsRng,RngCore};
use ts_disco::{Encrypted,Header,Packet,Ping,Plaintext,Pong,keys::{DiscoPrivateKey,DiscoPublicKey,NodePublicKey}};

pub struct ProbeTarget{pub node:[u8;32],pub disco:[u8;32],pub endpoints:Vec<SocketAddr>}
#[derive(Default,Debug)]
pub struct ProbeReport{pub sent:u32,pub rejected:u32,pub matched:u32,pub lanes:u32}
struct Outstanding{lane:usize,addr:SocketAddr,key:DiscoPublicKey,tx:[u8;12],done:bool}

pub(crate) fn valid_endpoint(a:SocketAddr)->bool{
    if let SocketAddr::V4(v)=a{let ip=*v.ip();let o=ip.octets();v.port()!=0&&!ip.is_unspecified()&&!ip.is_loopback()&&!ip.is_multicast()&&!ip.is_broadcast()&&!ip.is_link_local()&&o[0]!=0&&o[0]<240&&!(o[0]==100&&(64..128).contains(&o[1]))}else{false}
}
pub(crate) fn random<const N:usize>()->io::Result<[u8;N]>{let mut b=[0;N];OsRng.try_fill_bytes(&mut b).map_err(|_|io::Error::other("disco RNG unavailable"))?;Ok(b)}
pub(crate) fn ping_bytes(our:&DiscoPrivateKey,node:[u8;32],key:DiscoPublicKey,tx:[u8;12])->io::Result<Vec<u8>>{
    let mut b=Packet::<Plaintext>::vec_for_message(Ping::size_with_padding(0));
    let p=Packet::<Plaintext>::init_from_bytes::<Ping>(&mut b,|p|{p.tx_id=tx;p.node_key=NodePublicKey(node);}).map_err(|_|io::Error::other("disco ping encoding"))?;
    p.encrypt_in_place(our,&key,random::<{Header::NONCE_LEN}>()?).map_err(|_|io::Error::other("disco ping encryption"))?;Ok(b)
}
fn accept_pong(b:&mut[u8],src:SocketAddr,our:&DiscoPrivateKey,pending:&mut[Outstanding])->Option<usize>{
    let p=Packet::<Encrypted>::from_encrypted_bytes_mut(b).ok()?;let sender=p.header().sender_pub();
    if !pending.iter().any(|q|!q.done&&q.addr==src&&q.key==sender){return None}
    let p=p.decrypt_in_place(our).ok()?;if p.version()!=Some(0){return None}let tx=p.as_msg::<Pong>()?.tx_id;
    let mut matches=pending.iter_mut().filter(|q|!q.done&&q.addr==src&&q.key==sender&&q.tx==tx);
    let q=matches.next()?;if matches.next().is_some(){return None}q.done=true;Some(q.lane)
}
/// Runs on the calling thread, before native route activation. Socket is
/// closed on every return. Report is evidence of discovery only: this
/// ephemeral socket cannot be reused as a validated data-plane endpoint.
pub fn probe(our:&DiscoPrivateKey,node:[u8;32],targets:&[Option<ProbeTarget>],mut cancelled:impl FnMut()->bool)->io::Result<ProbeReport>{
    if targets.is_empty()||targets.len()>5||node==[0;32]{return Err(io::Error::other("disco lane count"))}
    let s=UdpSocket::bind("0.0.0.0:0")?;s.set_nonblocking(true)?;
    let at=Instant::now();let limit=Duration::from_millis(1800);let mut pending=Vec::new();let mut result=ProbeReport::default();
    for (lane,t) in targets.iter().enumerate(){let Some(t)=t else{continue};if t.node==node||t.node==[0;32]||t.disco==[0;32]||t.disco==our.public_key().0{continue}
        if targets.iter().flatten().filter(|p|p.disco==t.disco||p.node==t.node).count()!=1{continue}
        for &addr in t.endpoints.iter().take(16){if cancelled()||at.elapsed()>=limit{return Ok(result)}if !valid_endpoint(addr){continue}
            let tx=random::<12>()?;let key=DiscoPublicKey(t.disco);let b=ping_bytes(our,node,key,tx)?;
            if s.send_to(&b,addr).is_ok_and(|n|n==b.len()){pending.push(Outstanding{lane,addr,key,tx,done:false});result.sent+=1;}
        }
    }
    let mut buf=[0;1536];let mut seen=0u32;let mut received=0u32;
    while !pending.is_empty()&&at.elapsed()<limit&&!cancelled()&&received<256{
        match s.recv_from(&mut buf){Ok((n,src))=>{received+=1;if let Some(lane)=accept_pong(&mut buf[..n],src,our,&mut pending){result.matched+=1;seen|=1<<lane;result.lanes=seen.count_ones();}else{result.rejected+=1;}},Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::TimedOut)=>std::thread::sleep(Duration::from_millis(2)),Err(e)=>return Err(e)}
        if pending.iter().all(|q|q.done){break}
    }
    Ok(result)
}

#[cfg(test)]mod tests{
    use super::*;use ts_disco::Endpoint;
    fn pong(our:&DiscoPrivateKey,peer:&DiscoPrivateKey,tx:[u8;12],addr:SocketAddr)->Vec<u8>{let mut b=Packet::<Plaintext>::vec_for_message(Pong::size());let p=Packet::<Plaintext>::init_from_bytes::<Pong>(&mut b,|p|{p.tx_id=tx;p.src=Endpoint::from_socket_addr(addr);}).unwrap();p.encrypt_in_place(peer,&our.public_key(),random::<{Header::NONCE_LEN}>().unwrap()).unwrap();b}
    #[test]fn authenticated_pong_exact_endpoint_and_transaction(){let our=DiscoPrivateKey::from_bytes([9;32]);let peer=DiscoPrivateKey::from_bytes([23;32]);let other=DiscoPrivateKey::from_bytes([37;32]);let addr="192.168.1.2:41641".parse().unwrap();let tx=[4;12];let mut pending=[Outstanding{lane:4,addr,key:peer.public_key(),tx,done:false}];
        assert!(accept_pong(&mut pong(&our,&peer,[5;12],addr),addr,&our,&mut pending).is_none());assert!(accept_pong(&mut pong(&our,&other,tx,addr),addr,&our,&mut pending).is_none());assert!(accept_pong(&mut pong(&our,&peer,tx,addr),"192.168.1.3:41641".parse().unwrap(),&our,&mut pending).is_none());let mut tampered=pong(&our,&peer,tx,addr);let n=tampered.len();tampered[n-1]^=1;assert!(accept_pong(&mut tampered,addr,&our,&mut pending).is_none());assert_eq!(accept_pong(&mut pong(&our,&peer,tx,addr),addr,&our,&mut pending),Some(4));assert!(accept_pong(&mut pong(&our,&peer,tx,addr),addr,&our,&mut pending).is_none());
        let mut ping=ping_bytes(&our,[8;32],peer.public_key(),tx).unwrap();let p=Packet::<Encrypted>::from_encrypted_bytes_mut(&mut ping).unwrap().decrypt_in_place(&peer).unwrap();assert_eq!(p.as_msg::<Ping>().unwrap().tx_id,tx);
    }
    #[test]fn underlay_excludes_virtual_and_unsafe_destinations(){for a in ["100.64.1.1:41641","127.0.0.1:41641","0.0.0.0:1","224.0.0.1:1","192.168.1.1:0","[::1]:1234"]{assert!(!valid_endpoint(a.parse().unwrap()));}assert!(valid_endpoint("192.168.1.2:41641".parse().unwrap()));}
}
