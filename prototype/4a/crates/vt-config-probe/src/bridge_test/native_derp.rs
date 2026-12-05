//! Host-only integration: real C WireGuard engine and DERP wire framing.
//! Relay IO is a bounded memory fixture, not a real authenticated server.
use super::*;
use std::{cell::RefCell,collections::VecDeque,io::{self,Read,Write,Cursor},rc::Rc};
use ts_derp::{native_bridge::{NativeRelay,NativeError},frame::{FrameType,write_frame,read_frame}};

#[derive(Default)]
struct State {rx:VecDeque<u8>,tx:Vec<u8>,calls:usize,fail:bool}
struct Io(Rc<RefCell<State>>);
impl Read for Io {
 fn read(&mut self,b:&mut[u8])->io::Result<usize>{let mut s=self.0.borrow_mut();s.calls+=1;if s.calls%2==0||s.rx.is_empty(){return Err(io::ErrorKind::WouldBlock.into())}let n=b.len().min(11).min(s.rx.len());for x in &mut b[..n]{*x=s.rx.pop_front().unwrap()}Ok(n)}
}
impl Write for Io {
 fn write(&mut self,b:&[u8])->io::Result<usize>{let mut s=self.0.borrow_mut();if s.fail{return Err(io::ErrorKind::BrokenPipe.into())}if s.tx.len()+b.len()>8192{return Err(io::ErrorKind::WouldBlock.into())}let n=b.len().min(13);s.tx.extend_from_slice(&b[..n]);Ok(n)}
 fn flush(&mut self)->io::Result<()>{Ok(())}
}
fn incoming(io:&Rc<RefCell<State>>,sender:[u8;32],wire:&[u8]){let mut p=sender.to_vec();p.extend(wire);let mut f=vec![];write_frame(&mut f,FrameType::RecvPacket,&p).unwrap();let mut s=io.borrow_mut();assert!(s.rx.len()+f.len()<=8192);s.rx.extend(f);}
fn outbound(io:&Rc<RefCell<State>>,expected:[u8;32])->Vec<u8>{let bytes=std::mem::take(&mut io.borrow_mut().tx);let mut c=Cursor::new(bytes);let (ty,p)=read_frame(&mut c).unwrap();assert_eq!(ty,FrameType::SendPacket);assert_eq!(&p[..32],&expected);assert_eq!(c.position() as usize,c.get_ref().len());p[32..].to_vec()}
fn accept(relay:&mut NativeRelay<Io>,epoch:u64,key:[u8;32])->Event{
 let mut b=[0;MAX_WIRE];for _ in 0..1024{relay.poll(epoch).unwrap();if let Some(n)=relay.receive(epoch,0,&mut b).unwrap(){let mut e=Event::new();assert_eq!(unsafe{cfg_receive_wire(key.as_ptr(),b.as_ptr(),n,epoch,&mut e)},0);return e;}}panic!("bounded DERP receive exhausted")
}
fn emit(relay:&mut NativeRelay<Io>,epoch:u64,key:[u8;32],e:&Event){assert_eq!(e.kind,1);assert_eq!(e.key,key);assert_eq!(e.epoch,epoch);relay.send(epoch,0,e.bytes()).unwrap();}

pub(super) fn run(){
 let (secret,public)=keypair();let (peer_secret,peer_key)=keypair();init(&secret,public);let _guard=Guard;
 let mut map=NetMap::default();map.our_addrs=vec![cidr(HUB,32)];map.peers.insert(peer_key,peer(1,A,peer_key));map.packet_filter=Some(PacketFilter::Rules(vec![FilterRule{src_ips:vec![cidr(A,32)],dst_ports:vec![NetPortRange{ip:cidr(HUB,32),port_first:1026,port_last:1026}],ip_protocols:vec![17]}]));
 // Explicit test-only outbound grant, not inferred from inbound ACL.
 apply(&map,1,public,&[(A,17,1026)]).unwrap();assert_eq!(unsafe{cfg_enable(1)},0);assert_eq!(unsafe{cfg_remote_init(0,A,peer_secret.as_ptr())},0);
 let epoch=unsafe{cfg_epoch()};let io=Rc::new(RefCell::new(State::default()));let mut relay=NativeRelay::single(Io(io.clone()),epoch,1,peer_key).unwrap();
 let w=remote_start(0);incoming(&io,[0;32],&w);incoming(&io,peer_key,&w);let response=accept(&mut relay,epoch,peer_key);emit(&mut relay,epoch,peer_key,&response);
 let (kind,keepalive)=remote_recv(0,&outbound(&io,peer_key));assert_eq!(kind,1);incoming(&io,peer_key,&keepalive);assert_eq!(accept(&mut relay,epoch,peer_key).kind,0);
 for tag in 0..32{
  let p=packet(HUB,A,tag);let mut e=Event::new();assert_eq!(unsafe{cfg_send_ip(p.as_ptr(),p.len(),epoch,&mut e)},0);emit(&mut relay,epoch,peer_key,&e);let w=outbound(&io,peer_key);assert_ne!(w,p);assert_eq!(remote_recv(0,&w),(2,p.to_vec()));
  let p=packet(A,HUB,tag);let w=remote_send(0,&p);incoming(&io,[0;32],&w);incoming(&io,peer_key,&w);let e=accept(&mut relay,epoch,peer_key);assert_eq!(e.kind,2);assert_eq!(e.key,peer_key);assert_eq!(e.bytes(),p);
 }
 // Queued real ciphertext must not survive policy replacement.
 let w=remote_send(0,&packet(A,HUB,99));incoming(&io,peer_key,&w);for _ in 0..128{relay.poll(epoch).unwrap();}assert!(io.borrow().rx.is_empty());map.packet_filter=Some(PacketFilter::Rules(vec![]));apply(&map,2,public,&[]).unwrap();let next=unsafe{cfg_epoch()};assert_ne!(epoch,next);assert_eq!(relay.receive(next,0,&mut[0;MAX_WIRE]),Err(NativeError::Stale));assert!(!relay.active());let mut e=Event::new();assert_ne!(unsafe{cfg_receive_wire(peer_key.as_ptr(),w.as_ptr(),w.len(),epoch,&mut e)},0);assert_eq!(e.kind,0);
 unsafe{cfg_remote_close()};
 println!("NATIVE_DERP_CRYPTO_PASS: single-peer real C handshake, 64 encrypted IPv4 UDP packets, split frame reads/writes, unknown sender discard, queued ciphertext revoked; simulated relay only");
}
