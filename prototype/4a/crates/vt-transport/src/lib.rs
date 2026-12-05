//! Transport contracts separated from tailscale-vita wg-engine (MIT, upstream
//! commit 88a992c). No WireGuard implementation or plaintext TCP/IP stack.
use std::{net::SocketAddr,time::Duration};
pub mod route;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum TransportAddr { Udp(SocketAddr), Derp { region:u16, peer_pubkey:[u8;32] } }
#[derive(Debug,thiserror::Error)]
pub enum WgError {
    #[error("transport: {0}")] Transport(String),
    #[error("transport mismatch")] TransportMismatch,
}
pub trait Transport: Send+Sync+'static {
    fn send(&self,addr:TransportAddr,datagram:&[u8])->Result<(),WgError>;
    fn recv_with_timeout(&self,timeout:Duration)->Result<Option<(TransportAddr,Vec<u8>)>,WgError>;
}
pub trait DirectPathHint: Send+Sync {
    fn alive_endpoint(&self,peer_pubkey:&[u8;32])->Option<SocketAddr>;
}

/// Experimental kernel/user datagram boundary. Carries only encrypted WG
/// frames, not plaintext IP or control credentials. Not a raw C ABI yet.
pub const MAX_WIRE:usize=1456;
pub const CAPACITY:usize=8;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum BridgeError { Invalid, Full, Stale, Offline }
pub struct Datagram { pub epoch:u64,pub peer:[u8;32],pub path:TransportAddr,len:usize,bytes:[u8;MAX_WIRE] }
impl Datagram {
    pub fn new(epoch:u64,peer:[u8;32],path:TransportAddr,bytes:&[u8])->Result<Self,BridgeError>{
        if peer==[0;32] || bytes.len()<4 || bytes.len()>MAX_WIRE{return Err(BridgeError::Invalid)}
        if let TransportAddr::Derp{region,peer_pubkey}=path {if region==0||peer_pubkey!=peer{return Err(BridgeError::Invalid)}}
        let ty=u32::from_le_bytes(bytes[..4].try_into().unwrap());
        if !match ty {1=>bytes.len()==148,2=>bytes.len()==92,3=>bytes.len()==64,4=>bytes.len()>=32,_=>false}{return Err(BridgeError::Invalid)}
        let mut d=Self{epoch,peer,path,len:bytes.len(),bytes:[0;MAX_WIRE]};d.bytes[..bytes.len()].copy_from_slice(bytes);Ok(d)
    }
    pub fn bytes(&self)->&[u8]{&self.bytes[..self.len]}
}
pub struct Bridge { epoch:u64,online:bool,queue:[Option<Datagram>;CAPACITY],head:usize,count:usize }
impl Bridge {
    pub fn new()->Self{Self{epoch:0,online:false,queue:std::array::from_fn(|_|None),head:0,count:0}}
    pub fn set_online(&mut self,online:bool)->Result<u64,BridgeError>{
        if self.online!=online{self.epoch=self.epoch.checked_add(1).ok_or(BridgeError::Stale)?;self.online=online;self.clear();}Ok(self.epoch)
    }
    fn clear(&mut self){self.queue.fill_with(||None);self.head=0;self.count=0;}
    /// Adopt the C manager's epoch, clearing both old grants and frames.
    /// Only trusted lifecycle code may call this, not received datagrams.
    pub fn sync_epoch(&mut self,epoch:u64,online:bool){if self.epoch!=epoch||self.online!=online{self.clear();self.epoch=epoch;self.online=online;}}
    pub fn is_full(&self)->bool{self.count==CAPACITY}
    pub fn push(&mut self,d:Datagram)->Result<(),BridgeError>{
        if !self.online{return Err(BridgeError::Offline)}if d.epoch!=self.epoch{return Err(BridgeError::Stale)}
        if self.count==CAPACITY{return Err(BridgeError::Full)}self.queue[(self.head+self.count)%CAPACITY]=Some(d);self.count+=1;Ok(())
    }
    pub fn pop(&mut self)->Option<Datagram>{if self.count==0||!self.online{return None}let d=self.queue[self.head].take();self.head=(self.head+1)%CAPACITY;self.count-=1;d}
}
#[cfg(test)] mod tests{
    use super::*;
    fn frame(epoch:u64,tag:u8)->Datagram{let mut b=[0;32];b[0]=4;b[31]=tag;Datagram::new(epoch,[1;32],TransportAddr::Derp{region:1,peer_pubkey:[1;32]},&b).unwrap()}
    #[test] fn bounded_fifo_and_epoch(){let mut q=Bridge::new();assert_eq!(q.push(frame(0,0)),Err(BridgeError::Offline));let e=q.set_online(true).unwrap();
        for round in 0..12{for i in 0..CAPACITY{q.push(frame(e,(i+round) as u8)).unwrap();}assert_eq!(q.push(frame(e,0)),Err(BridgeError::Full));for i in 0..CAPACITY{assert_eq!(q.pop().unwrap().bytes()[31],(i+round) as u8);}assert!(q.pop().is_none());}
        q.push(frame(e,9)).unwrap();q.set_online(false).unwrap();assert!(q.pop().is_none());q.set_online(true).unwrap();assert_eq!(q.push(frame(e,9)),Err(BridgeError::Stale));}
    #[test] fn rejects_bad_metadata(){let p=TransportAddr::Derp{region:1,peer_pubkey:[2;32]};assert!(Datagram::new(1,[1;32],p,&[4;32]).is_err());let p=TransportAddr::Udp("127.0.0.1:1".parse().unwrap());assert!(Datagram::new(1,[1;32],p,&[1,0,0,0]).is_err());}
}
