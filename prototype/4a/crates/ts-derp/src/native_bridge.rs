//! Bounded ciphertext-only adapter for the native C pump (ABI 41).
//! The caller owns the authenticated TLS stream and control-map lifecycle.
//! A stopped adapter cannot be rearmed; fresh map epoch and stream required.
//! No keys other than public peer identifiers, no system route operations.
use std::{collections::VecDeque,io::{Read,Write}};
use crate::{frame::{FrameReader,FrameType,parse_recv_packet,write_frame,write_send_packet},DerpError,NodeKeyBytes};
use vt_transport::{Datagram,TransportAddr,MAX_WIRE};

const LANES:usize=2;
const CAP:usize=4;
// Match the current VTD2 ARM provisioning capacity. Allocate only the
// number of peers actually present; no unused queue for the legacy path.
const NETWORK_LANES:usize=5;
// Bounded encrypted discovery side-channel; never enters the C WG pump.
const DISCO_MAGIC:&[u8]=b"TS\xf0\x9f\x92\xac";
fn disco_wire(b:&[u8])->bool{b.len()>=80&&b.len()<=512&&b.starts_with(DISCO_MAGIC)}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum NativeError { Invalid, Stale, Stopped, Overflow, Transport }

/// Only fixed categories and numeric OS error codes; never log wire data.
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct RelayStats {pub read_frames:u64,pub accepted:u64,pub consumed:u64,pub sent:u64,pub paused:u64,pub high_water:usize,pub fault:u8,pub os_error:i32}
impl RelayStats {
    fn fail(&mut self,stage:u8,e:&DerpError){
        if self.fault!=0{return}
        self.fault=match e {
            DerpError::Io(io) => {self.os_error=io.raw_os_error().unwrap_or(0);if io.kind()==std::io::ErrorKind::UnexpectedEof{1}else{stage}},
            DerpError::BadFrameType{..}=>3,DerpError::FrameTooLarge{..}=>4,DerpError::FrameTooShort{..}=>5,_=>stage,
        };
    }
}

pub struct NativeRelay<S> {
    io:Option<S>, reader:FrameReader, epoch:u64, region:u16,
    peers:Vec<NodeKeyBytes>, count:usize, queues:Vec<VecDeque<Datagram>>,stats:RelayStats,
    disco_enabled:bool,disco:VecDeque<(usize,Vec<u8>)>,
    resume_ping:Option<([u8;8],bool)>,
}
/// Health of one existing authenticated DERP stream, not of the peer
/// WireGuard session. A matching fresh PONG is required for Healthy.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum ResumeHealth { Pending, Healthy, Failed }
impl<S:Read+Write> NativeRelay<S> {
    /// This prototype shares one verified region between two lanes. Never
    /// infer a second peer or supply a dummy key if the map has only one.
    pub fn new(io:S,epoch:u64,region:u16,peers:[NodeKeyBytes;LANES])->Result<Self,NativeError>{
        Self::new_count(io,epoch,region,peers,2)
    }
    pub fn single(io:S,epoch:u64,region:u16,peer:NodeKeyBytes)->Result<Self,NativeError>{Self::new_count(io,epoch,region,[peer,[0;32]],1)}
    fn new_count(io:S,epoch:u64,region:u16,peers:[NodeKeyBytes;LANES],count:usize)->Result<Self,NativeError>{
        if !matches!(count,1|2)||(count==1&&peers[1]!=[0;32]){return Err(NativeError::Invalid)}
        Self::many(io,epoch,region,&peers[..count])
    }
    /// One authenticated stream per DERP region, with dynamically sized
    /// per-peer receive queues and stable lane numbering.
    pub fn many(io:S,epoch:u64,region:u16,peers:&[NodeKeyBytes])->Result<Self,NativeError>{
        if epoch==0||region==0||peers.is_empty()||peers.len()>NETWORK_LANES||
            peers.iter().enumerate().any(|(i,p)|*p==[0;32]||peers[..i].contains(p)){
            return Err(NativeError::Invalid)
        }
        let count=peers.len();
        Ok(Self{io:Some(io),reader:FrameReader::new(),epoch,region,peers:peers.to_vec(),count,
            queues:(0..count).map(|_|VecDeque::with_capacity(CAP)).collect(),stats:RelayStats::default(),disco_enabled:false,disco:VecDeque::new(),resume_ping:None})
    }
    pub fn stop(&mut self){self.io.take();self.reader=FrameReader::new();for q in &mut self.queues{q.clear();}self.disco.clear();self.disco_enabled=false;self.resume_ping=None;}
    fn begin_resume_ping(&mut self,epoch:u64,token:[u8;8])->Result<(),NativeError>{
        if !self.active(){return Err(NativeError::Stopped)}
        if epoch!=self.epoch||token==[0;8]||self.resume_ping.is_some(){return Err(NativeError::Invalid)}
        let io=self.io.as_mut().unwrap();
        if let Err(e)=write_frame(io,FrameType::Ping,&token).and_then(|_|io.flush().map_err(Into::into)){
            self.stats.fail(11,&e);self.stop();return Err(NativeError::Transport)
        }
        self.resume_ping=Some((token,false));Ok(())
    }
    fn resume_health(&self)->ResumeHealth{
        if !self.active(){ResumeHealth::Failed}else if self.resume_ping.is_some_and(|(_,ok)|ok){ResumeHealth::Healthy}else{ResumeHealth::Pending}
    }
    fn enable_disco(&mut self,enabled:bool){self.disco_enabled=enabled;if !enabled{self.disco.clear();}}
    fn send_disco(&mut self,epoch:u64,lane:usize,bytes:&[u8])->Result<(),NativeError>{
        self.guard(epoch)?;if !self.disco_enabled||!disco_wire(bytes){return Err(NativeError::Invalid)}let peer=*self.peers.get(lane).ok_or(NativeError::Invalid)?;let io=self.io.as_mut().unwrap();
        match write_send_packet(io,&peer,bytes).and_then(|_|io.flush().map_err(Into::into)){Ok(())=>Ok(()),Err(e)=>{self.stats.fail(10,&e);self.stop();Err(NativeError::Transport)}}
    }
    pub fn active(&self)->bool{self.io.is_some()}
    pub fn stats(&self)->RelayStats{self.stats}
    /// Only frames already admitted to the relay queues. Does not include
    /// unread TCP/TLS bytes or assert that the peer is done sending.
    pub fn admitted_empty(&self)->bool{self.active()&&self.queues[..self.count].iter().all(|q|q.is_empty())&&self.stats.accepted==self.stats.consumed}
    fn guard(&mut self,epoch:u64)->Result<(),NativeError>{
        if !self.active(){return Err(NativeError::Stopped)}
        if epoch!=self.epoch{self.stop();return Err(NativeError::Stale)}Ok(())
    }
    fn packet(&self,lane:usize,bytes:&[u8])->Result<Datagram,NativeError>{
        let peer=*self.peers[..self.count].get(lane).ok_or(NativeError::Invalid)?;
        Datagram::new(self.epoch,peer,TransportAddr::Derp{region:self.region,peer_pubkey:peer},bytes).map_err(|_|NativeError::Invalid)
    }
    /// One bounded read; partial frame state is preserved. Unknown senders
    /// and non-WireGuard payloads are discarded, not passed to C.
    pub fn poll(&mut self,epoch:u64)->Result<(),NativeError>{
        self.guard(epoch)?;
        // Reserve room before extracting another frame. A full lane must
        // exert TCP backpressure, not discard an authenticated stream.
        // The C pump has its own bounded stall deadline. No extra allocation.
        if self.queues[..self.count].iter().any(|q|q.len()>=CAP){self.stats.paused+=1;return Ok(())}
        let r=self.reader.poll_frame(self.io.as_mut().unwrap());
        if matches!(&r,Ok(Some(_))){self.stats.read_frames+=1}
        let result=match r {
            Ok(None)=>Ok(()),Err(e)=>{self.stats.fail(2,&e);Err(NativeError::Transport)},
            Ok(Some((FrameType::RecvPacket,p)))=>match parse_recv_packet(&p){
                Err(e)=>{self.stats.fail(5,&e);Err(NativeError::Transport)},
                Ok((sender,bytes))=>{
                    if let Some(lane)=self.peers[..self.count].iter().position(|p|*p==sender){
                        if disco_wire(bytes){if self.disco_enabled&&self.disco.len()<NETWORK_LANES&&!self.disco.iter().any(|(l,_)|*l==lane){self.disco.push_back((lane,bytes.to_vec()));}return Ok(())}
                        if let Ok(d)=self.packet(lane,bytes){
                            if self.queues[lane].len()>=CAP{self.stats.fault=9;Err(NativeError::Overflow)}else{self.queues[lane].push_back(d);self.stats.accepted+=1;self.stats.high_water=self.stats.high_water.max(self.queues[lane].len());Ok(())}
                        }else{Ok(())}
                    }else{Ok(())}
                }
            },
            Ok(Some((FrameType::Ping,p)))=>{
                if p.len()!=8{self.stats.fault=6;Err(NativeError::Transport)}else{let io=self.io.as_mut().unwrap();match write_frame(io,FrameType::Pong,&p).and_then(|_|io.flush().map_err(Into::into)){Ok(())=>Ok(()),Err(e)=>{self.stats.fail(7,&e);Err(NativeError::Transport)}}}
            },
            Ok(Some((FrameType::Pong,p)))=>{
                if let Some((token,ok))=self.resume_ping.as_mut(){if p.as_slice()==token.as_slice(){*ok=true;}}
                Ok(())
            },
            Ok(Some((FrameType::Restarting,_)))=>{self.stats.fault=8;Err(NativeError::Transport)},
            Ok(Some(_))=>Ok(()),
        };
        if result.is_err(){self.stop()}result
    }
    /// Native UBackend.recv semantics: None is noncommitting wait, not EOF.
    pub fn receive(&mut self,epoch:u64,lane:usize,out:&mut [u8])->Result<Option<usize>,NativeError>{
        self.guard(epoch)?;let q=self.queues[..self.count].get_mut(lane).ok_or(NativeError::Invalid)?;
        let Some(d)=q.front()else{return Ok(None)};
        if out.len()<d.bytes().len(){return Err(NativeError::Invalid)}
        let d=q.pop_front().unwrap();let n=d.bytes().len();out[..n].copy_from_slice(d.bytes());self.stats.consumed+=1;Ok(Some(n))
    }
    /// Native UBackend.send semantics: success is local acceptance only.
    /// A partial/ambiguous write closes the stream. Never retry ciphertext.
    pub fn send(&mut self,epoch:u64,lane:usize,bytes:&[u8])->Result<(),NativeError>{
        self.guard(epoch)?;let d=self.packet(lane,bytes)?;let io=self.io.as_mut().unwrap();
        match write_send_packet(io,&d.peer,d.bytes()).and_then(|_|io.flush().map_err(Into::into)){
            Ok(())=>{self.stats.sent+=1;Ok(())},Err(e)=>{self.stats.fail(10,&e);self.stop();Err(NativeError::Transport)}
        }
    }
    pub fn wire_capacity()->usize{MAX_WIRE}
}

/// Global lane table for independently authenticated regional DERP streams.
/// The caller must obtain region/peer bindings from the same verified map
/// as the native plan. Never fall back to an unverified region.
pub struct NativeRelaySet<S>{
    streams:Vec<NativeRelay<S>>,
    lanes:Vec<(usize,usize)>,
    rx_cursor:Vec<usize>,
    cursor:usize,
    epoch:u64,
}
impl<S:Read+Write> NativeRelaySet<S>{
    /// Resume-only inspection, invoked by the serialized carrier owner
    /// after the OS has admitted narrow probe I/O. The caller supplies a
    /// fresh nonzero random token for each region/wake; no payload pump.
    pub fn begin_region_resume(&mut self,epoch:u64,region:u16,token:[u8;8])->Result<(),NativeError>{
        if epoch!=self.epoch{return Err(NativeError::Stale)}
        self.streams.iter_mut().find(|s|s.region==region).ok_or(NativeError::Invalid)?.begin_resume_ping(epoch,token)
    }
    pub fn poll_region_resume(&mut self,epoch:u64,region:u16)->Result<ResumeHealth,NativeError>{
        if epoch!=self.epoch{return Err(NativeError::Stale)}
        let s=self.streams.iter_mut().find(|s|s.region==region).ok_or(NativeError::Invalid)?;
        if s.resume_health()!=ResumeHealth::Pending{return Ok(s.resume_health())}
        if s.resume_ping.is_none(){return Err(NativeError::Invalid)}
        // Do not use the ordinary set-wide poll: one failed connection
        // must not close other authenticated regional streams.
        if s.poll(epoch).is_err(){return Ok(ResumeHealth::Failed)}
        Ok(s.resume_health())
    }
    /// Cancel a completed health check, or retire ONLY the failed/expired
    /// region before the existing authenticated dial path reconnects it.
    /// Caller owns the bounded deadline and must not resume payload I/O
    /// until every required region has a successful proof.
    pub fn finish_region_resume(&mut self,epoch:u64,region:u16)->Result<ResumeHealth,NativeError>{
        if epoch!=self.epoch{return Err(NativeError::Stale)}
        let s=self.streams.iter_mut().find(|s|s.region==region).ok_or(NativeError::Invalid)?;
        match s.resume_health(){
            ResumeHealth::Healthy=>{s.resume_ping=None;Ok(ResumeHealth::Healthy)},
            ResumeHealth::Failed=>Ok(ResumeHealth::Failed),
            ResumeHealth::Pending if s.resume_ping.is_some()=>{s.stop();Ok(ResumeHealth::Failed)},
            ResumeHealth::Pending=>Err(NativeError::Invalid),
        }
    }
    /// `io` MUST come from the existing authenticated handshake for this
    /// exact region. Keep lane/epoch/peer mapping and other streams intact.
    /// A replacement requires its own fresh health check before commit.
    pub fn replace_retired_region(&mut self,epoch:u64,region:u16,io:S)->Result<(),NativeError>{
        if epoch!=self.epoch{return Err(NativeError::Stale)}
        let s=self.streams.iter_mut().find(|s|s.region==region).ok_or(NativeError::Invalid)?;
        if s.active(){return Err(NativeError::Invalid)}
        *s=NativeRelay::many(io,epoch,region,&s.peers)?;Ok(())
    }
    pub fn enable_disco(&mut self,enabled:bool){for s in &mut self.streams{s.enable_disco(enabled);}}
    pub fn receive_disco(&mut self,epoch:u64)->Result<Option<(usize,Vec<u8>)>,NativeError>{self.guard(epoch)?;for s in &mut self.streams{if let Some(d)=s.disco.pop_front(){return Ok(Some(d))}}Ok(None)}
    pub fn send_disco(&mut self,epoch:u64,lane:usize,bytes:&[u8])->Result<(),NativeError>{self.guard(epoch)?;let &(s,l)=self.lanes.get(lane).ok_or(NativeError::Invalid)?;let r=self.streams[s].send_disco(epoch,l,bytes);if !self.streams[s].active(){self.stop()}r}
    pub fn new(epoch:u64,ordered_keys:&[NodeKeyBytes],regions:Vec<(u16,S,Vec<NodeKeyBytes>)>)->Result<Self,NativeError>{
        if epoch==0||ordered_keys.is_empty()||ordered_keys.len()>NETWORK_LANES||
            ordered_keys.iter().enumerate().any(|(i,p)|*p==[0;32]||ordered_keys[..i].contains(p)){
            return Err(NativeError::Invalid)
        }
        let mut streams:Vec<NativeRelay<S>>=Vec::new();
        let mut lanes=vec![None;ordered_keys.len()];
        for (region,io,keys) in regions{
            if streams.iter().any(|r|r.region==region){return Err(NativeError::Invalid)}
            let index=streams.len();
            if keys.is_empty(){return Err(NativeError::Invalid)}
            // Outbound uses the peer's advertised home. Inbound can
            // arrive at our home region or another authenticated stream.
            // All selected keys are admitted to the ciphertext queues;
            // WireGuard still authenticates the actual sender.
            let stream=NativeRelay::many(io,epoch,region,ordered_keys)?;
            for key in &keys{
                let lane=ordered_keys.iter().position(|p|p==key).ok_or(NativeError::Invalid)?;
                if lanes[lane].replace((index,lane)).is_some(){return Err(NativeError::Invalid)}
            }
            streams.push(stream);
        }
        let lanes=lanes.into_iter().collect::<Option<Vec<_>>>().ok_or(NativeError::Invalid)?;
        Ok(Self{streams,lanes,rx_cursor:vec![0;ordered_keys.len()],cursor:0,epoch})
    }
    pub fn stop(&mut self){for s in &mut self.streams{s.stop()}}
    pub fn active(&self)->bool{self.streams.iter().all(|s|s.active())}
    fn guard(&mut self,epoch:u64)->Result<(),NativeError>{
        if epoch!=self.epoch{self.stop();return Err(NativeError::Stale)}
        if !self.active(){return Err(NativeError::Stopped)}
        Ok(())
    }
    pub fn poll(&mut self,epoch:u64)->Result<(),NativeError>{
        self.guard(epoch)?;
        let i=self.cursor;self.cursor=(i+1)%self.streams.len();
        let r=self.streams[i].poll(epoch);if r.is_err(){self.stop()}r
    }
    pub fn send(&mut self,epoch:u64,lane:usize,bytes:&[u8])->Result<(),NativeError>{
        self.guard(epoch)?;
        let &(s,l)=self.lanes.get(lane).ok_or(NativeError::Invalid)?;
        let r=self.streams[s].send(epoch,l,bytes);
        if !self.streams[s].active(){self.stop()}r
    }
    pub fn receive(&mut self,epoch:u64,lane:usize,out:&mut [u8])->Result<Option<usize>,NativeError>{
        self.guard(epoch)?;
        let cursor=*self.rx_cursor.get(lane).ok_or(NativeError::Invalid)?;
        for off in 0..self.streams.len(){
            let i=(cursor+off)%self.streams.len();
            if let Some(n)=self.streams[i].receive(epoch,lane,out)?{
                self.rx_cursor[lane]=(i+1)%self.streams.len();
                return Ok(Some(n))
            }
        }
        Ok(None)
    }
    pub fn admitted_empty(&self)->bool{self.active()&&self.streams.iter().all(|s|s.admitted_empty())}
}

#[cfg(test)]
mod tests {
    use super::*;use std::{io::{self,Cursor},rc::Rc,cell::RefCell};
    struct Io { input:Cursor<Vec<u8>>, output:Rc<RefCell<Vec<u8>>>, chunk:usize, alternate:bool, calls:usize, fail_after:Option<usize> }
    impl Read for Io{fn read(&mut self,b:&mut[u8])->io::Result<usize>{self.calls+=1;if self.alternate&&self.calls%2==0{return Err(io::ErrorKind::TimedOut.into())}let n=b.len().min(self.chunk);self.input.read(&mut b[..n])}}
    impl Write for Io{fn write(&mut self,b:&[u8])->io::Result<usize>{let mut o=self.output.borrow_mut();let n=if let Some(limit)=self.fail_after{if o.len()>=limit{return Err(io::ErrorKind::BrokenPipe.into())}b.len().min(limit-o.len())}else{b.len()};o.extend_from_slice(&b[..n]);Ok(n)}fn flush(&mut self)->io::Result<()>{Ok(())}}
    fn fixture(input:Vec<u8>,chunk:usize,alternate:bool,fail_after:Option<usize>)->(NativeRelay<Io>,Rc<RefCell<Vec<u8>>>){let output=Rc::new(RefCell::new(vec![]));let io=Io{input:Cursor::new(input),output:output.clone(),chunk,alternate,calls:0,fail_after};(NativeRelay::new(io,7,20,[[1;32],[2;32]]).unwrap(),output)}
    fn packet(tag:u8)->[u8;32]{let mut p=[0;32];p[0]=4;p[31]=tag;p}
    fn incoming(out:&mut Vec<u8>,key:[u8;32],p:&[u8]){let mut b=key.to_vec();b.extend(p);write_frame(out,FrameType::RecvPacket,&b).unwrap()}
    #[test] fn discovery_is_separate_bounded_selected_lane(){
        let mut d=vec![0u8;98];d[..6].copy_from_slice(DISCO_MAGIC);let mut input=vec![];
        incoming(&mut input,[9;32],&d);incoming(&mut input,[2;32],&d);incoming(&mut input,[2;32],&d);incoming(&mut input,[1;32],&packet(1));
        let(mut r,output)=fixture(input,4096,false,None);r.enable_disco(true);for _ in 0..4{r.poll(7).unwrap();}assert_eq!(r.disco.len(),1);assert_eq!(r.disco.pop_front(),Some((1,d.clone())));let mut out=[0;MAX_WIRE];assert_eq!(r.receive(7,1,&mut out).unwrap(),None);assert_eq!(r.receive(7,0,&mut out).unwrap(),Some(32));assert!(r.admitted_empty());r.send_disco(7,1,&d).unwrap();let mut c=Cursor::new(output.borrow().clone());let(t,p)=crate::frame::read_frame(&mut c).unwrap();assert_eq!(t,FrameType::SendPacket);assert_eq!(&p[..32],&[2;32]);assert_eq!(&p[32..],d);r.enable_disco(false);assert_eq!(r.send_disco(7,1,&d),Err(NativeError::Invalid));
    }
    #[test] fn network_lanes_across_regions(){
        let keys=[[1;32],[2;32],[3;32],[4;32],[5;32]];
        let mk=|ids:&[u8]|{
            let mut input=Vec::new();
            for &id in ids{incoming(&mut input,[id;32],&packet(id));}
            let output=Rc::new(RefCell::new(vec![]));
            (Io{input:Cursor::new(input),output:output.clone(),chunk:4096,alternate:false,calls:0,fail_after:None},output)
        };
        // Peer 2 arrives through region 20 instead of its advertised 1;
        // peer 4 arrives through region 1 instead of its advertised 20.
        let (a,a_out)=mk(&[2,1,5]);let(b,b_out)=mk(&[4,3]);
        let mut set=NativeRelaySet::new(7,&keys,vec![(20,a,vec![keys[3],keys[0],keys[4]]),(1,b,vec![keys[1],keys[2]])]).unwrap();
        for _ in 0..5{set.poll(7).unwrap();}
        let mut buf=[0;MAX_WIRE];
        for i in 0..5{
            assert_eq!(set.receive(7,i,&mut buf).unwrap(),Some(32));assert_eq!(&buf[..32],&packet((i+1)as u8));
            set.send(7,i,&packet((i+10)as u8)).unwrap();
        }
        for (output,expected) in [(a_out,vec![1u8,4,5]),(b_out,vec![2u8,3])]{ 
            let mut c=Cursor::new(output.borrow().clone());
            for id in expected{let(ty,body)=crate::frame::read_frame(&mut c).unwrap();assert_eq!(ty,FrameType::SendPacket);assert_eq!(&body[..32],&[id;32]);assert_eq!(&body[32..],&packet(id+9));}
            assert_eq!(c.position() as usize,c.get_ref().len());
        }
        assert!(set.admitted_empty());assert_eq!(set.send(7,5,&packet(1)),Err(NativeError::Invalid));
        assert_eq!(set.poll(8),Err(NativeError::Stale));assert!(!set.active());
        let (a,_)=mk(&[]);
        assert!(NativeRelaySet::new(7,&keys,vec![(20,a,vec![keys[0]])]).is_err());
        let (a,_)=mk(&[]);
        assert!(NativeRelay::many(a,7,20,&[[1;32],[2;32],[3;32],[4;32],[5;32],[6;32]]).is_err());
    }
    #[test] fn resume_only_replaces_failed_region(){
        fn io(input:Vec<u8>)->(Io,Rc<RefCell<Vec<u8>>>){
            let output=Rc::new(RefCell::new(vec![]));
            (Io{input:Cursor::new(input),output:output.clone(),chunk:4096,alternate:false,calls:0,fail_after:None},output)
        }
        let mut a=vec![];write_frame(&mut a,FrameType::Pong,&[3;8]).unwrap();write_frame(&mut a,FrameType::Pong,&[4;8]).unwrap();
        let (a,tx)=io(a);let (b,_)=io(vec![]);
        let mut set=NativeRelaySet::new(7,&[[1;32],[2;32]],vec![(1,a,vec![[1;32]]),(2,b,vec![[2;32]])]).unwrap();
        assert!(set.begin_region_resume(8,1,[4;8]).is_err());
        set.begin_region_resume(7,1,[4;8]).unwrap();set.begin_region_resume(7,2,[5;8]).unwrap();
        assert_eq!(set.poll_region_resume(7,1).unwrap(),ResumeHealth::Pending);
        assert_eq!(set.poll_region_resume(7,1).unwrap(),ResumeHealth::Healthy);
        assert_eq!(set.finish_region_resume(7,1).unwrap(),ResumeHealth::Healthy);
        assert_eq!(set.finish_region_resume(7,2).unwrap(),ResumeHealth::Failed);
        assert!(set.streams[0].active());assert!(!set.streams[1].active());
        let mut fresh=vec![];write_frame(&mut fresh,FrameType::Pong,&[6;8]).unwrap();let (b,_)=io(fresh);
        set.replace_retired_region(7,2,b).unwrap();set.begin_region_resume(7,2,[6;8]).unwrap();
        assert_eq!(set.poll_region_resume(7,2).unwrap(),ResumeHealth::Healthy);
        assert_eq!(set.finish_region_resume(7,2).unwrap(),ResumeHealth::Healthy);
        assert!(set.active());assert_eq!(set.lanes,vec![(0,0),(1,1)]);
        assert_eq!(crate::frame::read_frame(&mut Cursor::new(tx.borrow().clone())).unwrap(),(FrameType::Ping,vec![4;8]));
    }
    #[test] fn split_frames_peer_isolation_and_pong(){
        let mut input=vec![];incoming(&mut input,[9;32],&packet(9));incoming(&mut input,[1;32],b"not wireguard");incoming(&mut input,[2;32],&packet(2));write_frame(&mut input,FrameType::Ping,&[3;8]).unwrap();incoming(&mut input,[1;32],&packet(1));
        let (mut r,output)=fixture(input,7,true,None);let mut a=[0;MAX_WIRE];let mut seen=[false;2];
        for _ in 0..200{r.poll(7).unwrap();for lane in 0..2{if let Some(n)=r.receive(7,lane,&mut a).unwrap(){assert_eq!(a[..n],packet((lane+1) as u8));assert!(!seen[lane]);seen[lane]=true}}if seen==[true,true]{break}}
        assert_eq!(seen,[true,true]);let mut o=Cursor::new(output.borrow().clone());assert_eq!(crate::frame::read_frame(&mut o).unwrap(),(FrameType::Pong,vec![3;8]));
        r.send(7,1,&packet(8)).unwrap();let mut o=Cursor::new(output.borrow().clone());crate::frame::read_frame(&mut o).unwrap();let (ty,p)=crate::frame::read_frame(&mut o).unwrap();assert_eq!(ty,FrameType::SendPacket);assert_eq!(&p[..32],&[2;32]);assert_eq!(&p[32..],&packet(8));
    }
    #[test] fn stale_epoch_and_queue_backpressure(){
        let mut input=vec![];for i in 0..64{incoming(&mut input,[1;32],&packet(i))}let (mut r,_)=fixture(input,4096,false,None);
        for _ in 0..4{r.poll(7).unwrap()}for _ in 0..100{r.poll(7).unwrap()}assert!(r.active());assert_eq!(r.stats().paused,100);assert_eq!(r.stats().accepted,4);
        for i in 0..64{let mut b=[0;MAX_WIRE];assert_eq!(r.receive(7,0,&mut b),Ok(Some(32)));assert_eq!(b[..32],packet(i));if i<60{r.poll(7).unwrap();}}
        assert_eq!(r.stats().consumed,64);assert_eq!(r.stats().high_water,4);assert!(r.active());
        let mut input=vec![];incoming(&mut input,[1;32],&packet(1));let(mut r,_)=fixture(input,4096,false,None);r.poll(7).unwrap();assert_eq!(r.receive(8,0,&mut[0;MAX_WIRE]),Err(NativeError::Stale));assert!(!r.active());assert_eq!(r.send(7,0,&packet(1)),Err(NativeError::Stopped));
    }
    #[test] fn fixed_fault_attribution(){
        let (mut r,_)=fixture(vec![],4096,false,None);assert_eq!(r.poll(7),Err(NativeError::Transport));assert_eq!(r.stats().fault,1);
        let (mut r,_)=fixture(vec![255,0,0,0,0],4096,false,None);assert_eq!(r.poll(7),Err(NativeError::Transport));assert_eq!(r.stats().fault,3);
        let mut data=vec![];write_frame(&mut data,FrameType::Restarting,&[]).unwrap();let(mut r,_)=fixture(data,4096,false,None);assert_eq!(r.poll(7),Err(NativeError::Transport));assert_eq!(r.stats().fault,8);
    }
    #[test] fn ambiguous_write_never_retried(){let(mut r,o)=fixture(vec![],4096,false,Some(10));assert_eq!(r.send(7,0,&packet(1)),Err(NativeError::Transport));assert_eq!(o.borrow().len(),10);assert_eq!(r.send(7,0,&packet(1)),Err(NativeError::Stopped));assert_eq!(o.borrow().len(),10);}
    #[test] fn exact_wire_and_noncommitting_small_output(){let mut input=vec![];incoming(&mut input,[1;32],&packet(5));let(mut r,o)=fixture(input,4096,false,None);r.poll(7).unwrap();assert_eq!(r.receive(7,0,&mut[0;1]),Err(NativeError::Invalid));let mut b=[0;MAX_WIRE];assert_eq!(r.receive(7,0,&mut b),Ok(Some(32)));assert_eq!(b[..32],packet(5));assert_eq!(r.receive(7,0,&mut b),Ok(None));assert_eq!(r.send(7,0,&[0;32]),Err(NativeError::Invalid));assert!(o.borrow().is_empty());}

    #[cfg(feature="native-bridge-host-test")]
    #[test] fn actual_c_pump_abi_roundtrip(){
        use std::ffi::c_void;
        // The only unsafe adapters in this test module bridge trusted C
        // stack buffers in the synchronous fixture. Not compiled on Vita.
        unsafe extern "C" fn send(ctx:*mut c_void,i:u32,p:*const u8,n:usize)->i32{
            if ctx.is_null()||p.is_null()||n>MAX_WIRE{return -1}let r=unsafe{&mut *ctx.cast::<NativeRelay<Io>>()};let b=unsafe{std::slice::from_raw_parts(p,n)};if r.send(7,i as usize,b).is_ok(){0}else{-1}
        }
        unsafe extern "C" fn recv(ctx:*mut c_void,i:u32,p:*mut u8,cap:usize,n:*mut usize)->i32{
            if ctx.is_null()||p.is_null()||n.is_null()||cap!=MAX_WIRE{return -1}let r=unsafe{&mut *ctx.cast::<NativeRelay<Io>>()};let out=unsafe{std::slice::from_raw_parts_mut(p,cap)};unsafe{*n=0};match r.receive(7,i as usize,out){Ok(Some(z))=>{unsafe{*n=z};0},Ok(None)=>1,Err(_)=>-1}
        }
        unsafe extern "C" fn stop(ctx:*mut c_void)->i32{if ctx.is_null(){return 1}if unsafe{&*ctx.cast::<NativeRelay<Io>>()}.active(){0}else{1}}
        unsafe extern "C" {fn native_bridge_fixture(ctx:*mut c_void,s:unsafe extern "C" fn(*mut c_void,u32,*const u8,usize)->i32,r:unsafe extern "C" fn(*mut c_void,u32,*mut u8,usize,*mut usize)->i32,stop:unsafe extern "C" fn(*mut c_void)->i32)->i32;fn native_bridge_fixture_count(ctx:*mut c_void,s:unsafe extern "C" fn(*mut c_void,u32,*const u8,usize)->i32,r:unsafe extern "C" fn(*mut c_void,u32,*mut u8,usize,*mut usize)->i32,stop:unsafe extern "C" fn(*mut c_void)->i32,count:u32)->i32;}
        let mut input=vec![];incoming(&mut input,[2;32],&packet(21));incoming(&mut input,[1;32],&packet(20));let(mut relay,output)=fixture(input,4096,false,None);relay.poll(7).unwrap();relay.poll(7).unwrap();
        let rc=unsafe{native_bridge_fixture((&mut relay as *mut NativeRelay<Io>).cast(),send,recv,stop)};assert_eq!(rc,0);let mut out=Cursor::new(output.borrow().clone());let mut seen=[false;2];for _ in 0..2{let(ty,p)=crate::frame::read_frame(&mut out).unwrap();assert_eq!(ty,FrameType::SendPacket);let lane=(p[0]-1)as usize;assert!(lane<2&&!seen[lane]);assert_eq!(&p[..32],&[(lane+1)as u8;32]);assert_eq!(&p[32..],&packet((10+lane)as u8));seen[lane]=true;}assert_eq!(seen,[true,true]);assert_eq!(out.position() as usize,out.get_ref().len());relay.stop();assert!(!relay.active());
        let mut input=vec![];incoming(&mut input,[2;32],&packet(21));incoming(&mut input,[0;32],&packet(99));incoming(&mut input,[1;32],&packet(20));
        let output=Rc::new(RefCell::new(vec![]));let io=Io{input:Cursor::new(input),output:output.clone(),chunk:4096,alternate:false,calls:0,fail_after:None};let mut relay=NativeRelay::single(io,7,20,[1;32]).unwrap();for _ in 0..3{relay.poll(7).unwrap()}
        assert_eq!(relay.receive(7,1,&mut[0;MAX_WIRE]),Err(NativeError::Invalid));assert_eq!(relay.send(7,1,&packet(21)),Err(NativeError::Invalid));
        let rc=unsafe{native_bridge_fixture_count((&mut relay as *mut NativeRelay<Io>).cast(),send,recv,stop,1)};assert_eq!(rc,0);let mut out=Cursor::new(output.borrow().clone());let(ty,p)=crate::frame::read_frame(&mut out).unwrap();assert_eq!(ty,FrameType::SendPacket);assert_eq!(&p[..32],&[1;32]);assert_eq!(&p[32..],&packet(10));assert_eq!(out.position()as usize,out.get_ref().len());relay.stop();
    }
}
