//! Isolated, bounded diagnostic TCP/UDP client. Never a system interface.
use std::{collections::VecDeque,io::{Read,Write},net::Ipv4Addr,time::{Duration as Wall,Instant as Clock}};
use boringtun::noise::{Tunn,TunnResult};
use rand_core::{OsRng,RngCore};
use smoltcp::{iface::{Config,Interface,SocketSet,SocketHandle},phy::{Device,DeviceCapabilities,Medium,RxToken,TxToken},socket::{tcp,udp},time::{Instant,Duration},wire::{HardwareAddress,IpAddress,IpCidr,IpEndpoint}};
use ts_derp::frame::{FrameReader,FrameType,parse_recv_packet,write_send_packet,write_frame};
const MTU:usize=1280;const CAP:usize=8;const TCP_LEN:usize=4096;const UDP_N:usize=8;const PORT:u16=49361;const LOCAL_TCP:u16=49362;const LOCAL_UDP:u16=49363;
const UDP_SIZES:[usize;UDP_N]=[64,128,256,512,1024,1200,192,768];
fn addr(ip:Ipv4Addr)->IpAddress{let a=ip.octets();IpAddress::v4(a[0],a[1],a[2],a[3])}
struct Dev{rx:VecDeque<Vec<u8>>,tx:VecDeque<Vec<u8>>}
struct Rx(Vec<u8>);impl RxToken for Rx{fn consume<R,F:FnOnce(&[u8])->R>(self,f:F)->R{f(&self.0)}}
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);impl TxToken for Tx<'_>{fn consume<R,F:FnOnce(&mut[u8])->R>(self,n:usize,f:F)->R{assert!(n<=MTU&&self.0.len()<CAP);let mut p=vec![0;n];let r=f(&mut p);self.0.push_back(p);r}}
impl Device for Dev{type RxToken<'a>=Rx;type TxToken<'a>=Tx<'a>;fn receive(&mut self,_:Instant)->Option<(Rx,Tx<'_>)>{if self.tx.len()>=CAP{return None}self.rx.pop_front().map(|p|(Rx(p),Tx(&mut self.tx)))}fn transmit(&mut self,_:Instant)->Option<Tx<'_>>{(self.tx.len()<CAP).then_some(Tx(&mut self.tx))}fn capabilities(&self)->DeviceCapabilities{let mut c=DeviceCapabilities::default();c.medium=Medium::Ip;c.max_transmission_unit=MTU;c.max_burst_size=Some(CAP);c}}
fn packet_ok(p:&[u8],src:Ipv4Addr,dst:Ipv4Addr,inbound:bool)->bool{
    if p.len()<28||p.len()>MTU||p[0]!=0x45||u16::from_be_bytes([p[2],p[3]]) as usize!=p.len()||p[6]&0xbf!=0||p[7]!=0||p[12..16]!=src.octets()||p[16..20]!=dst.octets(){return false}
    let local=match p[9]{6 if p.len()>=40=>LOCAL_TCP,17=>LOCAL_UDP,_=>return false};
    let (s,d)=if inbound{(PORT,local)}else{(local,PORT)};
    p[20..22]==s.to_be_bytes()&&p[22..24]==d.to_be_bytes()
}
struct Client { dev:Dev,iface:Interface,sockets:SocketSet<'static>,tcp:SocketHandle,udp:SocketHandle,src:Ipv4Addr,dst:Ipv4Addr,body:Vec<u8>,udp_body:Vec<Vec<u8>>,sent:usize,received:usize,udp_sent:usize,udp_received:usize,closed:bool,connected:bool }
impl Client {
    fn new(src:Ipv4Addr,dst:Ipv4Addr)->Result<Self,&'static str>{
        let mut dev=Dev{rx:VecDeque::new(),tx:VecDeque::new()};let mut c=Config::new(HardwareAddress::Ip);let mut seed=[0;8];OsRng.try_fill_bytes(&mut seed).map_err(|_|"STREAM_RANDOM")?;c.random_seed=u64::from_le_bytes(seed);
        let mut iface=Interface::new(c,&mut dev,Instant::from_millis(0));iface.update_ip_addrs(|a|a.push(IpCidr::new(addr(src),10)).unwrap());
        let mut sockets=SocketSet::new(vec![]);let mut t=tcp::Socket::new(tcp::SocketBuffer::new(vec![0;8192]),tcp::SocketBuffer::new(vec![0;8192]));t.set_timeout(Some(Duration::from_secs(20)));t.connect(iface.context(),(addr(dst),PORT),(addr(src),LOCAL_TCP)).map_err(|_|"STREAM_TCP_CONNECT")?;
        let mut u=udp::Socket::new(udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY;4],vec![0;4*MTU]),udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY;4],vec![0;4*MTU]));u.bind((addr(src),LOCAL_UDP)).map_err(|_|"STREAM_UDP_BIND")?;
        let mut body=vec![0;TCP_LEN];OsRng.try_fill_bytes(&mut body).map_err(|_|"STREAM_RANDOM")?;body[..4].copy_from_slice(b"VTS1");
        let mut udp_body=Vec::new();for (i,&n) in UDP_SIZES.iter().enumerate(){let mut b=vec![0;n];OsRng.try_fill_bytes(&mut b).map_err(|_|"STREAM_RANDOM")?;b[..4].copy_from_slice(b"VTU1");b[4]=i as u8;udp_body.push(b)}
        let tcp=sockets.add(t);let udp=sockets.add(u);
        Ok(Self{dev,iface,sockets,tcp,udp,src,dst,body,udp_body,sent:0,received:0,udp_sent:0,udp_received:0,closed:false,connected:false})
    }
    fn tick(&mut self,ms:i64)->Result<(),&'static str>{let now=Instant::from_millis(ms);self.iface.poll(now,&mut self.dev,&mut self.sockets);
        let t=self.sockets.get_mut::<tcp::Socket>(self.tcp);
        if t.state()==tcp::State::Established{self.connected=true}
        if t.can_recv(){let mut b=[0;1024];let n=t.recv_slice(&mut b).map_err(|_|"STREAM_TCP_RECV")?;if self.received+n>TCP_LEN||b[..n]!=self.body[self.received..self.received+n]{return Err("STREAM_TCP_MISMATCH")}self.received+=n;}
        if t.can_send()&&self.sent<TCP_LEN{self.sent+=t.send_slice(&self.body[self.sent..]).map_err(|_|"STREAM_TCP_SEND")?;}
        if self.connected&&!self.closed&&self.sent==TCP_LEN&&self.received==TCP_LEN&&t.send_queue()==0{t.close();self.closed=true;}
        if t.state()==tcp::State::Closed&&!self.closed{return Err("STREAM_TCP_EARLY_CLOSE")}
        let u=self.sockets.get_mut::<udp::Socket>(self.udp);let remote=IpEndpoint::new(addr(self.dst),PORT);
        if u.can_recv(){let (b,m)=u.recv().map_err(|_|"STREAM_UDP_RECV")?;if self.udp_received>=self.udp_sent||m.endpoint!=remote||b!=self.udp_body[self.udp_received]{return Err("STREAM_UDP_MISMATCH")}self.udp_received+=1;}
        if self.udp_sent==self.udp_received&&self.udp_sent<UDP_N&&u.can_send(){u.send_slice(&self.udp_body[self.udp_sent],remote).map_err(|_|"STREAM_UDP_SEND")?;self.udp_sent+=1;}
        self.iface.poll(now,&mut self.dev,&mut self.sockets);Ok(())
    }
    fn done(&self)->bool{let t=self.sockets.get::<tcp::Socket>(self.tcp);self.closed&&self.sent==TCP_LEN&&self.received==TCP_LEN&&self.udp_sent==UDP_N&&self.udp_received==UDP_N&&matches!(t.state(),tcp::State::Closed|tcp::State::TimeWait)&&self.dev.rx.is_empty()&&self.dev.tx.is_empty()}
}
pub fn run<T:Read+Write>(io:&mut T,t:&mut Tunn,reader:&mut FrameReader,peer:&[u8;32],src:Ipv4Addr,dst:Ipv4Addr,poll:&mut impl FnMut()->Result<(),&'static str>,record:&mut impl FnMut(&str)->Result<(),&'static str>)->Result<(),&'static str>{
    let mut c=Client::new(src,dst)?;let start=Clock::now();let mut frames=0;let mut wire=[0;1456];record("STREAM_BEGIN tcp=4096 udp=8")?;
    while start.elapsed()<Wall::from_secs(45){
        poll()?;c.tick(start.elapsed().as_millis() as i64)?;
        while let Some(p)=c.dev.tx.pop_front(){poll()?;if !packet_ok(&p,src,dst,false){return Err("STREAM_TX_SCOPE")}match t.encapsulate(&p,&mut wire){TunnResult::WriteToNetwork(w) if w.len()>=32&&w.len()<=1456&&w[..4]==[4,0,0,0]=>{write_send_packet(io,peer,w).map_err(|_|"STREAM_RELAY_SEND")?;},_=>return Err("STREAM_ENCRYPT")}}
        io.flush().map_err(|_|"STREAM_RELAY_SEND")?;
        if c.done(){poll()?;record("STREAM_TCP_MATCH bytes=4096")?;record(&format!("STREAM_UDP_MATCH count=8 bytes={}",UDP_SIZES.iter().sum::<usize>()))?;return Ok(())}
        if let Some((ty,payload))=reader.poll_frame(io).map_err(|_|"STREAM_RELAY_READ")?{frames+=1;if frames>4096{return Err("STREAM_FRAME_CAP")}match ty{
            FrameType::RecvPacket=>{let (sender,p)=parse_recv_packet(&payload).map_err(|_|"STREAM_FRAME_FORMAT")?;if sender==*peer&&p.len()>=32&&p.len()<=1456&&p[..4]==[4,0,0,0]{if let TunnResult::WriteToTunnelV4(ip,_)=t.decapsulate(None,p,&mut wire){if packet_ok(ip,dst,src,true){if c.dev.rx.len()>=CAP{return Err("STREAM_RX_CAP")}c.dev.rx.push_back(ip.to_vec())}}}},
            FrameType::Ping if payload.len()==8=>{write_frame(io,FrameType::Pong,&payload).map_err(|_|"STREAM_RELAY_PONG")?;io.flush().map_err(|_|"STREAM_RELAY_PONG")?;},FrameType::Restarting=>return Err("STREAM_RELAY_RESTART"),_=>{}
        }}
    }
    Err("STREAM_TIMEOUT")
}

#[test]
fn scope_exact_tuple(){let a=Ipv4Addr::new(100,123,233,39);let b=Ipv4Addr::new(100,67,7,47);let mut p=[0u8;40];p[0]=0x45;p[2..4].copy_from_slice(&40u16.to_be_bytes());p[9]=6;p[12..16].copy_from_slice(&a.octets());p[16..20].copy_from_slice(&b.octets());p[20..22].copy_from_slice(&LOCAL_TCP.to_be_bytes());p[22..24].copy_from_slice(&PORT.to_be_bytes());assert!(packet_ok(&p,a,b,false));assert!(!packet_ok(&p,a,b,true));p[23]^=1;assert!(!packet_ok(&p,a,b,false));}

#[test]
fn isolated_stack_roundtrip(){
    let src=Ipv4Addr::new(100,123,233,39);let dst=Ipv4Addr::new(100,67,7,47);let mut c=Client::new(src,dst).unwrap();
    let mut d=Dev{rx:VecDeque::new(),tx:VecDeque::new()};let mut cfg=Config::new(HardwareAddress::Ip);cfg.random_seed=7;let mut iface=Interface::new(cfg,&mut d,Instant::from_millis(0));iface.update_ip_addrs(|a|a.push(IpCidr::new(addr(dst),10)).unwrap());
    let mut sockets=SocketSet::new(vec![]);let mut tcp=tcp::Socket::new(tcp::SocketBuffer::new(vec![0;8192]),tcp::SocketBuffer::new(vec![0;8192]));tcp.listen((addr(dst),PORT)).unwrap();let th=sockets.add(tcp);
    let mut udp=udp::Socket::new(udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY;4],vec![0;4*MTU]),udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY;4],vec![0;4*MTU]));udp.bind((addr(dst),PORT)).unwrap();let uh=sockets.add(udp);
    let mut received=Vec::new();let mut sent=0;let mut datagrams=0;let mut finished=false;
    for ms in 0..20000i64{
        c.tick(ms).unwrap();while let Some(p)=c.dev.tx.pop_front(){assert!(packet_ok(&p,src,dst,false));d.rx.push_back(p)}
        iface.poll(Instant::from_millis(ms),&mut d,&mut sockets);
        let t=sockets.get_mut::<tcp::Socket>(th);if t.can_recv(){let mut b=[0;1024];let n=t.recv_slice(&mut b).unwrap();received.extend_from_slice(&b[..n]);}
        if received.len()==TCP_LEN&&sent<TCP_LEN&&t.can_send(){sent+=t.send_slice(&received[sent..]).unwrap()}
        if sent==TCP_LEN&&t.send_queue()==0&&!finished{t.close();finished=true}
        let u=sockets.get_mut::<udp::Socket>(uh);if u.can_recv(){let (b,m)=u.recv().unwrap();let b=b.to_vec();assert_eq!(b,c.udp_body[datagrams]);datagrams+=1;u.send_slice(&b,m.endpoint).unwrap()}
        iface.poll(Instant::from_millis(ms),&mut d,&mut sockets);while let Some(p)=d.tx.pop_front(){assert!(packet_ok(&p,dst,src,true));c.dev.rx.push_back(p)}
        if c.done(){assert_eq!(received,c.body);assert_eq!(sent,TCP_LEN);assert_eq!(datagrams,UDP_N);return}
    }
    panic!("bounded in-memory TCP/UDP echo failed")
}
