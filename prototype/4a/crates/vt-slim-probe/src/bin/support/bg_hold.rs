//! Authenticated control-only background retention. No native data routes.
use std::{io::{self,Read,Write},time::{Duration,Instant}};
use ts_control::{Http2Conn,NodePublic,NodePrivate,DiscoPublic,ControlError};
use ts_derp::{DerpError,DerpNodeAddr,frame::{FrameType,FrameReader,write_frame}};
use rand_core::{OsRng,RngCore};
type Error=Box<dyn std::error::Error>;
fn report(s:&str)->io::Result<()>{super::vita::log(s,false)}
fn control_code(e:&ControlError)->u32{
    match e{
        ControlError::Io(_)=>1,ControlError::Transport(_)=>2,ControlError::Http{..}=>3,
        ControlError::Json(_)=>4,ControlError::MapFrameTooLarge{..}=>5,
        ControlError::MapDecode(s)=>match s.as_str(){
            "BODY_EOF"=>6,"FRAME_COUNT_CAP"=>7,"PEER_MAP_CHANGED"=>8,"CONTROL_RELAY_CHANGED"=>9,
            "BUFFER_CAP"=>10,"ZSTD_INVALID"=>11,"ZSTD_CAP"=>12,"NETWORK_MAP_NOT_READY"=>13,
            _ if s.starts_with("NATIVE_")=>14,_=>15
        },
        _=>16,
    }
}
fn relay_code(e:&DerpError)->u32{
    match e{
        DerpError::Io(e)=>match e.kind(){io::ErrorKind::UnexpectedEof=>1,io::ErrorKind::TimedOut=>2,io::ErrorKind::ConnectionReset=>3,_=>4},
        DerpError::Tls(_)=>5,DerpError::BadFrameType{..}=>6,DerpError::FrameTooLarge{..}=>7,
        DerpError::Internal(s)=>match s.as_str(){"bg pong timeout"=>8,"bg restarting"=>9,"bg malformed ping"=>10,_=>11},
        _=>12,
    }
}
fn control<T>(r:Result<T,ControlError>)->Result<T,Error>{
    r.map_err(|e|{let _=report(&format!("BG_CONTROL_ERR={:08x}",control_code(&e)));Box::new(e) as Error})
}
fn relay<T>(r:Result<T,DerpError>)->Result<T,Error>{
    r.map_err(|e|{let _=report(&format!("BG_RELAY_ERR={:08x}",relay_code(&e)));Box::new(e) as Error})
}
struct Hold{reader:FrameReader,pending:Option<([u8;8],Instant)>}
impl Hold{
    fn new()->Self{Self{reader:FrameReader::new(),pending:None}}
    fn ping(&mut self,io:&mut impl Write,nonce:[u8;8],now:Instant)->Result<(),DerpError>{
        if self.pending.is_some(){return Err(DerpError::Internal("bg ping pending".into()))}
        write_frame(io,FrameType::Ping,&nonce)?;io.flush()?;self.pending=Some((nonce,now));Ok(())
    }
    fn poll(&mut self,io:&mut (impl Read+Write),now:Instant)->Result<bool,DerpError>{
        if self.pending.is_some_and(|(_,at)|now.saturating_duration_since(at)>=Duration::from_secs(8)){
            return Err(DerpError::Internal("bg pong timeout".into()))
        }
        match self.reader.poll_frame(io)?{
            Some((FrameType::Pong,p)) if self.pending.is_some_and(|(n,_)|p.as_slice()==n)=>{
                self.pending=None;Ok(true)
            }
            Some((FrameType::Ping,p))=>{
                if p.len()!=8{return Err(DerpError::Internal("bg malformed ping".into()))}
                write_frame(io,FrameType::Pong,&p)?;io.flush()?;Ok(false)
            }
            Some((FrameType::Restarting,_))=>Err(DerpError::Internal("bg restarting".into())),
            _=>Ok(false), // Never deliver peer packets in this test.
        }
    }
}
pub fn run(conn:&mut Http2Conn,node:&NodePublic,key:&NodePrivate,disco:&DiscoPublic,logid:&str)->Result<(),Error>{
    let (m,mut session)=control(ts_control::map::diagnostic_open_network_session(conn,node,disco,"vita-tailnet-test",logid,|_|Ok(())))?;
    let home=m.relay.ok_or_else(||io::Error::other("no verified DERP"))?;
    report("BG_NETWORK_MAP_READY")?;
    let addr=DerpNodeAddr{region_id:home.region_id,name:String::new(),hostname:home.hostname.clone(),ipv4:String::new(),ipv6:String::new(),derp_port:443};
    let mut tls=relay(ts_derp::handshake::dial_and_handshake_shared(&addr,&key.0,&node.0,ts_control::control_stream::public_roots()))?.tls;
    report("DERP_AUTHENTICATED ")?;
    relay(ts_derp::handshake::diagnostic_ping(&mut tls))?;
    report("DERP_PONG_MATCH ")?;
    relay(ts_derp::frame::write_note_preferred(&mut tls,true))?;tls.flush()?;
    control(ts_control::map::diagnostic_report_home(conn,node,disco,"vita-tailnet-test",logid,home.region_id))?;
    report("HOME_DERP_UPDATE_ACK")?;
    tls.sock.set_read_timeout(Some(Duration::from_millis(20)))?;
    tls.sock.set_write_timeout(Some(Duration::from_secs(2)))?;
    let start=Instant::now();let mut hold=Hold::new();let mut next=Duration::ZERO;
    let mut beats=0;let mut last_map=Instant::now();
    report("BG_RETAIN_BEGIN")?;
    while start.elapsed()<Duration::from_secs(600){
        control(session.poll_network(conn,node,Duration::from_millis(20)))?;
        let valid=control(session.control_relay_current(m.ipv4,&home))?;
        if valid{last_map=Instant::now()}
        if last_map.elapsed()>=Duration::from_secs(8){return control::<()>(Err(ControlError::MapDecode("NETWORK_MAP_NOT_READY".into())))}
        if valid&&hold.pending.is_none()&&start.elapsed()>=next{
            let mut nonce=[0;8];OsRng.try_fill_bytes(&mut nonce).map_err(|_|io::Error::other("random unavailable"))?;
            relay(hold.ping(&mut tls,nonce,Instant::now()))?;
            next=start.elapsed()+Duration::from_secs(10);
        }
        if relay(hold.poll(&mut tls,Instant::now()))?{
            beats+=1;report(&format!("BG_HEARTBEAT {beats}"))?;
        }
    }
    if beats<55{return Err(io::Error::other("insufficient DERP heartbeat").into())}
    conn.drop_stream();report("BG_ACCEPTANCE_PASS")?;Ok(())
}
#[cfg(all(target_os="vita",feature="bg-wire-test"))]
pub fn run_wire(conn:&mut Http2Conn,node:&NodePublic,key:&NodePrivate,disco:&DiscoPublic,logid:&str,#[cfg(any(feature="bg-native-preflight",feature="bg-forward-pilot"))] control_ip:u32)->Result<(),Error>{
    let dst=std::net::Ipv4Addr::new(100,67,7,47);
    let (m,mut session)=control(ts_control::map::diagnostic_open_session(conn,node,disco,"vita-tailnet-test",logid,Some(dst),|_|Ok(())))?;
    let target=m.target.ok_or_else(||io::Error::other("M4 peer not verified"))?;
    report("WG_TARGET_MAP_VERIFIED")?;
    let home=&target.relay;
    let addr=DerpNodeAddr{region_id:home.region_id,name:String::new(),hostname:home.hostname.clone(),ipv4:String::new(),ipv6:String::new(),derp_port:443};
    let mut tls=relay(ts_derp::handshake::dial_and_handshake_shared(&addr,&key.0,&node.0,ts_control::control_stream::public_roots()))?.tls;
    report("DERP_AUTHENTICATED ")?;
    relay(ts_derp::handshake::diagnostic_ping(&mut tls))?;report("DERP_PONG_MATCH ")?;
    relay(ts_derp::frame::write_note_preferred(&mut tls,true))?;tls.flush()?;
    control(ts_control::map::diagnostic_report_home(conn,node,disco,"vita-tailnet-test",logid,home.region_id))?;
    report("HOME_DERP_UPDATE_ACK")?;
    #[cfg(feature="bg-native-preflight")]
    let mut inspect={
        let relay_ip=match tls.sock.peer_addr()?.ip(){std::net::IpAddr::V4(ip)=>u32::from(ip),_=>return Err(io::Error::other("IPv4 relay required").into())};
        let own=u32::from(m.ipv4);let peer=u32::from(dst);let mut count=0;
        move |s:&str|->io::Result<()>{
            if s!="BG_WIRE_ECHO"{return Ok(())}count+=1;
            if ![1,4,7].contains(&count){return Ok(())}
            extern "C"{fn vt_dynamic_route_preflight(own:u32,peer:u32,control:u32,relay:u32,diag:*mut u32)->i32;}
            let mut d=[u32::MAX;25];let rc=unsafe{vt_dynamic_route_preflight(own,peer,control_ip,relay_ip,d.as_mut_ptr())};
            report(&format!("BG_ROUTE_RC={:08x}",rc as u32))?;
            if d[24]<=255{report(&format!("BG_ROUTE_MASK={:08x}",d[24]))?;}
            for i in 0..12{if d[i]!=u32::MAX{report(&format!("BG_ROUTE_DETAIL={:08x}",((i as u32)<<24)|((d[12+i]&255)<<16)|(d[i]&65535)))?;}}
            Ok(())
        }
    };
    let result=super::wg_probe::background_echo(&mut tls,&key.0,&target.key,m.ipv4,dst,#[cfg(feature="bg-forward-pilot")] control_ip,||{
        #[cfg(feature="bg-fresh-peer-echo")]
        {extern "C"{fn vt_fresh_peer_live()->i32;}if unsafe{vt_fresh_peer_live()}!=1{return Err("BG_SESSION_REVOKED")}}
        session.poll_peer(conn,node,&target,m.ipv4,Duration::from_millis(20)).map_err(|_|"BG_MAP_CHANGED")
    },|s|{
        report(s).map_err(|_|"BG_REPORT_FAILED")?;
        #[cfg(feature="bg-native-preflight")]
        inspect(s).map_err(|_|"BG_REPORT_FAILED")?;
        Ok(())
    });
    if let Err(e)=result{let code=match e{"BG_MAP_CHANGED"=>1,"WG_RESPONSE_TIMEOUT"=>2,"IP_ECHO_TIMEOUT"=>3,"WG_RESPONSE_CRYPTO_FAILED"=>4,_=>5};let _=report(&format!("BG_WIRE_ERR={code:08x}"));return Err(io::Error::other(e).into())}
    conn.drop_stream();Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    struct Pipe{input:std::collections::VecDeque<u8>,out:Vec<u8>,pause:bool}
    impl Read for Pipe{fn read(&mut self,b:&mut[u8])->io::Result<usize>{
        if self.pause||self.input.is_empty(){self.pause=false;return Err(io::ErrorKind::WouldBlock.into())}
        b[0]=self.input.pop_front().unwrap();self.pause=true;Ok(1)
    }}
    impl Write for Pipe{fn write(&mut self,b:&[u8])->io::Result<usize>{self.out.extend_from_slice(b);Ok(b.len())}fn flush(&mut self)->io::Result<()>{Ok(())}}
    #[test]fn split_frames_and_exact_heartbeat(){
        let now=Instant::now();let mut h=Hold::new();let mut p=Pipe{input:Default::default(),out:vec![],pause:false};
        h.ping(&mut p,[1;8],now).unwrap();let mut frames=vec![];
        write_frame(&mut frames,FrameType::Ping,&[2;8]).unwrap();
        write_frame(&mut frames,FrameType::Pong,&[3;8]).unwrap();
        write_frame(&mut frames,FrameType::Pong,&[1;8]).unwrap();
        p.input.extend(frames);let mut count=0;
        for _ in 0..100{count+=h.poll(&mut p,now).unwrap() as u32;}
        assert_eq!(count,1);assert!(h.pending.is_none());
        let mut o=std::io::Cursor::new(p.out.as_slice());assert_eq!(ts_derp::frame::read_frame(&mut o).unwrap(),(FrameType::Ping,vec![1;8]));assert_eq!(ts_derp::frame::read_frame(&mut o).unwrap(),(FrameType::Pong,vec![2;8]));
        h.ping(&mut p,[4;8],now).unwrap();assert!(h.poll(&mut p,now+Duration::from_secs(8)).is_err());
    }
}
