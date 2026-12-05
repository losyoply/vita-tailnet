//! Foreground single-peer WireGuard and IPv4 ICMP echo diagnostic.
//! Existing identity is read-only; no route changes or packet delivery in memory-profile mode.
#[cfg(feature="memory-profile")]
#[path="support/memory_profile.rs"]
mod memory_profile;
// A genuine OS-managed background app, not a plugin inside SceShell.
// Reserve a bounded newlib heap rather than the SDK default 128 MiB.
#[cfg(all(target_os="vita",feature="bg-acceptance"))]
#[no_mangle]
pub static _newlib_heap_size_user:u32=2*1024*1024;
#[cfg(all(feature="bg-acceptance",feature="native-first"))]
compile_error!("background acceptance must not change routes");
#[cfg(target_os="vita")]
mod vita {
    use std::{io::{self,Read},ffi::c_void,time::{Duration,Instant}};
    use ts_control::{MachinePrivate,NodePrivate,NodePublic,DiscoPublic,NLPublic,fetch_server_key_diagnostic,NoiseHandshaker,NoiseStream,AsyncNoiseStream,Http2Conn,register_diagnostic};
    use x25519_dalek::{PublicKey,StaticSecret};
    const ID:&[u8]=if cfg!(feature="data-layout-v2"){b"ux0:data/VitaTailnet/vt-login-identity-v1.bin\0"}else{b"ux0:data/vt-login-identity-v1.bin\0"};
    #[cfg(not(any(feature="route-preflight",feature="native-first")))]
    const LOG:&[u8]=b"ux0:data/vt-stream-foreground-v1.txt\0";
    #[cfg(feature="route-preflight")]
    const LOG:&[u8]=b"ux0:data/vt-route-preflight-v3.txt\0";
    #[cfg(all(feature="native-first",not(feature="native-preloaded")))]
    const LOG:&[u8]=b"ux0:data/vt-dynamic-foreground-v1e.txt\0";
    #[cfg(all(feature="native-preloaded",not(feature="native-bind-probe"),not(feature="native-idle-acceptance"),not(feature="native-postmortem"),not(feature="native-port6001")))]
    const LOG:&[u8]=b"ux0:data/vt-dynamic-foreground-v1h.txt\0";
    #[cfg(feature="native-idle-acceptance")]
    const LOG:&[u8]=b"ux0:data/vt-idle-acceptance-v1j.txt\0";
    #[cfg(feature="native-postmortem")]
    const LOG:&[u8]=b"ux0:data/vt-idle-postmortem-v1.txt\0";
    #[cfg(all(feature="native-port6001",not(feature="native-connected-compare"),not(feature="native-neighbour")))]
    const LOG:&[u8]=b"ux0:data/vt-dynamic-foreground-v1k.txt\0";
    #[cfg(all(feature="native-neighbour",not(feature="native-refresh-wake")))]
    const LOG:&[u8]=b"ux0:data/vt-dynamic-foreground-v1m.txt\0";
    #[cfg(all(feature="native-refresh-wake",not(feature="native-relay-flow")))]
    const LOG:&[u8]=b"ux0:data/vt-dynamic-foreground-v1q.txt\0";
    #[cfg(all(feature="native-relay-flow",not(feature="native-drain")))]
    const LOG:&[u8]=b"ux0:data/vt-dynamic-foreground-v1r.txt\0";
    #[cfg(all(feature="native-drain",not(feature="native-resident-diag")))]
    const LOG:&[u8]=b"ux0:data/vt-dynamic-foreground-drain-candidate.txt\0";
    #[cfg(all(feature="native-resident-diag",not(feature="native-reconnect-test"),not(feature="native-shell-runtime")))]
    const LOG:&[u8]=b"ux0:data/vt-dynamic-foreground-resident-diag.txt\0";
    #[cfg(feature="native-shell-runtime")]
    const LOG:&[u8]=b"ux0:data/vt-shell-runtime-session.txt\0";
    #[cfg(feature="native-reconnect-test")]
    const LOG:&[u8]=b"ux0:data/vt-dynamic-reconnect-test.txt\0";
    #[cfg(feature="native-connected-compare")]
    const LOG:&[u8]=b"ux0:data/vt-dynamic-foreground-v1l.txt\0";
    #[cfg(feature="native-bind-probe")]
    const LOG:&[u8]=b"ux0:data/vt-bind-probe-v1i.txt\0";
    const CONTROL:&str="https://controlplane.tailscale.com";
    extern "C" {
        fn _vita_net_init()->i32;fn sceNetCtlInetGetState(s:*mut i32)->i32;
        fn sceIoOpen(path:*const u8,flags:i32,mode:i32)->i32;
        fn sceIoRead(fd:i32,p:*mut c_void,n:u32)->i32;
        fn sceIoWrite(fd:i32,p:*const c_void,n:u32)->i32;
        fn sceIoClose(fd:i32)->i32;
        #[cfg(any(feature="native-bind-probe",feature="native-postmortem"))]
        fn vt_udp_bind_probe(which:u32,port:u16,stage:*mut i32)->i32;
        #[cfg(feature="native-postmortem")]
        fn vt_idle_observe(own:u32,peer:u32,out:*mut i32)->i32;
        #[cfg(feature="route-preflight")]
        fn vt_dynamic_route_preflight(own:u32,peer:u32,control:u32,relay:u32,diag:*mut u32)->i32;
    }
    #[cfg(any(feature="route-preflight",feature="native-first",feature="network-data-ui",feature="bg-native-preflight",feature="bg-native-data",feature="bg-forward-pilot"))]
    fn v4(a:std::net::SocketAddr)->io::Result<u32>{match a.ip(){std::net::IpAddr::V4(v)=>Ok(u32::from(v)),_=>Err(io::Error::other("IPv4 required"))}}
    fn ok(r:i32)->io::Result<()> {if r<0{Err(io::Error::from_raw_os_error(r))}else{Ok(())}}
    fn native_reason(s:&str)->bool{let Some(s)=s.strip_prefix("NATIVE_")else{return false};if ["PEER_INVALID","POLICY_DENIED","PENDING_FRAME","NOT_ENABLED"].contains(&s){return true}let Some((stage,reason))=s.split_once('_')else{return false};["FRAME","SELF","PEERS","FILTER"].contains(&stage)&&["MALFORMED","UNSUPPORTED","CAPACITY","STALE","OFFLINE","DENIED","INVALID_PEER"].contains(&reason)}
    pub fn log(s:&str,first:bool)->io::Result<()> {
        #[cfg(feature="native-ui")]
        {
            super::ui::milestone(s);
            if super::ui::defer_log(s){return Ok(())}
        }
        write_log(s,first)
    }
    pub(super) fn write_log(s:&str,first:bool)->io::Result<()> {
        #[cfg(feature="memory-profile")]
        let profile=if first||matches!(s,"NET_READY"|"EXISTING_IDENTITY_READY"|"CONTROL_KEY_OK"|"CONTROL_UPGRADE_OK"|"CONTROL_NOISE_OK"|"CONTROL_EARLY_OK"|"HTTP2_OPEN"|"REGISTER_AUTHORIZED"|"NETMAP_REQUEST"|"WG_TARGET_MAP_VERIFIED"|"DERP_NOTE_PREFERRED_SENT"|"HOME_DERP_UPDATE_ACK"|"CONTROL_STREAM_RETAINED"|"MEMORY_PROFILE_DONE"){Some(super::memory_profile::mark())}
            else if s.starts_with("DERP_AUTHENTICATED ")||s.starts_with("DERP_PONG_MATCH "){Some(super::memory_profile::mark())}else{None};
        let path=if cfg!(feature="data-layout-v2"){b"ux0:data/VitaTailnet/runtime/transport.txt\0".as_slice()}else if cfg!(feature="network-picker-ui"){b"ux0:data/vt-picker-ui.txt\0".as_slice()}else if cfg!(feature="native-ui"){b"ux0:data/vt-ui-control-v2.txt\0".as_slice()}else if cfg!(feature="bg-reference-acceptance"){b"ux0:data/vt-bg-reference-acceptance.txt\0".as_slice()}else if cfg!(feature="bg-acceptance"){b"ux0:data/vt-bg-acceptance-v1.txt\0".as_slice()}else if cfg!(feature="shell-memory-probe"){b"ux0:data/vt-memory-profile-v2.txt\0".as_slice()}else if cfg!(feature="memory-profile"){b"ux0:data/vt-memory-profile.txt\0".as_slice()}else{LOG};
        #[cfg(feature="bg-c-entry")]
        {
            extern "C" {fn vt_bg_record(p:*const u8,n:u32)->i32;}
            #[cfg(feature="memory-profile")]
            if let Some(m)=profile {
                let line=format!("MEMORY live={} peak={} interval_peak={} calls={} faults={}\n",m.live,m.peak,m.window,m.calls,m.faults);
                ok(unsafe{vt_bg_record(line.as_ptr(),line.len() as u32)})?;
            }
            let b=format!("{s}\n");
            return ok(unsafe{vt_bg_record(b.as_ptr(),b.len() as u32)});
        }
        #[cfg(not(feature="bg-c-entry"))]
        let flags=if cfg!(feature="native-ui"){0x302}else{0x102|if first{0xa00}else{0}};#[cfg(not(feature="bg-c-entry"))]let fd=unsafe{sceIoOpen(path.as_ptr(),flags,0o600)};#[cfg(not(feature="bg-c-entry"))]ok(fd)?;
        #[cfg(not(feature="bg-c-entry"))]
        {
        #[cfg(feature="memory-profile")]
        if let Some(m)=profile {
            let line=format!("MEMORY live={} peak={} interval_peak={} calls={} faults={}\n",m.live,m.peak,m.window,m.calls,m.faults);
            if unsafe{sceIoWrite(fd,line.as_ptr().cast(),line.len() as u32)}!=line.len() as i32{unsafe{sceIoClose(fd)};return Err(io::Error::other("memory log write"))}
        }
        let b=format!("{s}\n");let n=unsafe{sceIoWrite(fd,b.as_ptr().cast(),b.len() as u32)};let c=unsafe{sceIoClose(fd)};
        if n!=b.len() as i32{return Err(io::Error::other("log write"))}ok(c)
        }
    }
    struct Identity([u8;132]);
    impl Drop for Identity{fn drop(&mut self){for b in &mut self.0{unsafe{std::ptr::write_volatile(b,0)}}}}
    impl Identity {
        fn load()->io::Result<Self>{
            let fd=unsafe{sceIoOpen(ID.as_ptr(),1,0)};
            #[cfg(feature="bg-c-entry")]
            if fd<0{log(&format!("BG_ID_OPEN_RC={:08x}",fd as u32),false)?;}
            ok(fd)?;let mut id=Self([0;132]);let mut extra=0u8;
            let n=unsafe{sceIoRead(fd,id.0.as_mut_ptr().cast(),132)};let e=unsafe{sceIoRead(fd,(&mut extra as *mut u8).cast(),1)};let c=unsafe{sceIoClose(fd)};
            if n!=132||e!=0||c!=0||&id.0[..4]!=b"VLI1"||!id.0[4..].chunks_exact(32).all(|x|x.iter().any(|&b|b!=0))||!(0..4).all(|i|(i+1..4).all(|j|id.0[4+i*32..36+i*32]!=id.0[4+j*32..36+j*32])){return Err(io::Error::other("identity invalid"))}Ok(id)
        }
        fn key(&self,i:usize)->[u8;32]{self.0[4+i*32..36+i*32].try_into().unwrap()}
        fn public(&self,i:usize)->[u8;32]{PublicKey::from(&StaticSecret::from(self.key(i))).to_bytes()}
    }
    // Shared authenticated control connection. It deliberately knows
    // nothing about native interface, route or WireGuard ownership.
    fn open_authorized_control(machine:&MachinePrivate,node:&NodePublic,nl:&NLPublic,logid:&str)->Result<(Http2Conn,std::net::SocketAddr),Box<dyn std::error::Error>>{
        let server=fetch_server_key_diagnostic(CONTROL,ts_control::CAPVER as u32)?;log("CONTROL_KEY_OK",false)?;
        let mut hs=NoiseHandshaker::new(machine,&server)?;let header=hs.build_init_header()?;
        let roots=ts_control::control_stream::public_roots();
        let mut up=ts_control::upgrade::dial_and_upgrade_shared(CONTROL,&header,roots.clone())?;log("CONTROL_UPGRADE_OK",false)?;
        let endpoint=up.tcp.peer_addr()?;
        up.tcp.set_read_timeout(Some(Duration::from_secs(5)))?;up.tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
        let start=Instant::now();let mut r=std::mem::take(&mut up.leftover);
        while r.len()<51{if start.elapsed()>=Duration::from_secs(10){return Err("Noise deadline".into())}let mut b=[0;51];let n=up.tcp.read(&mut b[..51-r.len()])?;if n==0{return Err("Noise EOF".into())}r.extend_from_slice(&b[..n]);}
        let rest=r.split_off(51);let nt=hs.finalize(&r)?;log("CONTROL_NOISE_OK",false)?;
        let mut stream=NoiseStream::new(up.tcp,nt,rest);let mut h=[0u8;9];stream.read_exact(&mut h)?;
        if &h[..5]!=b"\xff\xff\xffTS"{return Err("early payload magic".into())}let n=u32::from_be_bytes(h[5..].try_into()?) as usize;if n==0||n>65536{return Err("early payload length".into())}let mut b=vec![0;n];stream.read_exact(&mut b)?;log("CONTROL_EARLY_OK",false)?;
        let mut conn=Http2Conn::open(AsyncNoiseStream::spawn(stream))?;log("HTTP2_OPEN",false)?;
        let out=register_diagnostic(&mut conn,node,nl,logid,"vita-tailnet-test",None,Duration::from_secs(25))?;
        if !out.machine_authorized||out.pending_auth_url.is_some(){log("AUTH_REQUIRED_NO_ACTION",false)?;return Err("existing identity not authorized".into())}
        log("REGISTER_AUTHORIZED",false)?;
        Ok((conn,endpoint))
    }
    #[cfg(feature="bg-retained-network-repair")]
    pub(super) fn reopen_retained_control(node:&NodePublic,disco:&DiscoPublic,logid:&str,expected:std::net::Ipv4Addr)->Result<Http2Conn,Box<dyn std::error::Error>>{
        let id=Identity::load()?;
        let actual_logid:String=id.public(0).iter().map(|b|format!("{b:02x}")).collect();
        if id.public(1)!=node.0||id.public(3)!=disco.0||actual_logid!=logid{return Err("retained identity changed".into())}
        let (conn,endpoint)=open_authorized_control(&MachinePrivate(id.key(0)),node,&NLPublic(id.public(2)),logid)?;
        if endpoint.ip()!=std::net::IpAddr::V4(expected){return Err("control endpoint changed; needs route reconciliation".into())}
        Ok(conn)
    }
    #[cfg(feature="native-ui")]
    pub(super) fn init_ui_net()->io::Result<()> {
        let rc=unsafe{_vita_net_init()};if rc==0{Ok(())}else{Err(io::Error::from_raw_os_error(rc))}
    }
    pub fn run()->Result<(),Box<dyn std::error::Error>>{
        #[cfg(feature="bg-acceptance")]
        {
            #[repr(C)]struct Free{size:i32,user:i32,cdram:i32,phycont:i32}
            extern "C" {fn sceKernelGetFreeMemorySize(m:*mut Free)->i32;fn sceKernelGetProcessId()->i32;}
            let mut m=Free{size:16,user:0,cdram:0,phycont:0};
            let rc=unsafe{sceKernelGetFreeMemorySize(&mut m)};
            log(&format!("BG_PROCESS pid={:08x} memory_rc={rc} free_user={}",unsafe{sceKernelGetProcessId()},m.user),false)?;
        }
        #[cfg(feature="shell-memory-probe")]
        {
            extern "C"{fn vt_shell_memory_probe(stage:*mut i32)->i32;}
            let mut stage=0;let rc=unsafe{vt_shell_memory_probe(&mut stage)};
            log(&format!("SHELL_MEMORY_PROBE stage={stage} rc={rc}"),false)?;
            // Probe refusal is informative; still measure the foreground.
            // Do not retry a privileged load or attempt a different PID.
        }
        let r=unsafe{_vita_net_init()};
        #[cfg(feature="bg-c-entry")]
        if r!=0{log(&format!("BG_NET_INIT_RC={:08x}",r as u32),false)?;}
        if r!=0{return Err("net init".into())}
        #[cfg(not(feature="native-reconnect-test"))]
        {run_session()}
        #[cfg(feature="native-reconnect-test")]
        {
            for round in 1..=3 {
                log(&format!("RECONNECT_ROUND_BEGIN {round}"),false)?;
                run_session()?;
                log(&format!("RECONNECT_ROUND_PASS {round}"),false)?;
            }
            log("RECONNECT_ALL_PASS 3",false)?;
            Ok(())
        }
    }
    pub(super) fn run_session()->Result<(),Box<dyn std::error::Error>>{
        #[cfg(not(feature="bg-fresh-peer-echo"))]
        {
        let mut s=-1;let net_rc=unsafe{sceNetCtlInetGetState(&mut s)};
        #[cfg(feature="bg-c-entry")]
        if net_rc<0||s!=3{log(&format!("BG_NET_STATE_RC={:08x} state={s}",net_rc as u32),false)?;}
        ok(net_rc)?;if s!=3{return Err("network not connected".into())}log("NET_READY",false)?;
        }
        // The supervisor has already proved fresh SceShell readiness. Do
        // not re-enter NetCtl initialization/state on a resumed process.
        #[cfg(feature="bg-fresh-peer-echo")]
        {
            extern "C"{fn vt_fresh_peer_live()->i32;}
            if unsafe{vt_fresh_peer_live()}!=1{return Err("fresh session not admitted".into())}
        }
        #[cfg(feature="native-postmortem")]
        {
            let mut fields=[-999;15];let rc=unsafe{vt_idle_observe(u32::from_be_bytes([100,123,233,39]),u32::from_be_bytes([100,67,7,47]),fields.as_mut_ptr())};
            log(&format!("IDLE_OBSERVE_RC {rc}"),false)?;
            for (i,v) in fields.iter().enumerate(){log(&format!("IDLE_OBSERVE_FIELD {i} {v}"),false)?;}
            if rc!=0{return Err("observe failed".into())}
        }
        #[cfg(any(feature="native-bind-probe",feature="native-postmortem"))]
        {
            for which in [0u32,1] {for port in [0u16,6001,49364] {let mut stage=0;let rc=unsafe{vt_udp_bind_probe(which,port,&mut stage)};log(&format!("BIND_PROBE addr={which} port={port} stage={stage} rc={rc}"),false)?;if stage==6{return Err("probe close".into())}}}
            log("BIND_PROBE_COMPLETE",false)?;return Ok(())
        }
        let id=Identity::load()?;log("EXISTING_IDENTITY_READY",false)?;
        let machine=MachinePrivate(id.key(0));let node=NodePublic(id.public(1));let nl=NLPublic(id.public(2));let disco=DiscoPublic(id.public(3));let logid:String=id.public(0).iter().map(|b|format!("{b:02x}")).collect();
        let (mut conn,endpoint)=open_authorized_control(&machine,&node,&nl,&logid)?;
        #[cfg(any(feature="route-preflight",feature="native-first",feature="network-data-ui",feature="bg-native-preflight",feature="bg-native-data",feature="bg-forward-pilot"))]
        let control_ip=v4(endpoint)?;
        log("NETMAP_REQUEST",false)?;
        #[cfg(feature="bg-c-entry")]
        {
            let key=NodePrivate(id.key(1));
            #[cfg(feature="bg-native-data")]
            return super::bg_native_data::run(&mut conn,&node,&key,&disco,&logid,std::net::Ipv4Addr::from(control_ip),#[cfg(any(feature="bg-test-direct-discovery",feature="bg-test-direct-data"))] ts_disco::keys::DiscoPrivateKey::from_bytes(id.key(3)));
            #[cfg(feature="bg-release-multi-pilot")]
            return super::release_multi::run(&mut conn,&node,&key,&disco,&logid,std::net::Ipv4Addr::from(control_ip),#[cfg(feature="bg-release-direct-pilot")] ts_disco::keys::DiscoPrivateKey::from_bytes(id.key(3)));
            #[cfg(all(feature="bg-wire-test",not(feature="bg-release-multi-pilot")))]
            return super::bg_hold::run_wire(&mut conn,&node,&key,&disco,&logid,#[cfg(any(feature="bg-native-preflight",feature="bg-forward-pilot"))] control_ip);
            #[cfg(not(any(feature="bg-wire-test",feature="bg-native-data")))]
            return super::bg_hold::run(&mut conn,&node,&key,&disco,&logid);
        }
        #[cfg(feature="network-picker-ui")]
        {
            let (_,mut session)=ts_control::map::diagnostic_open_network_session(&mut conn,&node,&disco,"vita-tailnet-test",&logid,|s|log(s,false).map_err(ts_control::ControlError::Io))?;
            #[cfg(feature="network-data-ui")]
            let result=super::picker_ui::session(&mut conn,&mut session,&node,&NodePrivate(id.key(1)),std::net::Ipv4Addr::from(control_ip),&disco,&logid);
            drop(id);
            #[cfg(not(feature="network-data-ui"))]
            let result=super::picker_ui::session(&mut conn,&mut session,&node);
            conn.drop_stream();
            return result;
        }
        #[cfg(not(any(feature="network-picker-ui",feature="bg-c-entry")))]
        {
        let selected=std::net::Ipv4Addr::new(100,67,7,47);
        #[cfg(not(feature="native-first"))]
        let opened=ts_control::map::diagnostic_open_session(&mut conn,&node,&disco,"vita-tailnet-test",&logid,Some(selected),|s|log(s,false).map_err(ts_control::ControlError::Io));
        #[cfg(feature="native-first")]
        let opened=ts_control::map::diagnostic_open_native_session(&mut conn,&node,&disco,"vita-tailnet-test",&logid,selected,|s|log(s,false).map_err(ts_control::ControlError::Io));
        let (m,mut session)=match opened{Ok(m)=>m,Err(e)=>{
            // Record only a bounded error class, never an arbitrary remote body.
            let kind=match e{ts_control::ControlError::Http{status,..}=>format!("MAP_HTTP_STATUS {status}"),ts_control::ControlError::MapFrameTooLarge{..}=>"MAP_FRAME_CAP".into(),ts_control::ControlError::MapDecode(s) if native_reason(&s)||["INVALID_ADDRESS_OR_PEER","MISSING_NODE","NODE_KEY_MISMATCH","MISSING_ADDRESSES","MISSING_PEERS","MISSING_DERP","EMPTY_DERP","NO_TAILNET_IPV4","HTTP_ENCODING","BODY_TIMEOUT","BODY_EOF","BUFFER_CAP","ZSTD_INVALID","ZSTD_CAP","FRAME_COUNT_CAP","PEER_COUNT_CAP"].contains(&s.as_str())=>format!("MAP_REASON {s}"),ts_control::ControlError::MapDecode(_)=>"MAP_DECODE_OTHER".into(),ts_control::ControlError::Json(_)=>"MAP_JSON_ERROR".into(),_=>"MAP_TRANSPORT_ERROR".into()};log(&kind,false)?;return Err("map unsuccessful".into())}};
        log(&format!("NETMAP_SELF_IPV4 {}",m.ipv4),false)?;
        log(&format!("NETMAP_SUMMARY ipv6={} peers={} endpoints={} derp_regions={} policy={} explicit_baseline={}",m.ipv6_present as u8,m.peers,m.peers_with_endpoints,m.derp_regions,m.policy_present as u8,m.peer_baseline_explicit as u8),false)?;
        log(if m.peer_baseline_explicit{"NETMAP_SNAPSHOT_PASS routes=untouched"}else{"NETMAP_PEER_DELTA_OBSERVED routes=untouched"},false)?;
        let target=match m.target{Some(t)=>t,None=>{log("WG_TARGET_NOT_VERIFIED",false)?;return Err("selected M4 not verified in NetMap".into())}};
        log("WG_TARGET_MAP_VERIFIED",false)?;
        let relay=target.relay.clone();
        log(&format!("DERP_RELAY_SELECTED region={} hostname={}",relay.region_id,relay.hostname),false)?;
        let addr=ts_derp::DerpNodeAddr{region_id:relay.region_id,name:String::new(),hostname:relay.hostname,ipv4:String::new(),ipv6:String::new(),derp_port:443};
        let key=NodePrivate(id.key(1));
        let mut derp=match ts_derp::handshake::dial_and_handshake_shared(&addr,&key.0,&node.0,roots){Ok(d)=>d,Err(e)=>{
            use ts_derp::DerpError as E;
            let stage=match e{E::Io(_)=>"DERP_IO_ERROR",E::Tls(_)=>"DERP_TLS_ERROR",E::Upgrade(_)|E::HttpParse(_)=>"DERP_UPGRADE_ERROR",E::NaclBox(_)=>"DERP_CRYPTO_ERROR",E::Json(_)=>"DERP_JSON_ERROR",_=>"DERP_PROTOCOL_ERROR"};log(stage,false)?;return Err("DERP handshake unsuccessful".into())}};
        log(&format!("DERP_AUTHENTICATED server_version={}",derp.server_info.version),false)?;
        let rtt=match ts_derp::handshake::diagnostic_ping(&mut derp.tls){Ok(r)=>r,Err(_)=>{log("DERP_PONG_UNCONFIRMED",false)?;return Err("relay ping unsuccessful".into())}};
        log(&format!("DERP_PONG_MATCH rtt_ms={}",rtt.as_millis()),false)?;
        #[cfg(feature="route-preflight")]
        {
            let relay_ip=v4(derp.tls.sock.peer_addr()?)?;
            log("ROUTE_READONLY_BEGIN",false)?;
            let mut diag=[u32::MAX;25];
            let rc=unsafe{vt_dynamic_route_preflight(u32::from(m.ipv4),u32::from(std::net::Ipv4Addr::new(100,67,7,47)),control_ip,relay_ip,diag.as_mut_ptr())};
            if diag[24]<=255{log(&format!("ROUTE_OTHER_MASK {}",diag[24]),false)?;}
            for i in 0..12{if diag[i]<=2047&&diag[12+i]<=7{log(&format!("ROUTE_QUERY slot={} stage={} mismatch={}",i,diag[12+i],diag[i]),false)?;}}
            log(&format!("ROUTE_PREFLIGHT_RC {rc}"),false)?;
            if rc!=0&&rc!=6{return Err("route preflight failed".into())}
            session.poll_peer(&mut conn,&node,&target,m.ipv4,Duration::from_millis(50))?;
            conn.drop_stream();drop(conn);drop(derp);drop(key);
            return log(if rc==6{"ROUTE_READONLY_OBSERVED attach=blocked_existing_interface routes=untouched"}else{"ROUTE_READONLY_PASS routes=untouched"},false).map_err(Into::into)
        }
        #[cfg(not(feature="route-preflight"))]
        {
        // Announce only the relay we have actually authenticated and verified.
        // Keep that connection and the control map stream alive during the test.
        use std::io::Write;
        ts_derp::frame::write_note_preferred(&mut derp.tls,true)?;derp.tls.flush()?;
        log("DERP_NOTE_PREFERRED_SENT",false)?;
        ts_control::map::diagnostic_report_home(&mut conn,&node,&disco,"vita-tailnet-test",&logid,relay.region_id)?;
        log("HOME_DERP_UPDATE_ACK",false)?;
        let settle=Instant::now();
        while settle.elapsed()<Duration::from_secs(5){
            if session.poll_peer(&mut conn,&node,&target,m.ipv4,Duration::from_millis(200)).is_err(){log("WG_MAP_CONTINUITY_FAILED",false)?;return Err("control stream or peer changed".into())}
        }
        log("CONTROL_STREAM_RETAINED",false)?;
        #[cfg(feature="bg-acceptance")]
        {
            // Actual authenticated control stream and DERP socket must
            // survive switching apps. No route install, no wake lock,
            // no new enrollment. Bounded test ends on its own.
            log("BG_RETAIN_BEGIN",false)?;
            let start=Instant::now();
            let mut next=Duration::from_secs(10);
            let duration=if cfg!(feature="bg-reference-acceptance"){180}else{90};
            while start.elapsed()<Duration::from_secs(duration){
                session.poll_peer(&mut conn,&node,&target,m.ipv4,Duration::from_millis(200))?;
                if start.elapsed()>=next{
                    let rtt=ts_derp::handshake::diagnostic_ping(&mut derp.tls)?;
                    let s=super::memory_profile::mark();
                    log(&format!("BG_HEARTBEAT elapsed={} derp_rtt_ms={} live={} peak={} faults={}",start.elapsed().as_secs(),rtt.as_millis(),s.live,s.peak,s.faults),false)?;
                    next+=Duration::from_secs(10);
                }
            }
            conn.drop_stream();drop(conn);drop(derp);drop(session);drop(key);drop(id);
            log("BG_ACCEPTANCE_PASS",false)?;
            return Ok(());
        }
        #[cfg(feature="memory-profile")]
        {
            // Profile control and relay without invoking any native
            // kernel/Helper calls. No extra reboot or driver replacement.
            conn.drop_stream();drop(conn);drop(derp);drop(session);drop(key);drop(id);
            log("MEMORY_PROFILE_DONE",false)?;
            return Ok(());
        }
        #[cfg(feature="native-first")]
        {
            let relay_ip=match derp.tls.sock.peer_addr().and_then(v4){Ok(a)=>a,Err(e)=>{log("NATIVE_RELAY_ADDRESS_INVALID",false)?;return Err(e.into())}};
            let plan=match session.native_plan(&[(17,super::native_first::NATIVE_PORT)]){Ok(p)=>p,Err(e)=>{if let ts_control::ControlError::MapDecode(s)=&e{if native_reason(s){log(&format!("MAP_REASON {s}"),false)?;}}return Err(e.into())}};
            if plan.grant().peer()!=selected||plan.grant().own()!=m.ipv4||plan.grant().key()!=target.key||!session.native_plan_current(&plan){log("NATIVE_PLAN_MISMATCH",false)?;return Err("native plan mismatch".into())}
            log("NATIVE_PLAN_VERIFIED",false)?;
            drop(key);drop(id);
            let result=super::native_first::run(derp.tls,relay.region_id,control_ip,relay_ip,&plan,||session.poll_peer(&mut conn,&node,&target,m.ipv4,Duration::from_millis(1)).is_ok()&&session.native_plan_current(&plan),|s|log(s,false));
            conn.drop_stream();drop(conn);return result;
        }
        #[cfg(not(feature="native-first"))]
        {
        log("WG_HANDSHAKE_BEGIN",false)?;
        let result=super::wg_probe::run(&mut derp.tls,&key.0,&target.key,m.ipv4,std::net::Ipv4Addr::new(100,67,7,47),||session.poll_peer(&mut conn,&node,&target,m.ipv4,Duration::from_millis(50)).map_err(|_|"WG_MAP_CONTINUITY_FAILED"),|s|log(s,false).map_err(|_|"IP_LOG_FAILED"));
        if let Err(reason)=result{log(reason,false)?;return Err("IP probe unsuccessful".into())}
        drop(derp);conn.drop_stream();drop(conn);drop(key);log("STREAM_PASS tcp=4096 udp=8 routes=untouched",false)?;Ok(())
        }
        }
        }
    }
}
#[cfg(all(target_os="vita",feature="native-shell-runtime"))]
pub fn shell_run_session()->Result<(),Box<dyn std::error::Error>>{
    // The shell already owns the network stack. Never initialize or
    // terminate its global networking state from this worker.
    vita::log("SHELL_SESSION_BEGIN",true)?;
    let result=vita::run_session();
    let _=vita::log(if result.is_ok(){"SHELL_SESSION_PASS"}else{"SHELL_SESSION_FAIL"},false);
    result
}
#[cfg(all(target_os="vita",feature="native-ui"))]
#[path="support/ui.rs"]
mod ui;
#[cfg(all(target_os="vita",feature="native-ui"))]
fn main()->std::process::ExitCode{
    std::env::remove_var("SSLKEYLOGFILE");
    ui::run()
}
#[cfg(all(target_os="vita",feature="network-picker-ui"))]
#[path="support/picker_ui.rs"]
mod picker_ui;
#[cfg(all(target_os="vita",feature="network-picker-ui"))]
fn main()->std::process::ExitCode{
    std::env::remove_var("SSLKEYLOGFILE");
    picker_ui::run()
}
#[cfg(all(target_os="vita",feature="bg-picker-handoff"))]
pub fn bg_picker_run()->i32{
    std::env::remove_var("SSLKEYLOGFILE");
    match std::panic::catch_unwind(picker_ui::run){Ok(x) if x==std::process::ExitCode::SUCCESS=>0,_=>-1}
}
#[cfg(all(feature="network-picker-ui",any(feature="native-first",feature="route-preflight",feature="memory-profile")))]
compile_error!("choose picker control-only candidate separately from native network runtime");
#[cfg(all(target_os="vita",feature="bg-c-entry"))]
#[path="support/bg_hold.rs"]
mod bg_hold;
#[cfg(all(target_os="vita",feature="bg-release-multi-pilot"))]
#[path="support/release_multi.rs"]
mod release_multi;
#[cfg(all(target_os="vita",feature="bg-native-data"))]
#[path="support/bg_native_data.rs"]
mod bg_native_data;
#[cfg(all(feature="bg-native-data",any(feature="bg-wire-test",feature="network-picker-ui")))]
compile_error!("background native data is a separate build candidate");
#[cfg(all(target_os="vita",feature="bg-c-entry"))]
pub fn bg_c_run()->i32 {
    match std::panic::catch_unwind(|| {
        std::env::remove_var("SSLKEYLOGFILE");
        vita::log("BG_RUST_ENTER",true)?;
        vita::run()
    }) {
        Ok(Ok(()))=>0,
        Ok(Err(_))=>{let _=vita::log("BG_RUST_FAILED",false);-1},
        Err(_)=>-2,
    }
}
#[cfg(all(target_os="vita",feature="bg-fresh-peer-echo"))]
pub fn fresh_peer_run()->i32 {
    // Each call constructs and drops a new authenticated control stream,
    // NetMap, DERP TLS connection and WireGuard tunnel. Never init NetCtl
    // again here or retain the former session across a sleep boundary.
    match std::panic::catch_unwind(vita::run_session){
        Ok(Ok(()))=>0,Ok(Err(_))=>-1,Err(_)=>-2,
    }
}
#[cfg(all(target_os="vita",not(any(feature="native-ui",feature="network-picker-ui",feature="bg-c-entry"))))]
fn main()->std::process::ExitCode{std::env::remove_var("SSLKEYLOGFILE");let (begin,fail)=if cfg!(feature="native-first"){("DYNAMIC_FOREGROUND_V1_BEGIN","DYNAMIC_FOREGROUND_V1_FAIL")}else if cfg!(feature="route-preflight"){("ROUTE_FOREGROUND_V3_BEGIN","ROUTE_FOREGROUND_V3_FAIL")}else{("STREAM_FOREGROUND_V1_BEGIN","STREAM_FOREGROUND_V1_FAIL")};if vita::log(begin,true).is_err(){return std::process::ExitCode::FAILURE}match vita::run(){Ok(())=>std::process::ExitCode::SUCCESS,Err(_)=>{let _=vita::log(fail,false);std::process::ExitCode::FAILURE}}}
#[cfg(all(feature="route-preflight",feature="native-first"))]
compile_error!("choose exactly one foreground candidate");
#[cfg(all(target_os="vita",feature="native-first"))]
#[path="support/native_first.rs"]
mod native_first;
#[cfg(not(target_os="vita"))]
fn main(){println!("Vita-only diagnostic; host does not enroll or request maps.")}

#[cfg(any(test,target_os="vita"))]
#[path="support/stream_probe.rs"]
mod stream_probe;

#[cfg(any(test,target_os="vita"))]
mod wg_probe {
    use boringtun::{noise::{Tunn,TunnResult},x25519::{PublicKey,StaticSecret}};
    use std::{io::{Read,Write},time::{Duration,Instant}};
    use ts_derp::frame::{FrameType,FrameReader,write_frame,write_send_packet,parse_recv_packet};
    const CAP:usize=1456;
    fn make_tunnel(own:&[u8;32],peer:&[u8;32])->Tunn {
        Tunn::new(StaticSecret::from(*own),PublicKey::from(*peer),None,None,0x5647,None)
    }
    fn initiation(t:&mut Tunn)->Result<Vec<u8>,&'static str>{
        let mut out=[0u8;CAP];match t.format_handshake_initiation(&mut out,false){
            TunnResult::WriteToNetwork(p) if p.len()==148&&p[..4]==[1,0,0,0]=>Ok(p.to_vec()),
            _=>Err("WG_INIT_FAILED")
        }
    }
    fn accept_response(t:&mut Tunn,p:&[u8])->Result<Vec<u8>,&'static str>{
        if p.len()!=92||p[..4]!=[2,0,0,0]{return Err("WG_RESPONSE_FORMAT")}
        let mut out=[0u8;CAP];match t.decapsulate(None,p,&mut out){
            TunnResult::WriteToNetwork(k) if k.len()==32&&k[..4]==[4,0,0,0]=>Ok(k.to_vec()),
            _=>Err("WG_RESPONSE_CRYPTO_FAILED")
        }
    }
    fn run_io<T:Read+Write>(io:&mut T,own:&[u8;32],peer:&[u8;32],budget:Duration,mut poll:impl FnMut()->Result<(),&'static str>)->Result<(Tunn,FrameReader,Duration),&'static str>{
        let mut t=make_tunnel(own,peer);let mut reader=FrameReader::new();
        let elapsed=handshake_io(io,&mut t,&mut reader,peer,budget,&mut poll)?;
        Ok((t,reader,elapsed))
    }
    fn handshake_io<T:Read+Write>(io:&mut T,t:&mut Tunn,reader:&mut FrameReader,peer:&[u8;32],budget:Duration,poll:&mut impl FnMut()->Result<(),&'static str>)->Result<Duration,&'static str>{
        let init=initiation(t)?;let start=Instant::now();
        poll()?;
        write_send_packet(io,peer,&init).map_err(|_|"WG_SEND_FAILED")?;io.flush().map_err(|_|"WG_SEND_FAILED")?;
        let mut count=0u32;
        while start.elapsed()<budget {
            poll()?;
            let Some((ty,payload))=reader.poll_frame(io).map_err(|_|"WG_RELAY_READ_FAILED")? else {continue};
            count+=1;if count>128{return Err("WG_FRAME_LIMIT")}
            match ty {
                FrameType::RecvPacket=>{
                    let (sender,p)=parse_recv_packet(&payload).map_err(|_|"WG_RECV_FORMAT")?;
                    if sender!=*peer{continue}
                    // Only a type-2 response can satisfy this initiator-only test.
                    // Never decrypt or deliver received IP traffic.
                    if p.len()!=92||p[..4]!=[2,0,0,0]{continue}
                    let k=accept_response(t,p)?;let elapsed=start.elapsed();
                    // Complete the session with the protocol's encrypted empty keepalive.
                    // No application bytes or inner IP packet is generated.
                    poll()?;write_send_packet(io,peer,&k).map_err(|_|"WG_KEEPALIVE_FAILED")?;io.flush().map_err(|_|"WG_KEEPALIVE_FAILED")?;
                    return Ok(elapsed)
                }
                FrameType::Ping if payload.len()==8=>{write_frame(io,FrameType::Pong,&payload).map_err(|_|"WG_RELAY_PONG_FAILED")?;io.flush().map_err(|_|"WG_RELAY_PONG_FAILED")?;}
                FrameType::Restarting=>return Err("WG_RELAY_RESTARTING"),
                _=>{}
            }
        }
        Err("WG_RESPONSE_TIMEOUT")
    }
    fn checksum(b:&[u8])->u16 {
        let mut sum=0u32;
        for c in b.chunks(2){sum+=u16::from_be_bytes([c[0],*c.get(1).unwrap_or(&0)]) as u32;}
        while sum>>16!=0{sum=(sum&0xffff)+(sum>>16);}!(sum as u16)
    }
    const ECHO_LEN:usize=60;
    fn echo_request(src:std::net::Ipv4Addr,dst:std::net::Ipv4Addr,seq:u16,nonce:[u8;32])->[u8;ECHO_LEN]{
        let mut p=[0;ECHO_LEN];p[0]=0x45;p[2..4].copy_from_slice(&(ECHO_LEN as u16).to_be_bytes());p[4..6].copy_from_slice(&seq.to_be_bytes());p[6]=0x40;p[8]=64;p[9]=1;p[12..16].copy_from_slice(&src.octets());p[16..20].copy_from_slice(&dst.octets());
        p[20]=8;p[24..26].copy_from_slice(&nonce[..2]);p[26..28].copy_from_slice(&seq.to_be_bytes());p[28..].copy_from_slice(&nonce);
        let c=checksum(&p[20..]);p[22..24].copy_from_slice(&c.to_be_bytes());let c=checksum(&p[..20]);p[10..12].copy_from_slice(&c.to_be_bytes());p
    }
    // Only a reply to this exact outstanding random challenge is accepted.
    // No unsolicited input, fragments, options, or other protocols delivered.
    fn matches_echo(reply:&[u8],request:&[u8;ECHO_LEN])->bool{
        reply.len()==ECHO_LEN&&reply[0]==0x45&&u16::from_be_bytes([reply[2],reply[3]]) as usize==ECHO_LEN&&reply[6]&0xbf==0&&reply[7]==0&&reply[8]!=0&&reply[9]==1&&checksum(&reply[..20])==0&&reply[12..16]==request[16..20]&&reply[16..20]==request[12..16]&&reply[20]==0&&reply[21]==0&&checksum(&reply[20..])==0&&reply[24..]==request[24..]
    }
    fn one_echo<T:Read+Write>(io:&mut T,t:&mut Tunn,reader:&mut FrameReader,peer:&[u8;32],request:&[u8;ECHO_LEN],budget:Duration,poll:&mut impl FnMut()->Result<(),&'static str>)->Result<Duration,&'static str>{
        poll()?;let mut out=[0u8;CAP];
        let wire=match t.encapsulate(request,&mut out){TunnResult::WriteToNetwork(p) if p.len()>=32&&p[..4]==[4,0,0,0]=>p,_=>return Err("IP_ENCRYPT_FAILED")};
        let start=Instant::now();write_send_packet(io,peer,wire).map_err(|_|"IP_SEND_FAILED")?;io.flush().map_err(|_|"IP_SEND_FAILED")?;
        let mut count=0;
        while start.elapsed()<budget{
            poll()?;let Some((ty,payload))=reader.poll_frame(io).map_err(|_|"IP_RELAY_READ_FAILED")? else {continue};count+=1;if count>128{return Err("IP_FRAME_LIMIT")}
            match ty{
                FrameType::RecvPacket=>{
                    let (sender,p)=parse_recv_packet(&payload).map_err(|_|"IP_RECV_FORMAT")?;
                    if sender!=*peer||p.len()<32||p.len()>CAP||p[..4]!=[4,0,0,0]{continue}
                    match t.decapsulate(None,p,&mut out){
                        TunnResult::WriteToTunnelV4(b,_) if matches_echo(b,request)=>{poll()?;return Ok(start.elapsed())},
                        _=>{} // No delivery or response to any unrelated packet.
                    }
                }
                FrameType::Ping if payload.len()==8=>{write_frame(io,FrameType::Pong,&payload).map_err(|_|"IP_RELAY_PONG_FAILED")?;io.flush().map_err(|_|"IP_RELAY_PONG_FAILED")?;}
                FrameType::Restarting=>return Err("IP_RELAY_RESTARTING"),_=>{}
            }
        }
        Err("IP_ECHO_TIMEOUT")
    }
    #[cfg(target_os="vita")]
    #[cfg(feature="bg-wire-test")]
    pub fn background_echo(tls:&mut ts_derp::DerpTls,own:&[u8;32],peer:&[u8;32],src:std::net::Ipv4Addr,dst:std::net::Ipv4Addr,#[cfg(feature="bg-forward-pilot")] control_ip:u32,mut poll:impl FnMut()->Result<(),&'static str>,mut record:impl FnMut(&str)->Result<(),&'static str>)->Result<(),&'static str>{
        tls.sock.set_read_timeout(Some(Duration::from_millis(20))).map_err(|_|"WG_SOCKET_TIMEOUT_FAILED")?;
        tls.sock.set_write_timeout(Some(Duration::from_secs(2))).map_err(|_|"WG_SOCKET_TIMEOUT_FAILED")?;
        let (mut tunnel,mut reader,_)=run_io(tls,own,peer,Duration::from_secs(15),&mut poll)?;
        record("BG_WIRE_HANDSHAKE")?;
        use rand_core::{OsRng,RngCore};
        let start=Instant::now();
        // Preserve a single tunnel and frame parser across in-place rekeys.
        let rounds=if cfg!(feature="bg-fresh-peer-echo"){2}else if cfg!(feature="bg-wire-long"){41}else{7};
        for seq in 1..=rounds {
            while start.elapsed()<Duration::from_secs(if cfg!(feature="bg-fresh-peer-echo"){u64::from(seq-1)}else{15*u64::from(seq-1)}) {
                poll()?;
                match reader.poll_frame(tls).map_err(|_|"WG_RELAY_READ_FAILED")? {
                    Some((FrameType::Ping,p)) if p.len()==8=>{write_frame(tls,FrameType::Pong,&p).map_err(|_|"WG_RELAY_PONG_FAILED")?;tls.flush().map_err(|_|"WG_RELAY_PONG_FAILED")?;},
                    Some((FrameType::Restarting,_))=>return Err("WG_RELAY_RESTARTING"),
                    _=>{}
                }
            }
            // Rekey before the protocol's normal 120s send-triggered rekey.
            if cfg!(feature="bg-wire-long") && seq>1 && (seq-1)%6==0 {
                handshake_io(tls,&mut tunnel,&mut reader,peer,Duration::from_secs(15),&mut poll)?;
                record("BG_WIRE_REKEY")?;
            }
            let mut nonce=[0;32];OsRng.try_fill_bytes(&mut nonce).map_err(|_|"IP_RANDOM_FAILED")?;
            let req=echo_request(src,dst,seq,nonce);
            one_echo(tls,&mut tunnel,&mut reader,peer,&req,Duration::from_secs(8),&mut poll)?;
            record("BG_WIRE_ECHO")?;
        }
        #[cfg(feature="bg-forward-pilot")]
        {
            let relay=match tls.sock.peer_addr().map_err(|_|"PILOT_RELAY_ADDR")?.ip(){std::net::IpAddr::V4(ip)=>u32::from(ip),_=>return Err("PILOT_RELAY_IPV4")};
            let mut nonce=[0u8;22];OsRng.try_fill_bytes(&mut nonce).map_err(|_|"PILOT_RANDOM_FAILED")?;
            #[cfg(not(feature="bg-release-stream-pilot"))]
            pilot_system_udp(tls,&mut tunnel,&mut reader,peer,u32::from(src),u32::from(dst),control_ip,relay,&nonce,&mut poll)?;
            #[cfg(feature="bg-release-stream-pilot")]
            pilot_stream(tls,&mut tunnel,&mut reader,peer,u32::from(src),u32::from(dst),control_ip,relay,&nonce,&mut poll)?;
            record("BG_SYSTEM_UDP_PASS")?;
        }
        record("BG_WIRE_PASS")?;Ok(())
    }
    #[cfg(all(target_os="vita",feature="bg-forward-pilot",not(feature="bg-release-stream-pilot")))]
    fn pilot_system_udp<T:Read+Write>(io:&mut T,t:&mut Tunn,reader:&mut FrameReader,peer:&[u8;32],own:u32,dst:u32,control:u32,relay:u32,nonce:&[u8;22],poll:&mut impl FnMut()->Result<(),&'static str>)->Result<(),&'static str>{
        extern "C"{fn vt_fp_start(own:u32,peer:u32,control:u32,relay:u32,nonce:*const u8)->i32;fn vt_fp_take(out:*mut u8,cap:u32)->i32;fn vt_fp_put(input:*const u8,n:u32)->i32;fn vt_fp_finish(expected:i32)->i32;}
        struct Cleanup(bool);
        impl Drop for Cleanup{fn drop(&mut self){if self.0{unsafe{vt_fp_finish(0);}}}}
        poll()?;
        let mut guard=Cleanup(true);
        let result=(||{
            #[cfg(feature="bg-release-plane-pilot")]
            {extern "C"{fn vt_fp_peer(key:*const u8)->i32;}if unsafe{vt_fp_peer(peer.as_ptr())}!=0{return Err("PILOT_PEER_IDENTITY")}}
            if unsafe{vt_fp_start(own,dst,control,relay,nonce.as_ptr())}!=0{return Err("PILOT_ROUTE_START")}
            let start=Instant::now();let mut plain=[0u8;50];
            loop{poll()?;if start.elapsed()>Duration::from_secs(12){return Err("PILOT_SYSTEM_TX_TIMEOUT")}
                match unsafe{vt_fp_take(plain.as_mut_ptr(),plain.len() as u32)}{0=>break,1=>std::thread::sleep(Duration::from_millis(20)),_=>return Err("PILOT_NATIVE_TX")}}
            let mut out=[0u8;CAP];
            let encrypted=match t.encapsulate(&plain,&mut out){TunnResult::WriteToNetwork(p) if p.len()>=32&&p[..4]==[4,0,0,0]=>p,_=>return Err("PILOT_ENCRYPT")};
            poll()?;write_send_packet(io,peer,encrypted).map_err(|_|"PILOT_RELAY_SEND")?;io.flush().map_err(|_|"PILOT_RELAY_SEND")?;
            #[cfg(feature="bg-release-plane-pilot")]
            {extern "C"{fn vt_fp_ack()->i32;}poll()?;if unsafe{vt_fp_ack()}!=0{return Err("PILOT_TX_ACK")}}
            let start=Instant::now();
            while start.elapsed()<Duration::from_secs(12){poll()?;let Some((ty,payload))=reader.poll_frame(io).map_err(|_|"PILOT_RELAY_READ")? else{continue};match ty{
                FrameType::RecvPacket=>{let (sender,p)=parse_recv_packet(&payload).map_err(|_|"PILOT_RELAY_FRAME")?;if sender!=*peer||p.len()<32||p.len()>CAP||p[..4]!=[4,0,0,0]{continue}
                    if let TunnResult::WriteToTunnelV4(b,_)=t.decapsulate(None,p,&mut out){if b.len()==50&&b[0]==0x45&&b[9]==17&&b[12..16]==dst.to_be_bytes()&&b[16..20]==own.to_be_bytes()&&b[20..22]==48252u16.to_be_bytes()&&b[22..24]==48251u16.to_be_bytes()&&b[28..]==nonce[..]{poll()?;if unsafe{vt_fp_put(b.as_ptr(),b.len() as u32)}!=0{return Err("PILOT_NATIVE_RX")}return Ok(())}}},
                FrameType::Ping if payload.len()==8=>{write_frame(io,FrameType::Pong,&payload).map_err(|_|"PILOT_PONG")?;io.flush().map_err(|_|"PILOT_PONG")?;},
                FrameType::Restarting=>return Err("PILOT_RELAY_RESTART"),_=>{}
            }}Err("PILOT_SYSTEM_RX_TIMEOUT")
        })();
        let clean=unsafe{vt_fp_finish(i32::from(result.is_ok()))};guard.0=false;
        result?;if clean!=0{return Err("PILOT_CLEANUP")}Ok(())
    }
    #[cfg(all(target_os="vita",feature="bg-release-stream-pilot"))]
    fn pilot_stream<T:Read+Write>(io:&mut T,t:&mut Tunn,reader:&mut FrameReader,peer:&[u8;32],own:u32,dst:u32,control:u32,relay:u32,nonce:&[u8;22],poll:&mut impl FnMut()->Result<(),&'static str>)->Result<(),&'static str>{
        extern "C"{fn vt_fp_peer(key:*const u8)->i32;fn vt_fp_start(own:u32,peer:u32,control:u32,relay:u32,nonce:*const u8)->i32;fn vt_fp_take(out:*mut u8,cap:u32)->i32;fn vt_fp_ack()->i32;fn vt_fp_put(input:*const u8,n:u32)->i32;fn vt_fp_tick()->i32;fn vt_fp_finish(expected:i32)->i32;}
        struct Cleanup(bool);impl Drop for Cleanup{fn drop(&mut self){if self.0{unsafe{vt_fp_finish(0);}}}}
        poll()?;let mut guard=Cleanup(true);
        let result=(||{
            if unsafe{vt_fp_peer(peer.as_ptr())}!=0||unsafe{vt_fp_start(own,dst,control,relay,nonce.as_ptr())}!=0{return Err("STREAM_NATIVE_START")}
            let started=Instant::now();let mut timer=Instant::now();let mut plain=[0u8;1420];let mut out=[0u8;CAP];
            while started.elapsed()<Duration::from_secs(110){
                poll()?;match unsafe{vt_fp_tick()}{1=>return Ok(()),0=>{},_=>return Err("STREAM_FIXTURE")}
                let n=unsafe{vt_fp_take(plain.as_mut_ptr(),plain.len() as u32)};
                if n<0||n as usize>plain.len(){return Err("STREAM_NATIVE_TX")}
                if n>0{let encrypted=match t.encapsulate(&plain[..n as usize],&mut out){TunnResult::WriteToNetwork(p) if p.len()>=32&&p[..4]==[4,0,0,0]=>p,_=>return Err("STREAM_ENCRYPT")};poll()?;write_send_packet(io,peer,encrypted).map_err(|_|"STREAM_RELAY_SEND")?;io.flush().map_err(|_|"STREAM_RELAY_SEND")?;
                    #[cfg(not(feature="bg-release-stream-fair"))]
                    {poll()?;if unsafe{vt_fp_ack()}!=0{return Err("STREAM_TX_ACK")}}
                    #[cfg(feature="bg-release-stream-fair")]
                    {let deadline=Instant::now();loop{poll()?;match unsafe{vt_fp_ack()}{0=>break,1 if deadline.elapsed()<Duration::from_secs(5)=>std::thread::sleep(Duration::from_millis(3)),_=>return Err("STREAM_TX_ACK")}}}
                }
                if timer.elapsed()>=Duration::from_millis(250){timer=Instant::now();match t.update_timers(&mut out){TunnResult::WriteToNetwork(p)=>{poll()?;write_send_packet(io,peer,p).map_err(|_|"STREAM_TIMER_SEND")?;io.flush().map_err(|_|"STREAM_TIMER_SEND")?;},TunnResult::Done=>{},_=>return Err("STREAM_TIMER")}}
                if let Some((ty,payload))=reader.poll_frame(io).map_err(|_|"STREAM_RELAY_READ")?{match ty{
                    FrameType::RecvPacket=>{let (sender,p)=parse_recv_packet(&payload).map_err(|_|"STREAM_RELAY_FRAME")?;if sender!=*peer||p.len()<32||p.len()>CAP{continue}match t.decapsulate(None,p,&mut out){TunnResult::WriteToTunnelV4(b,_)=>{poll()?;if unsafe{vt_fp_put(b.as_ptr(),b.len() as u32)}<0{return Err("STREAM_NATIVE_RX")}},TunnResult::WriteToNetwork(b)=>{poll()?;write_send_packet(io,peer,b).map_err(|_|"STREAM_REKEY")?;io.flush().map_err(|_|"STREAM_REKEY")?;},_=>{}}},
                    FrameType::Ping if payload.len()==8=>{write_frame(io,FrameType::Pong,&payload).map_err(|_|"STREAM_PONG")?;io.flush().map_err(|_|"STREAM_PONG")?;},FrameType::Restarting=>return Err("STREAM_RELAY_RESTART"),_=>{}
                }}
            }Err("STREAM_TIMEOUT")
        })();
        #[cfg(feature="bg-release-stream-trace")]
        if let Err(e)=result{extern "C"{fn vt_fp_error(code:u32);}let code=match e{"STREAM_NATIVE_START"=>1,"STREAM_FIXTURE"=>2,"STREAM_NATIVE_TX"=>3,"STREAM_ENCRYPT"=>4,"STREAM_RELAY_SEND"=>5,"STREAM_TX_ACK"=>6,"STREAM_TIMER_SEND"=>7,"STREAM_TIMER"=>8,"STREAM_RELAY_READ"=>9,"STREAM_RELAY_FRAME"=>10,"STREAM_NATIVE_RX"=>11,"STREAM_REKEY"=>12,"STREAM_PONG"=>13,"STREAM_RELAY_RESTART"=>14,"STREAM_TIMEOUT"=>15,"BG_SESSION_REVOKED"=>16,"BG_MAP_CHANGED"=>17,_=>255};unsafe{vt_fp_error(code)}}
        let clean=unsafe{vt_fp_finish(i32::from(result.is_ok()))};guard.0=false;result?;if clean!=0{return Err("STREAM_CLEANUP")}Ok(())
    }
    #[cfg(target_os="vita")]
    pub fn run(tls:&mut ts_derp::DerpTls,own:&[u8;32],peer:&[u8;32],src:std::net::Ipv4Addr,dst:std::net::Ipv4Addr,mut poll:impl FnMut()->Result<(),&'static str>,mut record:impl FnMut(&str)->Result<(),&'static str>)->Result<(),&'static str>{
        tls.sock.set_read_timeout(Some(Duration::from_millis(250))).map_err(|_|"WG_SOCKET_TIMEOUT_FAILED")?;
        tls.sock.set_write_timeout(Some(Duration::from_secs(2))).map_err(|_|"WG_SOCKET_TIMEOUT_FAILED")?;
        let (mut tunnel,mut reader,rtt)=run_io(tls,own,peer,Duration::from_secs(15),&mut poll)?;
        record(&format!("WG_HANDSHAKE_AUTHENTICATED rtt_ms={}",rtt.as_millis()))?;
        use rand_core::{OsRng,RngCore};
        for seq in 1..=3u16{
            let mut nonce=[0;32];OsRng.try_fill_bytes(&mut nonce).map_err(|_|"IP_RANDOM_FAILED")?;
            let p=echo_request(src,dst,seq,nonce);record(&format!("IP_ECHO_REQUEST seq={seq}"))?;
            let rtt=one_echo(tls,&mut tunnel,&mut reader,peer,&p,Duration::from_secs(8),&mut poll)?;
            record(&format!("IP_ECHO_MATCH seq={seq} rtt_ms={}",rtt.as_millis()))?;
        }
        record("IP_ECHO_PASS sent=3 received=3 routes=untouched")?;
        tls.sock.set_read_timeout(Some(Duration::from_millis(25))).map_err(|_|"STREAM_SOCKET_TIMEOUT")?;
        super::stream_probe::run(tls,&mut tunnel,&mut reader,peer,src,dst,&mut poll,&mut record)
    }
    #[test]
    fn echo_exact_reply_only(){
        let a=std::net::Ipv4Addr::new(100,123,233,39);let b=std::net::Ipv4Addr::new(100,67,7,47);
        let req=echo_request(a,b,1,[0x31;32]);assert_eq!(checksum(&req[..20]),0);assert_eq!(checksum(&req[20..]),0);
        let mut reply=req;reply[12..16].copy_from_slice(&b.octets());reply[16..20].copy_from_slice(&a.octets());reply[20]=0;reply[22..24].fill(0);let c=checksum(&reply[20..]);reply[22..24].copy_from_slice(&c.to_be_bytes());reply[10..12].fill(0);let c=checksum(&reply[..20]);reply[10..12].copy_from_slice(&c.to_be_bytes());
        assert!(matches_echo(&reply,&req));assert!(!matches_echo(&req,&req));assert!(!matches_echo(&reply[..59],&req));
        let mut wrong=reply;wrong[59]^=1;wrong[22..24].fill(0);let c=checksum(&wrong[20..]);wrong[22..24].copy_from_slice(&c.to_be_bytes());assert!(!matches_echo(&wrong,&req));
        let mut frag=reply;frag[6]=0x20;frag[10..12].fill(0);let c=checksum(&frag[..20]);frag[10..12].copy_from_slice(&c.to_be_bytes());assert!(!matches_echo(&frag,&req));
    }
    #[test]
    fn repeated_rekey_preserves_tunnel(){
        let a=[0x17;32];let b=[0x29;32];let ap=PublicKey::from(&StaticSecret::from(a)).to_bytes();let bp=PublicKey::from(&StaticSecret::from(b)).to_bytes();
        let mut client=make_tunnel(&a,&bp);let mut server=make_tunnel(&b,&ap);let mut buf=[0u8;CAP];
        let src=std::net::Ipv4Addr::new(100,123,233,39);let dst=std::net::Ipv4Addr::new(100,67,7,47);
        let mut previous=None;
        for seq in 1..=7u16{
            let init=initiation(&mut client).unwrap();
            let response=match server.decapsulate(None,&init,&mut buf){TunnResult::WriteToNetwork(p)=>p.to_vec(),_=>panic!("responder failed")};
            let keepalive=accept_response(&mut client,&response).unwrap();
            assert!(matches!(server.decapsulate(None,&keepalive,&mut buf),TunnResult::Done));
            let req=echo_request(src,dst,seq,[seq as u8;32]);
            let wire=match client.encapsulate(&req,&mut buf){TunnResult::WriteToNetwork(p)=>p.to_vec(),_=>panic!("IP encrypt")};
            let receiver_index:[u8;4]=wire[4..8].try_into().unwrap();assert_ne!(previous,Some(receiver_index));previous=Some(receiver_index);
            assert!(matches!(server.decapsulate(None,&wire,&mut buf),TunnResult::WriteToTunnelV4(p,s) if s==src&&p==req));
        }
    }
    #[test]
    fn peer_crypto_roundtrip(){
        let a=[0x17;32];let b=[0x29;32];let ap=PublicKey::from(&StaticSecret::from(a)).to_bytes();let bp=PublicKey::from(&StaticSecret::from(b)).to_bytes();
        let mut client=make_tunnel(&a,&bp);let mut server=make_tunnel(&b,&ap);let p=initiation(&mut client).unwrap();let mut buf=[0u8;CAP];
        let response=match server.decapsulate(None,&p,&mut buf){TunnResult::WriteToNetwork(p)=>p.to_vec(),_=>panic!("responder failed")};
        let mut bad=response.clone();bad[40]^=1;assert!(accept_response(&mut client,&bad).is_err());
        let keepalive=accept_response(&mut client,&response).unwrap();assert_eq!(keepalive.len(),32);assert!(matches!(server.decapsulate(None,&keepalive,&mut buf),TunnResult::Done));
        assert!(client.stats().0.is_some());
        let src=std::net::Ipv4Addr::new(100,123,233,39);let dst=std::net::Ipv4Addr::new(100,67,7,47);
        let req=echo_request(src,dst,1,[0x77;32]);
        let wire=match client.encapsulate(&req,&mut buf){TunnResult::WriteToNetwork(p)=>p.to_vec(),_=>panic!("IP encrypt")};
        let mut reply=match server.decapsulate(None,&wire,&mut buf){TunnResult::WriteToTunnelV4(p,s) if s==src&&p==req=>p.to_vec(),_=>panic!("IP decrypt")};
        reply[12..16].copy_from_slice(&dst.octets());reply[16..20].copy_from_slice(&src.octets());reply[20]=0;reply[22..24].fill(0);let c=checksum(&reply[20..]);reply[22..24].copy_from_slice(&c.to_be_bytes());reply[10..12].fill(0);let c=checksum(&reply[..20]);reply[10..12].copy_from_slice(&c.to_be_bytes());
        let wire=match server.encapsulate(&reply,&mut buf){TunnResult::WriteToNetwork(p)=>p.to_vec(),_=>panic!("IP reply encrypt")};
        assert!(matches!(client.decapsulate(None,&wire,&mut buf),TunnResult::WriteToTunnelV4(p,s) if s==dst&&matches_echo(p,&req)));
        assert!(!matches!(client.decapsulate(None,&wire,&mut buf),TunnResult::WriteToTunnelV4(_, _)));
    }
}
