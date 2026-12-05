//! Bounded native UDP candidate. No BoringTun engine, no private-key IPC.
use std::{ffi::c_void,io,time::{Duration,Instant}};
use rand_core::{OsRng,RngCore};
use ts_control::native_session::NativePlan;
use ts_derp::{handshake::DerpTls,native_bridge::NativeRelay};
type ErrBox=Box<dyn std::error::Error>;
type Send=unsafe extern "C" fn(*mut c_void,u32,*const u8,usize)->i32;
type Recv=unsafe extern "C" fn(*mut c_void,u32,*mut u8,usize,*mut usize)->i32;
#[repr(C)]
#[derive(Clone, Copy)]
struct Entry {abi:u32,size:u32,start:Option<unsafe extern "C" fn(*const u8,u32)->i32>,tick:Option<unsafe extern "C" fn()->i32>,bind:Option<unsafe extern "C" fn(*mut c_void,Send,Recv,*mut u64)->i32>,step:Option<unsafe extern "C" fn()->i32>,stop:Option<unsafe extern "C" fn()->i32>,finish:Option<unsafe extern "C" fn()->i32>,#[cfg(feature="native-drain")]drain:Option<unsafe extern "C" fn(u32)->i32>}
const ENTRY_ABI:u32=if cfg!(feature="native-drain"){0x56544432}else{0x56544431};
extern "C" {
    #[cfg(not(feature="native-preloaded"))]
    fn vt_dynamic_load(path:*const u8)->i32;
    fn sceKernelLoadStartModule(path:*const u8,args:u32,argp:*const c_void,flags:i32,opt:*const c_void,status:*mut i32)->i32;
    fn vt_udp_open(ip:u32,stage:*mut i32)->i32;
    fn vt_udp_recv(fd:i32,peer:u32,p:*mut u8,n:u32,port:*mut u16)->i32;
    fn vt_udp_send(fd:i32,peer:u32,p:*const u8,n:u32,port:u16)->i32;
    fn vt_udp_close(fd:i32)->i32;
    #[cfg(feature="native-connected-compare")]
    fn vt_udp_connect(fd:i32,own:u32,peer:u32,peer_port:u16,stage:*mut i32)->i32;
    #[cfg(feature="native-connected-compare")]
    fn vt_udp_send_connected(fd:i32,p:*const u8,n:u32)->i32;
    #[cfg(feature="native-connected-compare")]
    fn vt_udp_queue_info(fd:i32,out:*mut i32)->i32;
}
struct NativeUdp(i32);
impl Drop for NativeUdp{fn drop(&mut self){if self.0>=0{unsafe{vt_udp_close(self.0)};}}}
struct Carrier{relay:Option<NativeRelay<DerpTls>>,epoch:u64}
unsafe extern "C" fn send(v:*mut c_void,i:u32,p:*const u8,n:usize)->i32{
    if v.is_null()||p.is_null()||i!=0||!(32..=1456).contains(&n){return -1}let c=unsafe{&mut *v.cast::<Carrier>()};let b=unsafe{std::slice::from_raw_parts(p,n)};if c.relay.as_mut().is_some_and(|r|r.send(c.epoch,0,b).is_ok()){0}else{-1}
}
unsafe extern "C" fn recv(v:*mut c_void,i:u32,p:*mut u8,n:usize,z:*mut usize)->i32{
    if v.is_null()||p.is_null()||z.is_null()||i!=0||n!=1456{return -1}unsafe{*z=0};let c=unsafe{&mut *v.cast::<Carrier>()};let b=unsafe{std::slice::from_raw_parts_mut(p,n)};
    match c.relay.as_mut().map(|r|r.receive(c.epoch,0,b)){Some(Ok(Some(l)))=>{unsafe{*z=l};0},Some(Ok(None))=>1,_=>-1}
}
#[cfg(any(feature="native-reconnect-test",feature="native-shell-runtime",feature="native-ui"))]
std::thread_local!{static RESIDENT_ENTRY:std::cell::Cell<Option<Entry>>=const {std::cell::Cell::new(None)};}
fn load(log:&mut impl FnMut(&str)->io::Result<()>)->Result<Entry,ErrBox>{
    #[cfg(any(feature="native-reconnect-test",feature="native-shell-runtime",feature="native-ui"))]
    if let Some(e)=RESIDENT_ENTRY.with(|c|c.get()){log("NATIVE_HELPER_RETAINED")?;return Ok(e)}
    #[cfg(not(feature="native-preloaded"))]
    {
    log("NATIVE_KERNEL_LOAD_BEGIN")?;
    let k=unsafe{vt_dynamic_load(b"ux0:app/VTNM00002/vt_dynamic.skprx\0".as_ptr())};if k<0{log(&format!("NATIVE_KERNEL_LOAD_RC {k}"))?;return Err("native kernel load".into())}log("NATIVE_KERNEL_LOADED")?;
    }
    #[cfg(feature="native-preloaded")]
    log("NATIVE_PRELOADED_HELPER_LOAD_BEGIN")?;
    let mut e=Entry{abi:ENTRY_ABI,size:std::mem::size_of::<Entry>() as u32,start:None,tick:None,bind:None,step:None,stop:None,finish:None,#[cfg(feature="native-drain")]drain:None};let ep=&mut e as *mut Entry;let mut status=-1;
    #[cfg(not(feature="native-shell-runtime"))]
    let helper=b"ux0:app/VTNM00002/vt_dynamic_user.suprx\0";
    #[cfg(feature="native-shell-runtime")]
    // The explicit installer owns this fixed app path. No extra file
    // in ur0:tai and no extra taiHEN configuration entry.
    let helper=b"ux0:app/VTNM00002/vt_dynamic_user.suprx\0";
    let m=unsafe{sceKernelLoadStartModule(helper.as_ptr(),std::mem::size_of_val(&ep) as u32,(&ep as *const *mut Entry).cast(),0,std::ptr::null(),&mut status)};
    if m<0||status!=0||e.abi!=ENTRY_ABI||e.size as usize!=std::mem::size_of::<Entry>()||e.start.is_none()||e.tick.is_none()||e.bind.is_none()||e.step.is_none()||e.stop.is_none()||e.finish.is_none(){log(&format!("NATIVE_HELPER_LOAD_RC {m} status={status}"))?;return Err("native helper load".into())}
    #[cfg(feature="native-drain")]
    if e.drain.is_none(){return Err("native drain ABI absent".into())}
    #[cfg(any(feature="native-reconnect-test",feature="native-shell-runtime",feature="native-ui"))]
    RESIDENT_ENTRY.with(|c|c.set(Some(e)));
    Ok(e)
}
pub const NATIVE_PORT:u16=if cfg!(feature="native-port6001"){6001}else{49364};
#[cfg(feature="native-connected-compare")]
fn queue_info(fd:i32,phase:u8,log:&mut impl FnMut(&str)->io::Result<()>)->Result<(),ErrBox>{let mut d=[-999;4];let rc=unsafe{vt_udp_queue_info(fd,d.as_mut_ptr())};log(&format!("NATIVE_SOCKINFO phase={phase} rc={rc} rx={} tx={} state={} policy={}",d[0],d[1],d[2],d[3]))?;Ok(())}
fn request(plan:&NativePlan,control:u32,relay:u32)->Result<[u8;112],ErrBox>{let g=plan.grant();if plan.rules()!=[(17,NATIVE_PORT)]||control==0||relay==0{return Err("native rule scope".into())}let mut b=[0u8;112];b[..4].copy_from_slice(b"VTD1");OsRng.try_fill_bytes(&mut b[4..20]).map_err(|_|"native random")?;if b[4..12].iter().all(|x|*x==0){return Err("zero owner".into())}b[20..28].copy_from_slice(&g.generation().to_le_bytes());b[28..32].copy_from_slice(&g.own().octets());b[32..36].copy_from_slice(&g.peer().octets());b[36..40].copy_from_slice(&control.to_be_bytes());b[40..44].copy_from_slice(&relay.to_be_bytes());b[44..76].copy_from_slice(&plan.own_key());b[76..108].copy_from_slice(&g.key());b[108..110].copy_from_slice(&NATIVE_PORT.to_be_bytes());Ok(b)}
pub fn run(tls:DerpTls,region:u16,control:u32,relay:u32,plan:&NativePlan,mut current:impl FnMut()->bool,mut log:impl FnMut(&str)->io::Result<()>)->Result<(),ErrBox>{
    let req=match request(plan,control,relay){Ok(r)=>r,Err(e)=>{log("NATIVE_REQUEST_INVALID")?;return Err(e)}};let g=plan.grant();if !current(){log("NATIVE_MAP_STALE_BEFORE_LOAD")?;return Err("native map stale".into())}
    log("NATIVE_REQUEST_READY")?;
    if let Err(e)=tls.sock.set_read_timeout(Some(Duration::from_millis(5))){log(&format!("NATIVE_READ_TIMEOUT_RC {}",e.raw_os_error().unwrap_or(-1)))?;return Err(e.into())}if let Err(e)=tls.sock.set_write_timeout(Some(Duration::from_millis(100))){log(&format!("NATIVE_WRITE_TIMEOUT_RC {}",e.raw_os_error().unwrap_or(-1)))?;return Err(e.into())}
    log("NATIVE_SOCKET_READY")?;
    let e=load(&mut log)?;log("NATIVE_MODULES_LOADED")?;
    if !current(){log("NATIVE_MAP_STALE_AFTER_LOAD")?;return Err("native map stale".into())}let rc=unsafe{e.start.unwrap()(req.as_ptr(),112)};if rc!=0{log(&format!("NATIVE_START_RC {rc}"))?;return Err("native start".into())}
    let mut c=Box::new(Carrier{relay:None,epoch:0});let cp=(&mut *c as *mut Carrier).cast::<c_void>();let mut tls=Some(tls);
    let outcome=(||->Result<(),ErrBox>{
        #[cfg(feature="native-ui")]
        log("NATIVE_STARTED")?;
        let start=Instant::now();let mut last=0;
        loop {if start.elapsed()>Duration::from_secs(25)||!current(){log("NATIVE_SETUP_TIMEOUT_OR_MAP")?;return Err("native startup timeout/map".into())}let p=unsafe{e.tick.unwrap()()};if p<1{log(&format!("NATIVE_SETUP_RC {p}"))?;return Err("native setup".into())}if p!=last{log(&format!("NATIVE_PHASE {}",p-1))?;last=p}if p==4{break}std::thread::sleep(Duration::from_millis(1));}
        #[cfg(feature="native-idle-acceptance")]
        {
            // Real attached, routed, authenticated session; no channel bind,
            // UDP socket or native packet pump. Test orderly shutdown only.
            log("NATIVE_IDLE_ACTIVE_NO_DATA")?;
            let since=Instant::now();while since.elapsed()<Duration::from_millis(500){if !current(){log("NATIVE_IDLE_MAP_STALE")?;return Err("idle map stale".into())}let p=unsafe{e.tick.unwrap()()};if p!=4{log(&format!("NATIVE_IDLE_TICK_RC {p}"))?;return Err("idle tick".into())}std::thread::sleep(Duration::from_millis(1));}
            log("NATIVE_IDLE_STOP_REQUEST")?;return Ok(())
        }
        let start=Instant::now();loop{if start.elapsed()>Duration::from_secs(5)||!current()||unsafe{e.tick.unwrap()()}!=4{log("NATIVE_BIND_TIMEOUT_OR_MAP")?;return Err("native bind timeout/map".into())}let mut epoch=0;let rc=unsafe{e.bind.unwrap()(cp,send,recv,&mut epoch)};if rc==0{c.epoch=epoch;break}if rc!=2{log(&format!("NATIVE_BIND_RC {rc}"))?;return Err("native bind".into())}std::thread::sleep(Duration::from_millis(1));}
        log("NATIVE_CHANNEL_BOUND")?;
        c.relay=Some(match NativeRelay::single(tls.take().unwrap(),c.epoch,region,g.key()){Ok(r)=>r,Err(_)=>{log("NATIVE_RELAY_SETUP_FAIL")?;return Err("relay setup".into())}});
        log("NATIVE_RELAY_READY")?;
        let mut stage=0;let fd=unsafe{vt_udp_open(u32::from_be_bytes(g.own().octets()),&mut stage)};if fd<0{log(&format!("NATIVE_UDP_OPEN_RC {fd} stage={stage}"))?;return Err("native UDP open".into())}let mut sock=NativeUdp(fd);let peer=u32::from_be_bytes(g.peer().octets());log("NATIVE_UDP_READY")?;
        let start=Instant::now();let mut matched=[false;3];let mut done=None;let mut source=None;
        #[cfg(feature="native-ui")]
        let mut link_active=false;
        #[cfg(feature="native-connected-compare")]
        let mut connected=false;
        #[cfg(feature="native-connected-compare")]
        let mut next_sample=Duration::ZERO;
        loop{if !cfg!(feature="native-ui")&&start.elapsed()>Duration::from_secs(45){log("NATIVE_DATA_TIMEOUT")?;return Err("native data timeout".into())}if !current(){log("NATIVE_DATA_MAP_STALE")?;return Err("native data map".into())}let p=unsafe{e.tick.unwrap()()};if p!=4{log(&format!("NATIVE_DATA_TICK_RC {p}"))?;return Err("native tick".into())}let epoch=c.epoch;if c.relay.as_mut().unwrap().poll(epoch).is_err(){log("NATIVE_RELAY_POLL_FAIL")?;return Err("relay poll".into())}let rc=unsafe{e.step.unwrap()()};if rc!=0{log(&format!("NATIVE_PUMP_RC {rc}"))?;return Err("native pump".into())}
            #[cfg(feature="native-connected-compare")]
            {
                if !connected&&start.elapsed()>=Duration::from_secs(8)&&done.is_none(){
                    queue_info(sock.0,0,&mut log)?;
                    let mut stage=0;let rc=unsafe{vt_udp_connect(sock.0,u32::from_be_bytes(g.own().octets()),peer,5001,&mut stage)};
                    log(&format!("NATIVE_UDP_CONNECT_RC {rc} stage={stage}"))?;
                    if rc!=0{return Err("native UDP connect".into())}
                    connected=true;log("NATIVE_UDP_CONNECTED")?;
                    queue_info(sock.0,1,&mut log)?;
                }
                if start.elapsed()>=next_sample{queue_info(sock.0,u8::from(connected),&mut log)?;next_sample=start.elapsed()+Duration::from_secs(3);}
            }
            // A successful live tick, relay poll and native pump establish
            // local connection readiness. No peer packet is required.
            #[cfg(feature="native-ui")]
            if !link_active{link_active=true;log("NATIVE_LINK_ACTIVE")?;}
            let mut b=[0;41];let mut port=0;let rc=unsafe{vt_udp_recv(sock.0,peer,b.as_mut_ptr(),41,&mut port)};match rc{0=>{},40 if &b[..4]==b"VTD1"=>{let seq=u32::from_be_bytes(b[4..8].try_into().unwrap());if !(1..=3).contains(&seq)||port==0||source.is_some_and(|s|s!=port){log("NATIVE_UDP_SCOPE_FAIL")?;return Err("native echo scope".into())}
                #[cfg(feature="native-connected-compare")]
                if port!=5001{log("NATIVE_UDP_SOURCE_PORT_FAIL")?;return Err("native source port scope".into())}
                source=Some(port);
                #[cfg(feature="native-connected-compare")]
                let rc=if connected{unsafe{vt_udp_send_connected(sock.0,b.as_ptr(),40)}}else{unsafe{vt_udp_send(sock.0,peer,b.as_ptr(),40,port)}};
                #[cfg(not(feature="native-connected-compare"))]
                let rc=unsafe{vt_udp_send(sock.0,peer,b.as_ptr(),40,port)};
                if rc!=40{log(&format!("NATIVE_UDP_SEND_RC {rc}"))?;return Err("native echo send".into())}matched[seq as usize-1]=true;if matched.iter().all(|x|*x)&&done.is_none(){done=Some(Instant::now());log("NATIVE_UDP_ECHO_3")?}},_=>{log(&format!("NATIVE_UDP_RECV_RC {rc}"))?;return Err("native echo receive".into())}}
            #[cfg(feature="native-shell-runtime")]
            let should_finish=crate::shell_stop_requested()?||start.elapsed()>=Duration::from_secs(35);
            #[cfg(feature="native-ui")]
            let should_finish=crate::ui::stop_requested();
            #[cfg(not(any(feature="native-shell-runtime",feature="native-ui")))]
            let should_finish=done.is_some_and(|t|t.elapsed()>Duration::from_secs(2));
            if should_finish{let rc=unsafe{vt_udp_close(sock.0)};sock.0=-1;if rc!=0{log(&format!("NATIVE_UDP_CLOSE_RC {rc}"))?;return Err("native socket close".into())}return Ok(())}std::thread::sleep(Duration::from_millis(1));
        }
    })();
    #[cfg(feature="native-drain")]
    let outcome=outcome.and_then(|()|{
        // UDP service socket is closed. Do NOT poll TLS again: only
        // already-admitted relay frames and pending outbound data drain.
        if !current()||unsafe{e.drain.unwrap()(1)}!=0{return Err("native drain start".into())}
        log("NATIVE_DRAIN_BEGIN")?;let at=Instant::now();
        loop{
            if at.elapsed()>=Duration::from_secs(7)||!current(){return Err("native drain timeout/map".into())}
            match unsafe{e.tick.unwrap()()}{
                4=>{if unsafe{e.step.unwrap()()}!=0{return Err("native drain pump".into())}},
                8=>{if !c.relay.as_ref().is_some_and(|r|r.admitted_empty())||unsafe{e.drain.unwrap()(2)}!=0{return Err("native drain ack".into())}log("NATIVE_DRAIN_ACK")?;return Ok(())},
                _=>return Err("native drain phase".into()),
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    // Always stop data transfer before requesting cleanup, including errors.
    if let Some(r)=c.relay.as_mut(){let s=r.stats();let _=log(&format!("NATIVE_RELAY_STATS frames={} accepted={} consumed={} sent={} paused={} high={} fault={} os={}",s.read_frames,s.accepted,s.consumed,s.sent,s.paused,s.high_water,s.fault,s.os_error));r.stop()}let stop_rc=unsafe{e.stop.unwrap()()};let start=Instant::now();let mut restored=0;
    let _=log(&format!("NATIVE_STOP_RC {stop_rc}"));
    while start.elapsed()<Duration::from_secs(18){let rc=unsafe{e.finish.unwrap()()};if rc>0{restored=rc;break}if rc<0{log(&format!("NATIVE_FINISH_RC {rc}"))?;break}std::thread::sleep(Duration::from_millis(1));}
    if restored==0{log("NATIVE_RESTORE_UNCONFIRMED")?;return Err("native restore unconfirmed".into())}log("NATIVE_ROUTE_RESTORED")?;if stop_rc!=0||restored!=1{log("NATIVE_WORKER_ERROR_RESTORED")?;return Err("native worker error; restored".into())}outcome?;log(if cfg!(feature="native-idle-acceptance"){"NATIVE_IDLE_ACCEPTANCE_PASS"}else{"NATIVE_UDP_PASS"})?;Ok(())
}
