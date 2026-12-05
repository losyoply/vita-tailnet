//! Standalone foreground control diagnostic. No account or route changes.
use std::io::{self, Read};
#[cfg(not(target_os="vita"))]
use std::io::Write;
use std::time::{Duration, Instant};
use ts_control::{dial_and_upgrade,fetch_server_key_diagnostic,generate_machine_keypair,NoiseHandshaker,NoiseStream};

const CONTROL:&str="https://controlplane.tailscale.com";
const MAX_EARLY:usize=64*1024;

#[cfg(target_os="vita")]
mod platform {
    use std::io;
    use std::ffi::c_void;
    extern "C" {
        fn _vita_net_init()->i32;
        fn sceNetCtlInetGetState(state:*mut i32)->i32;
        fn sceIoOpen(path:*const u8,flags:i32,mode:i32)->i32;
        fn sceIoWrite(fd:i32,data:*const c_void,size:u32)->i32;
        fn sceIoClose(fd:i32)->i32;
    }
    const PATH:&[u8]=b"ux0:data/vt-control-foreground-v1.txt\0";
    pub fn init()->io::Result<()> {
        // Newlib owns its own pool and lazy-init state; no duplicate NetInit.
        let rc=unsafe{_vita_net_init()};
        if rc!=0{return Err(io::Error::from_raw_os_error(rc))}
        let mut state=-1; let rc=unsafe{sceNetCtlInetGetState(&mut state)};
        if rc!=0||state!=3{return Err(io::Error::new(io::ErrorKind::NotConnected,"Wi-Fi not connected"))}
        Ok(())
    }
    pub fn record(line:&str,first:bool)->io::Result<()> {
        // Exclusive first record. Never erase or overwrite a prior test.
        let flags=0x0002|0x0100|if first{0x0200|0x0800}else{0};
        let fd=unsafe{sceIoOpen(PATH.as_ptr(),flags,0o600)};
        if fd<0{return Err(io::Error::from_raw_os_error(fd))}
        let b=line.as_bytes();let n=unsafe{sceIoWrite(fd,b.as_ptr().cast(),b.len() as u32)};
        let c=unsafe{sceIoClose(fd)};
        if n!=b.len() as i32||c!=0{return Err(io::Error::new(io::ErrorKind::Other,"stage record write"))}
        Ok(())
    }
}
#[cfg(not(target_os="vita"))]
mod platform {
    use std::io;
    pub fn init()->io::Result<()>{Ok(())}
    pub fn record(_: &str,_:bool)->io::Result<()>{Ok(())}
}

fn stage(s:&str,first:bool)->io::Result<()> {
    platform::record(&format!("{s}\n"),first)?;
    #[cfg(not(target_os="vita"))] {println!("{s}");io::stdout().flush()?;}
    Ok(())
}

fn bootstrap()->Result<(),Box<dyn std::error::Error>> {
    platform::init()?;stage("NET_READY",false)?;
    let server=fetch_server_key_diagnostic(CONTROL,ts_control::CAPVER as u32)?;
    stage("CONTROL_KEY_OK",false)?;
    let (machine,_)=generate_machine_keypair()?;
    let mut hs=NoiseHandshaker::new(&machine,&server)?;
    let header=hs.build_init_header()?;
    let mut upgraded=dial_and_upgrade(CONTROL,&header)?;
    stage("CONTROL_UPGRADE_OK",false)?;
    upgraded.tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
    upgraded.tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
    let started=Instant::now();
    let mut response=std::mem::take(&mut upgraded.leftover);
    while response.len()<51 {
        if started.elapsed()>=Duration::from_secs(10){return Err("Noise response deadline".into())}
        let mut buf=[0u8;51];let n=upgraded.tcp.read(&mut buf[..51-response.len()])?;
        if n==0{return Err("incomplete Noise response".into())} response.extend_from_slice(&buf[..n]);
    }
    let leftover=response.split_off(51);let nt=hs.finalize(&response)?;
    stage("CONTROL_NOISE_OK",false)?;
    let mut stream=NoiseStream::new(upgraded.tcp,nt,leftover);
    let mut h=[0u8;9];stream.read_exact(&mut h)?;
    if &h[..5]!=b"\xff\xff\xffTS"{return Err("unexpected early payload".into())}
    let n=u32::from_be_bytes(h[5..9].try_into()?) as usize;
    if n==0||n>MAX_EARLY{return Err("invalid early payload length".into())}
    let mut body=vec![0u8;n];stream.read_exact(&mut body)?;
    stage(&format!("CONTROL_EARLY_PAYLOAD_OK bytes={n}"),false)?;
    drop(stream);drop(machine);
    stage("CONTROL_BOOTSTRAP_PASS registration=not_attempted",false)?;
    Ok(())
}

fn main()->std::process::ExitCode {
    if stage("CONTROL_FOREGROUND_V1",true).is_err(){return std::process::ExitCode::FAILURE}
    // Single-threaded startup, before any TLS connections. Never emit TLS secrets.
    std::env::remove_var("SSLKEYLOGFILE");
    // Do not log errors with potentially sensitive server response bodies.
    match bootstrap(){Ok(())=>std::process::ExitCode::SUCCESS,Err(_)=>{
        let _=stage("CONTROL_BOOTSTRAP_FAIL",false);std::process::ExitCode::FAILURE
    }}
}
