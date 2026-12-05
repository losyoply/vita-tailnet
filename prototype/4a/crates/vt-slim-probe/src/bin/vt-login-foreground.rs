//! Separate, interactive foreground enrollment diagnostic. No routes or map.
use std::io;
#[cfg(target_os="vita")]
use std::{io::Read,time::{Duration,Instant}};
use qrcodegen::{QrCode,QrCodeEcc};
use ts_control::generate_machine_keypair;
#[cfg(target_os="vita")]
use ts_control::{MachinePrivate,NodePublic,NLPublic};
use x25519_dalek::{PublicKey,StaticSecret};

#[cfg(any(test,not(feature="bg-login-enrollment")))]
const SIDE:usize=960;
#[cfg(any(test,not(feature="bg-login-enrollment")))]
const HEIGHT:usize=544;
const CONTROL:&str="https://controlplane.tailscale.com";
const IDENT_SIZE:usize=132;

struct Identity([u8;IDENT_SIZE]);
impl Drop for Identity {fn drop(&mut self){for b in &mut self.0{unsafe{std::ptr::write_volatile(b,0)}}}}
impl Identity {
    fn generate()->Result<Self,ts_control::ControlError>{
        let mut s=Self([0;IDENT_SIZE]);s.0[..4].copy_from_slice(b"VLI1");
        for i in 0..4{let (k,_)=generate_machine_keypair()?;s.0[4+i*32..36+i*32].copy_from_slice(&k.0);}
        Ok(s)
    }
    fn valid(&self)->bool{&self.0[..4]==b"VLI1" && self.0[4..].chunks_exact(32).all(|x|x.iter().any(|&b|b!=0)) && (0..4).all(|i|(i+1..4).all(|j|self.0[4+i*32..36+i*32]!=self.0[4+j*32..36+j*32]))}
    fn key(&self,i:usize)->[u8;32]{self.0[4+i*32..36+i*32].try_into().unwrap()}
    fn public(&self,i:usize)->[u8;32]{PublicKey::from(&StaticSecret::from(self.key(i))).to_bytes()}
    fn log_id(&self)->String{self.public(0).iter().map(|b|format!("{b:02x}")).collect()}
}

#[cfg(any(test,not(feature="bg-login-enrollment")))]
fn raster(url:&str)->io::Result<Vec<u32>>{
    if !ts_control::valid_diagnostic_auth_url(url){return Err(io::Error::other("auth URL gate"))}
    let qr=QrCode::encode_text(url,QrCodeEcc::Medium).map_err(|_|io::Error::other("QR encoding"))?;
    let n=qr.size() as usize;let scale=416/(n+8);
    if scale<4{return Err(io::Error::other("QR modules too small"))}
    let span=(n+8)*scale;let x0=(SIDE-span)/2;let y0=(HEIGHT-span)/2;
    let mut p=vec![0xff161616;SIDE*HEIGHT];
    for y in y0..y0+span{p[y*SIDE+x0..y*SIDE+x0+span].fill(0xffffffff);}
    for y in 0..n {for x in 0..n {if qr.get_module(x as i32,y as i32){
        let a=x0+(x+4)*scale;let b=y0+(y+4)*scale;
        for row in b..b+scale{p[row*SIDE+a..row*SIDE+a+scale].fill(0xff000000);}
    }}}
    Ok(p)
}

// The background worker emits only a bounded bit matrix. The management UI
// renders this into its existing framebuffer; no 2 MiB raster is needed.
#[cfg(any(test,feature="bg-login-enrollment"))]
fn qr_matrix(url:&str)->io::Result<(u32,[u8;407])>{
    if !ts_control::valid_diagnostic_auth_url(url){return Err(io::Error::other("auth URL gate"))}
    let qr=QrCode::encode_text(url,QrCodeEcc::Medium).map_err(|_|io::Error::other("QR encoding"))?;
    let n=qr.size() as usize;
    if !(21..=57).contains(&n)||(n-21)%4!=0{return Err(io::Error::other("QR dimensions"))}
    let mut bits=[0u8;407];
    for y in 0..n{for x in 0..n{if qr.get_module(x as i32,y as i32){let i=y*n+x;bits[i/8]|=1<<(i%8);}}}
    Ok((n as u32,bits))
}

#[cfg(target_os="vita")]
mod vita {
    use super::*;use std::ffi::c_void;
    const ID:&[u8]=if cfg!(feature="data-layout-v2"){b"ux0:data/VitaTailnet/vt-login-identity-v1.bin\0"}else{b"ux0:data/vt-login-identity-v1.bin\0"};
    const LOG:&[u8]=if cfg!(feature="data-layout-v2"){b"ux0:data/VitaTailnet/vt-login-foreground-v1.txt\0"}else{b"ux0:data/vt-login-foreground-v1.txt\0"};
    #[cfg(not(feature="bg-login-enrollment"))]
    #[repr(C)] struct Frame{size:u32,base:*mut c_void,pitch:u32,format:u32,width:u32,height:u32}
    extern "C" {
        fn sceIoOpen(path:*const u8,flags:i32,mode:i32)->i32;
        fn sceIoRead(fd:i32,p:*mut c_void,n:u32)->i32;
        fn sceIoWrite(fd:i32,p:*const c_void,n:u32)->i32;
        fn sceIoClose(fd:i32)->i32;fn sceIoSyncByFd(fd:i32,flag:i32)->i32;
    }
    #[cfg(not(feature="bg-login-enrollment"))]
    extern "C" {
        fn _vita_net_init()->i32;fn sceNetCtlInetGetState(state:*mut i32)->i32;
        fn sceKernelAllocMemBlock(name:*const u8,kind:i32,size:u32,opt:*const c_void)->i32;
        fn sceKernelGetMemBlockBase(uid:i32,base:*mut *mut c_void)->i32;
        fn sceKernelFreeMemBlock(uid:i32)->i32;
    }
    #[cfg(not(feature="bg-login-enrollment"))]
    #[link(name="SceDisplay_stub",kind="static")]
    extern "C" {
        fn sceDisplaySetFrameBuf(frame:*const Frame,sync:i32)->i32;
        fn sceDisplayWaitVblankStart()->i32;
    }
    fn ok(rc:i32)->io::Result<()> {if rc<0{Err(io::Error::from_raw_os_error(rc))}else{Ok(())}}
    #[cfg(not(feature="bg-login-enrollment"))]
    pub fn init()->io::Result<()> {let r=unsafe{_vita_net_init()};if r!=0{return Err(io::Error::from_raw_os_error(r))}let mut s=-1;ok(unsafe{sceNetCtlInetGetState(&mut s)})?;if s!=3{return Err(io::Error::other("network not connected"))}Ok(())}
    pub fn log(s:&str)->io::Result<()> {let fd=unsafe{sceIoOpen(LOG.as_ptr(),0x302,0o666)};ok(fd)?;let b=format!("{s}\n");let n=unsafe{sceIoWrite(fd,b.as_ptr().cast(),b.len() as u32)};let c=unsafe{sceIoClose(fd)};if n!=b.len() as i32{return Err(io::Error::other("log write"))}ok(c)}
    fn read_id()->io::Result<Option<Identity>>{
        let fd=unsafe{sceIoOpen(ID.as_ptr(),1,0)};if fd==0x80010002u32 as i32{return Ok(None)}ok(fd)?;
        let mut id=Identity([0;IDENT_SIZE]);let mut extra=0u8;
        let n=unsafe{sceIoRead(fd,id.0.as_mut_ptr().cast(),IDENT_SIZE as u32)};
        let e=unsafe{sceIoRead(fd,(&mut extra as *mut u8).cast(),1)};let c=unsafe{sceIoClose(fd)};
        if n!=IDENT_SIZE as i32||e!=0||c!=0||!id.valid(){return Err(io::Error::other("identity malformed; refusing replacement"))}Ok(Some(id))
    }
    pub fn identity()->Result<Identity,Box<dyn std::error::Error>>{
        if let Some(id)=read_id()?{return Ok(id)}
        let id=Identity::generate()?;if !id.valid(){return Err("invalid generated identity".into())}
        // Vita ux0 FAT creation mode is not a POSIX security boundary.
        // Exclusive creation is required; never truncate or replace identity.
        let fd=unsafe{sceIoOpen(ID.as_ptr(),0xa02,0o666)};ok(fd)?;
        let n=unsafe{sceIoWrite(fd,id.0.as_ptr().cast(),IDENT_SIZE as u32)};
        let s=unsafe{sceIoSyncByFd(fd,0)};let c=unsafe{sceIoClose(fd)};
        if n!=IDENT_SIZE as i32||s<0||c<0{return Err("identity persistence failed; refusing registration".into())}
        if read_id()?.is_none_or(|x|x.0!=id.0){return Err("identity readback mismatch".into())}Ok(id)
    }
    #[cfg(not(feature="bg-login-enrollment"))]
    pub struct Display {uid:i32,base:*mut c_void,active:bool}
    #[cfg(not(feature="bg-login-enrollment"))]
    impl Display {
        pub fn new()->io::Result<Self>{
            let uid=unsafe{sceKernelAllocMemBlock(b"vt-login-qr\0".as_ptr(),0x09408060,0x200000,std::ptr::null())};ok(uid)?;
            let mut base=std::ptr::null_mut();let r=unsafe{sceKernelGetMemBlockBase(uid,&mut base)};
            if r<0||base.is_null(){unsafe{sceKernelFreeMemBlock(uid)};return Err(io::Error::other("frame allocation"))}
            Ok(Self{uid,base,active:false})
        }
        pub fn show(&mut self,url:&str)->io::Result<()> {
            let pixels=raster(url)?;
            // Blanking first avoids modifying a live scanout on QR rotation.
            if self.active {ok(unsafe{sceDisplaySetFrameBuf(std::ptr::null(),1)})?;ok(unsafe{sceDisplayWaitVblankStart()})?;self.active=false;}
            unsafe{std::ptr::copy_nonoverlapping(pixels.as_ptr(),self.base.cast::<u32>(),pixels.len())};
            let f=Frame{size:24,base:self.base,pitch:SIDE as u32,format:0,width:SIDE as u32,height:HEIGHT as u32};
            ok(unsafe{sceDisplaySetFrameBuf(&f,1)})?;self.active=true;ok(unsafe{sceDisplayWaitVblankStart()})
        }
    }
    #[cfg(not(feature="bg-login-enrollment"))]
    impl Drop for Display {fn drop(&mut self){unsafe{
        // Never release a buffer still potentially referenced by scanout.
        if !self.active||(sceDisplaySetFrameBuf(std::ptr::null(),1)>=0&&sceDisplayWaitVblankStart()>=0){sceKernelFreeMemBlock(self.uid);}
    }}}

    #[cfg(not(feature="bg-login-enrollment"))]
    pub fn run()->Result<(),Box<dyn std::error::Error>>{
        init()?;
        let mut display=None;
        enroll(|url|{if display.is_none(){display=Some(Display::new()?)}display.as_mut().unwrap().show(url)?;log("AUTH_QR_VISIBLE")?;Ok(())},||true)
    }

    // Caller owns network initialization and I/O admission. No routes,
    // interfaces, VPN startup, display allocation or process exit here.
    pub(super) fn enroll(mut show:impl FnMut(&str)->io::Result<()>,live:impl Fn()->bool)->Result<(),Box<dyn std::error::Error>>{
        use ts_control::{fetch_server_key_diagnostic,dial_and_upgrade,NoiseHandshaker,NoiseStream,AsyncNoiseStream,Http2Conn,register_diagnostic};
        let check=||if live(){Ok(())}else{Err(io::Error::other("enrollment cancelled"))};
        check()?;log("NET_READY")?;
        let id=identity()?;log("IDENTITY_READY")?;
        let machine=MachinePrivate(id.key(0));let node=NodePublic(id.public(1));let nl=NLPublic(id.public(2));let logid=id.log_id();
        check()?;let server=fetch_server_key_diagnostic(CONTROL,ts_control::CAPVER as u32)?;log("CONTROL_KEY_OK")?;
        let mut hs=NoiseHandshaker::new(&machine,&server)?;let header=hs.build_init_header()?;
        check()?;let mut up=dial_and_upgrade(CONTROL,&header)?;log("CONTROL_UPGRADE_OK")?;
        up.tcp.set_read_timeout(Some(Duration::from_secs(5)))?;up.tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
        let start=Instant::now();let mut r=std::mem::take(&mut up.leftover);
        while r.len()<51{check()?;if start.elapsed()>=Duration::from_secs(10){return Err("Noise deadline".into())}let mut b=[0;51];let n=up.tcp.read(&mut b[..51-r.len()])?;if n==0{return Err("Noise EOF".into())}r.extend_from_slice(&b[..n]);}
        let rest=r.split_off(51);let nt=hs.finalize(&r)?;log("CONTROL_NOISE_OK")?;
        let mut stream=NoiseStream::new(up.tcp,nt,rest);let mut h=[0u8;9];stream.read_exact(&mut h)?;
        if &h[..5]!=b"\xff\xff\xffTS"{return Err("early payload magic".into())}
        let n=u32::from_be_bytes(h[5..].try_into()?) as usize;if n==0||n>65536{return Err("early payload length".into())}let mut b=vec![0;n];stream.read_exact(&mut b)?;log("CONTROL_EARLY_OK")?;
        let mut conn=Http2Conn::open(AsyncNoiseStream::spawn(stream))?;log("HTTP2_OPEN")?;
        check()?;let mut out=register_diagnostic(&mut conn,&node,&nl,&logid,"vita-tailnet-test",None,Duration::from_secs(25))?;
        let started=Instant::now();
        while !out.machine_authorized {
            check()?;
            let url=out.pending_auth_url.take().ok_or("missing auth URL")?;
            show(&url)?;
            let remaining=Duration::from_secs(150).saturating_sub(started.elapsed());if remaining.is_zero(){return Err("auth deadline".into())}
            out=register_diagnostic(&mut conn,&node,&nl,&logid,"vita-tailnet-test",Some(&url),remaining.min(Duration::from_secs(90)))?;
            if !out.machine_authorized {std::thread::sleep(Duration::from_secs(1));}
        }
        drop(conn);check()?;log("REGISTER_AUTHORIZED map=not_attempted")?;Ok(())
    }
}

#[cfg(all(target_os="vita",feature="bg-login-enrollment"))]
pub(super) fn background_enroll(ctx:*mut std::ffi::c_void, publish:extern "C" fn(*mut std::ffi::c_void,u32,*const u8,u32,*const u8,u32)->i32, live:extern "C" fn(*mut std::ffi::c_void)->i32)->i32{
    let is_live=||live(ctx)==1;
    if !is_live()||publish(ctx,1,std::ptr::null(),0,std::ptr::null(),0)!=0{return -1}
    let result=vita::enroll(|url|{
        let (side,bits)=qr_matrix(url)?;
        if publish(ctx,2,bits.as_ptr(),side,url.as_ptr(),url.len() as u32)!=0{return Err(io::Error::other("QR publication refused"))}
        Ok(())
    },is_live);
    // A failure or cancel must never be mistaken for server authorization.
    // The controller still owns I/O retirement and terminal status publication.
    if !is_live(){-2}else if result.is_ok(){0}else{-1}
}

#[cfg(all(target_os="vita",not(feature="bg-login-enrollment")))]
fn main()->std::process::ExitCode{std::env::remove_var("SSLKEYLOGFILE");if vita::log("LOGIN_FOREGROUND_V1_BEGIN").is_err(){return std::process::ExitCode::FAILURE}match vita::run(){Ok(())=>std::process::ExitCode::SUCCESS,Err(_)=>{let _=vita::log("LOGIN_FOREGROUND_V1_FAIL");std::process::ExitCode::FAILURE}}}
#[cfg(all(target_os="vita",feature="bg-login-enrollment"))]
fn main()->std::process::ExitCode{std::process::ExitCode::FAILURE}
#[cfg(not(target_os="vita"))]
fn main(){println!("Vita-only enrollment diagnostic; host never registers.")}

#[cfg(test)]mod tests{use super::*;
    #[test]fn identity_roundtrip(){let a=Identity::generate().unwrap();assert!(a.valid());let b=Identity(a.0);for i in 0..4{assert_eq!(a.public(i),b.public(i));}let mut b=Identity(a.0);b.0[4..36].fill(0);assert!(!b.valid());}
    #[test]fn qr_raster(){let p=raster("https://login.tailscale.com/a/0123456789abcdef").unwrap();assert_eq!(p.len(),SIDE*HEIGHT);assert!(p.contains(&0xff000000));assert!(p.contains(&0xffffffff));assert!(raster("https://evil.example/a/abc").is_err());}
    #[test]fn compact_qr_matches_reference(){let url="https://login.tailscale.com/a/0123456789abcdef";let (n,b)=qr_matrix(url).unwrap();let q=QrCode::encode_text(url,QrCodeEcc::Medium).unwrap();assert_eq!(n,q.size() as u32);for y in 0..n{for x in 0..n{let i=(y*n+x) as usize;assert_eq!(b[i/8]&(1<<(i%8))!=0,q.get_module(x as i32,y as i32));}}assert!(qr_matrix("https://evil.example/a/abc").is_err());}
}
