//! Foreground-only control bootstrap, separate from native routing.
//! No registration, auth key, map request, persistent key or route writes.
//! This is a diagnostic executable, not a release client.
use std::io::Read;
use std::time::Duration;
use ts_control::{dial_and_upgrade,fetch_server_key,generate_machine_keypair,NoiseHandshaker,NoiseStream};

const CONTROL:&str="https://controlplane.tailscale.com";
const MAX_EARLY:usize=64*1024;

fn bootstrap()->Result<(),Box<dyn std::error::Error>>{
    // A transient machine identity, never persisted or registered.
    let server=fetch_server_key(CONTROL,ts_control::CAPVER as u32)?;
    println!("CONTROL_KEY_OK");
    let (machine,_public)=generate_machine_keypair()?;
    let mut hs=NoiseHandshaker::new(&machine,&server)?;
    let header=hs.build_init_header()?;
    let mut upgraded=dial_and_upgrade(CONTROL,&header)?;
    println!("CONTROL_UPGRADE_OK");
    upgraded.tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut response=std::mem::take(&mut upgraded.leftover);
    while response.len()<51{
        let mut buf=[0u8;51];
        let n=upgraded.tcp.read(&mut buf[..51-response.len()])?;
        if n==0{return Err("incomplete Noise response".into())}
        response.extend_from_slice(&buf[..n]);
    }
    let leftover=response.split_off(51);
    let nt=hs.finalize(&response)?;
    println!("CONTROL_NOISE_OK");
    let mut stream=NoiseStream::new(upgraded.tcp,nt,leftover);
    let mut h=[0u8;9];stream.read_exact(&mut h)?;
    if &h[..5]!=b"\xff\xff\xffTS"{return Err("unexpected early payload".into())}
    let n=u32::from_be_bytes(h[5..9].try_into()?) as usize;
    if n>MAX_EARLY{return Err("early payload exceeds bound".into())}
    let mut body=vec![0u8;n];stream.read_exact(&mut body)?;
    println!("CONTROL_EARLY_PAYLOAD_OK bytes={n}");
    // Intentionally do not create an HTTP/2 registration request.
    drop(stream);
    println!("CONTROL_BOOTSTRAP_PASS registration=not_attempted");
    Ok(())
}

fn main(){
    if bootstrap().is_err(){
        // Do not print remote response bodies, credentials or key material.
        eprintln!("CONTROL_BOOTSTRAP_FAIL");
        std::process::exit(1);
    }
}
