//! Offline link/smoke probe, not a runnable Tailscale client.
fn main(){
    let map=ts_control::netmap::NetMap::default();assert!(map.packet_filter.is_none());
    let request=ts_magicsock::stun::encode_binding_request(&[7;12]);
    assert!(ts_magicsock::stun::looks_like_stun(&request));
    assert_eq!(ts_magicsock::stun::tx_id_from(&request),Some([7;12]));
    let disco=ts_disco::keys::DiscoPrivateKey::random();let _pub=disco.public_key();
    let mut frame=Vec::new();ts_derp::frame::write_send_packet(&mut frame,&[3;32],&[4;32]).unwrap();
    let (_ty,payload)=ts_derp::frame::read_frame(&mut &frame[..]).unwrap();assert_eq!(payload.len(),64);
    let (transport,ctl)=ts_derp::transport::DerpTransport::new([0;32],[0;32],1);
    assert_eq!(ctl.home_region(),0);assert!(vt_transport::Transport::recv_with_timeout(&transport,std::time::Duration::from_millis(1)).unwrap().is_none());ctl.shutdown();
    let mut q=vt_transport::Bridge::new();q.set_online(true).unwrap();assert!(q.pop().is_none());
    println!("PASS: offline control snapshot, STUN, Disco, DERP framing, relay adapter and bridge smoke");
    println!("bridge host layout: {} bytes (one direction)",std::mem::size_of::<vt_transport::Bridge>());
}
