//! Offline allocation fixture, not a live Tailnet or console benchmark.
#[cfg(all(not(target_os="vita"),feature="memory-profile"))]
#[path="support/memory_profile.rs"]
mod memory_profile;
#[cfg(all(not(target_os="vita"),feature="memory-profile"))]
fn main(){
    use std::{fmt::Write,net::Ipv4Addr};
    use ts_control::{NodePublic,native_session::NativeSession,control_stream::public_roots};
    fn report(label:&str){
        let s=memory_profile::mark();
        println!("{label}: live={} peak={} interval_peak={} calls={} faults={}",s.live,s.peak,s.window,s.calls,s.faults);
        assert_eq!(s.faults,0);
    }
    report("baseline");
    let roots=public_roots();
    report("one_root_store");
    let duplicate=public_roots();
    std::hint::black_box(&duplicate);
    report("two_root_stores");
    drop(duplicate);
    let shared=roots.clone();
    assert!(std::sync::Arc::ptr_eq(&roots,&shared));
    std::hint::black_box(&shared);
    report("shared_root_store");
    drop(shared);drop(roots);
    report("roots_dropped");
    let own=NodePublic([1;32]);
    for count in [10usize,100,500]{
        let target=Ipv4Addr::new(100,65,0,1);
        let mut s=NativeSession::new(NodePublic(own.0),target).unwrap();
        let mut frame=format!(r#"{{"Node":{{"Key":"{}","Addresses":["100.64.0.1/32"]}},"Peers":["#,own.to_nodekey_string());
        for i in 1..=count {
            if i>1 {frame.push(',');}
            let mut k=[2u8;32];k[..4].copy_from_slice(&(i as u32).to_le_bytes());
            write!(frame,r#"{{"ID":{i},"Key":"{}","Addresses":["100.65.{}.{}/32"],"Hostinfo":{{"Hostname":"synthetic-peer"}}}}"#,
                NodePublic(k).to_nodekey_string(),i/256,i%256).unwrap();
        }
        frame.push_str(r#"],"PacketFilter":[{"SrcIPs":["100.65.0.1/32"],"DstPorts":[{"IP":"100.64.0.1/32","Ports":{"First":6001,"Last":6001}}],"IPProto":[17]}]}"#);
        println!("fixture peers={count} json_bytes={}",frame.len());
        report("frame_ready");
        s.apply_frame(frame.as_bytes()).unwrap();
        let plan=s.native_plan(&[(17,6001)]).unwrap();
        assert_eq!(plan.grant().peer(),target);
        assert!(s.native_plan(&[(6,6001)]).is_err());
        report("map_verified");
        drop(plan);drop(frame);
        report("map_retained");
        s.revoke();drop(s);
        report("map_dropped");
    }
}
#[cfg(not(all(not(target_os="vita"),feature="memory-profile")))]
fn main(){}
