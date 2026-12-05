use ts_control::{NodePublic,native_session::{NativeSession,PeerSelection},native_policy::{PortRange,PolicyError}};
use serde_json::{json,Value};
fn node(i:u8,ip:&str)->Value{json!({"ID":i,"Key":NodePublic([i;32]).to_nodekey_string(),"Addresses":[format!("{ip}/32")]})}
#[test]
fn all_peers_and_ranges(){
 let mut s=NativeSession::new(NodePublic([1;32]),"100.64.1.2".parse().unwrap()).unwrap();
 let frame=json!({"Node":node(1,"100.64.1.1"),"PeersChanged":[node(2,"100.64.1.2"),node(3,"100.64.1.3"),node(4,"100.64.1.4"),node(5,"100.64.1.5")],"PacketFilter":[
 {"SrcIPs":["100.64.1.2/32"],"DstPorts":[{"IP":"100.64.1.1","Ports":{"First":0,"Last":65535}}]},
 {"SrcIPs":["100.64.1.3"],"DstPorts":[{"IP":"100.64.1.1","Ports":{"First":21,"Last":22}},{"IP":"100.64.1.1","Ports":{"First":23,"Last":23}},{"IP":"100.64.1.1","Ports":{"First":8080,"Last":8080}}],"IPProto":[6]},
 {"SrcIPs":["100.64.1.4"],"DstPorts":[{"IP":"100.64.1.1","Ports":{"First":1234,"Last":5678}}],"IPProto":[17]}
 ]});
 s.apply_frame(&serde_json::to_vec(&frame).unwrap()).unwrap();
 let plan=s.network_plan().unwrap();
 assert_eq!(plan.peers.len(),4);
 assert_eq!(plan.peers[0].inbound,vec![PortRange{protocol:6,first:1,last:65535},PortRange{protocol:17,first:1,last:65535}]);
 assert_eq!(plan.peers[1].inbound,vec![PortRange{protocol:6,first:21,last:23},PortRange{protocol:6,first:8080,last:8080}]);
 assert_eq!(plan.peers[2].inbound,vec![PortRange{protocol:17,first:1234,last:5678}]);
 assert!(plan.peers[3].inbound.is_empty());
 s.apply_frame(&serde_json::to_vec(&json!({"PeersRemoved":[2],"PacketFilters":{"*":null}})).unwrap()).unwrap();
 let new=s.network_plan().unwrap();
 assert_eq!(new.peers.len(),3);assert!(new.peers.iter().all(|p|p.inbound.is_empty()));
 assert_ne!(plan,new);
}
#[test]
fn six_devices_including_local(){
 let mut s=NativeSession::new(NodePublic([1;32]),"100.64.1.2".parse().unwrap()).unwrap();
 let peers:Vec<_>=(2..=6).map(|i|node(i,&format!("100.64.1.{i}"))).collect();
 let f=json!({"Node":node(1,"100.64.1.1"),"Peers":peers,"PacketFilter":[]});
 s.apply_frame(&serde_json::to_vec(&f).unwrap()).unwrap();
 let encode=|s:&NativeSession|s.network_plan().unwrap().encode_vtd2([1;16],"192.0.2.1".parse().unwrap(),"192.0.2.2".parse().unwrap());
 let b=encode(&s).unwrap();assert_eq!(&b[72..74],&[0,5]);
 s.apply_frame(&serde_json::to_vec(&json!({"PeersChanged":[node(7,"100.64.1.7")]})).unwrap()).unwrap();
 assert_eq!(encode(&s),Err(PolicyError::Capacity));
 s.apply_frame(&serde_json::to_vec(&json!({"PeersRemoved":[7]})).unwrap()).unwrap();
 assert!(encode(&s).is_ok());
}
#[test]
fn larger_tailnet_selection_does_not_change_catalogue(){
 let mut s=NativeSession::new_network(NodePublic([1;32])).unwrap();
 let peers:Vec<_>=(2..=15).map(|i|node(i,&format!("100.64.1.{i}"))).collect();
 let frame=json!({"Node":node(1,"100.64.1.1"),"Peers":peers,"PacketFilter":[
 {"SrcIPs":["100.64.1.0/24"],"DstPorts":[{"IP":"100.64.1.1","Ports":{"First":21,"Last":21}}],"IPProto":[6]}]});
 s.apply_frame(&serde_json::to_vec(&frame).unwrap()).unwrap();
 let all=s.network_plan().unwrap();assert_eq!(all.peers.len(),14);
 let mut choice=PeerSelection::initial(&all);assert!(choice.is_empty());
 for i in [3,5,7,9,11]{choice.set(&all,[i;32],true).unwrap();}
 assert_eq!(choice.set(&all,[13;32],true),Err(PolicyError::Capacity));
 assert_eq!(choice.set(&all,[99;32],true),Err(PolicyError::InvalidPeer));
 let selected=choice.project(&all);
 assert_eq!(selected.peers.len(),5);assert_eq!(all.peers.len(),14);
 let b=selected.encode_vtd2([1;16],"192.0.2.1".parse().unwrap(),"192.0.2.2".parse().unwrap()).unwrap();
 assert_eq!(&b[72..74],&[0,5]);
 choice.set(&all,[5;32],false).unwrap();choice.set(&all,[13;32],true).unwrap();
 s.apply_frame(&serde_json::to_vec(&json!({"PeersRemoved":[3],"PacketFilter":[]})).unwrap()).unwrap();
 let next=s.network_plan().unwrap();choice.reconcile(&next);
 assert_eq!(choice.len(),4);assert_eq!(next.peers.len(),13);
 let selected=choice.project(&next);assert!(selected.peers.iter().all(|p|p.inbound.is_empty()));
 assert_ne!(selected.generation,all.generation);
 // Same IP, changed identity: do not silently select the replacement.
 s.apply_frame(&serde_json::to_vec(&json!({"PeersChanged":[{"ID":7,"Key":NodePublic([77;32]).to_nodekey_string(),"Addresses":["100.64.1.7/32"]}]})).unwrap()).unwrap();
 let next=s.network_plan().unwrap();choice.reconcile(&next);
 assert_eq!(choice.len(),3);assert!(!choice.contains(&[77;32]));
}
