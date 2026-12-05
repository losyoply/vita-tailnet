use ts_control::{NodePublic,native_session::NativeSession,peer_preferences::{self,Picker}};
use serde_json::json;
fn catalogue(n:u8)->NativeSession{
    let mut s=NativeSession::new_network(NodePublic([1;32])).unwrap();
    let peers:Vec<_>=(2..2+n).map(|i|json!({"ID":i,"Key":NodePublic([i;32]).to_nodekey_string(),"Addresses":[format!("100.64.1.{i}/32")]})).collect();
    s.apply_frame(&serde_json::to_vec(&json!({"Node":{"Key":NodePublic([1;32]).to_nodekey_string(),"Addresses":["100.64.1.1/32"]},"Peers":peers,"PacketFilter":[]})).unwrap()).unwrap();
    s
}
#[test]
fn picker_always_available_and_cancel_is_noncommitting(){
    for count in 0..=14{
        let p=catalogue(count).network_plan().unwrap();
        let mut picker=Picker::new(&p,None);
        let initial=if count<=5{count as usize}else{0};
        assert_eq!(picker.applied().len(),initial);
        picker.open();assert!(picker.editing().is_some());
        if count>0{picker.toggle(&p,[2;32]).unwrap();}
        assert_eq!(picker.applied().len(),initial);
        picker.cancel();assert_eq!(picker.applied().len(),initial);
        picker.open();
        if count>0{picker.toggle(&p,[2;32]).unwrap();}
        let plan=picker.apply(&p).unwrap();
        assert_eq!(plan.peers.len(),if count==0{0}else if initial==0{1}else{initial-1});
        assert!(picker.editing().is_none());
    }
}
#[test]
fn saved_empty_and_subset_survive_reopening(){
    let p=catalogue(4).network_plan().unwrap();
    let mut picker=Picker::new(&p,None);picker.open();
    for key in 2..6{picker.toggle(&p,[key;32]).unwrap();}
    assert!(picker.apply(&p).unwrap().peers.is_empty());
    let empty=peer_preferences::encode(picker.applied(),&p).unwrap();
    let saved=peer_preferences::decode(&empty,&p).unwrap();
    assert!(saved.is_some());
    let mut picker=Picker::new(&p,saved);assert!(picker.applied().is_empty());
    picker.open();picker.toggle(&p,[3;32]).unwrap();picker.apply(&p).unwrap();
    let bytes=peer_preferences::encode(picker.applied(),&p).unwrap();
    let bigger=catalogue(10).network_plan().unwrap();
    let saved=peer_preferences::decode(&bytes,&bigger).unwrap();
    let picker=Picker::new(&bigger,saved);
    assert_eq!(picker.applied().len(),1);assert!(picker.applied().contains(&[3;32]));
    assert!(peer_preferences::decode(b"malformed",&p).is_err());
    let mut other=p.clone();other.own_key=[90;32];
    assert!(peer_preferences::decode(&bytes,&other).unwrap().is_none());
}
#[test]
fn live_catalogue_change_drops_removed_draft_identity(){
    let mut s=catalogue(4);let p=s.network_plan().unwrap();
    let mut picker=Picker::new(&p,None);picker.open();
    picker.toggle(&p,[2;32]).unwrap();
    s.apply_frame(br#"{"PeersRemoved":[3]}"#).unwrap();
    let updated=s.network_plan().unwrap();picker.update(&updated);
    assert!(!picker.applied().contains(&[3;32]));
    let selected=picker.apply(&updated).unwrap();
    assert_eq!(selected.peers.len(),2);assert_eq!(selected.generation,updated.generation);
}
#[test]
fn preferences_file_roundtrip(){
    let p=catalogue(3).network_plan().unwrap();
    let dir=std::env::temp_dir().join(format!("vita-tailnet-peer-selection-{}",std::process::id()));
    // Dedicated test directory, no access to real device preferences.
    std::fs::create_dir(&dir).unwrap();
    assert!(peer_preferences::load(&dir,&p).unwrap().is_none());
    let mut picker=Picker::new(&p,None);
    picker.open();picker.toggle(&p,[2;32]).unwrap();picker.apply(&p).unwrap();
    peer_preferences::save(&dir,picker.applied(),&p).unwrap();
    assert_eq!(peer_preferences::load(&dir,&p).unwrap().unwrap(),*picker.applied());
    picker.open();picker.toggle(&p,[3;32]).unwrap();picker.toggle(&p,[4;32]).unwrap();picker.apply(&p).unwrap();
    peer_preferences::save(&dir,picker.applied(),&p).unwrap();
    assert!(peer_preferences::load(&dir,&p).unwrap().unwrap().is_empty());
    std::fs::remove_file(dir.join("peer-selection-v1.json")).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
#[test]
fn physical_picker_navigation_and_apply_request(){
    use peer_preferences::{PickerScreen,PickerAction,CONFIRM,BACK,NEXT,PREV,DOWN,APPLY};
    let p=catalogue(14).network_plan().unwrap();
    let mut ui=PickerScreen::new(&p,None,CONFIRM);
    assert_eq!(ui.buttons(&p,CONFIRM).unwrap(),PickerAction::None);
    let press=|ui:&mut PickerScreen,b|{ui.buttons(&p,0).unwrap();ui.buttons(&p,b).unwrap()};
    assert_eq!(press(&mut ui,CONFIRM),PickerAction::Redraw);
    assert_eq!(press(&mut ui,NEXT),PickerAction::Redraw);
    assert_eq!((ui.page(),ui.row()),(1,0));
    assert_eq!(press(&mut ui,CONFIRM),PickerAction::Redraw);
    assert_eq!(press(&mut ui,DOWN),PickerAction::Redraw);
    assert_eq!(press(&mut ui,PREV),PickerAction::Redraw);
    assert_eq!((ui.page(),ui.row()),(0,1));
    assert_eq!(press(&mut ui,APPLY),PickerAction::Apply);
    assert!(ui.picker.applied().is_empty());
    assert_eq!(ui.picker.apply(&p).unwrap().peers.len(),2);
    let mut ui=PickerScreen::new(&p,None,0);
    assert_eq!(press(&mut ui,CONFIRM),PickerAction::Redraw);
    assert_eq!(press(&mut ui,BACK),PickerAction::Cancel);
    assert!(ui.picker.applied().is_empty());
    let empty=catalogue(0).network_plan().unwrap();
    let mut ui=PickerScreen::new(&empty,None,0);
    assert_eq!(ui.buttons(&empty,CONFIRM).unwrap(),PickerAction::None);
    assert_eq!((ui.page(),ui.row()),(0,0));
}
#[test]
fn renderer_data_contract(){
    use peer_preferences::{PickerScreen,PickerView,PickerRow,NEXT};
    assert_eq!(std::mem::size_of::<PickerRow>(),52);
    assert_eq!(std::mem::size_of::<PickerView>(),292);
    let p=catalogue(7).network_plan().unwrap();
    let mut screen=PickerScreen::new(&p,None,0);
    let first=screen.view(&p,true,|_|Some("Test Mac".into()));
    assert_eq!((first.count,first.pages,first.visible,first.confirm_circle),(5,2,7,1));
    assert_eq!(&first.rows[0].name[..8],b"Test Mac");
    assert_eq!(&first.rows[0].ip[..10],b"100.64.1.2");
    screen.buttons(&p,NEXT).unwrap();
    let next=screen.view(&p,false,|_|None);
    assert_eq!((next.page,next.count,next.cursor,next.confirm_circle),(1,2,0,0));
    assert_eq!(next.rows[0].name[..16],next.rows[0].ip);
    let empty=catalogue(0).network_plan().unwrap();
    let v=screen.view(&empty,true,|_|None);assert_eq!((v.count,v.pages,v.cursor),(0,1,0));
}
