//! Actual Vita user-mode control-session picker. Data support requires
//! the separate network-data-ui feature and matching installed core.
use std::{ffi::CString,path::Path,process::ExitCode,time::Duration};
use ts_control::{Http2Conn,NodePublic,map::DiagnosticSession,
    peer_preferences::{self,PickerScreen,PickerAction,PickerView,BACK}};
extern "C"{
    fn vt_picker_screen_init()->i32;
    fn vt_picker_screen_draw(v:*const PickerView)->i32;
    fn vt_picker_screen_status(state:u32,count:u32,ip:*const std::ffi::c_char,circle:u32)->i32;
    fn vt_picker_buttons()->u32;
    fn vt_picker_circle()->u32;
}
#[cfg(feature="network-data-ui")]
#[path="network_data.rs"]
mod network_data;
fn check(rc:i32)->std::io::Result<()>{if rc<0{Err(std::io::Error::from_raw_os_error(rc))}else{Ok(())}}
fn status(state:u32,count:usize,ip:&str,circle:bool)->std::io::Result<()>{
    let ip=CString::new(ip).map_err(std::io::Error::other)?;
    check(unsafe{vt_picker_screen_status(state,count as u32,ip.as_ptr(),u32::from(circle))})
}
fn buttons()->u32{unsafe{vt_picker_buttons()}}
pub fn run()->ExitCode{
    if unsafe{vt_picker_screen_init()}<0{return ExitCode::FAILURE}
    let circle=unsafe{vt_picker_circle()}!=0;
    let _=status(0,0,"",circle);
    let _=super::vita::log("PICKER_UI_BEGIN",true);
    match super::vita::run(){
        Ok(())=>ExitCode::SUCCESS,
        Err(_)=>{
            let _=super::vita::log("PICKER_UI_FAIL",false);
            let _=status(3,0,"",circle);
            let mut last=buttons();
            loop{
                let b=buttons();if b&!last&BACK!=0{return ExitCode::FAILURE}
                last=b;std::thread::sleep(Duration::from_millis(40));
            }
        }
    }
}
pub fn session(conn:&mut Http2Conn,session:&mut DiagnosticSession,node:&NodePublic,
    #[cfg(feature="network-data-ui")] secret:&ts_control::NodePrivate,
    #[cfg(feature="network-data-ui")] control:std::net::Ipv4Addr,
    #[cfg(feature="network-data-ui")] disco:&ts_control::DiscoPublic,
    #[cfg(feature="network-data-ui")] logid:&str,
)->Result<(),Box<dyn std::error::Error>>{
    let dir=Path::new("ux0:data/vita-tailnet");
    let circle=unsafe{vt_picker_circle()}!=0;
    // A map may arrive split across HTTP/2 chunks. Do not expose or commit
    // an incomplete snapshot; keep the bounded control poll active.
    let mut relay_plan=loop{
        if let Ok(p)=session.network_relay_plan(){break p}
        session.poll_network(conn,node,Duration::from_millis(40))?;
        if buttons()&BACK!=0{return Ok(())}
    };
    let saved=peer_preferences::load(dir,&relay_plan.network)?;
    let mut screen=PickerScreen::new(&relay_plan.network,saved,buttons());
    let mut editing=true;
    let mut last=buttons();
    let mut dirty=true;
    let mut state=1;
    loop{
        session.poll_network(conn,node,Duration::from_millis(20))?;
        let Ok(current)=session.network_relay_plan()else{
            // Suspend editing while the map has partial frames.
            std::thread::sleep(Duration::from_millis(10));continue
        };
        if current!=relay_plan{relay_plan=current;screen.update(&relay_plan.network);dirty=true;}
        let plan=&relay_plan.network;
        let b=buttons();let edge=b&!last;last=b;
        if editing{
            match screen.buttons(plan,b).map_err(|e|std::io::Error::other(e.code()))?{
                PickerAction::Redraw|PickerAction::Capacity=>dirty=true,
                PickerAction::Cancel=>{editing=false;state=1;dirty=true;}
                PickerAction::Apply=>{
                    // Save the draft before committing; a failed save
                    // leaves the applied choice unchanged.
                    if let Some(draft)=screen.picker.editing(){peer_preferences::save(dir,draft,plan)?;}
                    let _=screen.picker.apply(plan).map_err(|e|std::io::Error::other(e.code()))?;
                    let _=relay_plan.selected(screen.picker.applied())?;
                    super::vita::log("PICKER_SELECTION_SAVED routes=untouched",false)?;
                    editing=false;state=2;dirty=true;
                }
                PickerAction::None=>{}
            }
        }else{
            if edge&BACK!=0{return Ok(())}
            #[cfg(feature="bg-picker-handoff")]
            if edge&ts_control::peer_preferences::CONFIRM!=0&&!screen.picker.applied().is_empty(){
                // Explicit confirmation persists the exact applied selection.
                // Return through the control stack before the C launcher
                // transfers the reservation and starts the child.
                let _=relay_plan.selected(screen.picker.applied())?;
                peer_preferences::save(dir,screen.picker.applied(),plan)?;
                extern "C"{fn vt_picker_request_connect();}
                unsafe{vt_picker_request_connect()};return Ok(())
            }
            #[cfg(feature="network-data-ui")]
            if edge&ts_control::peer_preferences::CONFIRM!=0&&!screen.picker.applied().is_empty(){
                let selected=relay_plan.selected(screen.picker.applied())?;
                let ip=plan.own.to_string();let count=selected.network.peers.len();
                let mut pressed=b;
                // On a failed or ambiguous cleanup return to the error
                // screen, not the idle/reconnect path.
                network_data::run(conn,session,node,secret,control,disco,logid,screen.picker.applied(),&selected,
                    |event|status(match event{
                        network_data::Event::Preparing=>5,
                        network_data::Event::Active=>6,
                        network_data::Event::Stopping=>7,
                    },count,&ip,circle),
                    ||{let next=buttons();let stop=next&!pressed&BACK!=0;pressed=next;stop}
                )?;
                last=buttons();state=1;dirty=true;
            }
            if edge&128!=0{
                screen=PickerScreen::new(plan,Some(screen.picker.applied().clone()),b);
                editing=true;dirty=true;
            }
        }
        if dirty{
            if editing{
                let v=screen.view(plan,circle,|key|session.network_display_name(key));
                check(unsafe{vt_picker_screen_draw(&v)})?;
            }else{
                let shown=if cfg!(any(feature="network-data-ui",feature="bg-picker-handoff")){8}else{state};
                status(shown,screen.picker.applied().len(),&plan.own.to_string(),circle)?;
            }
            dirty=false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
