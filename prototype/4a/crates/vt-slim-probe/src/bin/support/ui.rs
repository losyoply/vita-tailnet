//! Main-thread UI. Keep V1y's owner checks and normal stop/drain path.
//! This is deliberately single-peer UDP acceptance, not a full VPN.
use std::{cell::{Cell,RefCell},ffi::CString,process::ExitCode,time::{Duration,Instant}};
extern "C" {
    fn vt_panel_init()->i32;
    fn vt_panel_cache_active()->i32;
    fn vt_panel_draw(state:i32,detail:*const std::ffi::c_char,round:i32,verified:i32);
    fn vt_panel_buttons()->u32;
}
thread_local!{
    static LAST:Cell<u32>=const{Cell::new(0)};
    static ROUND:Cell<i32>=const{Cell::new(0)};
    static VERIFIED:Cell<bool>=const{Cell::new(false)};
    static RESTORED:Cell<bool>=const{Cell::new(false)};
    static NATIVE_STARTED:Cell<bool>=const{Cell::new(false)};
    static POLL:Cell<Option<Instant>>=const{Cell::new(None)};
    static DEFER:Cell<bool>=const{Cell::new(false)};
    static BUFFER:RefCell<Vec<String>>=const{RefCell::new(Vec::new())};
}
// No synchronous filesystem writes while the native worker needs the
// main thread to service route requests. Diagnostics are bounded, then
// flushed after the session ends (without repeating UI side effects).
pub fn defer_log(s:&str)->bool{
    if s=="NATIVE_MODULES_LOADED"{DEFER.with(|d|d.set(true))}
    if !DEFER.with(|d|d.get()){return false}
    BUFFER.with(|b|{let mut b=b.borrow_mut();if b.len()<256&&s.len()<1024{b.push(s.to_owned())}});
    true
}
fn flush_log(){
    DEFER.with(|d|d.set(false));
    BUFFER.with(|b|for s in b.borrow_mut().drain(..){let _=super::vita::write_log(&s,false);});
}
fn draw(state:i32,s:&str){
    let safe:String=s.chars().filter(|c|c.is_ascii_alphanumeric()||" .:_-/=".contains(*c)).take(86).collect();
    if let Ok(c)=CString::new(safe){unsafe{vt_panel_draw(state,c.as_ptr(),ROUND.with(|x|x.get()),i32::from(VERIFIED.with(|x|x.get())))}}
}
fn edge()->u32{
    let b=unsafe{vt_panel_buttons()};LAST.with(|x|b&!x.replace(b))
}
pub fn milestone(s:&str){
    if s=="NATIVE_STARTED"{NATIVE_STARTED.with(|x|x.set(true));}
    if s=="NATIVE_ROUTE_RESTORED"{RESTORED.with(|x|x.set(true));}
    if s=="NATIVE_UDP_ECHO_3"{VERIFIED.with(|x|x.set(true));draw(2,"Connected - optional peer traffic verified");return}
    if s=="NATIVE_LINK_ACTIVE"{LAST.with(|x|x.set(unsafe{vt_panel_buttons()}));POLL.with(|x|x.set(None));draw(2,"Connected");return}
    if s=="NATIVE_DRAIN_BEGIN"||s=="NATIVE_ROUTE_RESTORED"{draw(3,s);return}
    if matches!(s,"NET_READY"|"EXISTING_IDENTITY_READY"|"CONTROL_KEY_OK"|"CONTROL_UPGRADE_OK"|"CONTROL_NOISE_OK"|"HTTP2_OPEN"|"REGISTER_AUTHORIZED"|"NETMAP_REQUEST"|"WG_TARGET_MAP_VERIFIED"|"DERP_NOTE_PREFERRED_SENT"|"HOME_DERP_UPDATE_ACK"|"CONTROL_STREAM_RETAINED"|"NATIVE_PLAN_VERIFIED"|"NATIVE_REQUEST_READY") {draw(1,s);}
}
pub fn stop_requested()->bool{
    let now=Instant::now();
    if POLL.with(|x|x.get().is_some_and(|t|now.duration_since(t)<Duration::from_millis(50))){return false}
    POLL.with(|x|x.set(Some(now)));
    if edge()&2!=0{draw(3,"Disconnecting - restoring routes");true}else{false}
}
pub fn run()->ExitCode{
    // Keep the SDK network startup ahead of graphical/AppUtil allocation,
    // as in the hardware-proven foreground control program. The SDK marks
    // its init attempted even on failure; never retry it in this process.
    let init=super::vita::init_ui_net();
    if unsafe{vt_panel_init()}<0{return ExitCode::FAILURE}
    let cache=unsafe{vt_panel_cache_active()};
    draw(0,"Press confirm to connect");
    let _=super::vita::log("UI_BEGIN",true);
    let _=super::vita::log(&format!("UI_NET_INIT_RC {:08x}",init.as_ref().err().and_then(|e|e.raw_os_error()).unwrap_or(0) as u32),false);
    let _=super::vita::log(&format!("UI_CACHE_RC {:08x}",cache as u32),false);
    if cache<0{draw(4,"UI frame allocation failed");return wait_exit()}
    loop{
        let b=edge();
        if b&2!=0{
            return ExitCode::SUCCESS
        }
        if b&1!=0{
            if init.is_err(){
                let _=super::vita::log("UI_NET_INIT_FAILED",false);
                draw(4,"Network initialization failed - reopen app");
                return wait_exit();
            }
            ROUND.with(|r|r.set(r.get().saturating_add(1)));
            VERIFIED.with(|x|x.set(false));RESTORED.with(|x|x.set(false));NATIVE_STARTED.with(|x|x.set(false));
            draw(1,"Connecting...");
            let result=super::vita::run_session();
            flush_log();
            LAST.with(|x|x.set(unsafe{vt_panel_buttons()}));
            if result.is_ok()&&RESTORED.with(|x|x.get()){
                draw(0,"Disconnected - routes restored. Confirm to reconnect.");
            }else{
                let _=super::vita::log("UI_SESSION_FAILED",false);
                if !NATIVE_STARTED.with(|x|x.get()){
                    draw(0,"Retry connection");
                    continue;
                }
                draw(4,if RESTORED.with(|x|x.get()){"Session failed - routes restored but retirement unverified"}else{"Session failed - route state not verified. Exit only."});
                return wait_exit()
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
fn wait_exit()->ExitCode{
    LAST.with(|x|x.set(unsafe{vt_panel_buttons()}));
    loop{if edge()&2!=0{return ExitCode::FAILURE}std::thread::sleep(Duration::from_millis(50))}
}
