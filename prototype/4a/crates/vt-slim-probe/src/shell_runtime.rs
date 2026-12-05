//! Link the hardware-tested control/data plane into a user-mode module.
//! This entry requires a dedicated initialized worker context; it must
//! never run from module_start or terminate the host process.
#[cfg(all(target_os="vita",feature="bg-c-entry"))]
#[path="bin/vt-netmap-foreground.rs"]
mod bg_foreground;

#[cfg(all(target_os="vita",feature="bg-login-enrollment"))]
#[path="bin/vt-login-foreground.rs"]
mod login_enrollment;

// Candidate C worker entry; only callable by the child after ownership and
// network admission. No display or VPN route operations.
#[cfg(all(target_os="vita",feature="bg-login-enrollment"))]
#[unsafe(no_mangle)]
pub extern "C" fn vt_bg_login_enroll(ctx:*mut std::ffi::c_void,publish:Option<extern "C" fn(*mut std::ffi::c_void,u32,*const u8,u32,*const u8,u32)->i32>,live:Option<extern "C" fn(*mut std::ffi::c_void)->i32>)->i32{
    match (publish,live){(Some(p),Some(l))=>login_enrollment::background_enroll(ctx,p,l),_=>-1}
}

#[cfg(all(target_os="vita",feature="bg-picker-handoff"))]
#[path="bin/vt-netmap-foreground.rs"]
mod picker_foreground;
#[cfg(all(target_os="vita",feature="bg-picker-handoff"))]
#[unsafe(no_mangle)]
pub extern "C" fn vt_bg_picker_run()->i32{picker_foreground::bg_picker_run()}

#[cfg(all(test,not(target_os="vita"),feature="bg-c-entry"))]
#[path="bin/support/bg_hold.rs"]
mod bg_hold;
#[cfg(all(test,not(target_os="vita"),feature="bg-c-entry"))]
mod vita {
    pub fn log(_: &str, _: bool) -> std::io::Result<()> { Ok(()) }
}

#[cfg(all(target_os="vita",feature="bg-c-entry"))]
#[unsafe(no_mangle)]
pub extern "C" fn vt_bg_run_session() -> i32 {
    bg_foreground::bg_c_run()
}
#[cfg(all(target_os="vita",feature="bg-fresh-peer-echo"))]
#[unsafe(no_mangle)]
pub extern "C" fn vt_bg_fresh_peer_session() -> i32 {
    bg_foreground::fresh_peer_run()
}
#[cfg(all(target_os="vita",feature="native-shell-runtime"))]
#[path="bin/vt-netmap-foreground.rs"]
mod foreground;

#[cfg(all(target_os="vita",feature="native-shell-runtime"))]
pub(crate) fn shell_stop_requested() -> Result<bool,std::io::Error> {
    extern "C" {fn vt_shell_poll_stop() -> i32;}
    match unsafe{vt_shell_poll_stop()} {
        0=>Ok(false),
        1=>Ok(true),
        _=>Err(std::io::Error::other("shell command unavailable")),
    }
}

#[cfg(all(target_os="vita",feature="native-shell-runtime"))]
#[unsafe(no_mangle)]
pub extern "C" fn vt_shell_run_session() -> i32 {
    match std::panic::catch_unwind(foreground::shell_run_session) {
        Ok(Ok(())) => 0,
        Ok(Err(_)) => -1,
        Err(_) => -2,
    }
}
