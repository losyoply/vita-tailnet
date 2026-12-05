fn main() {
    if std::env::var_os("CARGO_FEATURE_NETWORK_PICKER_UI").is_some() && std::env::var("CARGO_CFG_TARGET_OS").unwrap()=="vita" {
        use std::{path::PathBuf,process::Command};
        let base=PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../../../4b387");
        let out=PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
        for name in ["picker_panel","vita_buttons","vita_screen"] {
            let src=base.join(format!("{name}.c"));let obj=out.join(format!("{name}.o"));
            assert!(Command::new("arm-vita-eabi-gcc").args(["-std=gnu11","-O2","-Wall","-Wextra","-Werror","-c"]).arg(&src).arg("-o").arg(&obj).status().unwrap().success());
            println!("cargo:rustc-link-arg-bin=vt-netmap-foreground={}",obj.display());
            println!("cargo:rerun-if-changed={}",src.display());
        }
        for stub in ["SceDisplay_stub","SceCtrl_stub","SceLibKernel_stub","SceAppUtil_stub"]{println!("cargo:rustc-link-arg-bin=vt-netmap-foreground=-l{stub}");}
        for name in ["glyphs.h","picker_panel.h","../4b378/buttons.h"]{println!("cargo:rerun-if-changed={}",base.join(name).display());}
    }
    if std::env::var_os("CARGO_FEATURE_NATIVE_UI").is_some() && std::env::var("CARGO_CFG_TARGET_OS").unwrap()=="vita" {
        use std::{path::PathBuf,process::Command};
        let base=PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../../../4b379");
        let out=PathBuf::from(std::env::var_os("OUT_DIR").unwrap());let obj=out.join("panel.o");
        let sdk=PathBuf::from(std::env::var_os("VITASDK").unwrap());
        assert!(Command::new("arm-vita-eabi-gcc").args(["-std=gnu11","-O2","-Wall","-Wextra","-Werror","-I"]).arg(sdk.join("share/gcc-arm-vita-eabi/samples/common")).arg("-c").arg(base.join("panel.c")).arg("-o").arg(&obj).status().unwrap().success());
        println!("cargo:rustc-link-arg-bin=vt-netmap-foreground={}",obj.display());
        for stub in ["SceDisplay_stub","SceCtrl_stub","SceLibKernel_stub","SceNetPs_stub","SceNet_stub","SceAppUtil_stub","SceIofilemgr_stub"]{println!("cargo:rustc-link-arg-bin=vt-netmap-foreground=-l{stub}");}
        println!("cargo:rerun-if-changed={}",base.join("panel.c").display());
        println!("cargo:rerun-if-changed={}",base.join("../4b378/buttons.h").display());
    }
    if std::env::var_os("CARGO_FEATURE_SHELL_MEMORY_PROBE").is_some() && std::env::var("CARGO_CFG_TARGET_OS").unwrap()=="vita" {
        use std::{path::PathBuf,process::Command};
        let src=PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../../../4b371/probe_loader.c");
        let out=PathBuf::from(std::env::var_os("OUT_DIR").unwrap());let obj=out.join("probe_loader.o");let lib=out.join("libvt_shell_probe.a");
        assert!(Command::new("arm-vita-eabi-gcc").args(["-std=gnu11","-O2","-Wall","-Wextra","-Werror","-c"]).arg(&src).arg("-o").arg(&obj).status().unwrap().success());
        assert!(Command::new("arm-vita-eabi-ar").arg("rcs").arg(&lib).arg(&obj).status().unwrap().success());
        println!("cargo:rerun-if-changed={}",src.display());println!("cargo:rustc-link-search=native={}",out.display());
        println!("cargo:rustc-link-lib=static=vt_shell_probe");println!("cargo:rustc-link-lib=static=taihen_stub");println!("cargo:rustc-link-lib=static=SceAppMgr_stub");println!("cargo:rustc-link-lib=static=SceLibKernel_stub");
        // This package also has a staticlib target; link the probe
        // explicitly into the foreground executable, not only the lib.
        println!("cargo:rustc-link-arg-bin=vt-netmap-foreground={}",lib.display());
        for stub in ["taihen_stub","SceAppMgr_stub","SceLibKernel_stub"] {println!("cargo:rustc-link-arg-bin=vt-netmap-foreground=-l{stub}");}
    }
    if std::env::var_os("CARGO_FEATURE_NATIVE_FIRST").is_some() && std::env::var_os("CARGO_FEATURE_NATIVE_PRELOADED").is_none() && std::env::var("CARGO_CFG_TARGET_OS").unwrap()=="vita" {
        use std::{path::PathBuf,process::Command};
        let src=PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../../../4b348/loader.c");
        let out=PathBuf::from(std::env::var_os("OUT_DIR").unwrap());let obj=out.join("loader.o");let lib=out.join("libvt_dynamic_loader.a");
        assert!(Command::new("arm-vita-eabi-gcc").args(["-std=gnu11","-O2","-Wall","-Wextra","-Werror","-c"]).arg(&src).arg("-o").arg(&obj).status().unwrap().success());
        assert!(Command::new("arm-vita-eabi-ar").arg("rcs").arg(&lib).arg(&obj).status().unwrap().success());
        println!("cargo:rerun-if-changed={}",src.display());println!("cargo:rustc-link-search=native={}",out.display());println!("cargo:rustc-link-lib=static=vt_dynamic_loader");
        println!("cargo:rustc-link-lib=static=taihen_stub");
        println!("cargo:rustc-link-lib=static=SceLibKernel_stub");
    }
    if std::env::var_os("CARGO_FEATURE_NATIVE_PRELOADED").is_some() && std::env::var("CARGO_CFG_TARGET_OS").unwrap()=="vita" {
        println!("cargo:rustc-link-lib=static=SceLibKernel_stub");
    }
    if std::env::var_os("CARGO_FEATURE_NATIVE_FIRST").is_some() && std::env::var("CARGO_CFG_TARGET_OS").unwrap()=="vita" {
        use std::{path::PathBuf,process::Command};
        let src=PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../../../4b350/udp.c");
        let out=PathBuf::from(std::env::var_os("OUT_DIR").unwrap());let obj=out.join("native_udp.o");let lib=out.join("libvt_native_udp.a");
        let port=if std::env::var_os("CARGO_FEATURE_NATIVE_PORT6001").is_some(){"-DVT_NATIVE_PORT=6001"}else{"-DVT_NATIVE_PORT=49364"};
        assert!(Command::new("arm-vita-eabi-gcc").args(["-std=gnu11","-O2","-Wall","-Wextra","-Werror",port,"-c"]).arg(&src).arg("-o").arg(&obj).status().unwrap().success());
        assert!(Command::new("arm-vita-eabi-ar").arg("rcs").arg(&lib).arg(&obj).status().unwrap().success());
        println!("cargo:rerun-if-changed={}",src.display());println!("cargo:rustc-link-search=native={}",out.display());println!("cargo:rustc-link-lib=static=vt_native_udp");
        if std::env::var_os("CARGO_FEATURE_NATIVE_UI").is_some(){
            println!("cargo:rustc-link-arg-bin=vt-netmap-foreground={}",lib.display());
            println!("cargo:rustc-link-arg-bin=vt-netmap-foreground=-lSceNetPs_stub");
            println!("cargo:rustc-link-arg-bin=vt-netmap-foreground=-lSceNet_stub");
        }
        println!("cargo:rustc-link-lib=static=SceNetPs_stub");println!("cargo:rustc-link-lib=static=SceNet_stub");
    }
    if std::env::var_os("CARGO_FEATURE_ROUTE_PREFLIGHT").is_none() || std::env::var("CARGO_CFG_TARGET_OS").unwrap()!="vita" {return}
    use std::{path::PathBuf,process::Command};
    let base=PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../../../4b33d");
    let out=PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let src=base.join("vita_preflight.c");let obj=out.join("vita_preflight.o");let lib=out.join("libvt_route_preflight.a");
    assert!(Command::new("arm-vita-eabi-gcc").args(["-std=gnu11","-O2","-Wall","-Wextra","-Werror","-c"]).arg(&src).arg("-o").arg(&obj).status().unwrap().success());
    assert!(Command::new("arm-vita-eabi-ar").arg("rcs").arg(&lib).arg(&obj).status().unwrap().success());
    println!("cargo:rustc-link-search=native={}",out.display());
    println!("cargo:rustc-link-lib=static=vt_route_preflight");
    println!("cargo:rustc-link-lib=static=SceNetPs_stub");
    println!("cargo:rustc-link-lib=static=SceLibKernel_stub");
    for f in ["vita_preflight.c","route_preflight.h","../4b30a/route-proof.h","../4b2f2/route-detail.h","../4b2f2/route-read.h","../4b2f2/index-list.h"] {println!("cargo:rerun-if-changed={}",base.join(f).display());}
}
