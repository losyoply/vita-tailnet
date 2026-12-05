fn main(){
    use std::{path::PathBuf,process::Command};
    let root=PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../core");
    if std::env::var("CARGO_CFG_TARGET_OS").unwrap()=="macos" {
        let out=PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
        let t=root.join("../../../build-baseline/turbo/core");
        let archive=root.join("../../4b305/build-host/tncore");
        assert!(archive.join("libtncore.a").is_file(),"build the native macOS tncore host fixture first");
        let mut objects=vec![];
        for f in ["config","manager","multip_peer","wire"] {
            let obj=out.join(format!("{f}.o"));
            assert!(Command::new("clang").args(["-include","unistd.h","-std=gnu11","-O2","-Wall","-Wextra","-Werror","-D_DARWIN_C_SOURCE","-DTN_SHIM_HOST","-DTN_DIAGNOSTIC","-DTN_POOL_SLOTS=4","-DTN_POOL_ITEMS=256","-DTN_HASH_SLOTS=4","-include"]).arg(t.join("include/tn_shim.h")).arg("-I").arg(t.join("include")).arg("-I").arg(t.join("shim/include")).arg("-I").arg(t.join("../third_party/openbsd/sys")).arg("-c").arg(root.join(format!("{f}.c"))).arg("-o").arg(&obj).status().unwrap().success());
            objects.push(obj);
        }
        assert!(Command::new("ar").arg("rcs").arg(out.join("libconfig.a")).args(&objects).status().unwrap().success());
        println!("cargo:rustc-link-search=native={}",out.display());
        println!("cargo:rustc-link-search=native={}",archive.display());
        println!("cargo:rerun-if-changed={}",archive.join("libtncore.a").display());
    }else{
        assert!(Command::new("make").current_dir(&root).arg("build/libconfig.a").status().unwrap().success());
        println!("cargo:rustc-link-search=native={}",root.join("build").display());
        println!("cargo:rustc-link-search=native={}",root.join("../../../build-baseline/turbo/core/build/host-mp-cookie").display());
    }
    println!("cargo:rustc-link-lib=static=config");println!("cargo:rustc-link-lib=static=tncore");println!("cargo:rustc-link-lib=pthread");
    for f in ["config.c","config.h","manager.c","manager.h","multip_peer.c","multip_peer.h","wire.c","Makefile"]{println!("cargo:rerun-if-changed={}",root.join(f).display());}
}
