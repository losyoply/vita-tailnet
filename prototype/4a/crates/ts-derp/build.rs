fn main() {
    #[cfg(feature="native-bridge-host-test")]
    {
        assert_ne!(std::env::var("CARGO_CFG_TARGET_OS").unwrap(),"vita", "host fixture must never be installed on Vita");
        let base=std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        let pump=base.join("../../../4b309");
        let fixture=base.join("../../../4b338/pump_fixture.c");
        println!("cargo:rerun-if-changed={}",pump.join("user.c").display());
        println!("cargo:rerun-if-changed={}",pump.join("user.h").display());
        println!("cargo:rerun-if-changed={}",fixture.display());
        cc::Build::new().include(&pump).file(pump.join("user.c")).file(fixture).warnings_into_errors(true).compile("vt_native_bridge_fixture");
    }
}
