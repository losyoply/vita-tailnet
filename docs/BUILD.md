# Build checkpoint (not yet a clean-clone build)

The frozen 01.37 package was assembled using matched 01.36 artifacts with only the parent eboot and version SFOs changed. See 01.37-manifest.json. Source paths retain the existing layout to avoid changing the accepted implementation. The active native source is prototype/native-sleep-isolated/generated-bg91-simple-owner; the UI is prototype/release-ui (VT_LAYOUT_V2=ON, VT_SERVICE_CLI=ON, VT_SIMPLE_OWNER=ON); Rust workspace is prototype/4a; core is prototype/4b413. The native source generator uses generated-bg91-layout-v2 and service-lifecycle helpers.

Toolchain: VitaSDK arm-vita-eabi GCC 15.2, Rust nightly 2026-06-01 with build-std, armv7-sony-vita-newlibeabihf; DolceSDK bootparam creation for parent 0x1000 KB and child 0x2000 KB / attribute 0x03. Recreate generated stubs, ARM archives, original project assets and bootparams locally; no SDK bundles or private binaries are supplied. Some legacy build scripts reference local build intermediates and earlier experiments not in this snapshot. Do not run these directly as a clean-build recipe. A reproducible clean-clone build and distribution audit must precede publishing the VPK.

The source checkpoint does not change device state or install anything.
