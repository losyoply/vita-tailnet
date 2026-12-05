#ifndef VT_DATA_LAYOUT_H
#define VT_DATA_LAYOUT_H
#ifdef VT_LAYOUT_V2
#define VT_ROOT "ux0:data/VitaTailnet"
#define VT_FILE(name) VT_ROOT "/" name
#define VT_RUNTIME(name) VT_ROOT "/runtime/" name
#define VT_CONTROL_DIR VT_ROOT "/control"
#else
#define VT_FILE(name) "ux0:data/" name
#define VT_RUNTIME(name) "ux0:data/" name
#define VT_CONTROL_DIR "ux0:data/VitaTailnet-control"
#endif
#define VT_IDENTITY VT_FILE("vt-login-identity-v1.bin")
#ifdef VT_STANDALONE_UI
#define VT_UI_LOG VT_FILE("probe/standalone-ui.txt")
#else
#define VT_UI_LOG VT_FILE("vita-tailnet-ui-cpu84.txt")
#endif
#endif
