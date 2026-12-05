/* Compile-time ABI/linkage check; not a fake running VPN backend. */
#include "ui-files.h"
int vt_service_files_init(ServiceFiles *f){return sf_init(f);}
int vt_service_files_tick(ServiceFiles *f,ReleaseRunner *r,const UiPeer *p,unsigned n,CtSelect apply,void *ctx){return sf_tick(f,r,p,n,apply,ctx);}
