#include "installer/install.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 char out[2048];size_t n=0;
 const char *a="*KERNEL\nur0:tai/vakern.skprx\nur0:tai/vt-tailnet-native-v3bg15.skprx\n*main\nur0:tai/henkaku.suprx\n*ALL\nur0:tai/example.suprx\n";
 const char *b="*KERNEL\nur0:tai/vakern.skprx\n" VT_TARGET "\n*main\nur0:tai/henkaku.suprx\n*ALL\nur0:tai/example.suprx\n";
 assert(vi_plan(a,strlen(a),out,sizeof out,&n)==1&&n==strlen(b)&&!memcmp(out,b,n));
 assert(vi_plan(b,strlen(b),out,sizeof out,&n)==0);
 assert(!strcmp(VT_TARGET,"ur0:tai/vt-tailnet-native-v3bg25.skprx"));
 assert(!strcmp(VT_REPORTER,"ur0:tai/vt-tailnet-wake-v3bg17.suprx"));
 (void)vi_install;puts("ABI_ONLY_INSTALL_PLAN_PASS");return 0;
}
