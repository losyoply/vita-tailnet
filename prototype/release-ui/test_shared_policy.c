#include <assert.h>
#include "shared-policy.h"
int main(void){
 const uintptr_t a=0x10000000,b=a+0x1fe000;
 assert(vt_shared_back_index(1)==0&&vt_shared_back_index(2)==1);
 assert(vt_shared_back_index(0)==-1&&vt_shared_back_index(3)==-1);
 assert(vt_shared_geometry(a,b,0x500000,960,960,544,2));
 assert(vt_shared_geometry(a,b,0x500000,960,960,544,1));
 assert(!vt_shared_geometry(a,a,0x500000,960,960,544,1));
 assert(!vt_shared_geometry(a,b,0x500000,960,960,544,0));
 assert(!vt_shared_geometry(a,b,0x300000,960,960,544,2));
 assert(!vt_shared_geometry(a,b,0x500000,1024,960,544,2));
 return 0;
}
