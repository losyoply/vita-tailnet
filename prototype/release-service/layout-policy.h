#ifndef VT_LAYOUT_POLICY_H
#define VT_LAYOUT_POLICY_H
#include <string.h>
/* 0=absent, 1=valid regular file, -1=unknown or malformed. Never overwrite. */
static inline int layout_pair_ok(int old,int next){return old>=0&&next>=0&&!(old&&next);}
static inline int layout_epoch_name(const char *name,const char *base){size_t n=strlen(base);if(strncmp(name,base,n)||name[n]!='.'||strlen(name+n+1)!=8)return 0;unsigned last=0;for(unsigned i=0;i<8;i++){char c=name[n+1+i];if(c>='0'&&c<='9')last=(unsigned)(c-'0');else if(c>='A'&&c<='F')last=(unsigned)(c-'A'+10);else return 0;}return (last&7u)==6u;}
#endif
