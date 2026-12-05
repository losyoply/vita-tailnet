#include "cpu-draw.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
int main(void){uint32_t *mem=malloc((UI_W*UI_H+2)*4);assert(mem);uint32_t *p=mem+1;mem[0]=mem[UI_W*UI_H+1]=0xabcdef12;uint8_t mask[4096];for(unsigned i=0;i<4096;i++)mask[i]=i;for(int i=0;i<10000;i++){int x=(i*37)%1200-120,y=(i*17)%800-120;cpu_rect(p,x,y,80,90,RGB(20,20,20));cpu_mask(p,x,y,mask,64,64,64,RGB(255,255,255));assert(mem[0]==0xabcdef12&&mem[UI_W*UI_H+1]==0xabcdef12);}const char *s="A裝置\xf0\x9f\x98\x80";assert(cpu_utf8(&s)=='A'&&cpu_utf8(&s)==0x88dd&&cpu_utf8(&s)==0x7f6e&&cpu_utf8(&s)=='?'&&!cpu_utf8(&s));free(mem);puts("CPU_DRAW_PASS 10000 clipped draw cases");}
