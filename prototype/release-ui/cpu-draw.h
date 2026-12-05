#ifndef VT_CPU_DRAW_H
#define VT_CPU_DRAW_H
#include <stdint.h>
#include <stddef.h>
#define UI_W 960
#define UI_H 544
#define RGB(r,g,b) (0xff000000u|((uint32_t)(b)<<16)|((uint32_t)(g)<<8)|(uint32_t)(r))
static inline void cpu_rect(uint32_t *dst,int x,int y,int w,int h,uint32_t c){if(!dst||w<=0||h<=0)return;int64_t right=(int64_t)x+w,bottom=(int64_t)y+h;if(right<=0||bottom<=0||x>=UI_W||y>=UI_H)return;int l=x<0?0:x,t=y<0?0:y,r=right>UI_W?UI_W:(int)right,b=bottom>UI_H?UI_H:(int)bottom;for(int j=t;j<b;j++)for(int i=l;i<r;i++)dst[j*UI_W+i]=c;}
static inline uint32_t cpu_blend(uint32_t dst,uint32_t src,unsigned a){if(a>=255)return src|0xff000000u;unsigned b=255-a;return 0xff000000u|((((dst&255)*b+(src&255)*a+127)/255))|(((((dst>>8)&255)*b+((src>>8)&255)*a+127)/255)<<8)|(((((dst>>16)&255)*b+((src>>16)&255)*a+127)/255)<<16);}
static inline void cpu_mask(uint32_t *dst,int x,int y,const uint8_t *src,unsigned stride,unsigned w,unsigned h,uint32_t c){if(!dst||!src||w>stride||stride>64||h>64)return;for(unsigned j=0;j<h;j++)for(unsigned i=0;i<w;i++){int64_t a=(int64_t)x+i,b=(int64_t)y+j;if(a>=0&&a<UI_W&&b>=0&&b<UI_H){unsigned alpha=src[j*stride+i];if(alpha){uint32_t *p=&dst[b*UI_W+a];*p=cpu_blend(*p,c,alpha);}}}}
static inline unsigned cpu_utf8(const char **p){const unsigned char *s=(const unsigned char*)*p;unsigned c=*s;if(!c)return 0;if(c<128){++*p;return c;}unsigned n=c>=0xc2&&c<=0xdf?2:c>=0xe0&&c<=0xef?3:c>=0xf0&&c<=0xf4?4:0;if(!n){++*p;return '?';}unsigned v=c&((1u<<(7-n))-1);for(unsigned i=1;i<n;i++){if(!s[i]||(s[i]&0xc0)!=0x80){++*p;return '?';}v=(v<<6)|(s[i]&63);}*p+=n;if((n==2&&v<128)||(n==3&&v<2048)||(n==4&&v<65536)||(v>=0xd800&&v<=0xdfff)||v>0xffff)return '?';return v;}
#endif
