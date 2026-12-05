#ifndef VT_CPU_SCREEN_H
#define VT_CPU_SCREEN_H
#include <psp2/display.h>
#include <psp2/kernel/sysmem.h>
#include <psp2/pvf.h>
#include <psp2/io/fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cpu-draw.h"
#include "data-layout.h"
#ifdef VT_RELEASE_PARENT
#include "ui-progress.h"
#else
#define UI_PROGRESS(stage) ((void)0)
#endif
/* No GXM contexts, shaders, texture atlas, GPU draws or libvita2d. */
static SceUID screen_block=-1;
static uint32_t *screen_frames,*screen_pixels;
static unsigned screen_next;
static unsigned screen_count=2;
static ScePvfLibId screen_lib;
static ScePvfFontId screen_fonts[2];
#ifdef VT_RELEASE_PARENT
/* Background-capable parent has a tighter foreground memory budget.
 * Use the same 2 MiB uncached scanout as the accepted BG launcher. */
enum { SCREEN_WORDS=2*1024*1024/4, GLYPH_N=64, GLYPH_STRIDE=64 };
unsigned int _newlib_heap_size_user=512*1024;
#else
enum { SCREEN_WORDS=2*1024*1024/4, GLYPH_N=256, GLYPH_STRIDE=64 };
#endif
_Static_assert(UI_W*UI_H<=SCREEN_WORDS,"scanout fits allocation");
typedef struct {unsigned code,size,valid,w,h;int left,top,advance;uint8_t mask[GLYPH_STRIDE*GLYPH_STRIDE];} CpuGlyph;
static CpuGlyph glyph_cache[GLYPH_N];
static void screen_log(const char *stage,int rc){char b[96];int n=snprintf(b,sizeof b,"%s=0x%08X\n",stage,(unsigned)rc);SceUID fd=sceIoOpen(VT_UI_LOG,SCE_O_WRONLY|SCE_O_CREAT|SCE_O_APPEND,0666);if(fd>=0){if(n>0&&n<(int)sizeof b)(void)sceIoWrite(fd,b,n);sceIoClose(fd);}}
#ifdef VT_SHARED_FB_UI
#include "shared-present.h"
#endif
#ifdef VT_GXM_HANDOFF_PROBE
#include "gxm-handoff-probe.h"
#endif
#ifdef VT_UI_RESUME_REBIND
#include "resume-event.h"
#endif
static void *font_alloc(void *u,ScePvfU32 n){(void)u;return malloc(n);}
static void *font_realloc(void *u,void *p,ScePvfU32 n){(void)u;return realloc(p,n);}
static void font_free(void *u,void *p){(void)u;free(p);}
static int screen_init(void){
 screen_log("start",0);
#ifdef VT_RELEASE_PARENT
 SceKernelFreeMemorySizeInfo mem={.size=sizeof mem};int mr=sceKernelGetFreeMemorySize(&mem);screen_log("free_rc",mr);if(mr>=0){screen_log("free_user",mem.size_user);screen_log("free_cdram",mem.size_cdram);screen_log("free_phycont",mem.size_phycont);}
 screen_count=1;screen_block=sceKernelAllocMemBlock("vt_ui_cpu_ram",SCE_KERNEL_MEMBLOCK_TYPE_USER_RW_UNCACHE,2*1024*1024,NULL);screen_log("single_ram",screen_block);
 if(screen_block<0){screen_block=sceKernelAllocMemBlock("vt_ui_cpu",SCE_KERNEL_MEMBLOCK_TYPE_USER_CDRAM_RW,2*1024*1024,NULL);screen_log("single_cdram",screen_block);}
#else
 screen_block=sceKernelAllocMemBlock("vt_ui_cpu",SCE_KERNEL_MEMBLOCK_TYPE_USER_CDRAM_RW,4*1024*1024,NULL);screen_log("cdram",screen_block);if(screen_block<0){screen_block=sceKernelAllocMemBlock("vt_ui_cpu_ram",SCE_KERNEL_MEMBLOCK_TYPE_USER_RW_UNCACHE,4*1024*1024,NULL);screen_log("ram",screen_block);}
#endif
 if(screen_block<0)return 0;
 int rc=sceKernelGetMemBlockBase(screen_block,(void**)&screen_frames);screen_log("base",rc);if(rc<0||!screen_frames)return 0;ScePvfInitRec cfg={.maxNumFonts=2,.allocFunc=font_alloc,.reallocFunc=font_realloc,.freeFunc=font_free};ScePvfError err=0;screen_lib=scePvfNewLib(&cfg,&err);screen_log("fontlib",err);if(!screen_lib||err)return 0;rc=scePvfSetEM(screen_lib,72.0f/(10.125f*128.0f));screen_log("em",rc);rc=scePvfSetResolution(screen_lib,128.0f,128.0f);screen_log("resolution",rc);for(unsigned i=0;i<2;i++){ScePvfFontStyleInfo style={0};style.languageCode=i?SCE_PVF_LANGUAGE_C:SCE_PVF_LANGUAGE_LATIN;ScePvfFontIndex idx=scePvfFindOptimumFont(screen_lib,&style,&err);screen_log("find_font",idx);if(err||idx<0)return 0;screen_fonts[i]=scePvfOpen(screen_lib,idx,SCE_PVF_FILEBASEDSTREAM,&err);screen_log("open_font",err);if(err||!screen_fonts[i])return 0;}screen_log("ready",1);return 1;}
static void screen_begin(uint32_t c){screen_pixels=screen_frames+screen_next*SCREEN_WORDS;cpu_rect(screen_pixels,0,0,UI_W,UI_H,c);}
static int screen_present(void){
#ifdef VT_SHARED_FB_UI
 static unsigned attempted;if(!attempted){attempted=1;shared_start();}if(screen_shared>=0)return shared_submit(screen_pixels);
#endif
 static int last=-1;SceDisplayFrameBuf f={sizeof f,screen_pixels,UI_W,SCE_DISPLAY_PIXELFORMAT_A8B8G8R8,UI_W,UI_H};UI_PROGRESS(UP_SUBMIT);int rc=sceDisplaySetFrameBuf(&f,SCE_DISPLAY_SETBUF_NEXTFRAME);if(last!=rc){screen_log("present",rc);last=rc;}if(rc<0)return 0;UI_PROGRESS(UP_VBLANK);rc=sceDisplayWaitVblankStart();if(rc<0){screen_log("vblank",rc);return 0;}if(screen_count==2)screen_next^=1;
#ifdef VT_UI_RESUME_REBIND
 ui_resume_presented=1;
#endif
 return 1;}
#ifdef VT_UI_RESUME_REBIND
/* One explicit detach/rebind on the observed lifecycle event, not a
 * periodic redraw. NULL is the documented display-disable operation.
 * Keep the original canvas alive and always try restoring it, even
 * when detach fails. Never touch an unowned/shared buffer or SceShell. */
static void screen_resume_rebind(void){
 if(!ui_resume_presented||!screen_pixels)return;
 SceDisplayFrameBuf f={.size=sizeof f};
 int rc=sceDisplayGetFrameBuf(&f,SCE_DISPLAY_SETBUF_IMMEDIATE);
 screen_log("resume_before_get",rc);
 if(rc==0)screen_log("resume_before_own",f.base==screen_pixels);
 rc=sceDisplaySetFrameBuf(NULL,SCE_DISPLAY_SETBUF_NEXTFRAME);
 screen_log("resume_detach",rc);
 if(rc==0)screen_log("resume_detach_wait",sceDisplayWaitVblankStart());
 int restored=screen_present();
 screen_log("resume_rebind",restored);
 f=(SceDisplayFrameBuf){.size=sizeof f};
 rc=sceDisplayGetFrameBuf(&f,SCE_DISPLAY_SETBUF_IMMEDIATE);
 screen_log("resume_after_get",rc);
 if(rc==0)screen_log("resume_after_own",f.base==screen_pixels);
}
#endif
static int screen_dirty_present(void){
#ifdef VT_SHARED_FB_UI
 if(screen_shared>=0)return shared_submit(screen_pixels);
#endif
 return 1;
}
static void screen_close(void){
#ifdef VT_SHARED_FB_UI
 if(!shared_failed)shared_shutdown();
#endif
 for(unsigned i=0;i<2;i++){if(screen_fonts[i])scePvfClose(screen_fonts[i]);}
 if(screen_lib)scePvfDoneLib(screen_lib);/* Scanout memory belongs to the process and is reclaimed on exit. Do not free a currently displayed buffer. */}
static CpuGlyph *screen_glyph(unsigned code,unsigned size){unsigned idx=(code*2654435761u+size*97u)&(GLYPH_N-1);CpuGlyph *g=&glyph_cache[idx];if(g->valid&&g->code==code&&g->size==size)return g;memset(g,0,sizeof *g);g->valid=1;g->code=code;g->size=size;g->advance=(int)size/2+1;ScePvfFontId f=screen_fonts[code>=0x2e80];float pt=10.125f*(float)size/18.0f;if(scePvfSetCharSize(f,pt,pt)<0)return g;ScePvfCharInfo info={0};ScePvfIrect r={0};if(scePvfGetCharInfo(f,code,&info)<0||scePvfGetCharImageRect(f,code,&r)<0)return g;if(info.glyphMetrics.horizontalAdvance64>0&&info.glyphMetrics.horizontalAdvance64<=64*64)g->advance=(info.glyphMetrics.horizontalAdvance64+32)/64;if(!r.width||!r.height||r.width>60||r.height>60)return g;int bx=info.glyphMetrics.horizontalBearingX64,by=info.glyphMetrics.horizontalBearingY64;if(bx< -4096||bx>4096||by< -4096||by>4096)return g;g->left=bx>>6;g->top=by>>6;ScePvfUserImageBufferRec image={.pixelFormat=SCE_PVF_USERIMAGE_DIRECT8,.xPos64=64-bx,.yPos64=64+by,.rect={GLYPH_STRIDE,GLYPH_STRIDE},.bytesPerLine=GLYPH_STRIDE,.buffer=g->mask};if(scePvfGetCharGlyphImage_Clip(f,code,&image,0,0,GLYPH_STRIDE,GLYPH_STRIDE)<0)return g;g->w=r.width+2;g->h=r.height+2;return g;}
static int screen_text(int x,int y,float scale,uint32_t c,const char *s,int draw){unsigned size=(unsigned)(18.0f*scale+.5f);if(size<8)size=8;if(size>32)size=32;int start=x;for(unsigned n=0;*s&&n<128;n++){unsigned code=cpu_utf8(&s);CpuGlyph *g=screen_glyph(code,size);if(draw&&g->w&&g->h)cpu_mask(screen_pixels,x+g->left-1,y-g->top-1,g->mask,GLYPH_STRIDE,g->w,g->h,c);x+=g->advance;if(x-start>UI_W)break;}return x-start;}
#endif
