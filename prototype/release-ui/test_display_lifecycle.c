#include "display-lifecycle.h"
#include <assert.h>
#include <stdio.h>
int main(void){DisplayLife d={0};dl_tick(&d,100);dl_tick(&d,20100);assert(!d.needs_frame);dl_tick(&d,1000000);assert(d.needs_frame);dl_presented(&d,1);assert(!d.needs_frame);dl_overlay(&d,1);assert(!d.needs_frame);dl_overlay(&d,0);assert(d.needs_frame);dl_presented(&d,0);assert(d.needs_frame);dl_presented(&d,1);dl_resume(&d);assert(d.needs_frame);assert(dl_probe_due(&d,1000000));assert(!dl_probe_due(&d,1100000));assert(dl_probe_due(&d,1250000));puts("DISPLAY_LIFECYCLE_PASS");}
