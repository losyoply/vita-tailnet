#include "tx_wake.h"
#include <assert.h>
#include <stdio.h>
/* Exhaust the meaningful positions of a notification relative to the
 * empty check, including delayed consumption/backpressure. */
int main(void){unsigned cases=0;for(unsigned before=0;before<2;before++)for(unsigned during=0;during<2;during++)for(unsigned after=0;after<2;after++)for(unsigned frames=0;frames<8;frames++)for(unsigned pause=0;pause<8;pause++){
 TxWake w;uint32_t k=7;tw_start(&w,k);assert(tw_begin(&w,k)==TW_PULL);assert(!tw_end(&w,k,0));assert(tw_observed_empty(&w,k));assert(tw_begin(&w,k)==TW_WAIT);
 k+=before;for(unsigned j=0;j<pause;j++)assert(tw_observed_empty(&w,k)==!before);if(!before)k++;
 assert(tw_begin(&w,k)==TW_PULL);for(unsigned j=0;j<frames;j++){assert(!tw_end(&w,k,1));assert(!tw_observed_empty(&w,k));assert(tw_begin(&w,k)==TW_PULL);}
 k+=during;assert(!tw_end(&w,k,0));k+=after;assert(tw_observed_empty(&w,k)==!(during||after));if(during||after){assert(tw_begin(&w,k)==TW_PULL);assert(!tw_end(&w,k,0));}
 assert(tw_observed_empty(&w,k));assert(tw_begin(&w,k)==TW_WAIT);cases++;
 }TxWake w;tw_start(&w,UINT32_MAX);assert(tw_begin(&w,UINT32_MAX)==TW_PULL);assert(tw_end(&w,0,0)==TW_FAIL);assert(!tw_observed_empty(&w,0));tw_start(&w,1);assert(tw_begin(&w,1)==TW_PULL);assert(tw_end(&w,1,-1)==TW_FAIL);assert(tw_begin(&w,2)==TW_FAIL);tw_start(&w,1);assert(tw_begin(&w,1)==TW_PULL);assert(tw_begin(&w,1)==TW_FAIL);assert(!tw_observed_empty(&w,1));printf("TX_WAKE_PASS %u notification/backpressure cases; failure and wrap quarantine\n",cases);return 0;}
