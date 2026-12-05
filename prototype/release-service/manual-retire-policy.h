#ifndef VT_MANUAL_RETIRE_POLICY_H
#define VT_MANUAL_RETIRE_POLICY_H
#include <stdint.h>
/* Data admission and cleanup admission are separate. Cleanup is restricted
 * to the current owner and exact native/shell generation. */
static inline int mr95_cleanup(int requested,int owner,int native,int expected_native,int shell,int expected_shell){
 return requested&&owner&&native>=0&&shell>=0&&native==expected_native&&shell==expected_shell;
}
static inline int mr95_parked(int owner,int same_epoch,int drained,int armed,int changed,int attempted,int unsafe,int alias,int heartbeat){
 return owner&&same_epoch&&drained&&!armed&&!changed&&!attempted&&!unsafe&&alias&&heartbeat;
}
enum { MR95_RUN,MR95_RETIRE,MR95_PARK,MR95_BLOCK };
static inline unsigned mr95_lease(int live,unsigned state,int empty,int unsafe){
 if(unsafe)return MR95_BLOCK;
 if(live)return MR95_RUN;
 if(state==2||state==3)return MR95_RETIRE;
 if((state==0||state==5)&&empty)return MR95_PARK;
 return MR95_BLOCK;
}
#endif
