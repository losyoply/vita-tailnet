#ifndef VT_RETIRE_PROOF_H
#define VT_RETIRE_PROOF_H
#include "../4b354/session.h"
#include "../4b35a/worker_join.h"
/* Collect only observations this build can actually make. In particular
 * software drain and fresh TX empty do not establish firmware RX drain. */
static inline unsigned rp_idle(unsigned proof,int restored,int quiet,int idle,int fault,int uncertain){
 if(restored&&quiet&&idle&&!fault&&!uncertain)proof|=VS_IDLE;
 return proof;
}
static inline int rp_join(VSession *s,const WorkerJoin *j){
 if(!s||!j||vs_state(s)!=VS_RETAINED||wj_state(j)!=WJ_JOINED||j->uid!=-1||j->result!=0)return ESTALE;
 s->proof|=VS_WORKER_END;
 /* This diagnostic build deliberately cannot advertise reusable. */
 return 0;
}
#endif
