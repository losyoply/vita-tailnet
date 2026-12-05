#ifndef VT_THREAD_EPOCH_H
#define VT_THREAD_EPOCH_H
#define TE_CAP 32
typedef struct {int main_id,epoch;int ids[TE_CAP];} ThreadEpoch;
/* Caller serializes all mutations. Require actual deletion, not merely
 * a requested stop, or a worker's own claim that it is finished. */
static inline int te_find(const ThreadEpoch *s,int id){
 if(id<=0)return -1;
 for(int i=0;i<TE_CAP;i++)if(s->ids[i]==id)return i;
 return -1;
}
static inline int te_slot(const ThreadEpoch *s){for(int i=0;i<TE_CAP;i++)if(!s->ids[i])return i;return -1;}
static inline int te_empty(const ThreadEpoch *s){for(int i=0;i<TE_CAP;i++)if(s->ids[i])return 0;return 1;}
static inline int te_publish(ThreadEpoch *s,int main,int epoch){
 if(main<=0||epoch<0||(s->main_id&&s->main_id!=main))return 0;
 if(!te_empty(s)||(s->main_id&&epoch<s->epoch))return 0;
 s->main_id=main;s->epoch=epoch;return 1;
}
static inline int te_known(const ThreadEpoch *s,int id){return s->main_id>0&&(id==s->main_id||te_find(s,id)>=0);}
#endif
