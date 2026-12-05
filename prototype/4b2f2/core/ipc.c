#include "ipc.h"
static void wipe_queues(struct vt_ipc *s){explicit_bzero(&s->rx,sizeof s->rx);explicit_bzero(&s->tx,sizeof s->tx);}
static int bump(struct vt_ipc *s){wipe_queues(s);s->online=0;s->core_epoch=0;if(s->session==UINT64_MAX){s->owner=0;return EOVERFLOW;}++s->session;return 0;}
static void sync_core(struct vt_ipc *s){if(s->online&&(!cfg_ready()||s->core_epoch!=cfg_epoch()))(void)bump(s);}
int vt_bind(struct vt_ipc *s,int32_t pid,int shell_verified){
    if(pid<=0||!shell_verified)return EACCES;
    if(s->owner)return EBUSY;
    int rc=bump(s);if(!rc)s->owner=pid;return rc;
}
int vt_online(struct vt_ipc *s,int on){
    sync_core(s);
    if(!s->owner)return EACCES;
    if(on&&!cfg_ready())return ECANCELED;
    if(s->online==!!on)return 0;
    int rc=bump(s);if(!rc){s->online=!!on;if(on)s->core_epoch=cfg_epoch();}return rc;
}
void vt_release(struct vt_ipc *s){(void)bump(s);s->owner=0;explicit_bzero(&s->scratch,sizeof s->scratch);}
static int valid_wire(const uint8_t *key,const uint8_t *p,size_t n){
    uint8_t any=0;for(unsigned i=0;i<32;i++)any|=key[i];
    if(!any||n<4||n>MP_WIRE_MAX)return 0;
    uint32_t t=(uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
    return (t==TN_PKT_INITIATION&&n==148)||(t==TN_PKT_RESPONSE&&n==92)||(t==TN_PKT_COOKIE&&n==64)||(t==TN_PKT_DATA&&n>=32);
}
static struct vt_msg *reserve(struct vt_queue *q){return q->count==VT_CAP?NULL:&q->slot[(q->head+q->count)%VT_CAP];}
static void pop(struct vt_queue *q){explicit_bzero(&q->slot[q->head],sizeof q->slot[0]);q->head=(q->head+1)%VT_CAP;--q->count;}
static int enqueue(struct vt_queue *q,uint64_t session,const uint8_t *key,const uint8_t *p,size_t n){
    if(!valid_wire(key,p,n))return EINVAL;
    struct vt_msg *d=reserve(q);if(!d)return ENOSPC;
    memset(d,0,sizeof *d);d->abi=VT_ABI;d->op=VT_TAKE;d->session=session;d->len=n;
    memcpy(d->key,key,32);memcpy(d->bytes,p,n);++q->count;return 0;
}
int vt_kernel_tx(struct vt_ipc *s,const struct cfg_event *e){
    sync_core(s);
    if(!s->online)return ECANCELED;
    /* Kernel events must still belong to the current cryptographic epoch. */
    if(e->kind!=MC_WIRE||e->epoch!=cfg_epoch()||!cfg_ready())return EACCES;
    return enqueue(&s->tx,s->session,e->key,e->bytes,e->len);
}
int vt_kernel_rx(struct vt_ipc *s,struct vt_msg *out){
    sync_core(s);
    memset(out,0,sizeof *out);if(!s->online)return ECANCELED;
    if(!s->rx.count)return EAGAIN;
    memcpy(out,&s->rx.slot[s->rx.head],sizeof *out);pop(&s->rx);return 0;
}
int vt_call(struct vt_ipc *s,int32_t pid,int shell_verified,void *user,size_t size,const struct vt_copy *cp){
    /* Check caller before touching untrusted user pointer. */
    if(!shell_verified||pid<=0||pid!=s->owner)return EACCES;
    sync_core(s);
    if(pid!=s->owner)return EACCES;
    if(size!=sizeof(struct vt_msg)||!user||!cp||!cp->in||!cp->out)return EINVAL;
    struct vt_msg *m=&s->scratch;int rc=EFAULT;
    memset(m,0,sizeof *m);if(cp->in(m,user,sizeof *m))goto done;
    rc=EINVAL;if(m->abi!=VT_ABI||m->reserved||m->reserved64)goto done;
    if(m->op==VT_STATUS){
        if(m->len||m->session)goto done;
        memset(m,0,sizeof *m);m->abi=VT_ABI;m->op=VT_STATUS;m->session=s->session;m->len=(uint32_t)s->online;
        rc=cp->out(user,m,sizeof *m)?EFAULT:0;goto done;
    }
    rc=ECANCELED;if(!s->online)goto done;
    rc=ESTALE;if(m->session!=s->session)goto done;
    rc=EINVAL;
    if(m->op==VT_PUSH){rc=enqueue(&s->rx,s->session,m->key,m->bytes,m->len);}
    else if(m->op==VT_TAKE&&m->len==0){
        rc=EAGAIN;if(!s->tx.count)goto done;
        /* A failed copy-out must not consume a queued frame. */
        rc=EFAULT;if(cp->out(user,&s->tx.slot[s->tx.head],sizeof *m))goto done;
        pop(&s->tx);rc=0;
    }
done:explicit_bzero(m,sizeof *m);return rc;
}
