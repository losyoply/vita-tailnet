#include "route-plan.h"
#define A 0x64400002u
#define B 0x64400003u
#define H 0x64400001u
#define WIFI 0xc0a80102u
static unsigned checks;
#define C(x) do{++checks;if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);exit(1);}}while(0)
struct fake {struct vr_entry table[8];unsigned adds,removes;uint32_t fail_add,fail_remove,uncertain,ambiguous_add;};
static int find(struct fake *f,uint32_t ip){for(unsigned i=0;i<8;i++)if(f->table[i].owner&&f->table[i].dst==ip)return i;return -1;}
static int lookup(void *ctx,uint32_t ip,struct vr_entry *e){struct fake *f=ctx;if(ip==f->uncertain)return -1;int i=find(f,ip);if(i<0)return 0;*e=f->table[i];return 1;}
static int add(void *ctx,const struct vr_entry *e){struct fake *f=ctx;++f->adds;C(e->dst==A||e->dst==B);if(e->dst==f->fail_add)return EIO;if(find(f,e->dst)>=0)return EEXIST;for(unsigned i=0;i<8;i++)if(!f->table[i].owner){f->table[i]=*e;if(e->dst==f->ambiguous_add){f->uncertain=e->dst;return EIO;}return 0;}return ENOSPC;}
static int remove_route(void *ctx,const struct vr_entry *e){struct fake *f=ctx;++f->removes;C(e->dst==A||e->dst==B);int i=find(f,e->dst);if(i<0)return EIO;struct vr_entry *a=&f->table[i];if(a->owner!=e->owner||a->ifindex!=e->ifindex||a->local!=e->local)return EACCES;if(e->dst==f->fail_remove)return EIO;memset(a,0,sizeof *a);return 0;}
static struct vr_spec spec(void){return (struct vr_spec){.local=H,.ifindex=7,.wifi=WIFI,.mask=0xffffff00u,.count=2,.peers={A,B},.endpoint_count=1,.endpoints={0x08080808u}};}
int main(void){
 struct fake f={0};struct vr_backend be={lookup,add,remove_route,&f};struct vr_plan p={0};struct vr_spec s=spec();uint64_t gen=0;
 /* Foreign default, LAN and external endpoint stand in for native routes. */
 f.table[0]=(struct vr_entry){0,WIFI,2,999};f.table[1]=(struct vr_entry){0xc0a80100u,WIFI,2,999};f.table[2]=(struct vr_entry){0x08080808u,WIFI,2,999};struct vr_entry original[3];memcpy(original,f.table,sizeof original);
 C(vr_apply(&p,&s,++gen,&be)==0&&p.ready&&p.count==2);C(vr_contains(&p,A)&&vr_contains(&p,B)&&!vr_contains(&p,0)&&!vr_contains(&p,0x08080808u));
 C(vr_apply(&p,&s,gen,&be)==EALREADY&&p.ready);C(vr_clear(&p,&be)==0&&!p.ready&&!p.count);C(find(&f,A)<0&&find(&f,B)<0);C(!memcmp(original,f.table,sizeof original));
 for(unsigned i=0;i<20;i++){C(vr_apply(&p,&s,++gen,&be)==0);C(vr_clear(&p,&be)==0);C(!memcmp(original,f.table,sizeof original));}
 puts("PASS: exact peer-only split routes, stale generation and repeated clean teardown; native routes unchanged");
 struct vr_spec bad=s;bad.peers[1]=A;C(vr_apply(&p,&bad,++gen,&be)==EINVAL);bad=s;bad.peers[1]=0;C(vr_apply(&p,&bad,++gen,&be)==EINVAL);bad=s;bad.peers[1]=H;C(vr_apply(&p,&bad,++gen,&be)==EINVAL);bad=s;bad.ifindex=0;C(vr_apply(&p,&bad,++gen,&be)==EINVAL);bad=s;bad.mask=0xff00ff00;C(vr_apply(&p,&bad,++gen,&be)==EINVAL);bad=s;bad.wifi=0x64400099;C(vr_apply(&p,&bad,++gen,&be)==EINVAL);bad=s;bad.endpoints[0]=B;C(vr_apply(&p,&bad,++gen,&be)==EINVAL);bad=s;bad.count=3;C(vr_apply(&p,&bad,++gen,&be)==EINVAL);C(!p.ready&&!p.count);
 C(vr_apply(&p,&s,++gen,&be)==0);C(vr_apply(&p,&bad,++gen,&be)==EINVAL&&!p.ready&&!p.count);C(find(&f,A)<0&&find(&f,B)<0);
 puts("PASS: duplicate, self, default, LAN overlap, endpoint collision, invalid interface/mask/cap rejected");
 f.table[3]=(struct vr_entry){B,WIFI,2,999};C(vr_apply(&p,&s,++gen,&be)==EBUSY);C(!p.ready&&!p.count&&find(&f,A)<0&&f.table[3].owner==999);memset(&f.table[3],0,sizeof f.table[3]);
 f.fail_add=B;C(vr_apply(&p,&s,++gen,&be)==EIO);C(!p.ready&&!p.count&&find(&f,A)<0&&find(&f,B)<0);f.fail_add=0;
 f.ambiguous_add=B;C(vr_apply(&p,&s,++gen,&be)==EIO);C(!p.ready&&p.count==1&&p.pending[0].dst==B&&find(&f,B)>=0);C(vr_apply(&p,&s,++gen,&be)==EIO&&!p.ready);f.uncertain=0;f.ambiguous_add=0;C(vr_clear(&p,&be)==0&&!p.count&&find(&f,B)<0);
 C(vr_apply(&p,&s,++gen,&be)==0);f.fail_remove=A;C(vr_clear(&p,&be)==EIO&&!p.ready&&p.count==1);C(!vr_contains(&p,A)&&find(&f,A)>=0&&find(&f,B)<0);f.fail_remove=0;C(vr_clear(&p,&be)==0&&!p.count);
 C(vr_apply(&p,&s,++gen,&be)==0);int i=find(&f,A);C(i>=0);f.table[i].owner=999;f.table[i].ifindex=2;C(vr_clear(&p,&be)==0);C(find(&f,A)==i&&f.table[i].owner==999&&find(&f,B)<0);C(!memcmp(original,f.table,sizeof original));
 puts("PASS: foreign collision, failed/ambiguous add rollback, failed delete retry, foreign replacement preserved");
 uint8_t msg[VR_MSG_SIZE];struct vr_entry e={A,H,7,1};C(vr_message(&e,1,0x12345678,msg)==0);C(msg[0]==124&&msg[1]==0&&msg[2]==3&&msg[3]==1&&msg[8]==1&&msg[9]==8&&msg[12]==7);C(msg[20]==0x78&&msg[23]==0x12);C(msg[76]==16&&msg[77]==2&&msg[80]==100&&msg[81]==64&&msg[83]==2&&msg[99]==1&&msg[112]==255&&msg[115]==255);
 msg[16]=42;C(vr_ack(msg,sizeof msg,1,0x12345678,42)==0);C(vr_ack(msg,sizeof msg,1,0x12345678,43)==EINVAL);C(vr_ack(msg,sizeof msg,2,0x12345678,42)==EINVAL);C(vr_ack(msg,sizeof msg,1,1,42)==EINVAL);for(unsigned n=0;n<VR_MSG_SIZE;n++){C(vr_ack(msg,n,1,0x12345678,42)==EINVAL);}msg[24]=17;C(vr_ack(msg,sizeof msg,1,0x12345678,42)==EIO);C(vr_message(&e,2,1,msg)==0&&msg[3]==2);e.dst=0;C(vr_message(&e,1,1,msg)==EINVAL);C(vr_message(&e,2,1,msg)==EINVAL);
 puts("PASS: Vita route message /32 byte layout, reply PID/sequence/type/length and error checks");
 printf("route plan: %u checks passed, 0 failed\n",checks);return 0;
}
