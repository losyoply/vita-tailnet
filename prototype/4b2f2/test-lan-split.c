/* Host integration harness only; the C worker uses the exact 28 core.
   Carrier sees public keys and WireGuard wire datagrams only. */
#include "mailbox.h"
#include "wg-fixture.h"
#include "multi-wire.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
static int nonce_parse(const char *s,uint8_t nonce[16]){
 if(strlen(s)!=32)return 0;
 for(unsigned i=0;i<16;i++){unsigned x=0;for(unsigned j=0;j<2;j++){unsigned c=(unsigned char)s[2*i+j];if(c>='0'&&c<='9')c-='0';else if(c>='a'&&c<='f')c=c-'a'+10;else return 0;x=x*16+c;}nonce[i]=x;}
 return mb_nonzero(nonce,16);
}
static int take(Mailbox *m,const char *d,uint8_t *p,size_t *n){
 struct timespec pause={0,10000000};
 for(unsigned i=0;i<3500;i++){int rc=mb_receive(m,d,p,MB_PAYLOAD,n);if(rc==MB_OK)return 1;if(rc!=MB_PENDING)return 0;nanosleep(&pause,NULL);}
 return 0;
}
static int publish(Mailbox *m,const char *d,const uint8_t *p,size_t n){return mb_publish(m,d,p,n)==MB_OK;}
static int get_key(const char *,uint8_t *);
typedef struct {unsigned seq,received,queued,arp;uint8_t frame[FRAME_MAX];} Native;
static int pull(void *ctx,uint8_t *p,size_t cap,size_t *n){
 Native *c=ctx;*n=0;if(!c->queued)return EAGAIN;
 unsigned z=round_size(c->seq);if(cap<z)return EINVAL;
 if(c->seq==0&&!c->arp){arp_reply(p);memset(p,255,6);memcpy(p+6,local_mac,6);w16(p+20,1);memcpy(p+22,local_mac,6);w32(p+28,LOCAL_IP);w32(p+38,PEER_IP);*n=64;return 0;}
 memcpy(p,c->frame,z);memcpy(p,peer_mac,6);memcpy(p+6,local_mac,6);w32(p+26,LOCAL_IP);w32(p+30,PEER_IP);w16(p+34,LOCAL_PORT);w16(p+36,PEER_PORT);w16(p+24,0);w16(p+24,ip_checksum(p+14,20));round_body(p+42,z-42,1,c->seq);
 c->queued=0;*n=z;return 0;
}
static int inject(void *ctx,const uint8_t *p,size_t n){
 Native *c=ctx;
 if(n==64&&be16(p+12)==0x0806){uint8_t a[64];arp_reply(a);if(memcmp(a,p,64))return EIO;c->arp++;return 0;}
 if(c->received||n!=round_size(c->seq)||!round_frame(c->frame,n,c->seq)||memcmp(c->frame,p,n))return EIO;
 c->received++;c->queued=1;return 0;
}
static int worker(const char *d,const uint8_t nonce[16],const char *keypath){
 Mailbox m;uint8_t p[MB_PAYLOAD+1],out[MB_PAYLOAD];size_t n,z;int ok=0;
 Provision v={0};memcpy(v.nonce,nonce,16);Native c={0};const struct wg_diag_ops ops={pull,inject,&c};
 if(!mb_init(&m,nonce,MB_KERNEL)||!get_key(keypath,p))goto done;
 memcpy(v.peer_key,p,32);
 if(!wg_prepare(&v)||!wg_public(p)||!publish(&m,d,p,32)||!take(&m,d,p,&n)||n!=32||memcmp(p,v.peer_key,32)||!wg_handshake_start(out,sizeof out,&z)||!publish(&m,d,out,z)||!take(&m,d,p,&n)||!wg_handshake_finish(p,n,out,sizeof out,&z)||!publish(&m,d,out,z)||!wg_start(&ops,4))goto done;
 for(unsigned i=0;i<12;i++){
  c.seq=i;c.received=0;c.queued=0;
  if(!take(&m,d,p,&n)||!wg_ingress(p,n)||c.received!=1||!wg_replay_rejected(p,n)||c.received!=1||wg_poll(out,sizeof out,&z)!=1||c.queued)goto done;
  if(i==0&&getenv("VT_DELAY_FIRST_REPLY")){struct timespec delay={9,0};if(nanosleep(&delay,NULL)!=0)goto done;}
  if(!publish(&m,d,out,z))goto done;
 }
 ok=m.next==MB_STEPS&&c.arp==1;
done:if(!ok)printf("WG stage=%u step=%u\n",wg_stage(),m.next);wg_stop();puts(ok?"WORKER_PASS":"WORKER_FAIL");return ok;
}
static int port(const char *s){char *end=NULL;long p=strtol(s,&end,10);return end&&!*end&&p>0&&p<65536?(int)p:0;}
static int sock_open(const char *a,const char *b){
 int ap=port(a),bp=port(b);if(!ap||!bp||ap==bp)return -1;
 int s=socket(AF_INET,SOCK_DGRAM,0);if(s<0)return -1;
 struct sockaddr_in local={0},peer={0};local.sin_family=peer.sin_family=AF_INET;local.sin_addr.s_addr=peer.sin_addr.s_addr=htonl(INADDR_LOOPBACK);local.sin_port=htons(ap);peer.sin_port=htons(bp);
 struct timeval t={35,0};if(setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t)||setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof t)||bind(s,(struct sockaddr*)&local,sizeof local)||connect(s,(struct sockaddr*)&peer,sizeof peer)){close(s);return -1;}return s;
}
static int put_key(const char *path,const uint8_t *p){
 char tmp[512];int n=snprintf(tmp,sizeof tmp,"%s.part",path);if(n<0||n>=(int)sizeof tmp||access(path,F_OK)==0)return 0;
 int f=open(tmp,O_WRONLY|O_CREAT|O_EXCL,0600);if(f<0)return 0;ssize_t w=write(f,p,32);int cl=close(f);return w==32&&cl==0&&rename(tmp,path)==0;
}
static int get_key(const char *path,uint8_t *p){
 struct timespec pause={0,10000000};
 for(unsigned i=0;i<800;i++){int f=open(path,O_RDONLY);if(f<0){if(errno!=ENOENT)return 0;nanosleep(&pause,NULL);continue;}ssize_t n=read(f,p,33);int cl=close(f);if(n==32&&cl==0)return 1;if(n<0||n>32||cl)return 0;nanosleep(&pause,NULL);}return 0;
}
static int carrier(const char *d,const uint8_t nonce[16],char **a){
 Mailbox m;uint8_t p[MB_PAYLOAD+1];size_t n;int s=sock_open(a[0],a[1]),ok=0;
 if(s<0)return 0;
 if(!mb_init(&m,nonce,MB_CARRIER)||!take(&m,d,p,&n)||!get_key(a[2],p)||!publish(&m,d,p,32))goto done;
 /* Publish the worker's public key to the independent peer only after carrier
    is ready. Recover public record using a fresh read-only cursor. */
 Mailbox reader; if(!mb_init(&reader,nonce,MB_CARRIER)||!take(&reader,d,p,&n)||n!=32||!put_key(a[3],p))goto done;
 while(m.next<MB_STEPS){
  if(mb_writer(m.next)==MB_KERNEL){if(!take(&m,d,p,&n)||send(s,p,n,0)!=(ssize_t)n)goto done;}
  else{ssize_t r=recv(s,p,sizeof p,0);if(r<0||r>MB_PAYLOAD||!publish(&m,d,p,(size_t)r))goto done;}
 }
 ok=1;
done:close(s);puts(ok?"CARRIER_PASS":"CARRIER_FAIL");return ok;
}
int main(int argc,char **argv){
 uint8_t nonce[16];if(argc<4||!nonce_parse(argv[3],nonce))return 2;
 if(argc==5&&!strcmp(argv[1],"worker"))return worker(argv[2],nonce,argv[4])?0:1;
 if(argc==8&&!strcmp(argv[1],"carrier"))return carrier(argv[2],nonce,argv+4)?0:1;
 return 2;
}
