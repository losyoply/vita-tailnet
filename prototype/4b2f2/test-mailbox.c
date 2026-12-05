#include "mailbox.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
static void content(unsigned step,uint8_t *b,size_t *n){
 memset(b,0,MB_PAYLOAD);
 if(step<2){b[0]=1;*n=32;return;}
 b[0]=step==2?1:step==3?2:4;
 if(step<=4){*n=step==2?148:step==3?92:32;return;}
 const unsigned sizes[]={64,128,256,512,1024,1434};
 *n=sizes[((step-5)/2)%6]-14+32;
}
int main(void){
 uint8_t nonce[16]={1},other[16]={2},p[MB_PAYLOAD],out[MB_PAYLOAD],record[MB_CAP];size_t n,z;
 Mailbox k,c,bad;
 assert(mb_init(&k,nonce,MB_KERNEL)&&mb_init(&c,nonce,MB_CARRIER));
 char dir[]="/tmp/vt-mail-test.XXXXXX";assert(mkdtemp(dir));
 for(unsigned step=0;step<MB_STEPS;step++){
  Mailbox *writer=mb_writer(step)==MB_KERNEL?&k:&c,*reader=writer==&k?&c:&k;
  content(step,p,&n);
  assert(mb_receive(reader,dir,out,sizeof out,&z)==MB_PENDING&&reader->next==step&&!reader->fault);
  size_t len=mb_encode(writer,p,n,record,sizeof record);assert(len==MB_HEADER+n);
  for(size_t cut=0;cut<len;cut++)assert(mb_decode(reader,record,cut,out,sizeof out,&z)==MB_INVALID);
  bad=*reader;memcpy(bad.nonce,other,16);assert(mb_decode(&bad,record,len,out,sizeof out,&z)==MB_INVALID);
  record[20]^=1;assert(mb_decode(reader,record,len,out,sizeof out,&z)==MB_INVALID);record[20]^=1;
  record[28]=1;assert(mb_decode(reader,record,len,out,sizeof out,&z)==MB_INVALID);record[28]=0;
  assert(mb_decode(reader,record,len,out,n-1,&z)==MB_INVALID);
  bad=*writer;
  assert(mb_publish(writer,dir,p,n)==MB_OK);
  assert(mb_publish(&bad,dir,p,n)==MB_EXISTS&&bad.fault);
  assert(mb_receive(reader,dir,out,sizeof out,&z)==MB_OK&&z==n&&!memcmp(p,out,n));
  assert(k.next==step+1&&c.next==step+1);
 }
 assert(mb_receive(&k,dir,out,sizeof out,&z)==MB_INVALID&&k.fault);
 for(unsigned i=0;i<MB_STEPS;i++){char path[MB_PATH];assert(mb_path(dir,i,0,path)&&unlink(path)==0);}
 assert(rmdir(dir)==0);
 char d2[]="/tmp/vt-mail-fail.XXXXXX";assert(mkdtemp(d2));assert(mb_init(&k,nonce,MB_KERNEL)&&mb_init(&c,nonce,MB_CARRIER));
 char path[MB_PATH];assert(mb_path(d2,0,1,path));FILE *f=fopen(path,"wb");assert(f);assert(fwrite("partial",1,7,f)==7&&fclose(f)==0);
 assert(mb_receive(&c,d2,out,sizeof out,&z)==MB_PENDING);
 content(0,p,&n);assert(mb_publish(&k,d2,p,n)==MB_IO&&k.fault);
 assert(unlink(path)==0);
 assert(mb_path(d2,0,0,path));f=fopen(path,"wb");assert(f&&fwrite("broken",1,6,f)==6&&fclose(f)==0);
 assert(mb_receive(&c,d2,out,sizeof out,&z)==MB_INVALID&&c.fault);
 assert(unlink(path)==0&&rmdir(d2)==0);
 puts("PASS 29 record exchange, all truncations, wrong nonce/sequence, reserved, cap, duplicate and partial file gates");
}
