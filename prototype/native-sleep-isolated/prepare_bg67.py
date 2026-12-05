"""BG66 with explicit per-round rendezvous and diagnostic timing.
No change to power admission or network ownership. New log paths.
"""
from pathlib import Path
p=Path(__file__).resolve().parent;s=p/'generated-bg66';g=p/'generated-bg67';g.mkdir(exist_ok=True)
for f in s.iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-66.txt','-67.txt'),('VT66-','VT67-'),('0x66,','0x67,'),('vt_attach_bg66.skprx','vt_attach_bg67.skprx'),('vt_event_bg66.suprx','vt_event_bg67.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,old,new):
    x=g/f;t=x.read_text();assert t.count(old)==1,(f,old,t.count(old));x.write_text(t.replace(old,new))
edit('native-local.h','  unsigned len=round_size(seq);int match=0;','''  unsigned len=round_size(seq);int match=0;
  if(!record(fd,"round_enter",seq+1))break;
  if(marker_present(STOP_GATE,STOP_VALUE)||marker_present(CLEAN_GATE,CLEAN_VALUE)){record(fd,"round_exit_stop",seq+1);break;}
  if(!owned(cont,a,f,mac)){record(fd,"round_exit_owner",seq+1);record(fd,"round_event",np_kernel_event());record(fd,"round_stop_count",__atomic_load_n(&events[1],__ATOMIC_ACQUIRE));break;}
  if(!record(fd,"round_enter_owned",seq+1))break;''')
edit('native-local.h','  if(!match||!record(fd,"round_tx_match",seq+1))break;','  if(!match){record(fd,"round_tx_timeout_or_error",seq+1);break;}\n  if(!record(fd,"round_tx_match",seq+1))break;')
edit('local-launcher.h','  int exact=receive_body(udp,seq);record(fd,"udp_rx_exact",exact);if(!exact)break;received++;','''  char admitted[64];snprintf(admitted,sizeof admitted,"\\nudp_in_published=0x%08X\\n",seq+1);
  int published=wait_io(admitted,300,0);record(fd,"round_publish_seen",published?seq+1:0);
  if(!published){record(fd,"round_wait_publish_failed",seq+1);break;}
  if(!bg66_io(&supervisor,(uint32_t)nap.event(),vtWakeGate(),seq/6+1,vtBackgroundShouldStop()==1))break;
  int exact=receive_body(udp,seq);record(fd,"udp_rx_exact",exact);if(!exact)break;received++;''')
edit('native-local.h','for(unsigned tick=0;tick<160;tick++)','for(unsigned tick=0;tick<800;tick++)')
edit('local-launcher.h','  int sent=send_body(udp,seq);if(!record(fd,"udp_send_rc",sent)||sent!=(int)(len-42))break;sent_count++;','''  int sent=send_body(udp,seq);if(!record(fd,"udp_send_rc",sent)||sent!=(int)(len-42))break;sent_count++;
  snprintf(admitted,sizeof admitted,"\\nround_tx_match=0x%08X\\n",seq+1);
  if(!wait_io(admitted,400,0)){record(fd,"round_wait_tx_failed",seq+1);break;}''')
print('BG67_GENERATED')
