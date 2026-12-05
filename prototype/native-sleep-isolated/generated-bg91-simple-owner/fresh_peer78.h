/* Actual authenticated peer transport is scoped to one fresh BG67 epoch.
 * No untrusted log text, key, IP, or packet payload is persisted. */
extern int vt_io_generation(int),_vita_net_init(void),vt_bg_fresh_peer_session(void);
static unsigned peer_passes,peer_echoes,peer_handshakes,peer_auth,peer_relay;
static int peer_gate=-1,peer_active,peer_native=-1;
static unsigned peer_transport_retired,peer_round_checked,peer_stage;
static int peer_match(const uint8_t *p,unsigned n,const char *s){unsigned z=0;while(s[z])z++;return n==z+1&&p[z]=='\n'&&!memcmp(p,s,z);}
int vt_bg_record(const uint8_t *p,uint32_t n){
 if(!p||!n||n>1024)return -1;
 if(peer_match(p,n,"EXISTING_IDENTITY_READY"))peer_stage=2;
 else if(peer_match(p,n,"CONTROL_KEY_OK"))peer_stage=3;
 else if(peer_match(p,n,"CONTROL_UPGRADE_OK"))peer_stage=4;
 else if(peer_match(p,n,"CONTROL_NOISE_OK"))peer_stage=5;
 else if(peer_match(p,n,"CONTROL_EARLY_OK"))peer_stage=6;
 else if(peer_match(p,n,"HTTP2_OPEN"))peer_stage=7;
 else if(peer_match(p,n,"REGISTER_AUTHORIZED")){peer_stage=8;peer_auth++;}
 else if(peer_match(p,n,"NETMAP_REQUEST"))peer_stage=9;
 else if(n>=14&&!memcmp(p,"BG_ID_OPEN_RC=",14))peer_stage=10;
 if(peer_match(p,n,"DERP_PONG_MATCH "))peer_relay++;
 if(peer_match(p,n,"BG_WIRE_HANDSHAKE"))peer_handshakes++;
 if(peer_match(p,n,"BG_MULTI_DATA_PASS"))peer_echoes++;
 return 0;
}
int vt_fresh_peer_live(void){return peer_active&&peer_gate>=0&&vtWakeGate()==peer_gate&&nap.event&&nap.event()==peer_native&&vtBackgroundShouldStop()!=1;}
static int fresh_peer_round(SceUID fd,unsigned session){
 peer_transport_retired=peer_round_checked=peer_stage=0;
 if(session!=supervisor.session||!nap.event||!bg66_io(&supervisor,(uint32_t)nap.event(),vtWakeGate(),session,vtBackgroundShouldStop()==1))return 0;
 peer_gate=vtWakeGate();peer_native=nap.event();
 if(peer_gate<0)return 0;
 peer_round_checked=1;
 if(!vt_io_generation(peer_gate)){record(fd,"fresh_peer_admission_pending",session);return 0;}
 peer_auth=peer_relay=peer_handshakes=peer_echoes=0;peer_active=1;
 peer_stage=1;record(fd,"fresh_peer_begin",session);
 int rc=vt_bg_fresh_peer_session(),live=vt_fresh_peer_live();peer_active=0;
 /* A second publication requires actual disappearance of old I/O
  * threads. No retained control or relay state crosses the barrier. */
 int retired=live&&vt_io_generation(peer_gate);peer_transport_retired=retired;
 record(fd,"fresh_peer_stage",peer_stage);record(fd,"fresh_peer_live_after",live);record(fd,"fresh_peer_rc",rc);record(fd,"fresh_peer_authorized",peer_auth);record(fd,"fresh_peer_derp_pong",peer_relay);record(fd,"fresh_peer_handshake",peer_handshakes);record(fd,"fresh_peer_echoes",peer_echoes);record(fd,"fresh_peer_retired",retired);
 if(rc||!retired||peer_auth!=1||peer_relay!=1||!peer_handshakes||peer_handshakes>5||peer_echoes!=1)return 0;
 peer_passes++;return record(fd,"fresh_peer_pass",session);
}
