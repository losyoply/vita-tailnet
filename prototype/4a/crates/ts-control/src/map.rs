//! `/machine/map` long-poll driver.
//!
//! Runs on the foreground (caller's) thread. Owns the `Http2Conn` and
//! keeps a `NetMap` of the tailnet. Returns `MapEvent`s the demo can
//! act on — push to wg-engine, log the snapshot, etc.
//!
//! Wire pipeline:
//!
//! ```text
//! Http2Conn::next_chunk_timeout (Bytes, raw gzip-compressed)
//!         → flate2::Decompress (streaming)
//!         → length-prefix accumulator (4 B LE len + body)
//!         → serde_json -> MapResponseWire
//!         → NetMap::apply -> NetMapDelta
//! ```
//!
//! Persistence:
//! - `<state_dir>/last_seq`        — 8 B LE i64
//! - `<state_dir>/session_handle`  — utf-8 base64 (≤ 64 B)

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::time::{Duration, Instant};
use vita_thread::{self as thread, JoinHandle};

use bytes::Bytes;
use http::Method;
use vita_log::{debug, info, warn};

use crate::http2::{ChunkOutcome, Http2Conn};
use crate::netmap::{NetMap, NetMapDelta, PacketFilter};
use crate::persist::atomic_write;
use crate::types::{
    DiscoPublic, MapHostinfoWire, MapRequestWire, MapResponseWire, NetInfoWire, NodePublic,
    ServiceWire,
};
use crate::ControlError;

// Single source of truth (M14C): `crate::CAPVER`. The body `Version`,
// the noise envelope `PROTOCOL_VERSION`, the `/key?v=` query, and
// `RegisterRequest.Version` must all agree, matching upstream Go's
// `tailcfg.CurrentCapabilityVersion`.
const MAP_VERSION: u32 = crate::CAPVER as u32;
const IPN_VERSION: &str = "tailscale-vita/0.1.0";
const HOSTINFO_OS: &str = "linux";
const HOSTINFO_OS_VERSION: &str = "vita-3.74";
const MAX_FRAME_SIZE: usize = 4 * 1024 * 1024;
/// Maximum time between frames before we declare the long-poll dead
/// and reconnect. Tailscale's coord sends keepalive frames every ~25 s
/// when `MapRequest.KeepAlive=true`; 60 s gives us 2-keepalive
/// tolerance, half the previous 120 s value. Tighter detection of
/// half-dead connections (TCP socket alive but server stopped writing).
const WATCHDOG: Duration = Duration::from_secs(60);
const LAST_SEQ_FILE: &str = "last_seq";
const SESSION_HANDLE_FILE: &str = "session_handle";

pub struct MapClient {
    conn: Http2Conn,
    node_pub: NodePublic,
    disco_pub: DiscoPublic,
    hostname: String,
    /// Per-process logtail-style ID echoed in every MapRequest's
    /// Hostinfo for parity with upstream.
    backend_log_id: String,
    authority: String,
    state_dir: PathBuf,
    netmap: NetMap,
    framer: Framer,
    last_frame_at: Instant,
    /// Local endpoint candidates this node thinks peers can reach it on,
    /// formatted as `ip:port` (IPv4 or `[ipv6]:port`). Populated by the
    /// runtime once the Disco UDP socket is bound and the LAN IP is
    /// known. Sent in `MapRequest.Endpoints` on the next dial /
    /// reissue. Empty until M12F wires the runtime hook.
    local_endpoints: Vec<String>,
    /// M14E: parallel `tailcfg.EndpointType` codes for each
    /// `local_endpoints[i]` (1 = Local, 2 = STUN, 3 = Portmapped, ...).
    /// Upstream Go always sends Endpoints + EndpointTypes as a paired
    /// pair; missing this is suspected to make the server reject our
    /// endpoint advertisements as "untyped".
    local_endpoint_types: Vec<u8>,
    /// M20 (Taildrop): TCP port of the local peerapi/Taildrop service, or
    /// `None` when Taildrop is off. When `Some`, every MapRequest we send
    /// (streaming `build_map_request` AND the lite `send_netinfo_update`)
    /// advertises `Hostinfo.Services = [{peerapi4, <port>, peerapi}]` so
    /// control tells peers where to `tailscale file cp` us. Held on the
    /// client so `reissue()` and periodic netinfo updates keep advertising
    /// it — a later MapRequest with a Services-less Hostinfo would drop the
    /// advertisement.
    peerapi_port: Option<u16>,
}

#[derive(Debug)]
pub enum MapEvent {
    /// A non-keepalive frame was applied. Carries the delta the caller
    /// should push into wg-engine.
    Snapshot(NetMapSnapshot),
    /// Server keepalive ping. Refreshes the watchdog; no NetMap change.
    KeepAlive { seq: i64 },
    /// `next_event` returned without a frame (caller's poll cadence
    /// elapsed). The connection is still healthy.
    Idle,
}

/// Public NetMap summary for the demo. The actual `NetMap` lives inside
/// `MapClient`; this is a read-only snapshot of what just changed.
#[derive(Debug)]
pub struct NetMapSnapshot {
    pub seq: i64,
    pub our_addrs: Vec<crate::netmap::AllowedIp>,
    pub peer_count: usize,
    pub derp_region_count: usize,
    /// `None` until the control plane has sent the first PacketFilter.
    pub packet_filter: Option<PacketFilter>,
    pub delta: NetMapDelta,
}

impl MapClient {
    /// Open a streaming `/machine/map` request through `conn`. Loads
    /// (or generates) the persistent `last_seq` and `session_handle`.
    ///
    /// `local_endpoints` is the M12 direct-paths candidate list — pass
    /// `Vec::new()` to omit (Headscale tolerates empty Endpoints).
    /// `local_endpoint_types` (M14E) MUST be parallel: same length, with
    /// each `tailcfg.EndpointType` code (typically `1` = Local) describing
    /// the corresponding endpoint. Length mismatch panics in debug builds
    /// to catch wiring bugs early.
    pub fn start(
        mut conn: Http2Conn,
        node_pub: NodePublic,
        disco_pub: DiscoPublic,
        hostname: String,
        backend_log_id: String,
        authority: String,
        state_dir: PathBuf,
        local_endpoints: Vec<String>,
        local_endpoint_types: Vec<u8>,
        peerapi_port: Option<u16>,
    ) -> Result<Self, ControlError> {
        debug_assert_eq!(
            local_endpoints.len(),
            local_endpoint_types.len(),
            "Endpoints and EndpointTypes must be parallel arrays"
        );
        let (last_seq, session_handle) = load_session_state(&state_dir)?;
        info!(
            last_seq,
            handle_short = %short_handle(&session_handle),
            endpoint_count = local_endpoints.len(),
            "control.map.session.resume"
        );

        let request = build_map_request(
            &node_pub,
            &disco_pub,
            &hostname,
            &backend_log_id,
            last_seq,
            &session_handle,
            &local_endpoints,
            &local_endpoint_types,
            peerapi_port,
        );
        let body = serde_json::to_vec(&request)?;
        info!(
            body_len = body.len(),
            seq = last_seq,
            body = %String::from_utf8_lossy(&body),
            "control.map.request.send"
        );

        // M14D: see register.rs for `Ts-Lb` rationale — sticky-session
        // hint that real Tailscale's edge uses for backend routing.
        let lb = node_pub.to_nodekey_string();
        let head = conn.request_stream(
            Method::POST,
            "/machine/map",
            &body,
            &[("content-type", "application/json"), ("ts-lb", &lb)],
            &authority,
        )?;

        if head.status != 200 {
            return Err(ControlError::Http {
                status: head.status,
                body: format!("/machine/map non-200 head"),
            });
        }

        let compression = pick_compression(&head.headers, REQUESTED_COMPRESS);
        info!(?compression, "control.map.stream.opened");

        let mut netmap = NetMap::default();
        netmap.last_seq = last_seq;
        netmap.session_handle = session_handle;

        Ok(Self {
            conn,
            node_pub,
            disco_pub,
            hostname,
            backend_log_id,
            authority,
            state_dir,
            netmap,
            framer: Framer::new(compression),
            last_frame_at: Instant::now(),
            local_endpoints,
            local_endpoint_types,
            peerapi_port,
        })
    }

    /// Replace the local-endpoint candidate list. Takes effect on the
    /// next `reissue()` (the open long-poll continues to advertise the
    /// previous set until it cycles).
    pub fn set_local_endpoints(&mut self, endpoints: Vec<String>, endpoint_types: Vec<u8>) {
        debug_assert_eq!(
            endpoints.len(),
            endpoint_types.len(),
            "Endpoints and EndpointTypes must be parallel arrays"
        );
        info!(count = endpoints.len(), "control.map.local_endpoints.set");
        self.local_endpoints = endpoints;
        self.local_endpoint_types = endpoint_types;
    }

    /// Drive the long-poll for one event with a per-call deadline. The
    /// 2-minute watchdog fires across calls (`last_frame_at` tracks
    /// when we last saw any frame, including KeepAlives).
    pub fn next_event(&mut self, timeout: Duration) -> Result<MapEvent, ControlError> {
        let watchdog_deadline = self.last_frame_at + WATCHDOG;
        let now = Instant::now();
        if now >= watchdog_deadline {
            return Err(ControlError::MapWatchdog {
                idle_secs: WATCHDOG.as_secs(),
            });
        }
        let effective = std::cmp::min(timeout, watchdog_deadline - now);

        match self.framer.next_frame(&mut self.conn, effective)? {
            FrameOutcome::Frame(resp) => {
                self.last_frame_at = Instant::now();
                self.handle_frame(resp)
            }
            FrameOutcome::Timeout => Ok(MapEvent::Idle),
            FrameOutcome::Eof => Err(ControlError::MapConnectionLost(
                "server closed map stream".into(),
            )),
        }
    }

    fn handle_frame(&mut self, resp: MapResponseWire) -> Result<MapEvent, ControlError> {
        if resp.keep_alive {
            debug!(seq = resp.seq, "control.map.keepalive");
            return Ok(MapEvent::KeepAlive { seq: resp.seq });
        }

        let prev_handle = self.netmap.session_handle.clone();
        let delta = self.netmap.apply(&resp);

        // Persist last_seq after every applied frame.
        if delta.seq > 0 {
            persist_last_seq(&self.state_dir, delta.seq)?;
        }
        // Persist session_handle if the server assigned/changed one.
        if !self.netmap.session_handle.is_empty() && self.netmap.session_handle != prev_handle {
            persist_session_handle(&self.state_dir, &self.netmap.session_handle)?;
        }

        info!(
            seq = delta.seq,
            peer_count = self.netmap.peers.len(),
            upserted = delta.upserted.len(),
            removed = delta.removed.len(),
            rekeyed = delta.rekeyed.len(),
            patches = delta.patches_applied,
            our_addrs = ?self.netmap.our_addrs,
            "control.map.netmap"
        );

        Ok(MapEvent::Snapshot(NetMapSnapshot {
            seq: delta.seq,
            our_addrs: self.netmap.our_addrs.clone(),
            peer_count: self.netmap.peers.len(),
            derp_region_count: self.netmap.derp_regions.len(),
            packet_filter: self.netmap.packet_filter.clone(),
            delta,
        }))
    }

    /// Soft reconnect: re-issue `POST /machine/map` over the same
    /// `Http2Conn`. Used after a clean EOF (server closed the map
    /// stream — typically a no-op idle terminator) without rebuilding
    /// the Noise tunnel.
    pub fn reissue(&mut self) -> Result<(), ControlError> {
        warn!(
            seq = self.netmap.last_seq,
            handle_short = %short_handle(&self.netmap.session_handle),
            "control.map.reissue"
        );
        self.conn.drop_stream();
        // Placeholder — replaced after we read the response head's
        // content-encoding (and infer the inner compression mode) below.
        self.framer = Framer::new(Compression::Plain);

        let request = build_map_request(
            &self.node_pub,
            &self.disco_pub,
            &self.hostname,
            &self.backend_log_id,
            self.netmap.last_seq,
            &self.netmap.session_handle,
            &self.local_endpoints,
            &self.local_endpoint_types,
            self.peerapi_port,
        );
        let body = serde_json::to_vec(&request)?;
        // M14D: Ts-Lb sticky-session hint, same as initial start().
        let lb = self.node_pub.to_nodekey_string();
        let head = self.conn.request_stream(
            Method::POST,
            "/machine/map",
            &body,
            &[("content-type", "application/json"), ("ts-lb", &lb)],
            &self.authority,
        )?;
        if head.status != 200 {
            return Err(ControlError::Http {
                status: head.status,
                body: "reissue /machine/map non-200".into(),
            });
        }
        let compression = pick_compression(&head.headers, REQUESTED_COMPRESS);
        info!(?compression, "control.map.stream.reopened");
        self.framer = Framer::new(compression);
        self.last_frame_at = Instant::now();
        Ok(())
    }

    /// Send a non-streaming "lite" MapRequest with NetInfo
    /// (PreferredDERP + DerpLatency). This is the call upstream Go's
    /// `controlclient.Direct.SetDerpHomeRegion` issues — it triggers
    /// the server to commit DiscoKey / HomeDERP / Endpoints to its
    /// persistent state for our node. Without this lite call, the
    /// streaming long-poll alone leaves DiscoKey/HomeDERP/Endpoints
    /// unwritten on the server.
    ///
    /// Body:
    ///
    /// ```json
    /// {
    ///   "Version": 130,
    ///   "NodeKey": "nodekey:...",
    ///   "DiscoKey": "discokey:...",
    ///   "Hostinfo": {
    ///     "Hostname": "...",
    ///     "NetInfo": {
    ///       "PreferredDERP": 1,
    ///       "DerpLatency": {"1-v4": 0.033, ...}
    ///     }
    ///   },
    ///   "OmitPeers": true
    /// }
    /// ```
    ///
    /// No `Stream`, no `KeepAlive`, no `Compress`. Server replies with
    /// an empty 200 OK (we don't need to parse — the streaming
    /// long-poll already drives the netmap).
    pub fn send_netinfo_update(
        &mut self,
        preferred_derp: u16,
        derp_latency: Vec<(String, f64)>,
        extra_endpoints: Vec<String>,
    ) -> Result<(), ControlError> {
        use serde_json::json;

        let mut latencies = serde_json::Map::new();
        for (region, latency) in &derp_latency {
            latencies.insert(region.clone(), json!(*latency));
        }

        // If the caller passes additional endpoints (e.g. a STUN-
        // discovered public-mapped IP:port), merge them with our
        // existing local endpoints. Server applies the union as the
        // node's advertised endpoints. Skip if empty (server keeps
        // existing). EndpointTypes is parallel — type 1 = "Local"
        // for connect-trick LANs, type 2 = "STUN" for reflected.
        let mut all_endpoints: Vec<String> = self.local_endpoints.clone();
        let mut all_endpoint_types: Vec<u8> = self.local_endpoint_types.clone();
        for ep in &extra_endpoints {
            if !all_endpoints.contains(ep) {
                all_endpoints.push(ep.clone());
                all_endpoint_types.push(2u8); // STUN
            }
        }

        let mut hostinfo = serde_json::Map::new();
        hostinfo.insert("Hostname".into(), json!(self.hostname));
        hostinfo.insert(
            "NetInfo".into(),
            json!({
                "PreferredDERP": preferred_derp,
                "DerpLatency": latencies,
            }),
        );
        // M20 (Taildrop): re-advertise the peerapi4 service here too. Each
        // MapRequest's Hostinfo REPLACES the server's stored copy (it's not
        // a field-merge), so a Services-less lite update sent right after
        // the streaming request establishes would silently drop the
        // Taildrop advertisement. Mirror `build_map_request`'s entry shape.
        if let Some(port) = self.peerapi_port {
            let svc = service_wire(port);
            hostinfo.insert(
                "Services".into(),
                json!([{
                    "Proto": svc.proto,
                    "Port": svc.port,
                    "Description": svc.description,
                }]),
            );
        }

        let mut body_map = serde_json::Map::new();
        body_map.insert("Version".into(), json!(MAP_VERSION));
        body_map.insert("NodeKey".into(), json!(self.node_pub.to_nodekey_string()));
        body_map.insert(
            "DiscoKey".into(),
            json!(self.disco_pub.to_discokey_string()),
        );
        body_map.insert("Hostinfo".into(), serde_json::Value::Object(hostinfo));
        if !all_endpoints.is_empty() {
            body_map.insert("Endpoints".into(), json!(all_endpoints));
            body_map.insert("EndpointTypes".into(), json!(all_endpoint_types));
        }
        body_map.insert("OmitPeers".into(), json!(true));
        let body_json = serde_json::Value::Object(body_map);

        let body = serde_json::to_vec(&body_json)?;
        info!(
            body_len = body.len(),
            preferred_derp,
            latency_count = derp_latency.len(),
            endpoint_count = all_endpoints.len(),
            "control.map.netinfo_update.send"
        );

        let lb = self.node_pub.to_nodekey_string();
        let resp = self.conn.request(
            Method::POST,
            "/machine/map",
            &body,
            &[("content-type", "application/json"), ("ts-lb", &lb)],
            &self.authority,
        )?;
        if resp.status != 200 {
            warn!(
                status = resp.status,
                body = %String::from_utf8_lossy(&resp.body),
                "control.map.netinfo_update.fail"
            );
            return Err(ControlError::Http {
                status: resp.status,
                body: "/machine/map netinfo update non-200".into(),
            });
        }
        info!(resp_len = resp.body.len(), "control.map.netinfo_update.ok");
        Ok(())
    }

    /// Surrender the inner `Http2Conn` so the caller can drop it (or
    /// build a new MapClient on top of it).
    pub fn into_conn(self) -> Http2Conn {
        self.conn
    }

    /// Read-only access to the current NetMap.
    pub fn netmap(&self) -> &NetMap {
        &self.netmap
    }
}

fn build_map_request(
    node_pub: &NodePublic,
    disco_pub: &DiscoPublic,
    hostname: &str,
    backend_log_id: &str,
    last_seq: i64,
    session_handle: &str,
    endpoints: &[String],
    endpoint_types: &[u8],
    peerapi_port: Option<u16>,
) -> MapRequestWire {
    // M14K: revert from M14J's tsrs-minimum body. The minimal-body
    // diagnostic produced a stub response from real Tailscale (no peers,
    // no DERPMap, our_node with empty fields), even with brand-new keys
    // and an admin-deleted prior node record. Conclusion: the
    // ts-control body shape isn't the gate; tsrs's minimal body works
    // for it (an ephemeral fresh node) but not for us. So go back to
    // matching upstream Go's `tailcfg.MapRequest` shape verbatim:
    // Compress=zstd, full Hostinfo (IPNVersion, BackendLogID, OS,
    // OSVersion, Hostname, NetInfo), Endpoints+EndpointTypes paired.
    //
    // The remaining suspected divergences are at the HTTP-header layer
    // (Accept-Encoding presence, User-Agent value) — fixed in
    // map.rs::start/reissue and http2.rs respectively (this commit).
    // MapRequest body matching what real Tailscale's coord server
    // actually accepts and commits DiscoKey for. Phase 11 bisection
    // found:
    //   - OS / OSVersion: MUST be omitted (setting OS="linux" or any
    //     value breaks the DiscoKey-commit path on the server).
    //   - NetInfo: MUST be omitted from the streaming MapRequest;
    //     sent via the follow-up `send_netinfo_update` lite call
    //     instead.
    //   - IPNVersion / BackendLogID / App: safe to include.
    //   - Compress="zstd": safe (Go-canonical).
    MapRequestWire {
        version: MAP_VERSION,
        compress: REQUESTED_COMPRESS.to_string(),
        keep_alive: true,
        node_key: node_pub.to_nodekey_string(),
        disco_key: disco_pub.to_discokey_string(),
        hostinfo: MapHostinfoWire {
            ipn_version: Some(IPN_VERSION.into()),
            backend_log_id: Some(backend_log_id.into()),
            hostname: hostname.into(),
            os: None,
            os_version: None,
            net_info: None,
            app: Some(APP_NAME.into()),
            // M20 (Taildrop): advertise the peerapi4 service only when the
            // Taildrop receiver is actually bound (`Some(port)`); otherwise
            // omit the field so the body is unchanged from pre-M20.
            services: peerapi_port.map(|port| vec![service_wire(port)]),
        },
        stream: true,
        omit_peers: false,
        read_only: false,
        endpoints: endpoints.to_vec(),
        endpoint_types: endpoint_types.to_vec(),
        map_session_handle: session_handle.to_string(),
        map_session_seq: last_seq,
    }
}

const APP_NAME: &str = "tailscale-vita/0.1.0";

/// Taildrop's `tailcfg.Service.Proto` for the IPv4 peerapi endpoint. Our
/// netstack is v4-only, so we never advertise `peerapi6`.
const PEERAPI4_PROTO: &str = "peerapi4";

/// Build the single `Hostinfo.Services` entry advertising the Taildrop
/// receiver on `port`. Shared by the streaming `build_map_request` and the
/// lite `send_netinfo_update` so both MapRequests carry an identical entry
/// (a later request with a Services-less Hostinfo would drop it).
fn service_wire(port: u16) -> ServiceWire {
    ServiceWire {
        proto: PEERAPI4_PROTO.to_string(),
        port,
        description: "peerapi".to_string(),
    }
}

/// Match upstream Go's `controlclient.Direct.sendMapRequest` which
/// sets `request.Compress = "zstd"`. Server responds with
/// `[u32_le len][zstd-frame(JSON)]` framing per response chunk.
const REQUESTED_COMPRESS: &str = "zstd";

/// Foreground snapshot only: no endpoint or service advertisement, no route installation.
/// Do not persist raw maps, keys, profiles or endpoint addresses in diagnostic output.
#[derive(Debug,PartialEq,Eq)]
pub struct DiagnosticMap {
    pub ipv4: std::net::Ipv4Addr,
    pub ipv6_present: bool,
    pub peers: usize,
    pub peers_with_endpoints: usize,
    pub derp_regions: usize,
    pub policy_present: bool,
    /// False if only incremental peer advertisements were observed.
    pub peer_baseline_explicit: bool,
    pub relay: Option<DiagnosticRelay>,
    pub target: Option<DiagnosticPeer>,
}

#[derive(Clone,PartialEq,Eq,Debug)]
pub struct DiagnosticPeer { pub key:[u8;32], pub relay:DiagnosticRelay }

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct DiagnosticRelay {
    pub region_id:u16,
    pub hostname:String,
}

/// Only official TLS-on-443 relay nodes advertised by the authenticated map.
/// Prefer geographically nearby candidates for this diagnostic, not an RTT claim.
fn select_diagnostic_relay(derp:&serde_json::Value)->Option<DiagnosticRelay>{select_diagnostic_relay_region(derp,None)}
fn select_diagnostic_relay_region(derp:&serde_json::Value,region:Option<u16>)->Option<DiagnosticRelay>{
    let mut candidates=Vec::new();
    for (key,r) in derp.get("Regions")?.as_object()? {
        let Some(id)=r.get("RegionID").and_then(|x|x.as_u64()).and_then(|x|u16::try_from(x).ok()) else {continue};
        if region.is_some_and(|r|r!=id){continue}
        if id==0||key.parse::<u16>().ok()!=Some(id)||r.get("Avoid").and_then(|x|x.as_bool())==Some(true){continue}
        let code=r.get("RegionCode").and_then(|x|x.as_str()).unwrap_or("");
        let rank=match code{"hkg"=>0,"tok"=>1,"sin"=>2,"syd"=>3,_=>4};
        let Some(nodes)=r.get("Nodes").and_then(|x|x.as_array()) else {continue};
        for n in nodes {
            let Some(host)=n.get("HostName").and_then(|x|x.as_str()) else {continue};
            if n.get("STUNOnly").and_then(|x|x.as_bool())==Some(true)||n.get("DERPPort").and_then(|x|x.as_u64()).is_some_and(|p|p!=0&&p!=443)||n.get("InsecureForTests").and_then(|x|x.as_bool())==Some(true){continue}
            if !host.ends_with(".tailscale.com")||host.len()>253||!host.split('.').all(|s|!s.is_empty()&&s.len()<=63&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')&&!s.starts_with('-')&&!s.ends_with('-')){continue}
            if n.get("CertName").and_then(|x|x.as_str()).is_some_and(|s|!s.is_empty()&&s!=host){continue}
            candidates.push((rank,id,host.to_string()));
        }
    }
    candidates.sort();candidates.into_iter().next().map(|(_,region_id,hostname)|DiagnosticRelay{region_id,hostname})
}

fn diagnostic_map_summary(data:&[u8], node:&NodePublic)->Result<Option<DiagnosticMap>,ControlError>{
    let v:serde_json::Value=serde_json::from_slice(data)?;
    diagnostic_map_summary_parsed(&v,node)
}
fn diagnostic_map_summary_parsed(v:&serde_json::Value,node:&NodePublic)->Result<Option<DiagnosticMap>,ControlError>{
    let err=||ControlError::MapDecode("INVALID_ADDRESS_OR_PEER".into());
    if v.get("KeepAlive").and_then(|x|x.as_bool())==Some(true){return Ok(None)}
    let (ipv4,ipv6_present)=diagnostic_own_addresses(&v,node)?;
    let peers=v.get("Peers").and_then(|x|x.as_array()).ok_or_else(||ControlError::MapDecode("MISSING_PEERS".into()))?;
    let regions=v.get("DERPMap").and_then(|x|x.get("Regions")).and_then(|x|x.as_object()).ok_or_else(||ControlError::MapDecode("MISSING_DERP".into()))?;
    if regions.is_empty(){return Err(ControlError::MapDecode("EMPTY_DERP".into()))}
    let mut endpoints=0;let mut seen=std::collections::HashSet::new();
    for p in peers {
        let key=p.get("Key").and_then(|x|x.as_str()).ok_or_else(err)?;
        if !key.starts_with("nodekey:")||NodePublic::from_nodekey_str(key).is_err()||key==node.to_nodekey_string()||!seen.insert(key){return Err(err())}
        if p.get("Endpoints").and_then(|x|x.as_array()).is_some_and(|x|x.iter().any(|ep|ep.as_str().is_some_and(|s|s.parse::<std::net::SocketAddr>().is_ok()))){endpoints+=1;}
    }
    Ok(Some(DiagnosticMap{ipv4,ipv6_present,peers:peers.len(),peers_with_endpoints:endpoints,derp_regions:regions.len(),policy_present:v.get("PacketFilter").is_some_and(|x|x.is_array())||v.get("PacketFilters").is_some_and(|x|x.is_object()),peer_baseline_explicit:true,relay:None,target:None}))
}

fn diagnostic_own_addresses(v:&serde_json::Value,node:&NodePublic)->Result<(std::net::Ipv4Addr,bool),ControlError>{
    let err=||ControlError::MapDecode("INVALID_ADDRESS_OR_PEER".into());
    let own=v.get("Node").and_then(|x|x.as_object()).ok_or_else(||ControlError::MapDecode("MISSING_NODE".into()))?;
    if own.get("Key").and_then(|x|x.as_str())!=Some(node.to_nodekey_string().as_str()){return Err(ControlError::MapDecode("NODE_KEY_MISMATCH".into()))}
    let addresses=own.get("Addresses").and_then(|x|x.as_array()).ok_or_else(||ControlError::MapDecode("MISSING_ADDRESSES".into()))?;
    let mut ipv4=None;let mut ipv6_present=false;
    for a in addresses {
        let (ip,prefix)=a.as_str().ok_or_else(err)?.split_once('/').ok_or_else(err)?;
        match ip.parse::<std::net::IpAddr>().map_err(|_|err())? {
            std::net::IpAddr::V4(ip) if prefix=="32" && ip.octets()[0]==100 && (64..128).contains(&ip.octets()[1]) => {if ipv4.replace(ip).is_some(){return Err(err())}},
            std::net::IpAddr::V6(_) if prefix=="128" => ipv6_present=true,
            _=>{}
        }
    }
    Ok((ipv4.ok_or_else(||ControlError::MapDecode("NO_TAILNET_IPV4".into()))?,ipv6_present))
}

/// In-memory diagnostic accumulator; never writes full server responses.
#[derive(Default)]
struct DiagnosticAccumulator {
    fields: serde_json::Map<String,serde_json::Value>,
    peers: std::collections::BTreeMap<i64,serde_json::Value>,
    explicit: bool,
    network: bool,
    frames: usize,
    relay: Option<DiagnosticRelay>,
    // Retain only the selected test device's identity and its current home relay.
    target_ip: Option<std::net::Ipv4Addr>,
    target_nodes: std::collections::BTreeMap<i64,(NodePublic,u16)>,
    relay_candidates: std::collections::BTreeMap<u16,DiagnosticRelay>,
    stun_candidates: Vec<std::net::SocketAddr>,
}

// Prefer geographically nearby, distinct regions, using explicit IPv4
// targets from the authenticated DERPMap. No DNS or arbitrary third-party
// STUN fallback in this hardware experiment.
fn stun_candidates(derp:&serde_json::Value)->Vec<std::net::SocketAddr>{
 let mut candidates=Vec::new();let Some(regions)=derp.get("Regions").and_then(|x|x.as_object())else{return vec![]};
 for (key,r) in regions{let Some(id)=r.get("RegionID").and_then(|v|v.as_u64()).and_then(|n|u16::try_from(n).ok())else{continue};if id==0||key.parse::<u16>().ok()!=Some(id)||r.get("Avoid").and_then(|v|v.as_bool())==Some(true){continue}
  let rank=match r.get("RegionCode").and_then(|v|v.as_str()).unwrap_or(""){"hkg"=>0,"tok"=>1,"sin"=>2,"syd"=>3,_=>4};
  let Some(nodes)=r.get("Nodes").and_then(|v|v.as_array())else{continue};for n in nodes{
   let Some(host)=n.get("HostName").and_then(|v|v.as_str())else{continue};if !host.ends_with(".tailscale.com")||host.len()>253||!host.split('.').all(|s|!s.is_empty()&&s.len()<=63&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')&&!s.starts_with('-')&&!s.ends_with('-'))||n.get("InsecureForTests").and_then(|v|v.as_bool())==Some(true){continue}
   let Some(ip)=n.get("IPv4").and_then(|v|v.as_str()).and_then(|s|s.parse::<std::net::Ipv4Addr>().ok())else{continue};let o=ip.octets();if ip.is_private()||ip.is_loopback()||ip.is_unspecified()||ip.is_link_local()||ip.is_multicast()||ip.is_broadcast()||ip.is_documentation()||o[0]==0||o[0]>=240||(o[0]==100&&(64..128).contains(&o[1]))||(o[0]==198&&(18..20).contains(&o[1])){continue}
   let port=match n.get("STUNPort"){None=>3478,Some(v)=>match v.as_i64(){Some(0)=>3478,Some(p) if (1..=65535).contains(&p)=>p as u16,_=>continue}};
   candidates.push((rank,id,std::net::SocketAddr::from((ip,port))));
  }
 }
 candidates.sort();let mut ids=Vec::new();let mut out=Vec::new();for (_,id,addr) in candidates{if !ids.contains(&id)&&!out.contains(&addr){ids.push(id);out.push(addr);if out.len()==5{break}}}out
}

pub(crate) fn peer_home_region(p:&serde_json::Value)->u16 {
    p.get("HomeDERP").and_then(|x|x.as_u64()).and_then(|x|u16::try_from(x).ok()).filter(|x|*x!=0)
        .or_else(||p.get("DERP").and_then(|x|x.as_str()).and_then(|s|s.strip_prefix("127.3.3.40:")).and_then(|s|s.parse::<u16>().ok())).unwrap_or(0)
}

impl DiagnosticAccumulator {
    fn apply(&mut self,v:&serde_json::Value,node:&NodePublic)->Result<Option<DiagnosticMap>,ControlError>{
        let invalid=||ControlError::MapDecode("INVALID_ADDRESS_OR_PEER".into());
        if !v.is_object(){return Err(invalid())}
        if v.get("KeepAlive").and_then(|x|x.as_bool())==Some(true){return Ok(None)}
        self.frames=self.frames.saturating_add(1);
        if !self.network&&self.frames>64{return Err(ControlError::MapDecode("FRAME_COUNT_CAP".into()))}
        if self.frames==1&&v.get("Node").is_none_or(|x|x.is_null()){return Err(ControlError::MapDecode("MISSING_NODE".into()))}
        if let Some(own)=v.get("Node").filter(|x|!x.is_null()){
            diagnostic_own_addresses(v,node)?;
            // Retain only the fields needed to validate the address and identity.
            self.fields.insert("Node".into(),serde_json::json!({"Key":own.get("Key"),"Addresses":own.get("Addresses")}));
        }
        if let Some(derp)=v.get("DERPMap").filter(|x|!x.is_null()){
            let regions=derp.get("Regions").and_then(|x|x.as_object()).ok_or_else(||ControlError::MapDecode("MISSING_DERP".into()))?;
            self.relay=select_diagnostic_relay(derp);
            self.relay_candidates.clear();
            if self.network{self.stun_candidates=stun_candidates(derp);}
            if self.target_ip.is_some()||self.network{for key in regions.keys(){if let Ok(id)=key.parse::<u16>(){if let Some(r)=select_diagnostic_relay_region(derp,Some(id)){self.relay_candidates.insert(id,r);}}}}
            self.fields.insert("DERPMap".into(),serde_json::json!({"Regions":regions.keys().map(|k|(k.clone(),serde_json::Value::Null)).collect::<serde_json::Map<_,_>>()}));
        }
        // Presence only: no policy evaluation and no data-plane permission implied.
        if v.get("PacketFilter").is_some_and(|x|x.is_array())||v.get("PacketFilters").is_some_and(|x|x.is_object()) {self.fields.insert("PacketFilter".into(),serde_json::json!([]));}
        let full=v.get("Peers").filter(|x|!x.is_null());
        let has_full=full.is_some();
        if let Some(full)=full {if !full.is_array(){return Err(invalid())}self.peers.clear();self.target_nodes.clear();self.explicit=true;}
        let changes=if has_full{full}else{v.get("PeersChanged").filter(|x|!x.is_null())};
        if let Some(changes)=changes {
            for p in changes.as_array().ok_or_else(invalid)? {
                let id=p.get("ID").and_then(|x|x.as_i64()).filter(|n|*n>0).ok_or_else(invalid)?;
                let key=p.get("Key").and_then(|x|x.as_str()).ok_or_else(invalid)?;
                if !key.starts_with("nodekey:")||NodePublic::from_nodekey_str(key).is_err()||key==node.to_nodekey_string(){return Err(invalid())}
                if has_full&&self.peers.contains_key(&id){return Err(invalid())}
                let endpoint=p.get("Endpoints").and_then(|x|x.as_array()).is_some_and(|a|a.iter().any(|e|e.as_str().is_some_and(|s|s.parse::<std::net::SocketAddr>().is_ok())));
                // Non-network diagnostics need just one endpoint. Network
                // sessions retain a bounded list of discovery candidates.
                let one=p.get("Endpoints").and_then(|x|x.as_array()).and_then(|a|a.iter().find(|e|e.as_str().is_some_and(|s|s.parse::<std::net::SocketAddr>().is_ok())));
                debug_assert_eq!(one.is_some(),endpoint);
                self.peers.insert(id,serde_json::json!({"Key":key,"Endpoints":one.into_iter().collect::<Vec<_>>()}));
                if self.network{
                    let entry=self.peers.get_mut(&id).unwrap();
                    entry["Endpoints"]=direct_candidates(p.get("Endpoints"));
                    if let Some(k)=direct_disco_key(p.get("DiscoKey")){entry["DiscoKey"]=serde_json::Value::String(DiscoPublic(k).to_discokey_string());}
                    if let Some(name)=p.get("Name").and_then(|x|x.as_str()).or_else(||p.get("Hostinfo").and_then(|x|x.get("Hostname")).and_then(|x|x.as_str())){
                        let short=name.split('.').next().unwrap_or("").chars().filter(|c|c.is_ascii_alphanumeric()||*c=='-'||*c=='_').take(31).collect::<String>();
                        if !short.is_empty(){self.peers.get_mut(&id).unwrap()["DisplayName"]=serde_json::Value::String(short);}
                    }
                }
                self.target_nodes.remove(&id);
                if let Some(ip)=self.target_ip {
                    let exact=format!("{ip}/32");
                    if p.get("Addresses").and_then(|v|v.as_array()).is_some_and(|a|a.iter().any(|x|x.as_str()==Some(&exact))){
                        self.target_nodes.insert(id,(NodePublic::from_nodekey_str(key)?,peer_home_region(p)));
                    }
                }
                if self.peers.len()>4096{return Err(ControlError::MapDecode("PEER_COUNT_CAP".into()))}
            }
        }
        if !has_full {if let Some(removed)=v.get("PeersRemoved").filter(|x|!x.is_null()) {for id in removed.as_array().ok_or_else(invalid)?{let id=id.as_i64().ok_or_else(invalid)?;self.peers.remove(&id);self.target_nodes.remove(&id);}}}
        if let Some(patches)=v.get("PeersChangedPatch").filter(|x|!x.is_null()) {
            for p in patches.as_array().ok_or_else(invalid)? {
                let id=p.get("NodeID").and_then(|x|x.as_i64()).ok_or_else(invalid)?;
                // Do not rely on a target whose key or relay has changed in a sparse patch.
                if p.get("Key").is_some_and(|x|!x.is_null())||p.get("HomeDERP").is_some_and(|x|!x.is_null())||p.get("DERPRegion").is_some_and(|x|!x.is_null()){self.target_nodes.remove(&id);}
                if let Some(peer)=self.peers.get_mut(&id){
                    if let Some(key)=p.get("Key").filter(|x|!x.is_null()) {let k=key.as_str().ok_or_else(invalid)?;if !k.starts_with("nodekey:")||NodePublic::from_nodekey_str(k).is_err()||k==node.to_nodekey_string(){return Err(invalid())}peer["Key"]=key.clone();}
                    if let Some(e)=p.get("Endpoints"){if self.network{peer["Endpoints"]=direct_candidates(Some(e));}else if !e.is_null(){let ep=e.as_array().ok_or_else(invalid)?.iter().find(|x|x.as_str().is_some_and(|s|s.parse::<std::net::SocketAddr>().is_ok()));peer["Endpoints"]=serde_json::json!(ep.into_iter().collect::<Vec<_>>());}}
                }
            }
        }
        // A complete empty network catalogue is a valid logged-in state.
        // Retain legacy diagnostic behavior and do not treat an incomplete
        // first incremental map as proof that there are no peers.
        if (self.peers.is_empty()&&!(self.network&&self.explicit))||!self.fields.contains_key("Node")||!self.fields.contains_key("DERPMap"){return Ok(None)}
        let mut fields=self.fields.clone();fields.insert("Peers".into(),serde_json::Value::Array(self.peers.values().cloned().collect()));
        let mut s=diagnostic_map_summary_parsed(&serde_json::Value::Object(fields),node)?.ok_or_else(invalid)?;s.peer_baseline_explicit=self.explicit;
        s.relay=self.relay.clone();
        if self.target_nodes.len()==1 {let (key,region)=self.target_nodes.values().next().unwrap();if key.0!=[0;32]{if let Some(relay)=self.relay_candidates.get(region){s.target=Some(DiagnosticPeer{key:key.0,relay:relay.clone()});}}}
        if !s.policy_present{return Ok(None)}
        Ok(Some(s))
    }
    fn shape(&self,v:&serde_json::Value)->String{
        let present=|k:&str|v.get(k).is_some_and(|x|!x.is_null()) as u8;
        let n=|k:&str|v.get(k).and_then(|x|x.as_array()).map_or(0,|a|a.len());
        format!("NETMAP_FRAME n={} self={} peers_field={} peers={} changed={} removed={} patches={} derp={} policy={} keepalive={}",self.frames,present("Node"),present("Peers"),n("Peers"),n("PeersChanged"),n("PeersRemoved"),n("PeersChangedPatch"),present("DERPMap"), (present("PacketFilter")|present("PacketFilters")),v.get("KeepAlive").and_then(|x|x.as_bool()).unwrap_or(false) as u8)
    }
}

#[test]
fn diagnostic_relay_selection(){
    let v=serde_json::json!({"Regions":{"1":{"RegionID":1,"RegionCode":"nyc","Nodes":[{"HostName":"derp1.tailscale.com"}]},"9":{"RegionID":9,"RegionCode":"hkg","Nodes":[{"HostName":"evil.tailscale.com.example"},{"HostName":"derp-stun.tailscale.com","STUNOnly":true},{"HostName":"derp-bad.tailscale.com","DERPPort":80},{"HostName":"derp-test.tailscale.com","InsecureForTests":true},{"HostName":"derp9.tailscale.com"}]}}});
    let r=select_diagnostic_relay(&v).unwrap();assert_eq!(r.region_id,9);assert_eq!(r.hostname,"derp9.tailscale.com");
    assert!(select_diagnostic_relay(&serde_json::json!({"Regions":{"1":{"RegionID":1,"Nodes":[{"HostName":"example.org"}]}}})).is_none());
}

const DIAG_MAP_CAP:usize=2*1024*1024;
fn diag_frame(buf:&mut Vec<u8>)->Result<Option<Vec<u8>>,ControlError>{
    if buf.len()<4{return Ok(None)}
    let n=u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
    if n==0||n>DIAG_MAP_CAP{return Err(ControlError::MapFrameTooLarge{len:n,cap:DIAG_MAP_CAP})}
    if buf.len()<n+4{return Ok(None)}
    let frame=buf[4..4+n].to_vec();buf.drain(..4+n);Ok(Some(frame))
}

pub fn diagnostic_snapshot(conn:&mut Http2Conn,node:&NodePublic,disco:&DiscoPublic,hostname:&str,log_id:&str,mut record:impl FnMut(&str)->Result<(),ControlError>)->Result<DiagnosticMap,ControlError>{
    diagnostic_snapshot_for_peer(conn,node,disco,hostname,log_id,None,&mut record)
}

pub fn diagnostic_snapshot_for_peer(conn:&mut Http2Conn,node:&NodePublic,disco:&DiscoPublic,hostname:&str,log_id:&str,target_ip:Option<std::net::Ipv4Addr>,mut record:impl FnMut(&str)->Result<(),ControlError>)->Result<DiagnosticMap,ControlError>{
    let (summary,_session)=diagnostic_open_session(conn,node,disco,hostname,log_id,target_ip,&mut record)?;
    conn.drop_stream();Ok(summary)
}

/// Keep the authenticated map stream and partial framing state alive during
/// the bounded peer handshake. No IP routes or application data are enabled.
pub struct DiagnosticSession { acc:DiagnosticAccumulator, buf:Vec<u8>, native:Option<crate::native_session::NativeSession>, failed:bool }

// Discovery metadata is not a grant. Preserve only IPv4 underlay
// candidates; a tailnet address could recurse into our own /32 route.
fn direct_candidates(v:Option<&serde_json::Value>)->serde_json::Value{
    use std::net::SocketAddrV4;
    let mut result=Vec::new();
    if let Some(a)=v.and_then(|v|v.as_array()){
        for x in a.iter().take(128){
            let Some(ep)=x.as_str().and_then(|s|s.parse::<SocketAddrV4>().ok())else{continue};
            let ip=*ep.ip();let o=ip.octets();
            if ep.port()==0||ip.is_unspecified()||ip.is_loopback()||ip.is_multicast()||ip.is_broadcast()||ip.is_link_local()||o[0]==0||o[0]>=240||(o[0]==100&&(64..128).contains(&o[1]))||result.contains(&ep){continue}
            result.push(ep);if result.len()==16{break}
        }
    }
    serde_json::json!(result.iter().map(ToString::to_string).collect::<Vec<_>>())
}
fn direct_disco_key(v:Option<&serde_json::Value>)->Option<[u8;32]>{
    let s=v?.as_str()?.strip_prefix("discokey:")?;if s.len()!=64||!s.is_ascii(){return None}
    let mut k=[0;32];for (i,b) in k.iter_mut().enumerate(){*b=u8::from_str_radix(&s[i*2..i*2+2],16).ok()?;}
    (k!=[0;32]).then_some(k)
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct DirectPeerCandidate {pub node_key:[u8;32],pub disco_key:[u8;32],pub endpoints:Vec<std::net::SocketAddr>}
/// Authenticated snapshot for the candidate multi-peer runtime. The relay
/// vector shares the exact order of the network plan. A missing verified
/// home region is represented explicitly, never guessed from another peer.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct NetworkRelayPlan{
    pub network:crate::native_session::NetworkPlan,
    pub relays:Vec<Option<DiagnosticRelay>>,
}
impl NetworkRelayPlan{
    /// A fresh authenticated control session has its own grant nonce and
    /// generation. Compare the *installed resource contract* only; this
    /// does not validate old grants or authorize native payload. A later
    /// owner commit must independently bind the new authenticated plan.
    pub fn retained_resources_compatible(&self,new:&Self)->bool{
        let a=&self.network;let b=&new.network;
        a.generation!=0&&b.generation!=0&&a.own==b.own&&a.own_key==b.own_key&&
        !a.peers.is_empty()&&a.peers.len()==b.peers.len()&&
        self.relays.len()==a.peers.len()&&self.relays==new.relays&&self.relays.iter().all(Option::is_some)&&
        a.peers.iter().zip(&b.peers).all(|(x,y)|x.grant.generation()==a.generation&&y.grant.generation()==b.generation&&
            x.grant.own()==a.own&&y.grant.own()==b.own&&x.grant.peer()==y.grant.peer()&&x.grant.key()==y.grant.key()&&x.inbound==y.inbound&&x.home_region==y.home_region)
    }
    /// Retirement-only compatibility for the old native carrier. A new
    /// plan must independently grant the same selected inbound permissions
    /// in the same authenticated session. Never use this to continue normal
    /// pumping or to install a new plan with the old generation.
    pub fn relay_retirement_compatible(&self,new:&Self)->bool{
        let a=&self.network;let b=&new.network;
        a.generation<b.generation&&a.own==b.own&&a.own_key==b.own_key&&
        !a.peers.is_empty()&&a.peers.len()==b.peers.len()&&
        self.relays.len()==a.peers.len()&&new.relays.len()==b.peers.len()&&
        self.relays.iter().all(Option::is_some)&&new.relays.iter().all(Option::is_some)&&
        (self.relays!=new.relays||a.peers.iter().zip(&b.peers).any(|(x,y)|x.home_region!=y.home_region))&&
        a.peers.iter().zip(&b.peers).all(|(x,y)|x.grant.generation()==a.generation&&y.grant.generation()==b.generation&&
            x.grant.same_session_identity(&y.grant)&&x.inbound==y.inbound)
    }
    /// Filter by local choices without changing the full authenticated
    /// catalogue, and retain the exact peer-to-region correspondence.
    pub fn selected(&self,selection:&crate::native_session::PeerSelection)->Result<Self,ControlError>{
        if self.network.peers.len()!=self.relays.len(){return Err(ControlError::MapDecode("NETWORK_LANE_MISMATCH".into()))}
        let relays=self.network.peers.iter().zip(&self.relays)
            .filter(|(p,_)|selection.contains(&p.grant.key())).map(|(_,r)|r.clone()).collect();
        Ok(Self{network:selection.project(&self.network),relays})
    }
}

impl DiagnosticSession {
    pub fn stun_candidates(&self)->Vec<std::net::SocketAddr>{if self.failed||!self.buf.is_empty()||!self.acc.network{vec![]}else{self.acc.stun_candidates.clone()}}
    /// One entry per selected native lane, in exactly that order. An
    /// ambiguous/missing Disco identity is relay-only. The authenticated
    /// native plan remains the sole authority for peer admission.
    pub fn direct_candidates_for(&self,plan:&NetworkRelayPlan,selection:&crate::native_session::PeerSelection)->Result<Vec<Option<DirectPeerCandidate>>,ControlError>{
        let current=self.network_relay_plan()?.selected(selection)?;
        if current!=*plan||plan.network.peers.len()>crate::native_session::MAX_NETWORK_PEERS{return Err(ControlError::MapDecode("DIRECT_PLAN_STALE".into()))}
        let mut result=Vec::new();
        for p in &plan.network.peers{
            let node_key=p.grant.key();let k=NodePublic(node_key).to_nodekey_string();
            let candidate=self.acc.peers.values().find(|v|v.get("Key").and_then(|x|x.as_str())==Some(k.as_str())).and_then(|v|{
                let disco_key=direct_disco_key(v.get("DiscoKey"))?;
                if self.acc.peers.values().filter(|p|direct_disco_key(p.get("DiscoKey"))==Some(disco_key)).count()!=1{return None}
                let endpoints=v.get("Endpoints")?.as_array()?.iter().filter_map(|x|x.as_str()?.parse().ok()).collect();
                Some(DirectPeerCandidate{node_key,disco_key,endpoints})
            });result.push(candidate);
        }
        Ok(result)
    }
    /// Control-only relay retention: peer changes are not themselves a
    /// loss of our authenticated session. No peer traffic is authorized
    /// by this check. Incomplete frames postpone the next validation.
    pub fn control_relay_current(&self,own:std::net::Ipv4Addr,relay:&DiagnosticRelay)->Result<bool,ControlError>{
        if self.failed||!self.acc.network{return Err(ControlError::MapDecode("NETWORK_MAP_NOT_READY".into()))}
        if !self.buf.is_empty(){return Ok(false)}
        let p=self.network_relay_plan()?;
        if p.network.own!=own||self.acc.relay_candidates.get(&relay.region_id)!=Some(relay){
            return Err(ControlError::MapDecode("CONTROL_RELAY_CHANGED".into()))
        }
        Ok(true)
    }
    pub fn network_display_name(&self,key:[u8;32])->Option<String>{
        if self.failed||!self.acc.network{return None}
        let key=NodePublic(key).to_nodekey_string();
        self.acc.peers.values().find(|p|p.get("Key").and_then(|x|x.as_str())==Some(key.as_str()))
            .and_then(|p|p.get("DisplayName")).and_then(|x|x.as_str()).map(str::to_owned)
    }
    pub fn network_relay_plan(&self)->Result<NetworkRelayPlan,ControlError>{
        if self.failed||!self.acc.network||!self.buf.is_empty(){return Err(ControlError::MapDecode("NETWORK_MAP_NOT_READY".into()))}
        let network=self.native.as_ref().ok_or_else(||ControlError::MapDecode("NATIVE_NOT_ENABLED".into()))?.network_plan().map_err(|e|ControlError::MapDecode(e.code().into()))?;
        let relays=network.peers.iter().map(|p|self.acc.relay_candidates.get(&p.home_region).cloned()).collect();
        Ok(NetworkRelayPlan{network,relays})
    }
    pub fn network_relay_plan_current(&self,plan:&NetworkRelayPlan)->bool{
        self.network_relay_plan().is_ok_and(|current|current==*plan)
    }
    /// Update the authenticated network snapshot without a selected peer.
    /// Runtime must reconcile changed plans before using an old lane table.
    pub fn poll_network(&mut self,conn:&mut Http2Conn,node:&NodePublic,budget:Duration)->Result<(),ControlError>{
        self.poll_network_chunk(node,||conn.next_chunk_timeout(budget))
    }
    fn poll_network_chunk(&mut self,node:&NodePublic,read:impl FnOnce()->Result<ChunkOutcome,ControlError>)->Result<(),ControlError>{
        if self.failed||!self.acc.network{return Err(ControlError::MapDecode("NETWORK_MAP_NOT_READY".into()))}
        let result=(||{
            match read()?{
                ChunkOutcome::Chunk(c)=>{if c.len()>DIAG_MAP_CAP+4-self.buf.len(){return Err(ControlError::MapDecode("BUFFER_CAP".into()))}self.buf.extend_from_slice(&c);},
                ChunkOutcome::Eof=>return Err(ControlError::MapConnectionLost("network map body EOF".into())),
                ChunkOutcome::Timeout=>{},
            }
            while let Some(frame)=diag_frame(&mut self.buf)?{let decoded=diagnostic_decode_frame(&frame)?;self.consume_network(&decoded,node)?;}
            Ok(())
        })();
        if result.is_err(){self.revoke()}result
    }
    /// A fragmented authenticated frame is not a new grant. Finish reading
    /// within a short fixed budget before allowing the caller to pump again.
    /// No native callbacks or heartbeats are performed by this function.
    pub fn poll_network_complete(&mut self,conn:&mut Http2Conn,node:&NodePublic,idle:Duration)->Result<(),ControlError>{
        self.poll_network_complete_with(node,idle,Duration::from_millis(300),|budget|conn.next_chunk_timeout(budget))
    }
    fn poll_network_complete_with(&mut self,node:&NodePublic,idle:Duration,window:Duration,mut read:impl FnMut(Duration)->Result<ChunkOutcome,ControlError>)->Result<(),ControlError>{
        let at=Instant::now();
        self.poll_network_chunk(node,||read(idle.min(window)))?;
        let mut chunks=1;
        while !self.buf.is_empty(){
            let left=window.saturating_sub(at.elapsed());
            if left.is_zero()||chunks>=256{self.revoke();return Err(ControlError::MapDecode("PENDING_FRAME_DEADLINE".into()))}
            self.poll_network_chunk(node,||read(left.min(Duration::from_millis(10))))?;
            chunks+=1;
        }
        Ok(())
    }
    fn consume_network(&mut self,decoded:&[u8],node:&NodePublic)->Result<(),ControlError>{
        let v:serde_json::Value=serde_json::from_slice(decoded)?;
        let n=self.native.as_mut().ok_or_else(||ControlError::MapDecode("NATIVE_NOT_ENABLED".into()))?;
        n.apply_parsed(&v,decoded.len()).map_err(|e|ControlError::MapDecode(format!("NATIVE_{}_{}",n.stage(),e.code())))?;
        self.acc.apply(&v,node)?;
        Ok(())
    }
    pub fn poll_peer(&mut self,conn:&mut Http2Conn,node:&NodePublic,expected:&DiagnosticPeer,own_ip:std::net::Ipv4Addr,budget:Duration)->Result<(),ControlError>{
        if self.failed{return Err(ControlError::MapDecode("SESSION_REVOKED".into()))}
        let result=self.poll_inner(conn,node,expected,own_ip,budget);
        if result.is_err(){self.revoke();}result
    }
    pub fn revoke(&mut self){self.failed=true;self.buf.clear();if let Some(s)=self.native.as_mut(){s.revoke();}}
    /// The native plan is valid only in this live, selected control session.
    /// Callers must retire installed native state before replacing a plan.
    pub fn native_plan(&self,requested:&[(u8,u16)])->Result<crate::native_session::NativePlan,ControlError>{
        if self.failed{return Err(ControlError::MapDecode("SESSION_REVOKED".into()))}
        if !self.buf.is_empty(){return Err(ControlError::MapDecode("NATIVE_PENDING_FRAME".into()))}
        self.native.as_ref().ok_or_else(||ControlError::MapDecode("NATIVE_NOT_ENABLED".into()))?.native_plan(requested).map_err(|_|ControlError::MapDecode("NATIVE_POLICY_DENIED".into()))
    }
    pub fn native_plan_current(&self,plan:&crate::native_session::NativePlan)->bool{
        self.native_plan(plan.rules()).is_ok_and(|p|p.grant()==plan.grant()&&p.own_key()==plan.own_key()&&p.rules()==plan.rules())
    }
    fn consume(&mut self,decoded:&[u8],node:&NodePublic,expected:&DiagnosticPeer,own_ip:std::net::Ipv4Addr)->Result<(),ControlError>{
        if self.failed{return Err(ControlError::MapDecode("SESSION_REVOKED".into()))}
        let result=self.consume_inner(decoded,node,expected,own_ip);
        if result.is_err(){self.revoke();}result
    }
    fn consume_inner(&mut self,decoded:&[u8],node:&NodePublic,expected:&DiagnosticPeer,own_ip:std::net::Ipv4Addr)->Result<(),ControlError>{
        let v:serde_json::Value=serde_json::from_slice(decoded)?;
        let keepalive=v.get("KeepAlive").and_then(|x|x.as_bool())==Some(true);
        if let Some(s)=self.native.as_mut(){s.apply_parsed(&v,decoded.len()).map_err(|e|ControlError::MapDecode(format!("NATIVE_{}_{}",s.stage(),e.code())))?;}
        let summary=self.acc.apply(&v,node)?;
        if !keepalive {
            let s=summary.ok_or_else(||ControlError::MapDecode("PEER_MAP_CHANGED".into()))?;
            if s.target.as_ref()!=Some(expected)||s.ipv4!=own_ip{return Err(ControlError::MapDecode("PEER_MAP_CHANGED".into()))}
            if let Some(n)=self.native.as_ref(){let g=n.grant().map_err(|_|ControlError::MapDecode("NATIVE_PEER_INVALID".into()))?;if g.key()!=expected.key||g.own()!=own_ip{return Err(ControlError::MapDecode("NATIVE_PEER_INVALID".into()))}}
        }Ok(())
    }
    fn poll_inner(&mut self,conn:&mut Http2Conn,node:&NodePublic,expected:&DiagnosticPeer,own_ip:std::net::Ipv4Addr,budget:Duration)->Result<(),ControlError>{
        match conn.next_chunk_timeout(budget)? {
            ChunkOutcome::Chunk(c)=>{if c.len()>DIAG_MAP_CAP+4-self.buf.len(){return Err(ControlError::MapDecode("BUFFER_CAP".into()))}self.buf.extend_from_slice(&c);},
            ChunkOutcome::Eof=>return Err(ControlError::MapDecode("BODY_EOF".into())),
            ChunkOutcome::Timeout=>{},
        }
        while let Some(frame)=diag_frame(&mut self.buf)? {
            let decoded=diagnostic_decode_frame(&frame)?;self.consume(&decoded,node,expected,own_ip)?;
        }
        Ok(())
    }
}

/// Report an already authenticated and reachable home DERP. The streaming
/// request is not the metadata-update path on current control servers.
pub fn diagnostic_report_home(conn:&mut Http2Conn,node:&NodePublic,disco:&DiscoPublic,hostname:&str,log_id:&str,region:u16)->Result<(),ControlError>{
    if region==0||!conn.streaming(){return Err(ControlError::MapDecode("HOME_REPORT_INVALID".into()))}
    let mut update=build_map_request(node,disco,hostname,log_id,0,"",&[],&[],None);
    update.stream=false;update.keep_alive=false;update.compress.clear();update.omit_peers=true;
    update.hostinfo.net_info=Some(NetInfoWire{preferred_derp:region as i32,link_type:"wifi".into(),working_udp:None,working_ipv6:None,have_port_map:false});
    let lb=node.to_nodekey_string();
    let response=conn.request_with_budget(Method::POST,"/machine/map",&serde_json::to_vec(&update)?,&[("content-type","application/json"),("ts-lb",&lb)],"controlplane.tailscale.com",Some(Duration::from_secs(15)),64*1024)?;
    if response.status!=200{return Err(ControlError::Http{status:response.status,body:String::new()})}
    Ok(())
}

/// Explicit replacement of the initial direct socket's STUN candidates.
/// Empty arrays are intentionally serialized for the withdrawal request.
fn endpoint_report_body(node:&NodePublic,disco:&DiscoPublic,hostname:&str,log_id:&str,region:u16,endpoints:&[std::net::SocketAddr])->Result<serde_json::Value,ControlError>{
    if region==0||endpoints.len()>5{return Err(ControlError::MapDecode("ENDPOINT_REPORT_INVALID".into()))}
    let mut eps=Vec::new();for &addr in endpoints{let std::net::SocketAddr::V4(v)=addr else{return Err(ControlError::MapDecode("ENDPOINT_REPORT_INVALID".into()))};let ip=*v.ip();let o=ip.octets();if v.port()==0||ip.is_private()||ip.is_loopback()||ip.is_unspecified()||ip.is_link_local()||ip.is_multicast()||ip.is_broadcast()||ip.is_documentation()||o[0]==0||o[0]>=240||(o[0]==100&&(64..128).contains(&o[1]))||(o[0]==198&&(18..20).contains(&o[1]))||eps.contains(&addr.to_string()){return Err(ControlError::MapDecode("ENDPOINT_REPORT_INVALID".into()))}eps.push(addr.to_string());}
    let types=vec![2u8;eps.len()];let mut update=build_map_request(node,disco,hostname,log_id,0,"",&eps,&types,None);
    update.stream=false;update.keep_alive=false;update.compress.clear();update.omit_peers=true;
    update.hostinfo.net_info=Some(NetInfoWire{preferred_derp:region as i32,link_type:"wifi".into(),working_udp:if eps.is_empty(){None}else{Some(true)},working_ipv6:None,have_port_map:false});
    let mut value=serde_json::to_value(update)?;value["Endpoints"]=serde_json::json!(eps);value["EndpointTypes"]=serde_json::json!(types);Ok(value)
}
pub fn diagnostic_report_endpoints(conn:&mut Http2Conn,node:&NodePublic,disco:&DiscoPublic,hostname:&str,log_id:&str,region:u16,endpoints:&[std::net::SocketAddr])->Result<(),ControlError>{
    if !conn.streaming(){return Err(ControlError::MapDecode("ENDPOINT_REPORT_NOT_STREAMING".into()))}
    let body=endpoint_report_body(node,disco,hostname,log_id,region,endpoints)?;let lb=node.to_nodekey_string();
    let response=conn.request_with_budget(Method::POST,"/machine/map",&serde_json::to_vec(&body)?,&[("content-type","application/json"),("ts-lb",&lb)],"controlplane.tailscale.com",Some(Duration::from_secs(5)),64*1024)?;
    if response.status!=200{return Err(ControlError::Http{status:response.status,body:String::new()})}Ok(())
}

pub fn diagnostic_open_session(conn:&mut Http2Conn,node:&NodePublic,disco:&DiscoPublic,hostname:&str,log_id:&str,target_ip:Option<std::net::Ipv4Addr>,mut record:impl FnMut(&str)->Result<(),ControlError>)->Result<(DiagnosticMap,DiagnosticSession),ControlError>{
    diagnostic_open_inner(conn,node,disco,hostname,log_id,target_ip,None,&mut record)
}

/// Opt-in provisioning: policy and selected peer validation consume the
/// same authenticated decoded map frames, without exporting raw maps.
pub fn diagnostic_open_native_session(conn:&mut Http2Conn,node:&NodePublic,disco:&DiscoPublic,hostname:&str,log_id:&str,target_ip:std::net::Ipv4Addr,mut record:impl FnMut(&str)->Result<(),ControlError>)->Result<(DiagnosticMap,DiagnosticSession),ControlError>{
    let native=crate::native_session::NativeSession::new(NodePublic(node.0),target_ip).map_err(|_|ControlError::MapDecode("NATIVE_PEER_INVALID".into()))?;
    diagnostic_open_inner(conn,node,disco,hostname,log_id,Some(target_ip),Some(native),&mut record)
}
pub fn diagnostic_open_network_session(conn:&mut Http2Conn,node:&NodePublic,disco:&DiscoPublic,hostname:&str,log_id:&str,mut record:impl FnMut(&str)->Result<(),ControlError>)->Result<(DiagnosticMap,DiagnosticSession),ControlError>{
    let native=crate::native_session::NativeSession::new_network(NodePublic(node.0)).map_err(|_|ControlError::MapDecode("NATIVE_PEER_INVALID".into()))?;
    diagnostic_open_inner(conn,node,disco,hostname,log_id,None,Some(native),&mut record)
}
fn diagnostic_open_inner(conn:&mut Http2Conn,node:&NodePublic,disco:&DiscoPublic,hostname:&str,log_id:&str,target_ip:Option<std::net::Ipv4Addr>,mut native:Option<crate::native_session::NativeSession>,mut record:impl FnMut(&str)->Result<(),ControlError>)->Result<(DiagnosticMap,DiagnosticSession),ControlError>{
    // Use streaming snapshot path; v68+ server ignores endpoint/hostinfo updates on streaming requests.
    let req=build_map_request(node,disco,hostname,log_id,0,"",&[],&[],None);
    let lb=node.to_nodekey_string();let body=serde_json::to_vec(&req)?;
    let head=conn.request_stream_with_budget(Method::POST,"/machine/map",&body,&[("content-type","application/json"),("ts-lb",&lb)],"controlplane.tailscale.com",Some(Duration::from_secs(25)))?;
    if head.status!=200{return Err(ControlError::Http{status:head.status,body:String::new()})}
    if head.headers.iter().any(|(k,v)|k.eq_ignore_ascii_case("content-encoding")&&!v.eq_ignore_ascii_case("identity")){return Err(ControlError::MapDecode("HTTP_ENCODING".into()))}
    let deadline=Instant::now()+Duration::from_secs(45);let mut buf=Vec::new();let mut acc=DiagnosticAccumulator{target_ip,network:target_ip.is_none()&&native.is_some(),..Default::default()};let mut updated=false;
    loop {
        while let Some(frame)=diag_frame(&mut buf)? {
            let decoded=diagnostic_decode_frame(&frame)?;let v:serde_json::Value=serde_json::from_slice(&decoded)?;
            record(&acc.shape(&v))?;
            if let Some(n)=native.as_mut(){n.apply_parsed(&v,decoded.len()).map_err(|e|ControlError::MapDecode(format!("NATIVE_{}_{}",n.stage(),e.code())))?;}
            if let Some(s)=acc.apply(&v,node)?{
                if let Some(n)=native.as_ref(){
                    if acc.network{
                        let plan=n.network_plan().map_err(|e|ControlError::MapDecode(e.code().into()))?;
                        if plan.own!=s.ipv4{return Err(ControlError::MapDecode("NATIVE_PEER_INVALID".into()))}
                    }else{
                        let g=n.grant().map_err(|_|ControlError::MapDecode("NATIVE_PEER_INVALID".into()))?;
                        if s.target.as_ref().is_none_or(|p|p.key!=g.key())||s.ipv4!=g.own(){return Err(ControlError::MapDecode("NATIVE_PEER_INVALID".into()))}
                    }
                }
                return Ok((s,DiagnosticSession{acc,buf,native,failed:false}))
            }
            if !updated&&acc.frames>0 {
                updated=true;
                let (ip,v6)=diagnostic_own_addresses(&serde_json::Value::Object(acc.fields.clone()),node)?;
                record(&format!("NETMAP_INITIAL_SELF ipv4={ip} ipv6={}",v6 as u8))?;
                // The companion non-streaming request is the actual own-node update.
                // No reachable UDP endpoint or DERP selection has been verified yet.
                let mut update=build_map_request(node,disco,hostname,log_id,0,"",&[],&[],None);
                update.stream=false;update.keep_alive=false;update.compress.clear();update.omit_peers=true;
                update.hostinfo.net_info=Some(NetInfoWire{preferred_derp:0,link_type:"wifi".into(),working_udp:None,working_ipv6:None,have_port_map:false});
                record("NETMAP_NETINFO_UPDATE")?;
                let budget=deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(15));
                if budget.is_zero(){return Err(ControlError::MapDecode("BODY_TIMEOUT".into()))}
                let response=conn.request_with_budget(Method::POST,"/machine/map",&serde_json::to_vec(&update)?,&[("content-type","application/json"),("ts-lb",&lb)],"controlplane.tailscale.com",Some(budget),64*1024)?;
                if response.status!=200{return Err(ControlError::Http{status:response.status,body:String::new()})}
                record("NETMAP_NETINFO_UPDATE_OK")?;
            }
        }
        let remaining=deadline.saturating_duration_since(Instant::now());if remaining.is_zero(){return Err(ControlError::MapDecode("BODY_TIMEOUT".into()))}
        match conn.next_chunk_timeout(remaining)? {
            ChunkOutcome::Chunk(c)=>{if c.len()>DIAG_MAP_CAP+4-buf.len(){return Err(ControlError::MapDecode("BUFFER_CAP".into()))}buf.extend_from_slice(&c);},
            ChunkOutcome::Eof=>return Err(ControlError::MapDecode("BODY_EOF".into())),
            ChunkOutcome::Timeout=>return Err(ControlError::MapDecode("BODY_TIMEOUT".into())),
        }
    }
}

#[test]
fn diagnostic_map_incremental_observation(){
    let node=NodePublic([1;32]);let p=NodePublic([2;32]);let mut a=DiagnosticAccumulator::default();
    let initial=serde_json::json!({"Node":{"Key":node.to_nodekey_string(),"Addresses":["100.123.233.39/32"]},"DERPMap":{"Regions":{"1":{}}},"PacketFilter":[]});
    assert!(a.apply(&initial,&node).unwrap().is_none());
    let delta=serde_json::json!({"PeersChanged":[{"ID":3,"Key":p.to_nodekey_string(),"Endpoints":["192.0.2.1:41641"]}]});
    let s=a.apply(&delta,&node).unwrap().unwrap();assert_eq!(s.peers,1);assert_eq!(s.peers_with_endpoints,1);assert!(!s.peer_baseline_explicit);
    let remove=serde_json::json!({"PeersRemoved":[3]});assert!(a.apply(&remove,&node).unwrap().is_none());
    let full=serde_json::json!({"Peers":[{"ID":3,"Key":p.to_nodekey_string()}]});assert!(a.apply(&full,&node).unwrap().unwrap().peer_baseline_explicit);
    let wrong=serde_json::json!({"Node":{"Key":p.to_nodekey_string(),"Addresses":["100.64.0.1/32"]}});assert!(a.apply(&wrong,&node).is_err());
}

#[test]
fn diagnostic_target_revocation_and_relay_change(){
    let node=NodePublic([1;32]);let p=NodePublic([2;32]);
    let ip=std::net::Ipv4Addr::new(100,67,7,47);
    let mut a=DiagnosticAccumulator{target_ip:Some(ip),..Default::default()};
    let initial=serde_json::json!({"Node":{"Key":node.to_nodekey_string(),"Addresses":["100.123.233.39/32"]},"DERPMap":{"Regions":{"20":{"RegionID":20,"RegionCode":"hkg","Nodes":[{"HostName":"derp20b.tailscale.com"}]}}},"PacketFilter":[],"PeersChanged":[{"ID":3,"Key":p.to_nodekey_string(),"Addresses":["100.67.7.47/32"],"HomeDERP":20}]});
    let s=a.apply(&initial,&node).unwrap().unwrap();assert_eq!(s.target.unwrap().key,p.0);
    let patch=serde_json::json!({"PeersChangedPatch":[{"NodeID":3,"HomeDERP":21}]});assert!(a.apply(&patch,&node).unwrap().unwrap().target.is_none());
    a.apply(&initial,&node).unwrap();let removed=serde_json::json!({"PeersRemoved":[3]});assert!(a.apply(&removed,&node).unwrap().is_none());assert!(a.target_nodes.is_empty());
}

#[test]
fn network_diagnostic_regions_and_lifecycle(){
    use crate::native_session::NativeSession;
    let node=NodePublic([1;32]);
    let mut peers:Vec<_>=(2u8..=6).map(|i|serde_json::json!({"ID":i,"Key":NodePublic([i;32]).to_nodekey_string(),"Addresses":[format!("100.64.1.{i}/32")],"HomeDERP":if i%2==0{20}else{1}})).collect();
    peers[4]["HomeDERP"]=serde_json::json!(99);
    let initial=serde_json::json!({"Node":{"Key":node.to_nodekey_string(),"Addresses":["100.64.1.1/32"]},"DERPMap":{"Regions":{"20":{"RegionID":20,"Nodes":[{"HostName":"derp20b.tailscale.com"}]},"1":{"RegionID":1,"Nodes":[{"HostName":"derp1.tailscale.com"}]},"99":{"RegionID":99,"Nodes":[{"HostName":"unverified.example"}]}}},"Peers":peers,"PacketFilter":[]});
    let mut s=DiagnosticSession{acc:DiagnosticAccumulator{network:true,..Default::default()},buf:Vec::new(),native:Some(NativeSession::new_network(NodePublic(node.0)).unwrap()),failed:false};
    s.consume_network(&serde_json::to_vec(&initial).unwrap(),&node).unwrap();
    let plan=s.network_relay_plan().unwrap();
    let relay=plan.relays[0].as_ref().unwrap().clone();
    assert!(s.control_relay_current(plan.network.own,&relay).unwrap());
    assert_eq!(plan.network.peers.len(),5);
    assert_eq!(plan.relays.iter().map(|r|r.as_ref().map(|r|r.region_id)).collect::<Vec<_>>(),vec![Some(20),Some(1),Some(20),Some(1),None]);
    let mut choice=crate::native_session::PeerSelection::initial(&plan.network);
    choice.set(&plan.network,[2;32],false).unwrap();
    choice.set(&plan.network,[4;32],false).unwrap();
    let selected=plan.selected(&choice).unwrap();
    assert_eq!(selected.network.peers.iter().map(|p|p.grant.key()[0]).collect::<Vec<_>>(),vec![3,5,6]);
    assert_eq!(selected.relays.iter().map(|r|r.as_ref().map(|r|r.region_id)).collect::<Vec<_>>(),vec![Some(1),Some(1),None]);
    s.consume_network(br#"{"KeepAlive":true}"#,&node).unwrap();assert!(s.network_relay_plan_current(&plan));
    s.buf.push(1);assert!(!s.network_relay_plan_current(&plan));s.buf.clear();
    for _ in 0..70{s.consume_network(br#"{"PacketFilter":[]}"#,&node).unwrap();}
    assert!(!s.network_relay_plan_current(&plan));assert_eq!(s.network_relay_plan().unwrap().network.peers.len(),5);
    s.consume_network(br#"{"PeersRemoved":[2]}"#,&node).unwrap();
    let after=s.network_relay_plan().unwrap();assert_eq!(after.network.peers.len(),4);assert_eq!(after.relays[0].as_ref().unwrap().region_id,1);
    assert!(s.control_relay_current(plan.network.own,&relay).unwrap());
    s.buf.push(1);assert!(!s.control_relay_current(plan.network.own,&relay).unwrap());s.buf.clear();
    assert!(s.control_relay_current("100.64.9.1".parse().unwrap(),&relay).is_err());
    s.acc.relay_candidates.remove(&relay.region_id);assert!(s.control_relay_current(plan.network.own,&relay).is_err());
    s.revoke();assert!(s.network_relay_plan().is_err());
}

#[test]
fn relay_retirement_requires_same_session_and_exact_selected_permissions(){
    use crate::native_session::NativeSession;
    let node=NodePublic([1;32]);let peer=NodePublic([2;32]);
    let p=serde_json::json!({"ID":2,"Key":peer.to_nodekey_string(),"Addresses":["100.64.1.2/32"],"HomeDERP":20});
    let initial=serde_json::json!({"Node":{"Key":node.to_nodekey_string(),"Addresses":["100.64.1.1/32"]},"DERPMap":{"Regions":{"20":{"RegionID":20,"Nodes":[{"HostName":"derp20b.tailscale.com"}]},"1":{"RegionID":1,"Nodes":[{"HostName":"derp1.tailscale.com"}]}}},"Peers":[p.clone()],"PacketFilter":[{"SrcIPs":["100.64.1.2/32"],"DstPorts":[{"IP":"100.64.1.1/32","Ports":{"First":21,"Last":21}}],"IPProto":[6]}]});
    let make=||{let mut s=DiagnosticSession{acc:DiagnosticAccumulator{network:true,..Default::default()},buf:Vec::new(),native:Some(NativeSession::new_network(NodePublic(node.0)).unwrap()),failed:false};s.consume_network(&serde_json::to_vec(&initial).unwrap(),&node).unwrap();s};
    let mut s=make();let old=s.network_relay_plan().unwrap();assert!(!old.network.peers[0].inbound.is_empty());
    let fresh=make().network_relay_plan().unwrap();
    assert_ne!(old,fresh);assert!(old.retained_resources_compatible(&fresh));
    let mut fresh_different=make();fresh_different.consume_network(br#"{"PacketFilter":[]}"#,&node).unwrap();
    assert!(!old.retained_resources_compatible(&fresh_different.network_relay_plan().unwrap()));
    let mut next=p.clone();next["HomeDERP"]=serde_json::json!(1);
    let update=serde_json::to_vec(&serde_json::json!({"PeersChanged":[next.clone()]})).unwrap();
    s.consume_network(&update,&node).unwrap();let new=s.network_relay_plan().unwrap();
    assert!(old.relay_retirement_compatible(&new));assert!(!old.relay_retirement_compatible(&old));assert!(!new.relay_retirement_compatible(&old));
    assert!(!old.retained_resources_compatible(&new));
    let mut other=make();other.consume_network(&update,&node).unwrap();assert!(!old.relay_retirement_compatible(&other.network_relay_plan().unwrap()));
    let mut invalid=new.clone();invalid.relays[0]=None;assert!(!old.relay_retirement_compatible(&invalid));
    s.consume_network(br#"{"PacketFilter":[]}"#,&node).unwrap();assert!(!old.relay_retirement_compatible(&s.network_relay_plan().unwrap()));
    let mut s=make();s.consume_network(&update,&node).unwrap();s.consume_network(br#"{"PeersRemoved":[2]}"#,&node).unwrap();assert!(!old.relay_retirement_compatible(&s.network_relay_plan().unwrap()));
    let mut s=make();next["Key"]=serde_json::json!(NodePublic([3;32]).to_nodekey_string());s.consume_network(&serde_json::to_vec(&serde_json::json!({"PeersChanged":[next]})).unwrap(),&node).unwrap();assert!(!old.relay_retirement_compatible(&s.network_relay_plan().unwrap()));
}

#[test]
fn complete_network_poll_never_accepts_partial_or_revoked_map(){
    use crate::native_session::NativeSession;
    let node=NodePublic([1;32]);
    let initial=serde_json::json!({"Node":{"Key":node.to_nodekey_string(),"Addresses":["100.64.1.1/32"]},"Peers":[{"ID":2,"Key":NodePublic([2;32]).to_nodekey_string(),"Addresses":["100.64.1.2/32"],"HomeDERP":20}],"PacketFilter":[]});
    let make=||{let mut s=DiagnosticSession{acc:DiagnosticAccumulator{network:true,..Default::default()},buf:Vec::new(),native:Some(NativeSession::new_network(NodePublic(node.0)).unwrap()),failed:false};s.consume_network(&serde_json::to_vec(&initial).unwrap(),&node).unwrap();s};
    let body=br#"{"KeepAlive":true}"#;
    let mut wire=(body.len() as u32).to_le_bytes().to_vec();wire.extend_from_slice(body);
    let mut s=make();let old=s.network_relay_plan().unwrap();let mut offset=0;
    s.poll_network_complete_with(&node,Duration::from_millis(1),Duration::from_secs(1),|_|{
        let end=(offset+2).min(wire.len());let c=Bytes::copy_from_slice(&wire[offset..end]);offset=end;Ok(ChunkOutcome::Chunk(c))
    }).unwrap();
    assert_eq!(offset,wire.len());assert!(s.network_relay_plan_current(&old));
    let mut s=make();let mut calls=0;
    assert!(s.poll_network_complete_with(&node,Duration::from_millis(1),Duration::from_secs(1),|_|{
        calls+=1;Ok(if calls==1{ChunkOutcome::Chunk(Bytes::copy_from_slice(&wire[..2]))}else{ChunkOutcome::Timeout})
    }).is_err());assert!(s.network_relay_plan().is_err());assert_eq!(calls,256);
    let mut s=make();
    assert!(s.poll_network_complete_with(&node,Duration::ZERO,Duration::ZERO,|_|Ok(ChunkOutcome::Chunk(Bytes::copy_from_slice(&wire[..2])))).is_err());assert!(s.network_relay_plan().is_err());
    let mut s=make();let mut calls=0;
    assert!(s.poll_network_complete_with(&node,Duration::from_millis(1),Duration::from_secs(1),|_|{
        calls+=1;Ok(if calls==1{ChunkOutcome::Chunk(Bytes::copy_from_slice(&wire[..3]))}else{ChunkOutcome::Eof})
    }).is_err());assert!(s.network_relay_plan().is_err());
    let mut s=make();let old=s.network_relay_plan().unwrap();
    let body=br#"{"PeersRemoved":[2]}"#;let mut wire=(body.len() as u32).to_le_bytes().to_vec();wire.extend_from_slice(body);let mut offset=0;
    s.poll_network_complete_with(&node,Duration::from_millis(1),Duration::from_secs(1),|_|{
        let end=(offset+3).min(wire.len());let c=Bytes::copy_from_slice(&wire[offset..end]);offset=end;Ok(ChunkOutcome::Chunk(c))
    }).unwrap();
    assert!(!s.network_relay_plan_current(&old));
}

#[test]
fn endpoint_report_pairs_and_explicit_withdrawal(){
 let node=NodePublic([1;32]);let disco=DiscoPublic([2;32]);let eps=["1.2.3.4:45678".parse().unwrap()];
 let v=endpoint_report_body(&node,&disco,"test","log",20,&eps).unwrap();assert_eq!(v["Endpoints"],serde_json::json!(["1.2.3.4:45678"]));assert_eq!(v["EndpointTypes"],serde_json::json!([2]));assert_eq!(v["OmitPeers"],true);assert_eq!(v["Hostinfo"]["NetInfo"]["PreferredDERP"],20);
 let v=endpoint_report_body(&node,&disco,"test","log",20,&[]).unwrap();assert_eq!(v["Endpoints"],serde_json::json!([]));assert_eq!(v["EndpointTypes"],serde_json::json!([]));assert!(endpoint_report_body(&node,&disco,"test","log",20,&["192.168.1.2:45678".parse().unwrap()]).is_err());
}
#[test]
fn direct_candidates_selected_lanes_and_revocation(){
    use crate::native_session::{NativeSession,PeerSelection};
    let node=NodePublic([1;32]);
    let peers:Vec<_>=(2u8..=6).map(|i|serde_json::json!({"ID":i,"Key":NodePublic([i;32]).to_nodekey_string(),"DiscoKey":DiscoPublic([i+10;32]).to_discokey_string(),"Addresses":[format!("100.64.1.{i}/32")],"HomeDERP":20,"Endpoints":[format!("192.168.1.{i}:41641"),"100.64.1.9:1234","127.0.0.1:1234","[::1]:1234","224.0.0.1:1234","192.168.1.1:0"]})).collect();
    let initial=serde_json::json!({"Node":{"Key":node.to_nodekey_string(),"Addresses":["100.64.1.1/32"]},"DERPMap":{"Regions":{"20":{"RegionID":20,"Nodes":[{"HostName":"derp20b.tailscale.com"}]}}},"Peers":peers,"PacketFilter":[]});
    let mut s=DiagnosticSession{acc:DiagnosticAccumulator{network:true,..Default::default()},buf:Vec::new(),native:Some(NativeSession::new_network(NodePublic(node.0)).unwrap()),failed:false};
    s.consume_network(&serde_json::to_vec(&initial).unwrap(),&node).unwrap();
    let all=s.network_relay_plan().unwrap();let mut choice=PeerSelection::initial(&all.network);choice.set(&all.network,[3;32],false).unwrap();
    let selected=all.selected(&choice).unwrap();let c=s.direct_candidates_for(&selected,&choice).unwrap();
    assert_eq!(c.len(),4);for (i,k) in [2u8,4,5,6].into_iter().enumerate(){let p=c[i].as_ref().unwrap();assert_eq!(p.node_key,[k;32]);assert_eq!(p.disco_key,[k+10;32]);assert_eq!(p.endpoints,vec![format!("192.168.1.{k}:41641").parse::<std::net::SocketAddr>().unwrap()]);}
    s.consume_network(br#"{"PeersChangedPatch":[{"NodeID":2,"Endpoints":["192.168.1.22:1234"]}]}"#,&node).unwrap();
    let current=s.network_relay_plan().unwrap().selected(&choice).unwrap();assert_eq!(s.direct_candidates_for(&current,&choice).unwrap()[0].as_ref().unwrap().endpoints,vec!["192.168.1.22:1234".parse::<std::net::SocketAddr>().unwrap()]);
    // Reproduce the active pump's strict equality failure on harmless
    // endpoint-only updates. Do not relax this guard until a safe
    // endpoint-only reconciliation design is independently tested.
    #[cfg(not(feature="endpoint-only-refresh"))]
    {assert_ne!(selected,current);assert_ne!(selected.network.generation,current.network.generation);}
    #[cfg(feature="endpoint-only-refresh")]
    assert_eq!(selected,current);
    assert_eq!(selected.network.own,current.network.own);
    assert_eq!(selected.relays,current.relays);
    for (a,b) in selected.network.peers.iter().zip(&current.network.peers){
        assert_eq!(a.grant.key(),b.grant.key());assert_eq!(a.grant.peer(),b.grant.peer());
        assert_eq!(a.inbound,b.inbound);assert_eq!(a.home_region,b.home_region);
    }
    let mut update=initial["Peers"][1].clone();update["DiscoKey"]=serde_json::json!(DiscoPublic([12;32]).to_discokey_string());s.consume_network(&serde_json::to_vec(&serde_json::json!({"PeersChanged":[update]})).unwrap(),&node).unwrap();
    let current=s.network_relay_plan().unwrap().selected(&choice).unwrap();assert!(s.direct_candidates_for(&current,&choice).unwrap()[0].is_none());
    assert_ne!(selected,current);
    s.buf.push(1);assert!(s.direct_candidates_for(&current,&choice).is_err());s.buf.clear();s.revoke();assert!(s.direct_candidates_for(&current,&choice).is_err());
    let many=serde_json::json!((1..=40).map(|i|format!("192.168.2.{i}:41641")).collect::<Vec<_>>());assert_eq!(direct_candidates(Some(&many)).as_array().unwrap().len(),16);
}

#[test]
fn network_empty_catalogue_is_not_login_failure(){
    let node=NodePublic([1;32]);
    let mut s=DiagnosticSession{acc:DiagnosticAccumulator{network:true,..Default::default()},buf:Vec::new(),native:Some(crate::native_session::NativeSession::new_network(NodePublic(node.0)).unwrap()),failed:false};
    let initial=serde_json::json!({"Node":{"Key":node.to_nodekey_string(),"Addresses":["100.64.1.1/32"]},"DERPMap":{"Regions":{"20":{"RegionID":20,"Nodes":[{"HostName":"derp20b.tailscale.com"}]}}},"Peers":[],"PacketFilter":[]});
    let summary=s.acc.apply(&initial,&node).unwrap().unwrap();assert_eq!(summary.peers,0);
    s.native.as_mut().unwrap().apply_frame(&serde_json::to_vec(&initial).unwrap()).unwrap();
    let plan=s.network_relay_plan().unwrap();
    assert!(plan.network.peers.is_empty()&&plan.relays.is_empty());
    assert!(crate::native_session::PeerSelection::initial(&plan.network).is_empty());
}

#[test]
fn native_diagnostic_stream_policy_lifecycle(){
    use crate::native_session::NativeSession;
    let node=NodePublic([1;32]);let peer=NodePublic([2;32]);let own="100.123.233.39".parse().unwrap();let target="100.67.7.47".parse().unwrap();
    let initial=serde_json::json!({"Node":{"Key":node.to_nodekey_string(),"Addresses":["100.123.233.39/32"]},"DERPMap":{"Regions":{"20":{"RegionID":20,"RegionCode":"hkg","Nodes":[{"HostName":"derp20b.tailscale.com"}]}}},"PeersChanged":[{"ID":3,"Key":peer.to_nodekey_string(),"Addresses":["100.67.7.47/32"],"HomeDERP":20}],"PacketFilter":[{"SrcIPs":["100.67.7.47/32"],"DstPorts":[{"IP":"100.123.233.39/32","Ports":{"First":21,"Last":21}}],"IPProto":[6]}]});
    let mut acc=DiagnosticAccumulator{target_ip:Some(target),..Default::default()};let expected=acc.apply(&initial,&node).unwrap().unwrap().target.unwrap();
    let mut native=NativeSession::new(NodePublic(node.0),target).unwrap();native.apply_frame(&serde_json::to_vec(&initial).unwrap()).unwrap();
    let mut s=DiagnosticSession{acc,buf:Vec::new(),native:Some(native),failed:false};
    let plan=s.native_plan(&[(6,21)]).unwrap();assert!(s.native_plan_current(&plan));assert!(s.native_plan(&[(17,21)]).is_err());
    s.buf.push(1);assert!(!s.native_plan_current(&plan));s.buf.clear();
    s.consume(br#"{"KeepAlive":true}"#,&node,&expected,own).unwrap();assert!(s.native_plan_current(&plan));
    s.consume(br#"{"PacketFilter":[]}"#,&node,&expected,own).unwrap();assert!(!s.native_plan_current(&plan));assert!(s.native_plan(&[(6,21)]).is_err());
    s.consume(&serde_json::to_vec(&initial).unwrap(),&node,&expected,own).unwrap();let new=s.native_plan(&[(6,21)]).unwrap();assert!(s.native_plan_current(&new));assert!(!s.native_plan_current(&plan));
    assert!(s.consume(br#"{"PeersRemoved":[3]}"#,&node,&expected,own).is_err());assert!(!s.native_plan_current(&new));assert!(s.consume(&serde_json::to_vec(&initial).unwrap(),&node,&expected,own).is_err());
}

fn diagnostic_decode_frame(frame:&[u8])->Result<std::borrow::Cow<'_,[u8]>,ControlError>{
    use std::io::Read;
    if frame.len()>DIAG_MAP_CAP{return Err(ControlError::MapDecode("FRAME_CAP".into()))}
    if frame.first()==Some(&b'{'){return Ok(std::borrow::Cow::Borrowed(frame))}
    let fail=||ControlError::MapDecode("ZSTD_INVALID".into());
    let (header,_)=ruzstd::frame::read_frame_header(frame).map_err(|_|fail())?;
    let max=DIAG_MAP_CAP as u64;
    if header.header.window_size().map_err(|_|fail())?>max||header.header.frame_content_size()>max{return Err(ControlError::MapDecode("ZSTD_CAP".into()))}
    let decoder=ruzstd::StreamingDecoder::new(frame).map_err(|_|fail())?;
    let mut out=Vec::new();decoder.take(max+1).read_to_end(&mut out).map_err(|_|fail())?;
    if out.len()>DIAG_MAP_CAP{return Err(ControlError::MapDecode("ZSTD_CAP".into()))}Ok(std::borrow::Cow::Owned(out))
}

#[test]
fn diagnostic_zstd_frame(){
    let body=b"{\"KeepAlive\":true}";
    let mut frame=vec![0x28,0xb5,0x2f,0xfd,0x20,body.len() as u8];let n=((body.len() as u32)<<3)|1;frame.extend_from_slice(&n.to_le_bytes()[..3]);frame.extend_from_slice(body);
    assert_eq!(diagnostic_decode_frame(&frame).unwrap().as_ref(),body);
    let plain=diagnostic_decode_frame(body).unwrap();
    assert!(matches!(plain,std::borrow::Cow::Borrowed(_)));
    assert_eq!(plain.as_ref().as_ptr(),body.as_ptr());
    assert_eq!(plain.as_ref(),body);assert!(diagnostic_decode_frame(b"junk").is_err());
    assert!(diagnostic_decode_frame(&vec![b'{';DIAG_MAP_CAP+1]).is_err());
}

#[test]
fn diagnostic_map_validates_identity_and_bounds(){
    let node=NodePublic([1;32]);let p=NodePublic([2;32]);
    let v=serde_json::json!({"Node":{"Key":node.to_nodekey_string(),"Addresses":["100.123.233.39/32","fd7a:115c:a1e0::1/128"]},"Peers":[{"Key":p.to_nodekey_string(),"Endpoints":["192.0.2.1:41641"]}],"DERPMap":{"Regions":{"1":{}}},"PacketFilter":[]});
    let bytes=serde_json::to_vec(&v).unwrap();let s=diagnostic_map_summary(&bytes,&node).unwrap().unwrap();assert_eq!(s.peers,1);assert_eq!(s.peers_with_endpoints,1);assert_eq!(s.derp_regions,1);assert!(s.policy_present&&s.ipv6_present);assert_eq!(s.ipv4.to_string(),"100.123.233.39");assert!(diagnostic_map_summary(&bytes,&p).is_err());
    let mut truncated=(bytes.len() as u32).to_le_bytes().to_vec();truncated.extend_from_slice(&bytes[..2]);assert!(diag_frame(&mut truncated).unwrap().is_none());truncated.extend_from_slice(&bytes[2..]);assert_eq!(diag_frame(&mut truncated).unwrap().unwrap(),bytes);assert!(truncated.is_empty());assert!(diag_frame(&mut u32::MAX.to_le_bytes().to_vec()).is_err());assert!(diagnostic_map_summary(b"{\"KeepAlive\":true}",&node).unwrap().is_none());
}

/// Choose the inner-frame compression mode based on what we asked for
/// (`requested`, sent in `MapRequest.Compress`) and what the server's
/// response head reveals (HTTP-layer `content-encoding`).
///
/// Decision matrix:
/// - response is HTTP-gzipped → Gzip (Headscale-style: gzip wraps the
///   entire frame stream; inside is `[u32_le len][JSON]` repeating).
/// - else if we requested zstd → Zstd (real-Tailscale-style: each frame
///   is `[u32_le len][zstd-frame(JSON)]`).
/// - else → Plain (`[u32_le len][JSON]` raw).
fn pick_compression(headers: &[(String, String)], requested: &str) -> Compression {
    let gzipped = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-encoding") && v.contains("gzip"));
    if gzipped {
        Compression::Gzip
    } else if requested == "zstd" {
        Compression::Zstd
    } else {
        Compression::Plain
    }
}

// ---------- Framer: gzip / zstd / plain length-prefix accumulator ---------

enum FrameOutcome {
    Frame(MapResponseWire),
    Eof,
    Timeout,
}

/// Inner-frame compression mode the Framer should expect on the wire.
///
/// - `Plain`: `[u32_le len][JSON]` repeating, raw.
/// - `Gzip`: HTTP-layer gzip wraps the *entire* frame stream — the
///   length prefixes live INSIDE the gzip stream. (Headscale path.)
/// - `Zstd`: HTTP body is `[u32_le len][zstd-frame(JSON)]` repeating —
///   length prefix outside, each body is one independent zstd frame
///   that decodes to a JSON MapResponse. (Real Tailscale path when
///   we requested `MapRequest.Compress = "zstd"`.)
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Compression {
    Plain,
    Gzip,
    Zstd,
}

/// Streams chunk bytes from `Http2Conn` into a running buffer, then
/// peels off `[u32_le len][body]` frames as they become available. For
/// gzip mode, decompression is a streaming worker thread that wraps the
/// chunk stream BEFORE framing; for zstd mode, each per-frame body is
/// independently decompressed AFTER framing.
///
/// **Why threaded gzip**: flate2's `write::GzDecoder<Vec<u8>>` and
/// `write::DeflateDecoder<Vec<u8>>` both buffer their output internally
/// — bytes don't appear in the inner sink until `finish()` is called.
/// That defeats streaming. The `read::GzDecoder<R>` family streams
/// correctly, but needs a `R: Read` source that blocks rather than
/// returning Ok(0) (which signals EOF and ends the decompressor).
///
/// Solution: a dedicated worker thread runs `read::GzDecoder<ChannelReader>`
/// where `ChannelReader::read` blocks on a `mpsc::Receiver<Vec<u8>>`. The
/// framer pushes compressed bytes into the channel; the worker emits
/// decompressed bytes onto a second channel. Same pattern as M5's
/// `noise_pump` thread.
struct Framer {
    compression: Compression,
    decoder: Option<GzipWorker>,
    plain_buf: Vec<u8>, // accumulator for identity OR zstd streams
    gzip_buf: Vec<u8>,  // accumulator for gzip-decompressed bytes from worker
}

impl Framer {
    fn new(compression: Compression) -> Self {
        Self {
            compression,
            decoder: matches!(compression, Compression::Gzip).then(GzipWorker::spawn),
            plain_buf: Vec::with_capacity(64 * 1024),
            gzip_buf: Vec::with_capacity(64 * 1024),
        }
    }

    fn next_frame(
        &mut self,
        conn: &mut Http2Conn,
        timeout: Duration,
    ) -> Result<FrameOutcome, ControlError> {
        let deadline = Instant::now() + timeout;
        loop {
            self.drain_decompressor()?;
            if let Some(frame) = self.try_extract()? {
                return Ok(FrameOutcome::Frame(frame));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(FrameOutcome::Timeout);
            }
            let remaining = deadline - now;
            match conn.next_chunk_timeout(remaining)? {
                ChunkOutcome::Chunk(c) => self.feed(c)?,
                ChunkOutcome::Eof => {
                    // Flush any remaining decompressed bytes before signaling EOF.
                    if let Some(w) = self.decoder.as_mut() {
                        w.close_input();
                    }
                    self.drain_decompressor()?;
                    if let Some(frame) = self.try_extract()? {
                        return Ok(FrameOutcome::Frame(frame));
                    }
                    return Ok(FrameOutcome::Eof);
                }
                ChunkOutcome::Timeout => return Ok(FrameOutcome::Timeout),
            }
        }
    }

    fn feed(&mut self, chunk: Bytes) -> Result<(), ControlError> {
        if let Some(w) = self.decoder.as_mut() {
            w.feed(chunk.to_vec())?;
        } else {
            self.plain_buf.extend_from_slice(chunk.as_ref());
        }
        Ok(())
    }

    /// Pull whatever decompressed bytes the worker has produced since
    /// last poll. Non-blocking.
    fn drain_decompressor(&mut self) -> Result<(), ControlError> {
        if let Some(w) = self.decoder.as_mut() {
            w.drain_into(&mut self.gzip_buf)?;
        }
        Ok(())
    }

    fn buffer_mut(&mut self) -> &mut Vec<u8> {
        if self.decoder.is_some() {
            &mut self.gzip_buf
        } else {
            &mut self.plain_buf
        }
    }

    fn try_extract(&mut self) -> Result<Option<MapResponseWire>, ControlError> {
        let compression = self.compression;
        let buf = self.buffer_mut();
        if buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if len > MAX_FRAME_SIZE {
            return Err(ControlError::MapFrameTooLarge {
                len,
                cap: MAX_FRAME_SIZE,
            });
        }
        if buf.len() < 4 + len {
            return Ok(None);
        }
        let body_slice = &buf[4..4 + len];
        let resp: MapResponseWire = match compression {
            Compression::Zstd => {
                let decoded = decompress_zstd_frame(body_slice)?;
                serde_json::from_slice(&decoded)
                    .map_err(|e| ControlError::MapDecode(format!("json (zstd): {e}")))?
            }
            // Gzip path also lands here: by the time we reach
            // `try_extract`, the `gzip_buf` already contains plaintext
            // bytes (the worker decompressed them). Both Plain and Gzip
            // therefore feed the JSON parser raw.
            Compression::Plain | Compression::Gzip => serde_json::from_slice(body_slice)
                .map_err(|e| ControlError::MapDecode(format!("json: {e}")))?,
        };
        buf.drain(..4 + len);
        Ok(Some(resp))
    }
}

/// One-shot zstd frame decode. M14G assumes one MapResponse per
/// length-prefixed frame on the wire, which matches the upstream
/// `tsp/map.go` framing where each `[u32_le len][zstd-payload]` is an
/// independent zstd frame containing one JSON object.
fn decompress_zstd_frame(input: &[u8]) -> Result<Vec<u8>, ControlError> {
    use std::io::Read;
    let mut decoder = ruzstd::StreamingDecoder::new(input)
        .map_err(|e| ControlError::MapDecode(format!("zstd init: {e}")))?;
    let mut out = Vec::with_capacity(input.len() * 4);
    decoder
        .read_to_end(&mut out)
        .map_err(|e| ControlError::MapDecode(format!("zstd read: {e}")))?;
    Ok(out)
}

// ---------- Threaded gzip decompressor ------------------------------------

struct GzipWorker {
    compressed_tx: Option<Sender<Vec<u8>>>,
    decompressed_rx: Receiver<Result<Vec<u8>, String>>,
    join: Option<JoinHandle>,
}

impl GzipWorker {
    fn spawn() -> Self {
        let (compressed_tx, compressed_rx) = mpsc::channel::<Vec<u8>>();
        let (decompressed_tx, decompressed_rx) = mpsc::channel::<Result<Vec<u8>, String>>();
        let join = thread::Builder::new()
            .name("ts-gz")
            .stack_size(256 * 1024)
            .spawn(move || run_gzip_worker(compressed_rx, decompressed_tx))
            .expect("spawn ts-gz worker");
        Self {
            compressed_tx: Some(compressed_tx),
            decompressed_rx,
            join: Some(join),
        }
    }

    fn feed(&mut self, bytes: Vec<u8>) -> Result<(), ControlError> {
        let tx = self
            .compressed_tx
            .as_ref()
            .ok_or_else(|| ControlError::MapDecode("gzip worker closed".into()))?;
        tx.send(bytes)
            .map_err(|_| ControlError::MapDecode("gzip worker recv side closed".into()))
    }

    fn drain_into(&mut self, out: &mut Vec<u8>) -> Result<(), ControlError> {
        loop {
            match self.decompressed_rx.try_recv() {
                Ok(Ok(chunk)) => out.extend_from_slice(&chunk),
                Ok(Err(e)) => return Err(ControlError::MapDecode(e)),
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => return Ok(()),
            }
        }
    }

    fn close_input(&mut self) {
        // Dropping the sender signals EOF to the worker.
        self.compressed_tx = None;
    }
}

impl Drop for GzipWorker {
    fn drop(&mut self) {
        // Ensure compressed_tx is dropped first so the worker exits.
        self.compressed_tx = None;
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn run_gzip_worker(rx: Receiver<Vec<u8>>, tx: Sender<Result<Vec<u8>, String>>) {
    let reader = ChannelReader {
        rx,
        leftover: Vec::new(),
        leftover_pos: 0,
    };
    let mut decoder = flate2::read::GzDecoder::new(reader);
    let mut buf = [0u8; 8192];
    loop {
        match decoder.read(&mut buf) {
            Ok(0) => break, // EOF
            Ok(n) => {
                if tx.send(Ok(buf[..n].to_vec())).is_err() {
                    break;
                }
            }
            Err(e) => {
                let _ = tx.send(Err(format!("gzip: {e}")));
                break;
            }
        }
    }
}

struct ChannelReader {
    rx: Receiver<Vec<u8>>,
    leftover: Vec<u8>,
    leftover_pos: usize,
}

impl std::io::Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        // Refill leftover if exhausted.
        while self.leftover_pos >= self.leftover.len() {
            match self.rx.recv() {
                Ok(c) => {
                    self.leftover = c;
                    self.leftover_pos = 0;
                }
                Err(_) => return Ok(0), // sender dropped == EOF
            }
        }
        let avail = self.leftover.len() - self.leftover_pos;
        let n = out.len().min(avail);
        out[..n].copy_from_slice(&self.leftover[self.leftover_pos..self.leftover_pos + n]);
        self.leftover_pos += n;
        Ok(n)
    }
}

// ---------- Persistence ---------------------------------------------------

fn load_session_state(dir: &Path) -> Result<(i64, String), ControlError> {
    let last_seq = match vita_fs::read(&dir.join(LAST_SEQ_FILE)) {
        Ok(b) if b.len() == 8 => i64::from_le_bytes(b.try_into().unwrap()),
        _ => 0,
    };
    // M14I: empty handle on a fresh session, server allocates one on
    // its first MapResponse and we persist whatever it gives us. Sending
    // a client-generated random handle with `Seq=0` looks to the server
    // like "client wants to resume session X starting at seq=0" — server
    // has no record of session X, so the request may be silently
    // downgraded. Match upstream Go (`omitzero` on both fields).
    let session_handle = match vita_fs::read(&dir.join(SESSION_HANDLE_FILE)) {
        Ok(b) => String::from_utf8(b)
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(ControlError::Io(e)),
    };
    Ok((last_seq, session_handle))
}

fn persist_last_seq(dir: &Path, seq: i64) -> Result<(), ControlError> {
    atomic_write(&dir.join(LAST_SEQ_FILE), &seq.to_le_bytes())
}

fn persist_session_handle(dir: &Path, handle: &str) -> Result<(), ControlError> {
    atomic_write(&dir.join(SESSION_HANDLE_FILE), handle.as_bytes())
}

fn short_handle(s: &str) -> String {
    if s.len() <= 8 {
        s.to_string()
    } else {
        format!("{}…", &s[..8])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    // Renamed to avoid colliding with our newly-introduced
    // `super::Compression` enum (Plain / Gzip / Zstd).
    use flate2::Compression as GzLevel;
    use std::io::Write;

    /// Drive the framer's gzip worker until either a frame is ready,
    /// the buffer reaches the expected size, or `deadline` elapses.
    fn drain_until(framer: &mut Framer, deadline: Instant) {
        while Instant::now() < deadline {
            framer.drain_decompressor().unwrap();
            if framer.buffer_mut().len() >= 4 {
                let len = u32::from_le_bytes([
                    framer.buffer_mut()[0],
                    framer.buffer_mut()[1],
                    framer.buffer_mut()[2],
                    framer.buffer_mut()[3],
                ]) as usize;
                if framer.buffer_mut().len() >= 4 + len {
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Build a synthetic gzip stream of `[u32_le len][JSON]` frames and
    /// verify the framer extracts them in order. The framer's gzip
    /// worker runs in a background thread, so we poll-with-deadline.
    #[test]
    fn frame_decoder_roundtrip() {
        let frames = vec![
            br#"{"KeepAlive":true}"#.to_vec(),
            br#"{"Seq":1,"Domain":"example.com"}"#.to_vec(),
            br#"{"Seq":2,"KeepAlive":true}"#.to_vec(),
        ];
        let mut wire = Vec::new();
        for f in &frames {
            wire.extend_from_slice(&(f.len() as u32).to_le_bytes());
            wire.extend_from_slice(f);
        }
        let mut gz = GzEncoder::new(Vec::new(), GzLevel::default());
        gz.write_all(&wire).unwrap();
        let compressed = gz.finish().unwrap();

        let mut framer = Framer::new(Compression::Gzip);
        framer.feed(Bytes::from(compressed)).unwrap();

        let extract_deadline = || Instant::now() + Duration::from_secs(2);

        drain_until(&mut framer, extract_deadline());
        let f1 = framer.try_extract().unwrap().unwrap();
        assert!(f1.keep_alive);

        drain_until(&mut framer, extract_deadline());
        let f2 = framer.try_extract().unwrap().unwrap();
        assert_eq!(f2.seq, 1);
        assert_eq!(f2.domain, "example.com");

        drain_until(&mut framer, extract_deadline());
        let f3 = framer.try_extract().unwrap().unwrap();
        assert_eq!(f3.seq, 2);
        assert!(f3.keep_alive);
    }

    #[test]
    fn frame_decoder_handles_split_chunks() {
        let frame = br#"{"Seq":7}"#.to_vec();
        let mut wire = Vec::new();
        wire.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        wire.extend_from_slice(&frame);
        let mut gz = GzEncoder::new(Vec::new(), GzLevel::default());
        gz.write_all(&wire).unwrap();
        let compressed = gz.finish().unwrap();

        let mut framer = Framer::new(Compression::Gzip);
        // Feed in small slices to exercise streaming decompression.
        for slice in compressed.chunks(3) {
            framer.feed(Bytes::copy_from_slice(slice)).unwrap();
        }
        drain_until(&mut framer, Instant::now() + Duration::from_secs(2));
        let f = framer.try_extract().unwrap().unwrap();
        assert_eq!(f.seq, 7);
    }

    #[test]
    fn frame_decoder_rejects_huge_frame() {
        // Hand-craft a 4-byte LE length of 16 MiB (> MAX_FRAME_SIZE) on
        // an identity-encoded stream.
        let mut wire = Vec::new();
        wire.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
        // No body bytes are needed; the cap check fires before we read body.
        let mut framer = Framer::new(Compression::Plain);
        framer.feed(Bytes::from(wire)).unwrap();
        assert!(matches!(
            framer.try_extract(),
            Err(ControlError::MapFrameTooLarge { len: _, cap: _ })
        ));
    }

    /// M14G: round-trip a synthetic zstd-framed wire stream through
    /// the Framer's Zstd path. Validates that one
    /// `[u32_le len][zstd-frame(JSON)]` per MapResponse decodes correctly.
    #[test]
    fn frame_decoder_zstd_per_frame() {
        use std::io::Write;
        // Helper: encode `body` as a single zstd frame using `zstd::Encoder`
        // — ruzstd is decode-only, so we lean on a roundtrip-safe test
        // fixture. Two options: vendor a tiny encoder, or hand-craft a
        // minimal "no-compression" zstd frame. We do the latter because
        // we can't add zstd-encoder deps just for tests.
        //
        // RFC 8478 minimal frame:
        //   4 B  magic = 0x28 0xB5 0x2F 0xFD
        //   1 B  Frame_Header_Descriptor — 0b0010_0000 (single uncompressed
        //         block, content size flag=0, single segment flag=1, no checksum)
        //   N B  block_header(3 B) + block_data
        //
        // We use Block_Type=0 (Raw), Block_Size = N (last bit of header = Last_Block).
        fn make_zstd_raw_frame(body: &[u8]) -> Vec<u8> {
            assert!(body.len() < 256, "fixture only handles 1-byte FCS");
            let mut out = Vec::with_capacity(body.len() + 16);
            // Magic
            out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
            // Frame_Header_Descriptor:
            //   bits[7:6] = Frame_Content_Size_flag = 00
            //   bit[5]    = Single_Segment_flag    = 1
            //   bit[4]    = Unused                 = 0
            //   bit[3]    = Reserved               = 0
            //   bit[2]    = Content_Checksum_flag  = 0
            //   bits[1:0] = Dictionary_ID_flag     = 00
            // = 0b0010_0000 = 0x20
            out.push(0x20);
            // Window_Descriptor is omitted because Single_Segment_flag=1.
            // Frame_Content_Size IS NOT omitted in single-segment mode:
            // RFC 8478 §3.1.1.1.4 says FCS_Field_Size = 1 byte when
            // FCS_flag=00 ∧ Single_Segment_flag=1. Emit the 1-byte FCS
            // (= decompressed body length, no offset).
            out.push(body.len() as u8);
            // One block: 3-byte header
            //   bit 0     : Last_Block = 1
            //   bits 1-2  : Block_Type = 0 (Raw)
            //   bits 3-23 : Block_Size = body.len()
            // packed LE.
            let bs: u32 = (body.len() as u32) << 3 | 0x01; // last_block=1, type=0
            out.push((bs & 0xFF) as u8);
            out.push(((bs >> 8) & 0xFF) as u8);
            out.push(((bs >> 16) & 0xFF) as u8);
            out.extend_from_slice(body);
            out
        }
        // Sanity-check our hand-rolled fixture with ruzstd before
        // testing the framer.
        let json = br#"{"Seq":99,"Domain":"zstd-test"}"#;
        let zframe = make_zstd_raw_frame(json);
        let decoded = decompress_zstd_frame(&zframe).unwrap();
        assert_eq!(decoded, json);

        // Now wrap in a length prefix and feed the Framer.
        let mut wire = Vec::new();
        wire.extend_from_slice(&(zframe.len() as u32).to_le_bytes());
        wire.extend_from_slice(&zframe);

        let mut framer = Framer::new(Compression::Zstd);
        framer.feed(Bytes::from(wire)).unwrap();
        let f = framer.try_extract().unwrap().unwrap();
        assert_eq!(f.seq, 99);
        assert_eq!(f.domain, "zstd-test");
    }

    #[test]
    fn short_handle_truncates() {
        assert_eq!(short_handle("abc"), "abc");
        assert_eq!(short_handle("abcdefghij"), "abcdefgh…");
    }
}
