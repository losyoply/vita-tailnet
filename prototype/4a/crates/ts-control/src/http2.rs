//! Plan A: HTTP/2 client driven by `h2` over our `AsyncNoiseStream`.
//! See `M5a-DECISION.md`.
//!
//! Architecture:
//! - We own a tokio current-thread runtime (no `enable_io`, no `mio` —
//!   works on Vita's Tier-3 target where `vita-rust/mio` is archived).
//! - On `Http2Conn::open`, we run `h2::client::handshake` to negotiate
//!   SETTINGS, then spawn a tokio task that drives the `Connection`
//!   future. The `SendRequest` half is kept on the foreground.
//! - `request()` uses `block_on` to send a request and read the full
//!   response. v1 doesn't yet need streaming bodies that outlive a
//!   single request — M7's MapResponse long-poll uses a different path.
//! - On Drop, the runtime is shut down → tasks aborted → AsyncNoiseStream
//!   drops → noise-pump thread joined.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Method, Request};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::{Builder, Runtime};
use vita_log::{debug, info};

use crate::async_io::AsyncNoiseStream;
use crate::ControlError;

/// User-Agent stamped on every `/machine/*` HTTP/2 request.
const USER_AGENT: &str = "tailscale-vita/0.1.0";

/// One opened HTTP/2 connection over a Noise tunnel.
pub struct Http2Conn {
    rt: Runtime,
    send: h2::client::SendRequest<Bytes>,
    _conn_task: Option<tokio::task::JoinHandle<()>>,
    // The h2 library permits one pending PING. On timeout the pending
    // ACK must never be interpreted as proof of a subsequent wake.
    resume_ping: Option<h2::PingPong>,
    /// M7: streaming body from the most recent `request_stream`. `None`
    /// when no stream is in flight; `Some(...)` after a successful
    /// `request_stream` until the body is fully drained or the conn drops.
    body: Option<h2::RecvStream>,
}

/// Response head returned by `request_stream` — body chunks come later
/// via `Http2Conn::next_chunk`.
pub struct Http2ResponseHead {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

/// Outcome of `next_chunk_timeout`: a chunk, clean EOF, or the timeout
/// elapsed without either.
pub enum ChunkOutcome {
    Chunk(Bytes),
    Eof,
    Timeout,
}

/// Newtype so we can implement `AsyncRead + AsyncWrite` for the move into
/// h2 without the orphan-rules problems of impl'ing on a foreign type.
///
/// M14M Phase 10 diagnostic: every `poll_read` / `poll_write` call emits a
/// `vita_log::trace!` event (target = `h2_wire`) carrying the direction and
/// the hex-encoded chunk bytes. These are the post-Noise-plaintext h2
/// frames the h2 crate sees — exactly the bytes we want to byte-diff
/// against tailscale-rs's working `peer_ping` flow. Enable via
/// `RUST_LOG=h2_wire=trace`. With nothing in the filter, the events are
/// elided cheaply by tracing's static-level check.
struct AsyncNoiseStreamPin(AsyncNoiseStream);

fn hex_chunk(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{:02x}", b);
    }
    s
}

impl AsyncRead for AsyncNoiseStreamPin {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.0).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) {
            let now = buf.filled().len();
            if now > before {
                vita_log::trace!(
                    wire = "h2_wire",
                    dir = "rx",
                    n = now - before,
                    hex = %hex_chunk(&buf.filled()[before..now]),
                    "h2.wire"
                );
            }
        }
        res
    }
}

impl AsyncWrite for AsyncNoiseStreamPin {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.0).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                vita_log::trace!(
                    wire = "h2_wire",
                    dir = "tx",
                    n = *n,
                    hex = %hex_chunk(&buf[..*n]),
                    "h2.wire"
                );
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

pub struct Http2Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Http2Conn {
    pub fn open(stream: AsyncNoiseStream) -> Result<Self, ControlError> {
        let rt = Builder::new_current_thread()
            .enable_time()
            .build()
            .map_err(|e| ControlError::Transport(format!("tokio Builder: {e}")))?;

        let stream = AsyncNoiseStreamPin(stream);

        // M14M Phase 10 wire-fingerprint fix. Configure h2's client
        // Builder to match what tailscale-rs's `hyper::client::conn::http2`
        // emits (verified by side-by-side h2-trace capture):
        //
        // - `enable_push(false)` → emits `enable_push: 0` in SETTINGS.
        //   Default `h2::client::handshake` leaves the field unset
        //   (server push allowed). Real-world clients (Chrome, Go's
        //   http2.Transport, hyper) all explicitly disable it.
        // - `initial_window_size(2 MiB)` → matches hyper's 2,097,152.
        //   h2's bare default is 65535.
        // - `initial_connection_window_size(5 MiB)` → makes h2 emit a
        //   connection-level WINDOW_UPDATE of `5_177_345 = 5_242_880 -
        //   65_535` right after the handshake, matching tsrs/hyper
        //   byte-for-byte.
        // - `max_frame_size(16 KiB)` and `max_header_list_size(16 KiB)`
        //   → explicit values match tsrs.
        //
        // Why this matters: a SETTINGS frame with no fields is a fairly
        // unusual fingerprint. Cloudflare's edge in front of
        // controlplane.tailscale.com classifies clients on h2 SETTINGS +
        // WINDOW_UPDATE shape (Akamai-style h2 fingerprinting). An
        // unfamiliar fingerprint may pass the request through but skip
        // the post-write commit hooks server-side.
        let (send, mut conn_fut) = rt
            .block_on(async move {
                h2::client::Builder::new()
                    .enable_push(false)
                    .initial_window_size(2 * 1024 * 1024)
                    .initial_connection_window_size(5 * 1024 * 1024)
                    .max_frame_size(16 * 1024)
                    .max_header_list_size(16 * 1024)
                    .handshake(stream)
                    .await
            })
            .map_err(|e| ControlError::Transport(format!("h2 handshake: {e}")))?;
        info!("control.http2.handshake.complete");

        let resume_ping = conn_fut.ping_pong();
        let conn_task = rt.spawn(async move {
            if let Err(e) = conn_fut.await {
                debug!(error = %e, "h2 Connection future ended");
            }
        });

        Ok(Self {
            rt,
            send,
            _conn_task: Some(conn_task),
            resume_ping,
            body: None,
        })
    }

    /// Variant of `request` for streaming response bodies (M7's
    /// `/machine/map` long-poll).
    ///
    /// Sends the request, awaits the response head, then stashes the
    /// `RecvStream` on `self`. Caller drains chunks via `next_chunk()`
    /// in a loop. Calling `request_stream` again drops any pending body.
    pub fn request_stream(
        &mut self,
        method: Method,
        path: &str,
        body: &[u8],
        extra_headers: &[(&str, &str)],
        authority: &str,
    ) -> Result<Http2ResponseHead, ControlError> {
        self.request_stream_with_budget(method,path,body,extra_headers,authority,None)
    }

    pub fn request_stream_with_budget(
        &mut self, method: Method, path: &str, body: &[u8],
        extra_headers: &[(&str, &str)], authority: &str, budget: Option<std::time::Duration>,
    ) -> Result<Http2ResponseHead, ControlError> {
        // Drop any pending body before starting a new stream.
        self.body = None;

        // Pass full `https://...` URL so h2 emits `:scheme: https` +
        // `:authority: <host>` from the URI. No `host` header (HTTP/2
        // uses `:authority`), no `user-agent` (breaks DiscoKey commit
        // — see Phase 11 notes above). Caller passes additional
        // headers (e.g. ts-lb) via `extra_headers`.
        let full_url = format!("https://{}{}", authority, path);
        let mut builder = Request::builder()
            .method(method)
            .uri(&full_url)
            .header("user-agent", USER_AGENT);
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }
        let req = builder
            .body(())
            .map_err(|e| ControlError::Transport(format!("build request: {e}")))?;

        let body_bytes = Bytes::copy_from_slice(body);
        let send_handle = self.send.clone();
        let path_owned = path.to_string();

        let request = async move {
            let send = send_handle;
            let mut send = send
                .ready()
                .await
                .map_err(|e| ControlError::Transport(format!("h2 ready: {e}")))?;
            let (resp_fut, mut send_stream) = send
                .send_request(req, body_bytes.is_empty())
                .map_err(|e| ControlError::Transport(format!("h2 send_request: {e}")))?;
            if !body_bytes.is_empty() {
                send_stream
                    .send_data(body_bytes, true)
                    .map_err(|e| ControlError::Transport(format!("h2 send_data: {e}")))?;
            }
            let resp = resp_fut
                .await
                .map_err(|e| ControlError::Transport(format!("h2 resp: {e}")))?;
            let status = resp.status().as_u16();
            let headers: Vec<(String, String)> = resp
                .headers()
                .iter()
                .map(|(k, v)| {
                    (
                        k.as_str().to_owned(),
                        String::from_utf8_lossy(v.as_bytes()).into_owned(),
                    )
                })
                .collect();
            let recv_stream = resp.into_body();
            Ok::<_, ControlError>((status, headers, recv_stream))
        };
        let (status, headers, recv_stream) = self.rt.block_on(async move {
            match budget {
                Some(d) => tokio::time::timeout(d, request).await.map_err(|_| ControlError::Transport("map response head deadline".into()))?,
                None => request.await,
            }
        })?;

        info!(
            status,
            headers_count = headers.len(),
            path = %path_owned,
            "control.http2.response_head"
        );
        self.body = Some(recv_stream);
        Ok(Http2ResponseHead { status, headers })
    }

    /// Block on the next chunk of the streaming body stored on `self`.
    /// Returns `Ok(None)` at clean EOF. Auto-releases flow-control credit
    /// per chunk so the h2 window doesn't stall.
    pub fn next_chunk(&mut self) -> Result<Option<Bytes>, ControlError> {
        let Self { rt, body, .. } = self;
        let body_ref = body
            .as_mut()
            .ok_or_else(|| ControlError::Transport("no streaming body active".into()))?;
        rt.block_on(async {
            match body_ref.data().await {
                Some(Ok(c)) => {
                    let _ = body_ref.flow_control().release_capacity(c.len());
                    Ok(Some(c))
                }
                Some(Err(e)) => Err(ControlError::Transport(format!("h2 body chunk: {e}"))),
                None => Ok(None),
            }
        })
    }

    /// Variant of `next_chunk` with a deadline. Returns
    /// `ChunkOutcome::Timeout` if no chunk arrived within `timeout`,
    /// allowing the caller to re-check upper-level deadlines (e.g.
    /// the M7 framer's 2-min watchdog) without blocking forever.
    pub fn next_chunk_timeout(
        &mut self,
        timeout: std::time::Duration,
    ) -> Result<ChunkOutcome, ControlError> {
        let Self { rt, body, .. } = self;
        let body_ref = body
            .as_mut()
            .ok_or_else(|| ControlError::Transport("no streaming body active".into()))?;
        rt.block_on(async {
            match tokio::time::timeout(timeout, body_ref.data()).await {
                Ok(Some(Ok(c))) => {
                    let _ = body_ref.flow_control().release_capacity(c.len());
                    Ok(ChunkOutcome::Chunk(c))
                }
                Ok(Some(Err(e))) => {
                    let class=if e.is_io(){1}else if e.is_reset(){2}else if e.is_go_away(){3}else{4};
                    Err(ControlError::StreamBody{class,reason:e.reason().map(u32::from).unwrap_or(0xffff),remote:e.is_remote()})
                }
                Ok(None) => Ok(ChunkOutcome::Eof),
                Err(_elapsed) => Ok(ChunkOutcome::Timeout),
            }
        })
    }

    /// True if a streaming body is currently attached.
    pub fn streaming(&self) -> bool {
        self.body.is_some()
    }

    /// Probe the existing authenticated connection, without replacing its
    /// stream or consuming a map body. A successful PING proves transport
    /// liveness only: the caller must independently reconcile the current
    /// authenticated map before reopening native packet admission.
    /// After timeout/error this connection cannot provide another wake proof.
    pub fn probe_resume(&mut self, budget: std::time::Duration) -> Result<(), ControlError> {
        let mut ping = self.resume_ping.take().ok_or_else(||ControlError::Transport("resume ping unavailable".into()))?;
        if self._conn_task.as_ref().is_none_or(|task|task.is_finished()) || budget.is_zero() {
            return Err(ControlError::Transport("resume connection unavailable".into()));
        }
        match self.rt.block_on(async {tokio::time::timeout(budget.min(std::time::Duration::from_secs(3)),ping.ping(h2::Ping::opaque())).await}) {
            Ok(Ok(_))=>{self.resume_ping=Some(ping);Ok(())},
            Ok(Err(e))=>Err(ControlError::Transport(format!("resume ping: {e}"))),
            Err(_)=>Err(ControlError::Transport("resume ping timeout".into())),
        }
    }

    /// Drop any attached streaming body (e.g., before a soft reconnect
    /// re-issues the request).
    pub fn drop_stream(&mut self) {
        self.body = None;
    }

    /// Retire only the old authenticated HTTP/2/Noise carrier. The
    /// connection task owns AsyncNoiseStream, whose Drop joins its pump.
    /// Wait for task destruction rather than merely requesting abort.
    /// Caller must revoke its map and must independently verify old OS
    /// network threads are gone before advancing the socket incarnation.
    pub fn retire_transport(&mut self) -> Result<(), ControlError> {
        let task=self._conn_task.take().ok_or_else(||ControlError::Transport("control transport already retired".into()))?;
        self.body=None;
        self.resume_ping=None;
        task.abort();
        match self.rt.block_on(task) {
            Ok(())=>Ok(()),
            Err(e) if e.is_cancelled()=>Ok(()),
            Err(e)=>Err(ControlError::Transport(format!("control transport retirement: {e}"))),
        }
    }

    /// Test-only: terminate the actual HTTP/2 connection task, which owns
    /// the Noise transport. Let the real RecvStream report its result.
    /// Do not inject a synthetic map or transport error.
    #[cfg(feature="control-loss-fixture")]
    pub fn test_abort_connection(&mut self) {
        if let Some(task)=&self._conn_task{task.abort();}
    }

    /// Issue an HTTP/2 request. Reads the full response body before
    /// returning.
    pub fn request(
        &mut self,
        method: Method,
        path: &str,
        body: &[u8],
        extra_headers: &[(&str, &str)],
        authority: &str,
    ) -> Result<Http2Response, ControlError> {
        self.request_with_budget(method,path,body,extra_headers,authority,None,usize::MAX)
    }

    pub fn request_with_budget(
        &mut self, method: Method, path: &str, body: &[u8],
        extra_headers: &[(&str, &str)], authority: &str,
        budget: Option<std::time::Duration>, max_body: usize,
    ) -> Result<Http2Response, ControlError> {
        // Same shape as `request_stream` — see comments there.
        let full_url = format!("https://{}{}", authority, path);
        let mut builder = Request::builder()
            .method(method)
            .uri(&full_url)
            .header("user-agent", USER_AGENT);
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }
        let req = builder
            .body(())
            .map_err(|e| ControlError::Transport(format!("build request: {e}")))?;

        let body_bytes = Bytes::copy_from_slice(body);
        let send_handle = self.send.clone();
        let path_owned = path.to_string();

        let request = async move {
            let mut send = send_handle;
            let mut send = send
                .ready()
                .await
                .map_err(|e| ControlError::Transport(format!("h2 ready: {e}")))?;
            let (resp_fut, mut send_stream) = send
                .send_request(req, body_bytes.is_empty())
                .map_err(|e| ControlError::Transport(format!("h2 send_request: {e}")))?;
            if !body_bytes.is_empty() {
                send_stream
                    .send_data(body_bytes, true)
                    .map_err(|e| ControlError::Transport(format!("h2 send_data: {e}")))?;
            }
            let resp = resp_fut
                .await
                .map_err(|e| ControlError::Transport(format!("h2 resp: {e}")))?;
            let status = resp.status().as_u16();
            let headers: Vec<(String, String)> = resp
                .headers()
                .iter()
                .map(|(k, v)| (k.as_str().to_owned(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
                .collect();
            let mut body_stream = resp.into_body();
            let mut body = Vec::new();
            while let Some(chunk) = body_stream
                .data()
                .await
                .transpose()
                .map_err(|e| ControlError::Transport(format!("h2 body chunk: {e}")))?
            {
                if chunk.len() > max_body.saturating_sub(body.len()) {
                    return Err(ControlError::Transport("h2 response exceeds diagnostic cap".into()));
                }
                body.extend_from_slice(&chunk);
                let _ = body_stream.flow_control().release_capacity(chunk.len());
            }
            info!(status, body_len = body.len(), path = %path_owned, "control.http2.response");
            Ok(Http2Response { status, headers, body })
        };
        self.rt.block_on(async move {
            match budget {
                Some(d) => tokio::time::timeout(d, request).await
                    .map_err(|_| ControlError::Transport("h2 diagnostic deadline".into()))?,
                None => request.await,
            }
        })
    }
}

#[cfg(test)]
mod resume_tests {
    use super::*;
    use std::time::Duration;

    struct MarkDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl Drop for MarkDrop {fn drop(&mut self){self.0.store(true,std::sync::atomic::Ordering::Release);}}
    fn fixture() -> (Http2Conn, tokio::sync::oneshot::Sender<()>,std::sync::Arc<std::sync::atomic::AtomicBool>) {
        let rt=Builder::new_current_thread().enable_time().build().unwrap();
        let (client,server)=tokio::io::duplex(65536);
        let (release,wait)=tokio::sync::oneshot::channel();
        rt.spawn(async move {
            let mut conn=h2::server::handshake(server).await.unwrap();
            let _=wait.await;
            while let Some(request)=conn.accept().await {if request.is_err(){break}}
        });
        let (send,mut conn)=rt.block_on(h2::client::handshake(client)).unwrap();
        let resume_ping=conn.ping_pong();
        let dropped=std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mark=MarkDrop(dropped.clone());
        let _conn_task=Some(rt.spawn(async move {let _mark=mark;let _=conn.await;}));
        (Http2Conn{rt,send,_conn_task,resume_ping,body:None},release,dropped)
    }

    #[test]
    fn healthy_http2_connection_can_be_probed_twice() {
        let (mut conn,release,_)=fixture();release.send(()).unwrap();
        assert!(conn.probe_resume(Duration::from_secs(1)).is_ok());
        assert!(conn.probe_resume(Duration::from_secs(1)).is_ok());
    }

    #[test]
    fn timed_out_ping_cannot_be_reused_as_a_new_wake_proof() {
        let (mut conn,release,_)=fixture();
        assert!(conn.probe_resume(Duration::from_millis(20)).is_err());
        release.send(()).unwrap();
        conn.rt.block_on(async {tokio::time::sleep(Duration::from_millis(30)).await});
        assert!(conn.probe_resume(Duration::from_secs(1)).is_err());
    }
    #[test]
    fn retire_waits_for_task_drop_even_without_peer_response(){
        let (mut conn,_release,dropped)=fixture();
        assert!(!dropped.load(std::sync::atomic::Ordering::Acquire));
        assert!(conn.retire_transport().is_ok());
        assert!(dropped.load(std::sync::atomic::Ordering::Acquire));
        assert!(conn.probe_resume(Duration::from_secs(1)).is_err());
        assert!(conn.retire_transport().is_err());
    }
}
