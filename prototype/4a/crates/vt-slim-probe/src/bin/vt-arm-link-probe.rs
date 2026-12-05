//! Link-retention probe only: preserve selected real entry points against LTO
//! without calling any of them, starting workers, logging in or installing.
use std::hint::black_box;
use ts_control::{MapClient,Http2Conn,NoiseHandshaker,KeyStore};
use ts_magicsock::{MagicSocket,MagicSocketCtl};
use ts_derp::transport::{DerpTransport,DerpTransportCtl};
use vt_transport::route::Router;
fn main(){
    let entries=[
        ts_control::fetch_server_key as *const (),
        ts_control::dial_and_upgrade as *const (),
        KeyStore::load_or_generate as *const (),
        NoiseHandshaker::new as *const (),
        NoiseHandshaker::finalize as *const (),
        Http2Conn::open as *const (),
        ts_control::register as *const (),
        MapClient::start as *const (),
        MapClient::next_event as *const (),
        MagicSocket::bind as *const (),
        MagicSocketCtl::upsert_peer as *const (),
        MagicSocketCtl::stun_probe as *const (),
        MagicSocketCtl::send_to as *const (),
        DerpTransport::new as *const (),
        DerpTransportCtl::pick_and_set_home as *const (),
        DerpTransportCtl::send as *const (),
        DerpTransportCtl::shutdown as *const (),
        Router::new as *const (),
    ];
    black_box(entries);
    println!("ARM link probe only; no networking started");
}
