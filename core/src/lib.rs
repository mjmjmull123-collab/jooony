//! jooony-core (هسته جونی): chameleon tunnel core.
//!
//! Layers: outer transport (tcp/tls/httpupgrade/ws, auto fallback) ->
//! Noise IK (snow) -> padded/fragmented/chaff records -> framed mux -> TCP forward.

pub const VERSION: &str = "0.6.2";

pub mod adaptive;
pub mod config;
pub mod governor;
pub mod mux;
pub mod profiles;
pub mod proxy;
pub mod proxyproto;
pub mod ratio;
pub mod secure;
pub mod transport;

use anyhow::Result;
use rand::RngCore;

/// Generate a fresh keypair + PSK as a JSON value (used by `genkey`).
pub fn keygen() -> Result<serde_json::Value> {
    let (private, public) = secure::keypair()?;
    let mut psk = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut psk);
    Ok(serde_json::json!({
        "version": VERSION,
        "key": secure::b64(&private),
        "public": secure::b64(&public),
        "psk": secure::b64(&psk),
        "note": "copy key+psk to this node; set public as peer_key on the other node"
    }))
}