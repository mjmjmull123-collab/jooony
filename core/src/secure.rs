//! Noise IK inner security + record padding / fragmentation / chaff.
//! 0.3.0 additions: per-record sequence sliding-window anti-replay, and
//! periodic forward-secret session rekeying (fresh Noise handshake wrapped
//! inside the live encrypted stream, with both directions quiesced + swapped
//! together).
//!
//! Wire layout (before any outer transport framing):
//!   [u32 BE len][ciphertext]   <- one Noise transport message
//! Plaintext record:
//!   [u8 kind][u32 BE seq][u16 BE len][payload][random zero padding]
//! kind 0 = data, kind 1 = chaff, kind 2/3 = rekey init/response.

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand::{thread_rng, Rng};
use snow::{Builder, HandshakeState, TransportState};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf,
};
use tokio::sync::{mpsc, oneshot, watch};

use crate::profiles::DpiParams;
use crate::transport::BoxIo;

pub const NOISE: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
const MAX_WIRE: usize = 1 << 17; // 128 KiB hard cap on a single wire frame
const TAG: usize = 16; // ChaChaPoly tag
pub const KIND_DATA: u8 = 0;
pub const KIND_CHAFF: u8 = 1;
pub const KIND_REKEY_INIT: u8 = 2;
pub const KIND_REKEY_RESP: u8 = 3;
const REC_HDR: usize = 7; // kind(1) + seq(4) + len(2)

/// Per-tunnel security counters exposed in health JSON.
#[derive(Default)]
pub struct SecStats {
    pub rekeys: AtomicU64,
    pub replays_dropped: AtomicU64,
}

/// Rekey thresholds (bytes of tunnel traffic or elapsed seconds).
#[derive(Debug, Clone, Copy)]
pub struct RekeyCfg {
    pub bytes: u64,
    pub secs: u64,
}

impl Default for RekeyCfg {
    fn default() -> Self {
        RekeyCfg {
            bytes: 16 * 1024 * 1024,
            secs: 300,
        }
    }
}

pub fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}

pub fn unb64(s: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(s.trim())
        .context("invalid base64 value")
}

/// Generate an X25519 static keypair (private, public), 32 bytes each.
pub fn keypair() -> Result<(Vec<u8>, Vec<u8>)> {
    let params = NOISE.parse().context("bad noise params")?;
    let kp = Builder::new(params)
        .generate_keypair()
        .context("keygen failed")?;
    Ok((kp.private, kp.public))
}

#[derive(Clone, Debug)]
pub struct Keys {
    pub local_priv: Vec<u8>,
    pub remote_pub: Vec<u8>,
    pub psk: Vec<u8>,
}

impl Keys {
    pub fn parse(key: &str, peer_key: &str, psk: &str) -> Result<Self> {
        let local_priv = unb64(key)?;
        let remote_pub = unb64(peer_key)?;
        let psk = if psk.trim().is_empty() {
            Vec::new()
        } else {
            unb64(psk)?
        };
        if local_priv.len() != 32 {
            bail!("key must decode to 32 bytes (run: jooony-core genkey)");
        }
        if remote_pub.len() != 32 {
            bail!("peer_key must decode to 32 bytes (run: jooony-core genkey on the peer)");
        }
        Ok(Keys {
            local_priv,
            remote_pub,
            psk,
        })
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, msg: &[u8]) -> Result<()> {
    let mut buf = Vec::with_capacity(4 + msg.len());
    buf.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    buf.extend_from_slice(msg);
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).await.context("read frame header")?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_WIRE {
        bail!("bad frame length {len}");
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await.context("read frame body")?;
    Ok(buf)
}

fn build_hs(keys: &Keys, initiator: bool) -> Result<HandshakeState> {
    let params = NOISE.parse().context("bad noise params")?;
    let mut b = Builder::new(params)
        .local_private_key(&keys.local_priv)
        .remote_public_key(&keys.remote_pub);
    if !keys.psk.is_empty() {
        b = b.prologue(&keys.psk);
    }
    if initiator {
        b.build_initiator().context("noise initiator")
    } else {
        b.build_responder().context("noise responder")
    }
}

/// Run the Noise IK handshake. `initiator` = the dialing side.
/// Any failure here is fatal for the connection; callers close silently
/// (no bytes sent back) so probes see nothing.
pub async fn handshake<S>(io: &mut S, keys: &Keys, initiator: bool) -> Result<TransportState>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 65535];
    let mut hs = build_hs(keys, initiator)?;
    if initiator {
        let n = hs.write_message(&[], &mut buf).context("noise write")?;
        write_frame(io, &buf[..n]).await?;
        let msg = read_frame(io).await?;
        hs.read_message(&msg, &mut buf).context("noise read")?;
    } else {
        let msg = read_frame(io).await?;
        hs.read_message(&msg, &mut buf).context("noise read")?;
        let n = hs.write_message(&[], &mut buf).context("noise write")?;
        write_frame(io, &buf[..n]).await?;
    }
    hs.into_transport_mode().context("noise transport mode")
}

/// Build one padded plaintext record.
pub fn encode_record(kind: u8, seq: u32, data: &[u8], dpi: &DpiParams) -> Vec<u8> {
    let need = REC_HDR + data.len();
    let lo = dpi.padding_min.max(need);
    let hi = dpi.padding_max.max(lo);
    let total = if hi > lo {
        thread_rng().gen_range(lo..=hi)
    } else {
        lo
    };
    let mut pt = vec![0u8; total];
    pt[0] = kind;
    pt[1..5].copy_from_slice(&seq.to_be_bytes());
    pt[5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
    pt[REC_HDR..need].copy_from_slice(data);
    pt
}

/// Strip header + padding; returns (kind, seq, payload).
pub fn decode_record(pt: &[u8]) -> Result<(u8, u32, &[u8])> {
    if pt.len() < REC_HDR {
        bail!("short record");
    }
    let kind = pt[0];
    let seq = u32::from_be_bytes([pt[1], pt[2], pt[3], pt[4]]);
    let len = u16::from_be_bytes([pt[5], pt[6]]) as usize;
    if REC_HDR + len > pt.len() {
        bail!("record length overflow");
    }
    Ok((kind, seq, &pt[REC_HDR..REC_HDR + len]))
}

/// 128-bit sliding-window replay filter. Accepts strictly increasing
/// sequences and out-of-order sequences not seen yet; rejects duplicates and
/// anything older than the window immediately.
#[derive(Default)]
pub struct ReplayWindow {
    highest: u32,
    seen: u128,
}

impl ReplayWindow {
    pub fn accept(&mut self, seq: u32) -> bool {
        if seq == 0 {
            return false;
        }
        if self.highest == 0 {
            self.highest = seq;
            self.seen = 1;
            return true;
        }
        if seq > self.highest {
            let d = seq - self.highest;
            self.seen = if d >= 128 { 1 } else { (self.seen << d) | 1 };
            self.highest = seq;
            true
        } else {
            let idx = self.highest - seq;
            if idx >= 128 {
                return false;
            }
            let bit = 1u128 << idx;
            if self.seen & bit != 0 {
                return false;
            }
            self.seen |= bit;
            true
        }
    }
}

fn next_chaff_ms(dpi: &DpiParams) -> u64 {
    if dpi.chaff_max_ms <= dpi.chaff_min_ms {
        dpi.chaff_min_ms.max(1000)
    } else {
        thread_rng().gen_range(dpi.chaff_min_ms..=dpi.chaff_max_ms)
    }
}

fn build_ct(
    noise: &Mutex<TransportState>,
    kind: u8,
    seq: u32,
    data: &[u8],
    dpi: &DpiParams,
) -> Result<Vec<u8>> {
    let pt = encode_record(kind, seq, data, dpi);
    let mut ct = vec![0u8; pt.len() + TAG];
    let n = {
        let mut g = noise.lock().unwrap_or_else(|e| e.into_inner());
        g.write_message(&pt, &mut ct).context("noise encrypt")?
    };
    ct.truncate(n);
    Ok(ct)
}

async fn write_wire(w: &mut WriteHalf<BoxIo>, ct: &[u8], dpi: &DpiParams) -> Result<()> {
    let mut frame = Vec::with_capacity(4 + ct.len());
    frame.extend_from_slice(&(ct.len() as u32).to_be_bytes());
    frame.extend_from_slice(ct);
    if dpi.fragment > 0 && frame.len() > dpi.fragment {
        for chunk in frame.chunks(dpi.fragment.max(1)) {
            w.write_all(chunk).await?;
            w.flush().await?;
            if dpi.fragment_jitter_ms > 0 {
                let j = thread_rng().gen_range(0..=dpi.fragment_jitter_ms);
                if j > 0 {
                    tokio::time::sleep(Duration::from_millis(j)).await;
                }
            }
        }
    } else {
        w.write_all(&frame).await?;
        w.flush().await?;
    }
    Ok(())
}

async fn write_record(
    w: &mut WriteHalf<BoxIo>,
    noise: &Mutex<TransportState>,
    kind: u8,
    seq: u32,
    data: &[u8],
    dpi: &DpiParams,
) -> Result<()> {
    let ct = build_ct(noise, kind, seq, data, dpi)?;
    write_wire(w, &ct, dpi).await
}

enum ToWriter {
    /// Initiator reader completed the fresh handshake: swap to this state.
    NewState(TransportState),
    /// Responder reader produced the handshake response: send it under the
    /// old state, then swap.
    Resp { msg: Vec<u8>, state: TransportState },
}

async fn wait_swap(rx: &mut watch::Receiver<u64>) -> bool {
    let cur = *rx.borrow();
    loop {
        if *rx.borrow() != cur {
            return true;
        }
        if rx.changed().await.is_err() {
            return false;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn reader_loop(
    mut r: ReadHalf<BoxIo>,
    mut pw: WriteHalf<DuplexStream>,
    noise: Arc<Mutex<TransportState>>,
    keys: Keys,
    initiator: bool,
    stats: Arc<SecStats>,
    rekey_hs: Arc<Mutex<Option<HandshakeState>>>,
    to_writer_tx: mpsc::Sender<ToWriter>,
    mut swap_rx: watch::Receiver<u64>,
    wire_bytes: Arc<AtomicU64>,
    mut to_r_rx: oneshot::Receiver<()>,
) {
    let mut replay = ReplayWindow::default();
    loop {
        let ct = tokio::select! {
            _ = &mut to_r_rx => break,
            res = read_frame(&mut r) => match res {
                Ok(v) => v,
                Err(_) => break,
            },
        };
        wire_bytes.fetch_add(ct.len() as u64, Ordering::Relaxed);
        let mut pt = vec![0u8; ct.len()];
        let n = {
            let mut g = noise.lock().unwrap_or_else(|e| e.into_inner());
            match g.read_message(&ct, &mut pt) {
                Ok(n) => n,
                Err(_) => {
                    // bad MAC / replayed Noise nonce -> drop silently + count
                    stats.replays_dropped.fetch_add(1, Ordering::Relaxed);
                    eprintln!("[jooony-core] replay/bad-mac frame dropped");
                    break;
                }
            }
        };
        pt.truncate(n);
        let (kind, seq, payload) = match decode_record(&pt) {
            Ok(v) => v,
            Err(_) => break,
        };
        if !replay.accept(seq) {
            stats.replays_dropped.fetch_add(1, Ordering::Relaxed);
            eprintln!("[jooony-core] replayed frame dropped seq={seq}");
            continue;
        }
        match kind {
            KIND_DATA => {
                if !payload.is_empty() && pw.write_all(payload).await.is_err() {
                    break;
                }
            }
            KIND_CHAFF => {}
            KIND_REKEY_INIT if !initiator => {
                let mut hs = match build_hs(&keys, false) {
                    Ok(h) => h,
                    Err(_) => break,
                };
                let mut buf = vec![0u8; 65535];
                if hs.read_message(payload, &mut buf).is_err() {
                    break;
                }
                let n = match hs.write_message(&[], &mut buf) {
                    Ok(n) => n,
                    Err(_) => break,
                };
                let msg = buf[..n].to_vec();
                let state = match hs.into_transport_mode() {
                    Ok(s) => s,
                    Err(_) => break,
                };
                if to_writer_tx.send(ToWriter::Resp { msg, state }).await.is_err() {
                    break;
                }
                if !wait_swap(&mut swap_rx).await {
                    break;
                }
            }
            KIND_REKEY_RESP if initiator => {
                let mut hs = match rekey_hs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                {
                    Some(h) => h,
                    None => break,
                };
                let mut buf = vec![0u8; 65535];
                if hs.read_message(payload, &mut buf).is_err() {
                    break;
                }
                let state = match hs.into_transport_mode() {
                    Ok(s) => s,
                    Err(_) => break,
                };
                if to_writer_tx.send(ToWriter::NewState(state)).await.is_err() {
                    break;
                }
                if !wait_swap(&mut swap_rx).await {
                    break;
                }
            }
            _ => {}
        }
    }
    let _ = pw.shutdown().await;
    drop(pw);
    drop(r);
    drop(to_writer_tx);
    // to_r sender is dropped when writer task ends.
}

#[allow(clippy::too_many_arguments)]
async fn writer_loop(
    mut w: WriteHalf<BoxIo>,
    mut pr: ReadHalf<DuplexStream>,
    noise: Arc<Mutex<TransportState>>,
    keys: Keys,
    initiator: bool,
    dpi: DpiParams,
    rekey: RekeyCfg,
    stats: Arc<SecStats>,
    rekey_hs: Arc<Mutex<Option<HandshakeState>>>,
    mut to_writer_rx: mpsc::Receiver<ToWriter>,
    swap_tx: watch::Sender<u64>,
    wire_bytes: Arc<AtomicU64>,
    mut to_w_rx: oneshot::Receiver<()>,
    to_r: oneshot::Sender<()>,
) {
    let mut buf = vec![0u8; dpi.frame_size];
    let chaff_on = dpi.chaff_max_ms > 0;
    let mut timer = Box::pin(tokio::time::sleep(Duration::from_millis(next_chaff_ms(&dpi))));
    let mut ticker = tokio::time::interval(Duration::from_millis(250));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut seq: u32 = 1;
    let mut last_rekey = Instant::now();

    loop {
        if initiator
            && (wire_bytes.load(Ordering::Relaxed) >= rekey.bytes
                || (rekey.secs > 0 && last_rekey.elapsed() >= Duration::from_secs(rekey.secs)))
        {
            let mut hs = match build_hs(&keys, true) {
                Ok(h) => h,
                Err(_) => break,
            };
            let mut hb = vec![0u8; 65535];
            let n = match hs.write_message(&[], &mut hb) {
                Ok(n) => n,
                Err(_) => break,
            };
            *rekey_hs.lock().unwrap_or_else(|e| e.into_inner()) = Some(hs);
            if write_record(&mut w, &noise, KIND_REKEY_INIT, seq, &hb[..n], &dpi)
                .await
                .is_err()
            {
                break;
            }
            seq = seq.wrapping_add(1);
            let mut new_state = None;
            let mut stop = false;
            loop {
                tokio::select! {
                    _ = &mut to_w_rx => { stop = true; break; }
                    m = to_writer_rx.recv() => match m {
                        Some(ToWriter::NewState(st)) => { new_state = Some(st); break; }
                        Some(ToWriter::Resp { .. }) => { continue; }
                        None => { stop = true; break; }
                    }
                }
            }
            if stop {
                break;
            }
            match new_state {
                Some(st) => {
                    {
                        let mut g = noise.lock().unwrap_or_else(|e| e.into_inner());
                        *g = st;
                    }
                    stats.rekeys.fetch_add(1, Ordering::Relaxed);
                    wire_bytes.store(0, Ordering::Relaxed);
                    last_rekey = Instant::now();
                    *rekey_hs.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    let v = swap_tx.borrow().wrapping_add(1);
                    let _ = swap_tx.send(v);
                }
                None => break,
            }
        }

        tokio::select! {
            _ = &mut to_w_rx => break,
            Some(ToWriter::Resp { msg, state }) = to_writer_rx.recv(), if !initiator => {
                if write_record(&mut w, &noise, KIND_REKEY_RESP, seq, &msg, &dpi).await.is_err() {
                    break;
                }
                seq = seq.wrapping_add(1);
                {
                    let mut g = noise.lock().unwrap_or_else(|e| e.into_inner());
                    *g = state;
                }
                stats.rekeys.fetch_add(1, Ordering::Relaxed);
                wire_bytes.store(0, Ordering::Relaxed);
                last_rekey = Instant::now();
                let v = swap_tx.borrow().wrapping_add(1);
                let _ = swap_tx.send(v);
            }
            res = pr.read(&mut buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if write_record(&mut w, &noise, KIND_DATA, seq, &buf[..n], &dpi).await.is_err() {
                            break;
                        }
                        seq = seq.wrapping_add(1);
                        wire_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
            }
            _ = &mut timer, if chaff_on => {
                if write_record(&mut w, &noise, KIND_CHAFF, seq, &[], &dpi).await.is_err() {
                    break;
                }
                seq = seq.wrapping_add(1);
                wire_bytes.fetch_add(32, Ordering::Relaxed);
                timer.as_mut().reset(
                    tokio::time::Instant::now() + Duration::from_millis(next_chaff_ms(&dpi)),
                );
            }
            _ = ticker.tick(), if initiator => {}
        }
    }
    let _ = w.shutdown().await;
    drop(w);
    drop(pr);
    let _ = to_r.send(());
}

/// Wrap with default rekey thresholds and a private counter set.
pub async fn wrap(io: BoxIo, keys: Keys, initiator: bool, dpi: DpiParams) -> Result<BoxIo> {
    let stats = Arc::new(SecStats::default());
    wrap_full(io, keys, initiator, dpi, RekeyCfg::default(), stats).await
}

/// Full wrapper: shares `stats` with the caller and allows custom rekey
/// thresholds (tests use small byte/time thresholds).
pub async fn wrap_full(
    mut io: BoxIo,
    keys: Keys,
    initiator: bool,
    dpi: DpiParams,
    rekey: RekeyCfg,
    stats: Arc<SecStats>,
) -> Result<BoxIo> {
    let state = handshake(&mut io, &keys, initiator).await?;
    let noise = Arc::new(Mutex::new(state));
    let (r, w) = tokio::io::split(io);
    let (client, pump) = tokio::io::duplex(dpi.frame_size.max(4096).saturating_mul(4));
    let (pr, pw) = tokio::io::split(pump);

    let (to_w, to_w_rx) = oneshot::channel::<()>();
    let (to_r, to_r_rx) = oneshot::channel::<()>();
    let (to_writer_tx, to_writer_rx) = mpsc::channel::<ToWriter>(2);
    let (swap_tx, swap_rx) = watch::channel(0u64);
    let wire_bytes = Arc::new(AtomicU64::new(0));
    let rekey_hs = Arc::new(Mutex::new(None));

    let r_keys = keys.clone();
    let r_noise = noise.clone();
    let r_stats = stats.clone();
    let r_hs = rekey_hs.clone();
    let r_bytes = wire_bytes.clone();
    tokio::spawn(async move {
        reader_loop(
            r, pw, r_noise, r_keys, initiator, r_stats, r_hs, to_writer_tx, swap_rx, r_bytes,
            to_r_rx,
        )
        .await;
        // Explicit send: a wildcard `let _ = to_w;` is a no-op and may let the
        // sender drop early, immediately stopping the writer task.
        let _ = to_w.send(());
    });

    tokio::spawn(async move {
        writer_loop(
            w, pr, noise, keys, initiator, dpi, rekey, stats, rekey_hs, to_writer_rx, swap_tx,
            wire_bytes, to_w_rx, to_r,
        )
        .await;
    });
    Ok(BoxIo::new(client))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles;

    fn dpi(name: &str) -> DpiParams {
        DpiParams::resolve(profiles::get(name).unwrap(), &Default::default())
    }

    fn keys_pair() -> (Keys, Keys) {
        let (a_priv, a_pub) = keypair().unwrap();
        let (b_priv, b_pub) = keypair().unwrap();
        let psk = vec![7u8; 32];
        (
            Keys {
                local_priv: a_priv,
                remote_pub: b_pub,
                psk: psk.clone(),
            },
            Keys {
                local_priv: b_priv,
                remote_pub: a_pub,
                psk,
            },
        )
    }

    #[test]
    fn padding_strip() {
        let d = dpi("adaptive");
        for len in [0usize, 1, 7, 500] {
            let data = vec![0xABu8; len];
            let rec = encode_record(KIND_DATA, 1, &data, &d);
            assert!(rec.len() >= d.padding_min.max(REC_HDR + len));
            assert!(rec.len() <= d.padding_max.max(REC_HDR + len));
            let (kind, seq, payload) = decode_record(&rec).unwrap();
            assert_eq!(kind, KIND_DATA);
            assert_eq!(seq, 1);
            assert_eq!(payload, &data[..]);
        }
        let gaming = dpi("gaming");
        let rec = encode_record(KIND_DATA, 9, b"xyz", &gaming);
        assert_eq!(rec.len(), gaming.padding_min.max(REC_HDR + 3));
        assert_eq!(gaming.padding_min, gaming.padding_max);
        assert_eq!(
            decode_record(&rec).unwrap(),
            (KIND_DATA, 9, &b"xyz"[..])
        );
        assert_eq!(dpi("low_latency").padding_max, gaming.padding_max);
        let ch = encode_record(KIND_CHAFF, 2, &[], &gaming);
        assert_eq!(decode_record(&ch).unwrap(), (KIND_CHAFF, 2, &[][..]));
        assert!(decode_record(&[KIND_DATA, 0, 0, 0, 1, 0, 9, 1, 2]).is_err());
        assert!(decode_record(&[KIND_DATA, 1]).is_err());
    }

    #[test]
    fn replay_window_rejects_duplicates_and_stale() {
        let mut w = ReplayWindow::default();
        assert!(!w.accept(0));
        assert!(w.accept(1));
        assert!(w.accept(2));
        assert!(!w.accept(2), "duplicate seq must be rejected");
        assert!(!w.accept(1), "replayed seq must be rejected");
        // out-of-order within window is accepted once
        assert!(w.accept(5));
        assert!(!w.accept(5));
        assert!(w.accept(3));
        assert!(w.accept(4));
        // jump forward drops old entries out of the window
        assert!(w.accept(500));
        assert!(!w.accept(500));
        assert!(!w.accept(5), "seq older than 128-window must be rejected");
        assert!(!w.accept(372), "boundary out-of-window seq rejected");
        assert!(w.accept(499));
        assert!(!w.accept(499));
    }

    #[tokio::test]
    async fn noise_roundtrip_and_chaff() {
        let (ka, kb) = keys_pair();
        let d = dpi("adaptive");
        let (x, y) = tokio::io::duplex(8192);
        let h1 = tokio::spawn(wrap(BoxIo::new(x), ka, true, d.clone()));
        let h2 = tokio::spawn(wrap(BoxIo::new(y), kb, false, d));
        let mut a = h1.await.unwrap().unwrap();
        let mut b = h2.await.unwrap().unwrap();
        let msg = b"hello chameleon world";
        a.write_all(msg).await.unwrap();
        a.flush().await.unwrap();
        let mut buf = vec![0u8; msg.len()];
        tokio::time::timeout(Duration::from_secs(5), b.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, msg);
        b.write_all(b"pong").await.unwrap();
        let mut p = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), a.read_exact(&mut p))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&p, b"pong");
    }

    /// 0.3.0: both directions stay synchronized across a byte-threshold rekey.
    #[tokio::test]
    async fn rekey_rotates_keys_and_traffic_flows_both_ways() {
        let (ka, kb) = keys_pair();
        let d = dpi("gaming");
        let (x, y) = tokio::io::duplex(256 * 1024);
        let sa = Arc::new(SecStats::default());
        let sb = Arc::new(SecStats::default());
        let cfg = RekeyCfg { bytes: 2048, secs: 0 };
        let h1 = tokio::spawn(wrap_full(
            BoxIo::new(x), ka, true, d.clone(), cfg, sa.clone(),
        ));
        let h2 = tokio::spawn(wrap_full(
            BoxIo::new(y), kb, false, d, cfg, sb.clone(),
        ));
        let mut a = h1.await.unwrap().unwrap();
        let mut b = h2.await.unwrap().unwrap();

        for i in 0..40u8 {
            let msg = vec![i; 1024];
            a.write_all(&msg).await.unwrap();
            let mut got = vec![0u8; msg.len()];
            tokio::time::timeout(Duration::from_secs(5), b.read_exact(&mut got))
                .await
                .expect("initiator->responder read timed out across rekey")
                .unwrap();
            assert_eq!(got, msg, "corrupted forward payload at round {i}");
            // reverse direction interleaved
            let reply = vec![i.wrapping_add(100); 512];
            b.write_all(&reply).await.unwrap();
            let mut rgot = vec![0u8; reply.len()];
            tokio::time::timeout(Duration::from_secs(5), a.read_exact(&mut rgot))
                .await
                .expect("responder->initiator read timed out across rekey")
                .unwrap();
            assert_eq!(rgot, reply, "corrupted reverse payload at round {i}");
        }
        let ra = sa.rekeys.load(Ordering::Relaxed);
        let rb = sb.rekeys.load(Ordering::Relaxed);
        assert!(ra >= 2, "expected >=2 rekeys on initiator, got {ra}");
        assert!(rb >= 2, "expected >=2 rekeys on responder, got {rb}");
    }

    /// 0.3.0: time threshold triggers rekey even with light traffic.
    #[tokio::test]
    async fn rekey_triggers_on_time_threshold() {
        let (ka, kb) = keys_pair();
        let d = dpi("gaming");
        let (x, y) = tokio::io::duplex(64 * 1024);
        let sa = Arc::new(SecStats::default());
        let cfg = RekeyCfg { bytes: u64::MAX, secs: 1 };
        let h1 = tokio::spawn(wrap_full(
            BoxIo::new(x), ka, true, d.clone(), cfg, sa.clone(),
        ));
        let h2 = tokio::spawn(wrap_full(
            BoxIo::new(y), kb, false, d, cfg, Arc::new(SecStats::default()),
        ));
        let mut a = h1.await.unwrap().unwrap();
        let mut b = h2.await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        a.write_all(b"after-rekey").await.unwrap();
        let mut got = [0u8; 11];
        tokio::time::timeout(Duration::from_secs(5), b.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"after-rekey");
        assert!(sa.rekeys.load(Ordering::Relaxed) >= 1, "time rekey did not fire");
    }

    /// Active-probe resistance: a scanner sending garbage gets zero bytes
    /// back (no error string, no version banner) and a clean close.
    #[tokio::test]
    async fn probe_garbage_gets_silent_close() {
        let (_, kb) = keys_pair();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let _ = wrap(BoxIo::new(s), kb, false, dpi("gaming")).await;
        });
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut probe = vec![0u8, 0, 0, 32];
        probe.extend_from_slice(&[0xABu8; 32]);
        c.write_all(&probe).await.unwrap();
        let mut out = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(3), c.read(&mut out))
            .await
            .expect("probe connection not closed promptly")
            .unwrap_or(0);
        assert_eq!(n, 0, "probe received {} bytes, expected silent EOF", n);
        let _ = tokio::time::timeout(Duration::from_secs(3), server).await;
        assert!(out[..n].is_empty());
    }

    /// When the remote end disappears (exit killed), the wrapped stream must
    /// surface EOF promptly instead of leaving the plaintext duplex open.
    #[tokio::test]
    async fn peer_death_propagates_eof_to_wrapped_stream() {
        let (ka, kb) = keys_pair();
        let d = dpi("balanced");
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = handshake(&mut s, &kb, false).await.unwrap();
            drop(s);
        });
        let s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut a = wrap(BoxIo::new(s), ka, true, d).await.unwrap();
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(2), a.read(&mut buf))
            .await
            .expect("wrapped stream did not see EOF after peer death")
            .unwrap();
        assert_eq!(n, 0, "expected clean EOF");
    }

    #[tokio::test]
    async fn handshake_rejects_wrong_psk_and_bad_key() {
        let (ka, kb) = keys_pair();
        let (x, y) = tokio::io::duplex(4096);
        let bad = Keys {
            psk: vec![9u8; 32],
            ..kb.clone()
        };
        let h1 = tokio::spawn(async move {
            let mut bx = BoxIo::new(x);
            handshake(&mut bx, &ka, true).await
        });
        let mut by = BoxIo::new(y);
        let r2 = handshake(&mut by, &bad, false).await;
        assert!(r2.is_err());
        drop(by);
        assert!(tokio::time::timeout(Duration::from_secs(5), h1)
            .await
            .unwrap()
            .unwrap()
            .is_err());
    }

    #[test]
    fn parse_keys_validation() {
        let (priv_b, pub_b) = keypair().unwrap();
        let k = Keys::parse(&b64(&priv_b), &b64(&pub_b), "").unwrap();
        assert_eq!(k.local_priv.len(), 32);
        assert!(k.psk.is_empty());
        assert!(Keys::parse("not-base64!!", &b64(&pub_b), "").is_err());
        assert!(Keys::parse(&b64(&priv_b), &b64(&[1u8; 8]), "").is_err());
    }
}
