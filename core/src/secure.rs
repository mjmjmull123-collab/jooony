//! Noise IK inner security + record padding / fragmentation / chaff.
//!
//! Wire layout (before any outer transport framing):
//!   [u32 BE len][ciphertext]   <- one Noise transport message
//! Plaintext record:
//!   [u8 kind][u16 BE len][payload][random zero padding]
//! kind 0 = data, kind 1 = chaff (dropped on read).

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand::{thread_rng, Rng};
use snow::{Builder, TransportState};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, WriteHalf};

use crate::profiles::DpiParams;
use crate::transport::BoxIo;

pub const NOISE: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
const MAX_WIRE: usize = 1 << 17; // 128 KiB hard cap on a single wire frame
const TAG: usize = 16; // ChaChaPoly tag
pub const KIND_DATA: u8 = 0;
pub const KIND_CHAFF: u8 = 1;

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

/// Run the Noise IK handshake. `initiator` = the dialing side.
/// Any failure here is fatal for the connection; callers close silently
/// (no bytes sent back) so probes see nothing.
pub async fn handshake<S>(io: &mut S, keys: &Keys, initiator: bool) -> Result<TransportState>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let params = NOISE.parse().context("bad noise params")?;
    let mut b = Builder::new(params)
        .local_private_key(&keys.local_priv)
        .remote_public_key(&keys.remote_pub);
    if !keys.psk.is_empty() {
        b = b.prologue(&keys.psk);
    }
    let mut buf = vec![0u8; 65535];
    let mut hs = if initiator {
        b.build_initiator().context("noise initiator")?
    } else {
        b.build_responder().context("noise responder")?
    };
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
pub fn encode_record(kind: u8, data: &[u8], dpi: &DpiParams) -> Vec<u8> {
    let need = 3 + data.len();
    let lo = dpi.padding_min.max(need);
    let hi = dpi.padding_max.max(lo);
    let total = if hi > lo {
        thread_rng().gen_range(lo..=hi)
    } else {
        lo
    };
    let mut pt = vec![0u8; total];
    pt[0] = kind;
    pt[1..3].copy_from_slice(&(data.len() as u16).to_be_bytes());
    pt[3..need].copy_from_slice(data);
    pt
}

/// Strip header + padding; returns (kind, payload).
pub fn decode_record(pt: &[u8]) -> Result<(u8, &[u8])> {
    if pt.len() < 3 {
        bail!("short record");
    }
    let kind = pt[0];
    let len = u16::from_be_bytes([pt[1], pt[2]]) as usize;
    if 3 + len > pt.len() {
        bail!("record length overflow");
    }
    Ok((kind, &pt[3..3 + len]))
}

fn next_chaff_ms(dpi: &DpiParams) -> u64 {
    if dpi.chaff_max_ms <= dpi.chaff_min_ms {
        dpi.chaff_min_ms.max(1000)
    } else {
        thread_rng().gen_range(dpi.chaff_min_ms..=dpi.chaff_max_ms)
    }
}

async fn write_record(
    w: &mut WriteHalf<BoxIo>,
    noise: &Mutex<TransportState>,
    kind: u8,
    data: &[u8],
    dpi: &DpiParams,
) -> Result<()> {
    let pt = encode_record(kind, data, dpi);
    let mut ct = vec![0u8; pt.len() + TAG];
    let n = {
        let mut g = noise.lock().unwrap_or_else(|e| e.into_inner());
        g.write_message(&pt, &mut ct).context("noise encrypt")?
    };
    ct.truncate(n);
    let mut frame = Vec::with_capacity(4 + ct.len());
    frame.extend_from_slice(&(ct.len() as u32).to_be_bytes());
    frame.extend_from_slice(&ct);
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

/// Perform the handshake on `io`, then wrap it into an encrypted, padded,
/// optionally fragmented/chaffed byte stream (still AsyncRead + AsyncWrite).
pub async fn wrap(mut io: BoxIo, keys: Keys, initiator: bool, dpi: DpiParams) -> Result<BoxIo> {
    let state = handshake(&mut io, &keys, initiator).await?;
    let noise = Arc::new(Mutex::new(state));
    let (mut r, mut w) = tokio::io::split(io);
    let (client, pump) = tokio::io::duplex(dpi.frame_size.max(4096).saturating_mul(4));
    let (mut pr, mut pw) = tokio::io::split(pump);

    // One-shot stop signals between the two pump tasks. Without them a wire
    // EOF left the writer parked on `pr.read()` forever and the plaintext
    // duplex alive: the peer saw CLOSE-WAIT and sessions never dropped.
    let (to_w, mut to_w_rx) = tokio::sync::oneshot::channel::<()>();
    let (to_r, mut to_r_rx) = tokio::sync::oneshot::channel::<()>();

    // reader task: wire -> decrypt -> strip padding -> plaintext pipe
    let noise_r = noise.clone();
    tokio::spawn(async move {
        loop {
            let ct = tokio::select! {
                _ = &mut to_r_rx => break,
                res = read_frame(&mut r) => match res {
                    Ok(v) => v,
                    Err(_) => break,
                },
            };
            let mut pt = vec![0u8; ct.len()];
            let n = {
                let mut g = noise_r.lock().unwrap_or_else(|e| e.into_inner());
                match g.read_message(&ct, &mut pt) {
                    Ok(n) => n,
                    Err(_) => break, // bad MAC / replayed nonce -> drop silently
                }
            };
            pt.truncate(n);
            match decode_record(&pt) {
                Ok((KIND_DATA, payload)) => {
                    if !payload.is_empty() && pw.write_all(payload).await.is_err() {
                        break;
                    }
                }
                Ok(_) => {} // chaff / keepalive
                Err(_) => break,
            }
        }
        // Close our write side of the plaintext pipe so the mux reader sees a
        // real EOF (dropping a WriteHalf alone keeps the duplex alive via the
        // ReadHalf held by the writer task), then wake the writer to stop.
        let _ = pw.shutdown().await;
        drop(pw);
        drop(r);
        let _ = to_w.send(());
    });

    // writer task: plaintext pipe -> pad -> encrypt -> optional frag/chaff
    let noise_w = noise.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; dpi.frame_size];
        let chaff_on = dpi.chaff_max_ms > 0;
        let mut timer = Box::pin(tokio::time::sleep(Duration::from_millis(next_chaff_ms(&dpi))));
        loop {
            tokio::select! {
                _ = &mut to_w_rx => break,
                res = pr.read(&mut buf) => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if write_record(&mut w, &noise_w, KIND_DATA, &buf[..n], &dpi).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                _ = &mut timer, if chaff_on => {
                    if write_record(&mut w, &noise_w, KIND_CHAFF, &[], &dpi).await.is_err() {
                        break;
                    }
                    timer.as_mut().reset(
                        tokio::time::Instant::now() + Duration::from_millis(next_chaff_ms(&dpi)),
                    );
                }
            }
        }
        // Both halves of the wire stream are dropped here -> the TCP socket is
        // closed cleanly instead of lingering in CLOSE-WAIT.
        let _ = w.shutdown().await;
        drop(w);
        drop(pr);
        let _ = to_r.send(());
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
        let d = dpi("stealth");
        for len in [0usize, 1, 7, 500] {
            let data = vec![0xABu8; len];
            let rec = encode_record(KIND_DATA, &data, &d);
            assert!(rec.len() >= d.padding_min.max(3 + len));
            assert!(rec.len() <= d.padding_max.max(3 + len));
            let (kind, payload) = decode_record(&rec).unwrap();
            assert_eq!(kind, KIND_DATA);
            assert_eq!(payload, &data[..]);
        }
        // gaming profile: minimal fixed padding, still round-trips
        let gaming = dpi("gaming");
        let rec = encode_record(KIND_DATA, b"xyz", &gaming);
        assert_eq!(rec.len(), 8);
        assert_eq!(gaming.padding_min, gaming.padding_max);
        assert_eq!(decode_record(&rec).unwrap(), (KIND_DATA, &b"xyz"[..]));
        // legacy alias for the same profile
        assert_eq!(dpi("fast").padding_max, gaming.padding_max);
        // chaff record round-trips as empty payload
        let ch = encode_record(KIND_CHAFF, &[], &gaming);
        assert_eq!(decode_record(&ch).unwrap(), (KIND_CHAFF, &[][..]));
        // truncated body is rejected
        assert!(decode_record(&[KIND_DATA, 0, 9, 1, 2]).is_err());
        assert!(decode_record(&[KIND_DATA, 1]).is_err());
    }

    #[tokio::test]
    async fn noise_roundtrip_and_chaff() {
        let (ka, kb) = keys_pair();
        let d = dpi("stealth"); // padding + fragmentation + chaff enabled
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
        // reverse direction too
        b.write_all(b"pong").await.unwrap();
        let mut p = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), a.read_exact(&mut p))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&p, b"pong");
    }

    /// When the remote end disappears (exit killed), the wrapped stream must
    /// surface EOF promptly instead of leaving the plaintext duplex open.
    /// Regression for the Entry-side CLOSE-WAIT / dead-session bug (0.2.0).
    #[tokio::test]
    async fn peer_death_propagates_eof_to_wrapped_stream() {
        let (ka, kb) = keys_pair();
        let d = dpi("balanced");
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = handshake(&mut s, &kb, false).await.unwrap();
            drop(s); // remote exit dies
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
        drop(by); // close our half so the initiator's pending read returns EOF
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
