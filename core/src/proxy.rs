//! Session pool, direct/reverse forwarding and the optional health endpoint.

use anyhow::{bail, Context, Result};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config::{join_host_port, Config};
use crate::mux::{self, MuxHandle, MuxSession};
use crate::profiles::{self, DpiParams};
use crate::secure::{self, Keys};
use crate::transport::{self, Transport};

const RECONNECT_MS: u64 = 1500;

/// Round-robin pool of live sessions; closed sessions are pruned lazily.
#[derive(Default)]
pub struct Pool {
    handles: Mutex<Vec<MuxHandle>>,
    rr: AtomicUsize,
}

impl Pool {
    pub fn add(&self, h: MuxHandle) {
        self.handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(h);
    }

    pub fn pick(&self) -> Option<MuxHandle> {
        let mut g = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|h| !h.is_closed());
        if g.is_empty() {
            return None;
        }
        let i = self.rr.fetch_add(1, Ordering::Relaxed) % g.len();
        Some(g[i].clone())
    }

    pub fn count(&self) -> usize {
        let mut g = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|h| !h.is_closed());
        g.len()
    }
}

/// Entry point: validate config, build transport, run dialer or listener side.
pub async fn run(cfg: Config) -> Result<()> {
    cfg.validate()?;
    let profile = profiles::get(&cfg.profile)
        .with_context(|| format!("unknown profile '{}'", cfg.profile))?;
    let dpi = DpiParams::resolve(profile, &cfg.overrides);
    let keys = Keys::parse(&cfg.key, &cfg.peer_key, &cfg.psk)?;
    let names = cfg.transport_names()?;
    let tr = transport::build(&cfg, &names)?;
    let dialer = cfg.is_dialer()?;
    let pool = Arc::new(Pool::default());
    let sessions = Arc::new(AtomicUsize::new(0));

    println!(
        "jooony-core {} role={} mode={} side={} transport={} profile={} listen={} peer={}",
        crate::VERSION,
        cfg.role,
        cfg.mode,
        if dialer { "dialer" } else { "listener" },
        names.join(","),
        profile.name,
        cfg.listen,
        cfg.peer
    );

    if !cfg.health_listen.trim().is_empty() {
        let st = Health {
            role: cfg.role.clone(),
            mode: cfg.mode.clone(),
            transport: names.join(","),
            profile: profile.name.to_string(),
            sessions: sessions.clone(),
            started: Instant::now(),
        };
        let addr = cfg.health_listen.trim().to_string();
        tokio::spawn(async move {
            if let Err(e) = health_server(&addr, st).await {
                eprintln!("[jooony-core] health server error: {e}");
            }
        });
    }

    if dialer {
        run_dialer(cfg, dpi, keys, tr, pool, sessions).await
    } else {
        run_listener(cfg, dpi, keys, tr, sessions).await
    }
}

async fn dial_session(
    tr: &Arc<dyn Transport>,
    peer: &str,
    keys: &Keys,
    dpi: &DpiParams,
) -> Result<MuxSession> {
    let io = tr.dial(peer).await.context("transport dial")?;
    let sec = secure::wrap(io, keys.clone(), true, dpi.clone())
        .await
        .context("noise handshake")?;
    Ok(mux::spawn(sec, 1))
}

/// Dialing side: keep `overrides.sessions` (profile) sessions alive, and
/// forward every fwd_port client onto a multiplexed stream.
async fn run_dialer(
    cfg: Config,
    dpi: DpiParams,
    keys: Keys,
    tr: Arc<dyn Transport>,
    pool: Arc<Pool>,
    sessions: Arc<AtomicUsize>,
) -> Result<()> {
    let ports = cfg.fwd_ports_parsed().context("fwd_ports")?;
    if ports.is_empty() {
        bail!("dialing side needs fwd_ports");
    }

    for _ in 0..dpi.sessions {
        let tr = tr.clone();
        let cfg = cfg.clone();
        let keys = keys.clone();
        let dpi = dpi.clone();
        let pool = pool.clone();
        let sessions = sessions.clone();
        tokio::spawn(async move {
            loop {
                match dial_session(&tr, &cfg.peer, &keys, &dpi).await {
                    Ok(sess) => {
                        pool.add(sess.handle.clone());
                        sessions.fetch_add(1, Ordering::Relaxed);
                        let _ = sess.reader.await;
                        sessions.fetch_sub(1, Ordering::Relaxed);
                        sess.writer.abort();
                    }
                    Err(e) => eprintln!("[jooony-core] dial {} failed: {e}", cfg.peer),
                }
                tokio::time::sleep(Duration::from_millis(RECONNECT_MS)).await;
            }
        });
    }

    let tcp: Arc<dyn Transport> = Arc::new(transport::TcpTransport);
    let mut joins = Vec::new();
    for port in ports {
        let addr = join_host_port(&cfg.fwd_listen, port);
        let mut lst = tcp
            .listen(&addr)
            .await
            .with_context(|| format!("bind forward listener {addr}"))?;
        println!("[jooony-core] forwarding {addr} -> tunnel port {port}");
        let pool = pool.clone();
        joins.push(tokio::spawn(async move {
            loop {
                let client = match lst.accept().await {
                    Ok(c) => c,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let pool = pool.clone();
                tokio::spawn(async move {
                    let h = match pool.pick() {
                        Some(h) => h,
                        None => return,
                    };
                    let st = match h.open(port) {
                        Some(s) => s,
                        None => return,
                    };
                    let mut client = client;
                    let mut st = st;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut st).await;
                });
            }
        }));
    }
    for j in joins {
        let _ = j.await;
    }
    Ok(())
}

/// Listening side: accept tunnel sessions, then dial 127.0.0.1:<port> for
/// every stream the dialer opens.
async fn run_listener(
    cfg: Config,
    dpi: DpiParams,
    keys: Keys,
    tr: Arc<dyn Transport>,
    sessions: Arc<AtomicUsize>,
) -> Result<()> {
    let mut lst = tr
        .listen(&cfg.listen)
        .await
        .with_context(|| format!("listen {}", cfg.listen))?;
    println!("[jooony-core] listening on {} ({})", cfg.listen, tr.name());
    loop {
        let io = match lst.accept().await {
            Ok(x) => x,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let keys = keys.clone();
        let dpi = dpi.clone();
        let sessions = sessions.clone();
        tokio::spawn(async move {
            // invalid handshakes are dropped silently (no bytes written back)
            let sec = match secure::wrap(io, keys, false, dpi).await {
                Ok(s) => s,
                Err(_) => return,
            };
            sessions.fetch_add(1, Ordering::Relaxed);
            let _guard = SessionGuard(sessions.clone());
            let mut sess = mux::spawn(sec, 0);
            while let Some((port, mut st)) = sess.incoming.recv().await {
                tokio::spawn(async move {
                    let target = format!("127.0.0.1:{port}");
                    if let Ok(mut tcp) = TcpStream::connect(&target).await {
                        let _ = tokio::io::copy_bidirectional(&mut tcp, &mut st).await;
                    }
                });
            }
            sess.writer.abort();
        });
    }
}

struct SessionGuard(Arc<AtomicUsize>);

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
struct Health {
    role: String,
    mode: String,
    transport: String,
    profile: String,
    sessions: Arc<AtomicUsize>,
    started: Instant,
}

async fn health_server(addr: &str, st: Health) -> Result<()> {
    let l = transport::bind_tcp(addr)
        .await
        .with_context(|| format!("health bind {addr}"))?;
    loop {
        let (mut s, _) = match l.accept().await {
            Ok(x) => x,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let st = st.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let _ = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await;
            let body = serde_json::json!({
                "ok": true,
                "core": crate::VERSION,
                "role": st.role,
                "mode": st.mode,
                "transport": st.transport,
                "profile": st.profile,
                "sessions": st.sessions.load(Ordering::Relaxed),
                "uptime_s": st.started.elapsed().as_secs(),
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.shutdown().await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::net::TcpListener;

    fn free_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    async fn echo_server(port: u16) {
        let l = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = match l.accept().await {
                    Ok(x) => x,
                    Err(_) => break,
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
    }

    async fn roundtrip(fwd: u16, payload: &[u8]) -> std::io::Result<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            match TcpStream::connect(("127.0.0.2", fwd)).await {
                Ok(mut s) => {
                    s.write_all(payload).await?;
                    let mut out = vec![0u8; payload.len()];
                    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut out))
                        .await
                        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout"))??;
                    return Ok(out);
                }
                Err(e) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(e);
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    /// Loopback E2E for both directions:
    /// direct  -> entry (Iran) dials exit (foreign)
    /// reverse -> exit (foreign) dials entry (Iran)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_direct_and_reverse() {
        for (dialer_role, listener_role, mode) in [
            ("entry", "exit", "direct"),
            ("exit", "entry", "reverse"),
        ] {
            let a = crate::keygen().unwrap();
            let b = crate::keygen().unwrap();
            let tunnel_port = free_port();
            let fwd_port = free_port();
            echo_server(fwd_port).await;

            let mk = |role: &str, my: &serde_json::Value, other: &serde_json::Value, peer: String| {
                serde_json::from_value::<Config>(json!({
                    "role": role,
                    "mode": mode,
                    "transport": "tcp",
                    "profile": "fast",
                    "listen": format!("127.0.0.1:{tunnel_port}"),
                    "peer": peer,
                    "key": my["key"],
                    "peer_key": other["public"],
                    "psk": a["psk"],
                    "fwd_ports": fwd_port.to_string(),
                    "fwd_listen": "127.0.0.2",
                }))
                .unwrap()
            };
            let listener_cfg = mk(listener_role, &b, &a, String::new());
            let dialer_cfg = mk(
                dialer_role,
                &a,
                &b,
                format!("127.0.0.1:{tunnel_port}"),
            );

            let lh = tokio::spawn(run(listener_cfg));
            tokio::time::sleep(Duration::from_millis(200)).await;
            let dh = tokio::spawn(run(dialer_cfg));
            tokio::time::sleep(Duration::from_millis(400)).await;

            let got = tokio::time::timeout(Duration::from_secs(8), roundtrip(fwd_port, b"hello-jooony"))
                .await
                .unwrap_or_else(|_| panic!("{mode}: timed out"))
                .unwrap_or_else(|e| panic!("{mode}: {e}"));
            assert_eq!(&got, b"hello-jooony", "{mode}");

            dh.abort();
            lh.abort();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}
