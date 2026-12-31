//! Session pool, direct/reverse forwarding and the optional health endpoint.
//!
//! Role vs transport direction:
//!   - who DIALS the tunnel transport depends on `mode`
//!     (direct: entry dials exit; reverse: exit dials entry).
//!   - who binds `fwd_ports` (0.0.0.0:<port>) is ALWAYS `role=entry`.
//!   - who dials `127.0.0.1:<port>` (local services) is ALWAYS `role=exit`.

use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

use crate::adaptive::{self, AdaptiveEngine};
use crate::config::{join_host_port, Config};
use crate::governor::{self, Governor};
use crate::mux::{self, MuxHandle, MuxSession, MuxTune, TrafficStats};
use crate::profiles::{self, DpiParams};
use crate::ratio::{self, RatioBalancer};
use crate::secure::{self, Keys, RekeyCfg, SecStats};
use crate::transport::{self, Transport};

const RECONNECT_MS: u64 = 1500;
/// How long a freshly accepted client socket waits for the first tunnel
/// session (warm-up / reconnect) before it is dropped.
const POOL_WAIT_MS: u64 = 800;
/// Idle timeout for a per-port UDP stream: after 60 s with no datagram the
/// stream is closed (reopened on next traffic) so memory stays bounded.
const UDP_IDLE: Duration = Duration::from_secs(60);
/// How long to wait for a UDP reply on the tunnel stream before giving up.
const UDP_REPLY_SEC: u64 = 5;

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

    /// Pick the healthy lane with the fewest open streams (round-robin tie
    /// break) so one heavy download cannot pin all new user streams to one lane.
    pub fn pick(&self) -> Option<MuxHandle> {
        let mut g = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|h| !h.is_closed());
        if g.is_empty() {
            return None;
        }
        let n = g.len();
        let start = self.rr.fetch_add(1, Ordering::Relaxed) % n;
        let mut best_i = start;
        let mut best_load = g[start].load();
        for k in 1..n {
            let idx = (start + k) % n;
            let l = g[idx].load();
            if l < best_load {
                best_i = idx;
                best_load = l;
            }
        }
        Some(g[best_i].clone())
    }

    pub fn count(&self) -> usize {
        let mut g = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|h| !h.is_closed());
        g.len()
    }
}

/// Wait (bounded) for a pooled session and open stream `port` on it. During
/// warm-up or a reconnect `pick()` returns `None` for a few hundred ms; the
/// client socket is held instead of being closed immediately.
async fn open_wait(pool: &Pool, port: u16, wait: Duration) -> Option<mux::Stream> {
    let deadline = Instant::now() + wait;
    loop {
        if let Some(h) = pool.pick() {
            if let Some(s) = h.open(port) {
                return Some(s);
            }
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Stream-id parity: the entry (stream-opening) side uses odd ids, exit even.
fn parity(role: &str) -> u32 {
    if role == "entry" {
        1
    } else {
        0
    }
}

/// Dial targets for a lane: primary peer first, optional IPv6 backup second.
/// Odd lanes try IPv6 first when configured so lanes stay eligible across the
/// v4/v6 seam; any failure immediately falls back to the other address.
fn dial_candidates(cfg: &Config, lane: usize) -> Vec<String> {
    let primary = cfg.peer.trim().to_string();
    let v6 = cfg.peer_v6.trim().to_string();
    if v6.is_empty() || v6 == primary {
        return vec![primary];
    }
    if lane % 2 == 1 {
        vec![v6, primary]
    } else {
        vec![primary, v6]
    }
}

fn tune_of(dpi: &DpiParams) -> MuxTune {
    MuxTune {
        stream_q: dpi.stream_q,
        out_q: dpi.out_q,
        max_data: dpi.max_data,
    }
}

/// One dialable (transport, profile) combination. Manual profiles build a
/// single fixed route; adaptive builds every transport x manual profile combo.
#[derive(Clone)]
struct Route {
    transport: Arc<dyn Transport>,
    transport_name: String,
    profile_name: String,
    dpi: DpiParams,
}

/// Manual profiles that the adaptive engine may switch between.
const ADAPTIVE_PROFILES: [&str; 3] = ["balanced", "ultra_speed", "gaming"];

fn build_routes(
    cfg: &Config,
    names: &[String],
    tr: &Arc<dyn Transport>,
    profile: &'static profiles::Profile,
    dpi: &DpiParams,
    adaptive_on: bool,
) -> Result<Vec<Route>> {
    if !adaptive_on {
        return Ok(vec![Route {
            transport: tr.clone(),
            transport_name: names.first().cloned().unwrap_or_default(),
            profile_name: profile.name.to_string(),
            dpi: dpi.clone(),
        }]);
    }
    let mut routes = Vec::new();
    for n in names {
        let t: Arc<dyn Transport> = if names.len() == 1 {
            tr.clone()
        } else {
            transport::build(cfg, std::slice::from_ref(n))?
        };
        for pname in ADAPTIVE_PROFILES {
            let p = profiles::get(pname).expect("built-in profile");
            routes.push(Route {
                transport: t.clone(),
                transport_name: n.clone(),
                profile_name: pname.to_string(),
                dpi: DpiParams::resolve(p, &cfg.overrides),
            });
        }
    }
    Ok(routes)
}

/// Pick the route for the next dial attempt (fixed for manual profiles).
fn pick_route(routes: &[Route], adaptive_on: bool, eng: &AdaptiveEngine, peer: &str) -> Route {
    if !adaptive_on || routes.len() <= 1 {
        return routes[0].clone();
    }
    let cands: Vec<(String, String)> = routes
        .iter()
        .map(|r| (r.transport_name.clone(), r.profile_name.clone()))
        .collect();
    let (tn, pn) = eng.choose(peer, &cands);
    routes
        .iter()
        .find(|r| r.transport_name == tn && r.profile_name == pn)
        .cloned()
        .unwrap_or_else(|| routes[0].clone())
}

/// Classify a dial/handshake failure into an adaptive event.
fn classify_dial_err(e: &anyhow::Error) -> adaptive::Event {
    for c in e.chain() {
        if let Some(io) = c.downcast_ref::<std::io::Error>() {
            match io.kind() {
                std::io::ErrorKind::TimedOut => return adaptive::Event::Timeout,
                std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof => return adaptive::Event::Reset,
                _ => {}
            }
        }
    }
    adaptive::Event::HandshakeFail
}

/// Entry point: validate config, build transport, run entry or exit side.
pub async fn run(cfg: Config) -> Result<()> {
    cfg.validate()?;
    let profile = profiles::get(&cfg.profile)
        .with_context(|| format!("unknown profile '{}'", cfg.profile))?;
    let gov = Arc::new(Governor::measure(&cfg.state_dir));
    let adaptive_engine = Arc::new(AdaptiveEngine::load(&gov));
    let mut dpi = DpiParams::resolve(profile, &cfg.overrides);
    // bounded runtime limit from the governor; >=4 so manual profiles stay intact
    dpi.sessions = dpi.sessions.min(gov.max_sessions).max(1);
    let adaptive_on = profile.name == "adaptive";
    let keys = Keys::parse(&cfg.key, &cfg.peer_key, &cfg.psk)?;
    let names = cfg.transport_names()?;
    let tr = transport::build(&cfg, &names)?;
    let routes = Arc::new(build_routes(&cfg, &names, &tr, profile, &dpi, adaptive_on)?);
    let dialer = cfg.is_dialer()?;
    let lanes = cfg.effective_lanes(profile.name);
    let pool = Arc::new(Pool::default());
    let sessions = Arc::new(AtomicUsize::new(0));
    let traffic = Arc::new(TrafficStats::default());
    let sec_stats = Arc::new(SecStats::default());
    let balancer = Arc::new(Mutex::new(RatioBalancer::new(
        cfg.ratio_balance,
        cfg.target_rx_ratio,
        cfg.ratio_cap_mb_per_hour,
        &gov,
    )));

    println!(
        "jooony-core {} role={} mode={} side={} transport={} profile={} lanes={} listen={} peer={}",
        crate::VERSION,
        cfg.role,
        cfg.mode,
        if dialer { "dialer" } else { "listener" },
        names.join(","),
        profile.name,
        lanes,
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
            tr: tr.clone(),
            gov: Some(gov.clone()),
            adaptive: Some(adaptive_engine.clone()),
            stripe_lanes: lanes,
            pool: Some(pool.clone()),
            traffic: traffic.clone(),
            sec: sec_stats.clone(),
            ratio: balancer.clone(),
        };
        let addr = cfg.health_listen.trim().to_string();
        tokio::spawn(async move {
            if let Err(e) = health_server(&addr, st).await {
                eprintln!("[jooony-core] health server error: {e}");
            }
        });
    }

    if cfg.role == "entry" {
        run_entry(
            cfg, dpi, keys, tr, dialer, pool, sessions, lanes, traffic, sec_stats, balancer,
            routes, adaptive_on, adaptive_engine,
        )
        .await
    } else {
        run_exit(
            cfg, dpi, keys, tr, dialer, pool, sessions, lanes, traffic, sec_stats, routes,
            adaptive_on, adaptive_engine,
        )
        .await
    }
}

/// Dial one tunnel transport session and record which inner transport is
/// actually active (only meaningful for `auto`; for a fixed transport the
/// name is already known).
async fn dial_session(
    tr: &Arc<dyn Transport>,
    peer: &str,
    keys: &Keys,
    dpi: &DpiParams,
    role: &str,
    traffic: Arc<TrafficStats>,
    sec_stats: Arc<SecStats>,
) -> Result<MuxSession> {
    let io = tr.dial(peer).await.context("transport dial")?;
    let sec = secure::wrap_full(
        io,
        keys.clone(),
        true,
        dpi.clone(),
        RekeyCfg::default(),
        sec_stats,
    )
    .await
    .context("noise handshake")?;
    Ok(mux::spawn_tuned_stats(
        sec,
        parity(role),
        tune_of(dpi),
        traffic,
    ))
}

/// Wait (bounded) for a pooled session and open a stream of the given kind
/// (TCP or UDP) on it. Mirrors `open_wait` for the per-client UDP sessions.
async fn open_kind_wait(
    pool: &Pool,
    port: u16,
    udp: bool,
    wait: Duration,
) -> Option<mux::Stream> {
    let deadline = Instant::now() + wait;
    loop {
        if let Some(h) = pool.pick() {
            if let Some(s) = h.open_kind(port, udp) {
                return Some(s);
            }
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn remove_if_closed(
    clients: &Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>,
    client: SocketAddr,
) {
    let mut g = clients.lock().unwrap_or_else(|e| e.into_inner());
    if g.get(&client).map(|t| t.is_closed()).unwrap_or(false) {
        g.remove(&client);
    }
}

/// Entry-side UDP forwarder. Each client SocketAddr gets ONE persistent mux
/// UDP stream with concurrent send/receive loops, so datagrams are never
/// serialized behind a reply and stateful protocols (WireGuard, Hysteria2/QUIC)
/// keep one stream per client. Idle clients are evicted after `UDP_IDLE`.
async fn run_udp_entry(socket: UdpSocket, pool: Arc<Pool>, port: u16) {
    let socket = Arc::new(socket);
    let clients: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; mux::MAX_DATA];
    loop {
        let (n, src) = match socket.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if n == 0 {
            continue;
        }
        let dgram = buf[..n].to_vec();
        let mut g = clients.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = g.get(&src) {
            if !tx.is_closed() {
                // bounded per-client queue; a full queue drops the datagram
                // (UDP semantics) rather than blocking other clients
                let _ = tx.try_send(dgram);
                continue;
            }
        }
        g.remove(&src);
        let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
        g.insert(src, tx);
        drop(g);
        tokio::spawn(udp_client_session(
            socket.clone(),
            pool.clone(),
            port,
            src,
            dgram,
            rx,
            clients.clone(),
        ));
    }
}

async fn udp_client_session(
    socket: Arc<UdpSocket>,
    pool: Arc<Pool>,
    port: u16,
    client: SocketAddr,
    first: Vec<u8>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    clients: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>,
) {
    let mut st = match open_kind_wait(&pool, port, true, Duration::from_secs(UDP_REPLY_SEC)).await
    {
        Some(s) => s,
        None => {
            drop(rx);
            remove_if_closed(&clients, client);
            return;
        }
    };
    if st.send_msg(first).await.is_err() {
        drop(rx);
        remove_if_closed(&clients, client);
        return;
    }
    let mut last = Instant::now();
    loop {
        let idle_at = tokio::time::Instant::from_std(last + UDP_IDLE);
        tokio::select! {
            _ = tokio::time::sleep_until(idle_at) => break,
            msg = rx.recv() => match msg {
                Some(d) => {
                    if st.send_msg(d).await.is_err() {
                        break;
                    }
                    last = Instant::now();
                }
                None => break,
            },
            reply = st.recv_msg() => match reply {
                Some(r) => {
                    let _ = socket.send_to(&r, client).await;
                    last = Instant::now();
                }
                None => break,
            },
        }
    }
    drop(rx);
    remove_if_closed(&clients, client);
}

/// Exit-side UDP forwarding for one mux stream: ONE persistent UdpSocket for
/// the whole session so the local stateful service always sees the same source
/// port, with concurrent recv_msg -> target and target -> send_msg loops.
/// Idle session evicted after `UDP_IDLE`.
async fn serve_exit_udp(mut st: mux::Stream, usock: UdpSocket, target: SocketAddr) {
    let mut buf = vec![0u8; mux::MAX_DATA];
    let mut last = Instant::now();
    loop {
        let idle_at = tokio::time::Instant::from_std(last + UDP_IDLE);
        tokio::select! {
            _ = tokio::time::sleep_until(idle_at) => break,
            msg = st.recv_msg() => match msg {
                Some(dgram) => {
                    let _ = usock.send_to(&dgram, target).await;
                    last = Instant::now();
                }
                None => break,
            },
            r = usock.recv_from(&mut buf) => match r {
                Ok((n, _)) => {
                    if n > 0 {
                        let _ = st.send_msg(buf[..n].to_vec()).await;
                        last = Instant::now();
                    }
                }
                Err(_) => break,
            },
        }
    }
}

/// Entry side (Iran): owns the forward listeners on `fwd_ports` and opens
/// mux data streams towards the exit, regardless of direct/reverse mode.
#[allow(clippy::too_many_arguments)]
async fn run_entry(
    cfg: Config,
    dpi: DpiParams,
    keys: Keys,
    tr: Arc<dyn Transport>,
    dialer: bool,
    pool: Arc<Pool>,
    sessions: Arc<AtomicUsize>,
    lanes: usize,
    traffic: Arc<TrafficStats>,
    sec_stats: Arc<SecStats>,
    balancer: Arc<Mutex<RatioBalancer>>,
    routes: Arc<Vec<Route>>,
    adaptive_on: bool,
    adaptive_engine: Arc<AdaptiveEngine>,
) -> Result<()> {
    let ports = cfg.fwd_ports_parsed().context("fwd_ports")?;
    if ports.is_empty() {
        bail!("entry side needs fwd_ports");
    }
    let protocol = cfg.protocol.clone();
    let tune = tune_of(&dpi);

    let mut tunnel_joins = Vec::new();
    if dialer {
        // direct mode: entry dials the exit across `lanes` striped lanes
        for lane in 0..lanes {
            let routes = routes.clone();
            let eng = adaptive_engine.clone();
            let cfg = cfg.clone();
            let keys = keys.clone();
            let pool = pool.clone();
            let sessions = sessions.clone();
            let traffic = traffic.clone();
            let sec_stats = sec_stats.clone();
            tunnel_joins.push(tokio::spawn(async move {
                loop {
                    let cands = dial_candidates(&cfg, lane);
                    let mut last_err: Option<anyhow::Error> = None;
                    let mut connected = false;
                    for peer in &cands {
                        let route = pick_route(&routes, adaptive_on, &eng, &cfg.peer);
                        let tname = route
                            .transport
                            .active()
                            .unwrap_or(route.transport_name.as_str())
                            .to_string();
                        let t0 = Instant::now();
                        match dial_session(
                            &route.transport,
                            peer,
                            &keys,
                            &route.dpi,
                            "entry",
                            traffic.clone(),
                            sec_stats.clone(),
                        )
                        .await
                        {
                            Ok(sess) => {
                                if adaptive_on {
                                    eng.record(
                                        &cfg.peer,
                                        &tname,
                                        &route.profile_name,
                                        adaptive::Event::Ok,
                                        Some(t0.elapsed().as_millis() as u64),
                                    );
                                }
                                pool.add(sess.handle.clone());
                                sessions.fetch_add(1, Ordering::Relaxed);
                                let _ = sess.reader.await;
                                sessions.fetch_sub(1, Ordering::Relaxed);
                                if adaptive_on {
                                    eng.record(
                                        &cfg.peer,
                                        &tname,
                                        &route.profile_name,
                                        adaptive::Event::DeadDrop,
                                        None,
                                    );
                                }
                                sess.writer.abort();
                                connected = true;
                                break;
                            }
                            Err(e) => {
                                if adaptive_on {
                                    eng.record(
                                        &cfg.peer,
                                        &tname,
                                        &route.profile_name,
                                        classify_dial_err(&e),
                                        None,
                                    );
                                }
                                last_err = Some(e);
                            }
                        }
                    }
                    if !connected {
                        if let Some(e) = last_err {
                            eprintln!("[jooony-core] dial {} failed: {e:#}", cfg.peer);
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(RECONNECT_MS)).await;
                }
            }));
        }
    } else {
        // reverse mode: exit dials entry; entry accepts and still opens streams
        let mut addrs = vec![cfg.listen.clone()];
        if !cfg.listen_v6.trim().is_empty() {
            addrs.push(cfg.listen_v6.trim().to_string());
        }
        for addr in addrs {
            let mut lst = tr
                .listen(&addr)
                .await
                .with_context(|| format!("listen {addr}"))?;
            println!("[jooony-core] listening on {} ({})", addr, tr.name());
            let keys = keys.clone();
            let dpi = dpi.clone();
            let pool = pool.clone();
            let sessions = sessions.clone();
            let traffic = traffic.clone();
            let sec_stats = sec_stats.clone();
            tunnel_joins.push(tokio::spawn(async move {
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
                    let pool = pool.clone();
                    let sessions = sessions.clone();
                    let traffic = traffic.clone();
                    let sec_stats = sec_stats.clone();
                    tokio::spawn(async move {
                        // invalid handshakes are dropped silently (no bytes written back)
                        let sec = match secure::wrap_full(
                            io,
                            keys,
                            false,
                            dpi,
                            RekeyCfg::default(),
                            sec_stats,
                        )
                        .await
                        {
                            Ok(s) => s,
                            Err(_) => return,
                        };
                        sessions.fetch_add(1, Ordering::Relaxed);
                        let _guard = SessionGuard(sessions.clone());
                        let mut sess = mux::spawn_tuned_stats(sec, 1, tune, traffic);
                        pool.add(sess.handle.clone());
                        let _ = sess.reader.await;
                        sess.writer.abort();
                    });
                }
            }));
        }
    }

    // Optional bounded ratio-fill loop (Entry only, OFF by default): requests
    // zero-filled bytes over mux port 0 to keep rx/tx near target within cap.
    if cfg.ratio_balance {
        let bal = balancer.clone();
        let traffic = traffic.clone();
        let pool = pool.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(500));
            loop {
                tick.tick().await;
                let tx = traffic.tx_bytes();
                let rx = traffic.rx_bytes();
                let need = {
                    let mut b = bal.lock().unwrap_or_else(|e| e.into_inner());
                    b.needed_fill(tx, rx, ratio::now_s())
                };
                if need == 0 {
                    continue;
                }
                let h = match pool.pick() {
                    Some(h) => h,
                    None => continue,
                };
                let mut st = match h.open(0) {
                    Some(s) => s,
                    None => continue,
                };
                let n = need.min(ratio::MAX_FILL_PER_TICK) as u32;
                let target = n as u64;
                let got = tokio::time::timeout(Duration::from_secs(10), async {
                    if st.write_all(&n.to_be_bytes()).await.is_err() {
                        return 0u64;
                    }
                    let mut got = 0u64;
                    let mut buf = vec![0u8; 8192];
                    while got < target {
                        match st.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(m) => got += m as u64,
                        }
                    }
                    got
                })
                .await
                .unwrap_or(0);
                if got > 0 {
                    let mut b = bal.lock().unwrap_or_else(|e| e.into_inner());
                    b.record_fill(got);
                }
                let _ = st.shutdown().await;
            }
        });
    }

    // Forward listeners: ALWAYS bound on entry, in both direct and reverse.
    let mut joins = Vec::new();
    let udp_on = matches!(
        protocol.trim().to_ascii_lowercase().as_str(),
        "udp" | "both"
    );
    for port in ports {
        let addr = join_host_port(&cfg.fwd_listen, port);
        let mut lst = TcpListener::bind(&addr)
            .await
            .with_context(|| format!("bind forward listener {addr}"))?;
        println!("[jooony-core] forwarding {addr} -> tunnel port {port}");
        let pool = pool.clone();
        let udp_pool = pool.clone();
        let pp = cfg.proxy_protocol;
        joins.push(tokio::spawn(async move {
            loop {
                let (client, client_addr) = match lst.accept().await {
                    Ok(c) => c,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let _ = client.set_nodelay(true);
                let pool = pool.clone();
                tokio::spawn(async move {
                    let st = match open_wait(&pool, port, Duration::from_millis(POOL_WAIT_MS)).await
                    {
                        Some(s) => s,
                        None => return,
                    };
                    let mut client = client;
                    let mut st = st;
                    if pp {
                        // Send the real client address to the exit exactly once,
                        // before any payload bytes (PROXY protocol v2 support).
                        if st
                            .write_all(&crate::proxyproto::encode_peer_prefix(client_addr))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut st).await;
                });
            }
        }));
        if udp_on {
            let uaddr = join_host_port(&cfg.fwd_listen, port);
            match UdpSocket::bind(&uaddr).await {
                Ok(usock) => {
                    println!(
                        "[jooony-core] forwarding udp {uaddr} -> tunnel port {port}"
                    );
                    joins.push(tokio::spawn(run_udp_entry(usock, udp_pool, port)));
                }
                Err(e) => eprintln!("[jooony-core] udp bind {uaddr} failed: {e}"),
            }
        }
    }
    for j in joins {
        let _ = j.await;
    }
    Ok(())
}

/// Serve incoming mux streams on the exit side: each stream dials
/// 127.0.0.1:<port> on the foreign node and pipes bytes. With protocol
/// udp/both, a UDP socket is bound instead and each mux message is one
/// datagram (reply tunneled back on the same stream). Under "both" the
/// per-stream kind flag from the opener decides TCP vs UDP.
async fn serve_exit(mut sess: MuxSession, proto: String, pp: bool) {
    let proto_l = proto.trim().to_ascii_lowercase();
    let force_udp = proto_l == "udp";
    let per_stream = proto_l == "both";
    while let Some((port, mut st)) = sess.incoming.recv().await {
        let udp_on = force_udp || (per_stream && st.is_udp());
        tokio::spawn(async move {
            if port == 0 {
                // ratio balancer fill request: [u32 BE bytes] -> zero payload
                let mut cnt = [0u8; 4];
                if st.read_exact(&mut cnt).await.is_err() {
                    return;
                }
                let mut left = u32::from_be_bytes(cnt) as usize;
                let zero = [0u8; 8192];
                while left > 0 {
                    let n = left.min(zero.len());
                    if st.write_all(&zero[..n]).await.is_err() {
                        break;
                    }
                    left -= n;
                }
                let _ = st.shutdown().await;
                return;
            }
            let target = format!("127.0.0.1:{port}");
            let target_addr: std::net::SocketAddr = target.parse().unwrap();
            if udp_on {
                if let Ok(usock) = UdpSocket::bind("0.0.0.0:0").await {
                    serve_exit_udp(st, usock, target_addr).await;
                }
            } else if let Ok(mut tcp) = TcpStream::connect(&target).await {
                let _ = tcp.set_nodelay(true);
                if pp {
                    // Read the real client address the entry sent, then emit
                    // the v2 PROXY header exactly once BEFORE any payload.
                    let mut fam = [0u8; 1];
                    if st.read_exact(&mut fam).await.is_err() {
                        return;
                    }
                    let rest_len: usize = match fam[0] {
                        0x04 => 6,
                        0x06 => 18,
                        _ => return,
                    };
                    let mut rest = vec![0u8; rest_len];
                    if st.read_exact(&mut rest).await.is_err() {
                        return;
                    }
                    let mut b = Vec::with_capacity(1 + rest_len);
                    b.push(fam[0]);
                    b.extend_from_slice(&rest);
                    match crate::proxyproto::decode_peer_prefix(&b) {
                        Some(src) => {
                            let hdr = crate::proxyproto::proxy_header_v2(src, target_addr);
                            if tcp.write_all(&hdr).await.is_err() {
                                return;
                            }
                        }
                        None => return,
                    }
                }
                let _ = tokio::io::copy_bidirectional(&mut tcp, &mut st).await;
            }
        });
    }
    sess.writer.abort();
}

/// Exit side (foreign): never binds fwd_ports. In reverse mode it dials the
/// tunnel transport; in direct mode it listens for the entry.
#[allow(clippy::too_many_arguments)]
async fn run_exit(
    cfg: Config,
    dpi: DpiParams,
    keys: Keys,
    tr: Arc<dyn Transport>,
    dialer: bool,
    pool: Arc<Pool>,
    sessions: Arc<AtomicUsize>,
    lanes: usize,
    traffic: Arc<TrafficStats>,
    sec_stats: Arc<SecStats>,
    routes: Arc<Vec<Route>>,
    adaptive_on: bool,
    adaptive_engine: Arc<AdaptiveEngine>,
) -> Result<()> {
    if dialer {
        // reverse mode: exit dials entry across striped lanes, serves streams
        let mut joins = Vec::new();
        for lane in 0..lanes {
            let routes = routes.clone();
            let eng = adaptive_engine.clone();
            let cfg = cfg.clone();
            let keys = keys.clone();
            let pool = pool.clone();
            let sessions = sessions.clone();
            let traffic = traffic.clone();
            let sec_stats = sec_stats.clone();
            joins.push(tokio::spawn(async move {
                loop {
                    let cands = dial_candidates(&cfg, lane);
                    let mut last_err: Option<anyhow::Error> = None;
                    let mut connected = false;
                    for peer in &cands {
                        let route = pick_route(&routes, adaptive_on, &eng, &cfg.peer);
                        let tname = route
                            .transport
                            .active()
                            .unwrap_or(route.transport_name.as_str())
                            .to_string();
                        let t0 = Instant::now();
                        match dial_session(
                            &route.transport,
                            peer,
                            &keys,
                            &route.dpi,
                            "exit",
                            traffic.clone(),
                            sec_stats.clone(),
                        )
                        .await
                        {
                            Ok(sess) => {
                                if adaptive_on {
                                    eng.record(
                                        &cfg.peer,
                                        &tname,
                                        &route.profile_name,
                                        adaptive::Event::Ok,
                                        Some(t0.elapsed().as_millis() as u64),
                                    );
                                }
                                sessions.fetch_add(1, Ordering::Relaxed);
                                let _guard = SessionGuard(sessions.clone());
                                pool.add(sess.handle.clone());
                                serve_exit(sess, cfg.protocol.clone(), cfg.proxy_protocol).await;
                                drop(_guard);
                                if adaptive_on {
                                    eng.record(
                                        &cfg.peer,
                                        &tname,
                                        &route.profile_name,
                                        adaptive::Event::DeadDrop,
                                        None,
                                    );
                                }
                                connected = true;
                                break;
                            }
                            Err(e) => {
                                if adaptive_on {
                                    eng.record(
                                        &cfg.peer,
                                        &tname,
                                        &route.profile_name,
                                        classify_dial_err(&e),
                                        None,
                                    );
                                }
                                last_err = Some(e);
                            }
                        }
                    }
                    if !connected {
                        if let Some(e) = last_err {
                            eprintln!("[jooony-core] dial {} failed: {e:#}", cfg.peer);
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(RECONNECT_MS)).await;
                }
            }));
        }
        for j in joins {
            let _ = j.await;
        }
        Ok(())
    } else {
        // direct mode: exit listens for the entry (primary + optional IPv6)
        let tune = tune_of(&dpi);
        let mut addrs = vec![cfg.listen.clone()];
        if !cfg.listen_v6.trim().is_empty() {
            addrs.push(cfg.listen_v6.trim().to_string());
        }
        let mut joins = Vec::new();
        for addr in addrs {
            let cfg = cfg.clone();
            let mut lst = tr
                .listen(&addr)
                .await
                .with_context(|| format!("listen {addr}"))?;
            println!("[jooony-core] listening on {} ({})", addr, tr.name());
            let keys = keys.clone();
            let dpi = dpi.clone();
            let sessions = sessions.clone();
            let pool = pool.clone();
            let traffic = traffic.clone();
            let sec_stats = sec_stats.clone();
            joins.push(tokio::spawn(async move {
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
                    let pool = pool.clone();
                    let traffic = traffic.clone();
                    let sec_stats = sec_stats.clone();
                    let cfg = cfg.clone();
                    tokio::spawn(async move {
                        // invalid handshakes are dropped silently (no bytes written back)
                        let sec = match secure::wrap_full(
                            io,
                            keys,
                            false,
                            dpi,
                            RekeyCfg::default(),
                            sec_stats,
                        )
                        .await
                        {
                            Ok(s) => s,
                            Err(_) => return,
                        };
                        sessions.fetch_add(1, Ordering::Relaxed);
                        let _guard = SessionGuard(sessions.clone());
                        let sess = mux::spawn_tuned_stats(sec, 0, tune, traffic);
                        pool.add(sess.handle.clone());
                        serve_exit(sess, cfg.protocol.clone(), cfg.proxy_protocol).await;
                    });
                }
            }));
        }
        for j in joins {
            let _ = j.await;
        }
        Ok(())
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
    tr: Arc<dyn Transport>,
    gov: Option<Arc<Governor>>,
    adaptive: Option<Arc<AdaptiveEngine>>,
    stripe_lanes: usize,
    pool: Option<Arc<Pool>>,
    traffic: Arc<TrafficStats>,
    sec: Arc<SecStats>,
    ratio: Arc<Mutex<RatioBalancer>>,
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
            // Active transport is what the sessions actually ride on. For a
            // fixed transport this equals `transport`; for `auto` the core
            // reports the inner transport that last established a session
            // (listener side: the first chain entry it is serving on).
            let active = st.tr.active().unwrap_or("").to_string();
            // Live active profile: for `adaptive`, derive the profile part of
            // the adaptive engine's chosen "transport:profile"; otherwise the
            // configured profile. switch_reason is a light label the panel can
            // show (auto/adaptive vs manual/fixed).
            let (active_profile, switch_reason) = if st.profile == "adaptive" {
                let prof = st
                    .adaptive
                    .as_ref()
                    .map(|a| a.chosen())
                    .filter(|c| !c.is_empty())
                    .and_then(|c| c.split(':').nth(1).map(|s| s.to_string()))
                    .unwrap_or_else(|| st.profile.clone());
                (prof, "adaptive".to_string())
            } else {
                (st.profile.clone(), "manual".to_string())
            };
            let tx_bytes = st.traffic.tx_bytes();
            let rx_bytes = st.traffic.rx_bytes();
            let live_lanes = st.pool.as_ref().map(|p| p.count()).unwrap_or(0);
            let rekeys = st.sec.rekeys.load(Ordering::Relaxed);
            let replays_dropped = st.sec.replays_dropped.load(Ordering::Relaxed);
            let ratio_json = st
                .ratio
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .health_json(tx_bytes, rx_bytes);
            let mut body = serde_json::json!({
                "ok": true,
                "core": crate::VERSION,
                "role": st.role,
                "mode": st.mode,
                "transport": st.transport,
                "active_transport": active,
                "profile": st.profile,
                "active_profile": active_profile,
                "switch_reason": switch_reason,
                "sessions": st.sessions.load(Ordering::Relaxed),
                "uptime_s": st.started.elapsed().as_secs(),
                "stripe_lanes": st.stripe_lanes,
                "lanes": live_lanes,
                "traffic": { "tx_bytes": tx_bytes, "rx_bytes": rx_bytes },
                "ratio": ratio_json,
                "rekeys": rekeys,
                "replays_dropped": replays_dropped,
            });
            let used = st.gov.as_ref().map(|g| g.mem_used_bytes()).unwrap_or(0);
            let cap = st
                .gov
                .as_ref()
                .map(|g| g.mem_cap_bytes())
                .unwrap_or(governor::MEM_CAP_MAX_BYTES);
            if let Some(obj) = body.as_object_mut() {
                if let Some(g) = &st.gov {
                    obj.insert("governor".into(), g.health_json());
                }
                if let Some(a) = &st.adaptive {
                    obj.insert("adaptive".into(), a.health_json(cap, used));
                }
            }
            let body = body.to_string();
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

    fn free_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    fn free_udp_port() -> u16 {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().port()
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
            let res = async {
                let mut s = TcpStream::connect(("127.0.0.2", fwd)).await?;
                s.write_all(payload).await?;
                let mut out = vec![0u8; payload.len()];
                tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut out))
                    .await
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout"))??;
                Ok::<Vec<u8>, std::io::Error>(out)
            }
            .await;
            match res {
                Ok(out) => return Ok(out),
                Err(e) => {
                    // early eof right after startup: tunnel session not pooled yet
                    if tokio::time::Instant::now() >= deadline {
                        return Err(e);
                    }
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
            }
        }
    }

    fn mk_cfg(
        role: &str,
        mode: &str,
        my: &serde_json::Value,
        other: &serde_json::Value,
        psk: &serde_json::Value,
        tunnel_port: u16,
        fwd_port: u16,
        fwd_listen: &str,
        profile: &str,
        peer: String,
    ) -> Config {
        serde_json::from_value::<Config>(json!({
            "role": role,
            "mode": mode,
            "transport": "tcp",
            "profile": profile,
            "listen": format!("127.0.0.1:{tunnel_port}"),
            "peer": peer,
            "key": my["key"],
            "peer_key": other["public"],
            "psk": psk["psk"],
            "protocol": "tcp",
            "fwd_ports": fwd_port.to_string(),
            "fwd_listen": fwd_listen,
        }))
        .unwrap()
    }

    /// Loopback E2E for both directions:
    /// direct  -> entry (Iran) dials exit (foreign), entry binds fwd_ports
    /// reverse -> exit (foreign) dials entry (Iran), entry still binds fwd_ports
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_direct_and_reverse() {
        for (entry_dialer, mode) in [(true, "direct"), (false, "reverse")] {
            let a = crate::keygen().unwrap();
            let b = crate::keygen().unwrap();
            let tunnel_port = free_port();
            let fwd_port = free_port();
            echo_server(fwd_port).await;

            let (entry_peer, exit_peer) = if entry_dialer {
                (format!("127.0.0.1:{tunnel_port}"), String::new())
            } else {
                (String::new(), format!("127.0.0.1:{tunnel_port}"))
            };
            let entry_cfg = mk_cfg(
                "entry", mode, &a, &b, &a, tunnel_port, fwd_port, "127.0.0.2", "balanced", entry_peer,
            );
            let exit_cfg = mk_cfg(
                "exit", mode, &b, &a, &a, tunnel_port, fwd_port, "0.0.0.0", "balanced", exit_peer,
            );

            let eh = tokio::spawn(run(entry_cfg));
            let xh = tokio::spawn(run(exit_cfg));
            tokio::time::sleep(Duration::from_millis(400)).await;

            let got = tokio::time::timeout(Duration::from_secs(8), roundtrip(fwd_port, b"hello-jooony"))
                .await
                .unwrap_or_else(|_| panic!("{mode}: timed out"))
                .unwrap_or_else(|e| panic!("{mode}: {e}"));
            assert_eq!(&got, b"hello-jooony", "{mode}");

            eh.abort();
            xh.abort();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// core 0.6.2: PROXY Protocol v2. With proxy_protocol=true the exit must
    /// send the exact v2 header (with the real client addr) ONCE before the
    /// payload, and bidirectional streaming must stay clean afterwards.
    /// With proxy_protocol=false (default) the upstream sees the raw payload
    /// with zero extra bytes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn proxy_protocol_v2_header_once_before_payload() {
        for enabled in [false, true] {
            let a = crate::keygen().unwrap();
            let b = crate::keygen().unwrap();
            let tunnel_port = free_port();
            let fwd_port = free_port();

            // Mock upstream: capture the first bytes (enough for a v2 header),
            // then echo captured payload bytes and keep echoing until done.
            let mock = TcpListener::bind(("127.0.0.1", fwd_port)).await.unwrap();
            let mock_jh = tokio::spawn(async move {
                let (mut s, _) = mock.accept().await.unwrap();
                let mut head = vec![0u8; 64];
                let mut got = 0usize;
                let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                while got < head.len() {
                    let n = match tokio::time::timeout_at(deadline, s.read(&mut head[got..])).await {
                        Ok(Ok(0)) | Ok(Err(_)) => break,
                        Ok(Ok(n)) => n,
                        Err(_) => break,
                    };
                    got += n;
                }
                (s, head, got)
            });

            let entry_cfg = serde_json::from_value::<Config>(json!({
                "role": "entry", "mode": "direct", "transport": "tcp",
                "profile": "balanced",
                "listen": "", "peer": format!("127.0.0.1:{tunnel_port}"),
                "key": a["key"], "peer_key": b["public"], "psk": a["psk"],
                "protocol": "tcp", "fwd_ports": fwd_port.to_string(),
                "fwd_listen": "127.0.0.2",
                "proxy_protocol": enabled,
            }))
            .unwrap();
            let exit_cfg = serde_json::from_value::<Config>(json!({
                "role": "exit", "mode": "direct", "transport": "tcp",
                "profile": "balanced",
                "listen": format!("127.0.0.1:{tunnel_port}"), "peer": "",
                "key": b["key"], "peer_key": a["public"], "psk": a["psk"],
                "protocol": "tcp", "fwd_ports": fwd_port.to_string(),
                "proxy_protocol": enabled,
            }))
            .unwrap();

            let eh = tokio::spawn(run(entry_cfg));
            let xh = tokio::spawn(run(exit_cfg));
            tokio::time::sleep(Duration::from_millis(400)).await;

            let payload: &[u8] = b"xhttp-separate-download-payload";
            let mut client = TcpStream::connect(("127.0.0.2", fwd_port)).await.unwrap();
            client.write_all(payload).await.unwrap();

            let (mut up, head, got) = mock_jh.await.unwrap();
            if enabled {
                // 28-byte TCPv4 header must arrive first, then the payload.
                assert!(got >= 28, "mock upstream must see the full v2 header, got {got}");
                assert_eq!(&head[..12], &crate::proxyproto::SIG, "v2 signature");
                assert_eq!(head[12], 0x21, "v2 PROXY command");
                assert_eq!(head[13], 0x11, "TCPv4 family");
                assert_eq!(u16::from_be_bytes([head[14], head[15]]), 12, "v4 addr len");
                // src = real client addr (whatever the kernel picked for loopback)
                let want_ip = match client.local_addr().unwrap().ip() {
                    std::net::IpAddr::V4(v4) => v4.octets(),
                    other => panic!("expected IPv4 client, got {other}"),
                };
                assert_eq!(&head[16..20], &want_ip, "src ip = real client");
                let client_port = client.local_addr().unwrap().port();
                assert_eq!(
                    u16::from_be_bytes([head[24], head[25]]),
                    client_port,
                    "src port = real client port"
                );
                // payload follows the header immediately
                let rest = &head[28..got.min(28 + payload.len())];
                assert_eq!(rest, &payload[..rest.len()]);
                // echo the captured payload bytes, then keep echoing until done.
                let mut echoed = rest.len();
                if echoed > 0 {
                    up.write_all(rest).await.unwrap();
                }
                let mut buf = [0u8; 2048];
                while echoed < payload.len() {
                    match tokio::time::timeout(Duration::from_secs(3), up.read(&mut buf)).await {
                        Ok(Ok(0)) | Ok(Err(_)) => break,
                        Ok(Ok(n)) => {
                            up.write_all(&buf[..n]).await.unwrap();
                            echoed += n;
                        }
                        Err(_) => break,
                    }
                }
                // client must now receive its full payload back
                let mut out = vec![0u8; payload.len()];
                tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut out))
                    .await
                    .unwrap_or_else(|_| panic!("ppv2 e2e ({enabled}): echo timeout"))
                    .unwrap();
                assert_eq!(&out[..], payload, "bidirectional streaming must stay clean");
            } else {
                // zero extra bytes: payload starts at byte 0
                assert!(got >= 1, "mock upstream saw nothing");
                let n = got.min(payload.len());
                assert_eq!(&head[..n], &payload[..n], "no proxy header when disabled");
            }

            eh.abort();
            xh.abort();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// UDP E2E over tcp transport: entry binds udp 127.0.0.2:<fwd_port>,
    /// exit echoes on 127.0.0.1:<fwd_port. One mux stream per port, datagram
    /// boundaries preserved via send_msg/recv_msg.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_udp_over_tcp() {
        let a = crate::keygen().unwrap();
        let b = crate::keygen().unwrap();
        let tunnel_port = free_port();
        let fwd_port = free_port();
        let _echo = tokio::spawn(async move {
            let sock = UdpSocket::bind(("127.0.0.1", fwd_port)).await.unwrap();
            let mut buf = [0u8; 1500];
            loop {
                let (n, src) = match sock.recv_from(&mut buf).await {
                    Ok(x) => x,
                    Err(_) => return,
                };
                let _ = sock.send_to(&buf[..n], &src).await;
            }
        });

        let entry_cfg: Config = serde_json::from_value(json!({
            "role": "entry",
            "mode": "direct",
            "transport": "tcp",
            "protocol": "udp",
            "profile": "balanced",
            "listen": "127.0.0.1:0",
            "peer": format!("127.0.0.1:{tunnel_port}"),
            "key": a["key"],
            "peer_key": b["public"],
            "psk": a["psk"],
            "fwd_ports": fwd_port.to_string(),
            "fwd_listen": "127.0.0.2",
        }))
        .unwrap();
        let exit_cfg: Config = serde_json::from_value(json!({
            "role": "exit",
            "mode": "direct",
            "transport": "tcp",
            "protocol": "udp",
            "profile": "balanced",
            "listen": format!("127.0.0.1:{tunnel_port}"),
            "peer": String::new(),
            "key": b["key"],
            "peer_key": a["public"],
            "psk": a["psk"],
            "fwd_ports": fwd_port.to_string(),
            "fwd_listen": "0.0.0.0",
        }))
        .unwrap();

        let eh = tokio::spawn(run(entry_cfg));
        let xh = tokio::spawn(run(exit_cfg));
        tokio::time::sleep(Duration::from_millis(1500)).await;

        let client = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let _ = client
            .send_to(b"udp-jooony-echo", ("127.0.0.2", fwd_port))
            .await;
        let mut buf = [0u8; 1500];
        let got = tokio::time::timeout(Duration::from_secs(8), client.recv_from(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("udp: timed out"))
            .unwrap_or_else(|e| panic!("udp: {e}"));
        assert_eq!(&buf[..got.0], b"udp-jooony-echo");

        eh.abort();
        xh.abort();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    /// Regression for the live crash on Finland (core 0.1.1):
    /// `role=exit mode=reverse side=dialer ... bind forward listener 0.0.0.0:2340:
    /// Address in use (os error 98)` — 3x-ui already owns 2340 on the exit.
    /// Here a mock HTTP backend holds 127.0.0.1:<fwd_port> and the exit is
    /// configured with fwd_listen=127.0.0.1 + the same fwd_port, so the old
    /// code's exit-side bind is a guaranteed EADDRINUSE (same ip:port). New
    /// code must never bind on exit and serve HTTP 200 over the tunnel.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reverse_exit_never_binds_fwd_port() {
        let http_backend = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let fwd_port = http_backend.local_addr().unwrap().port();
        // verify the exact collision the old code would hit
        assert!(
            std::net::TcpListener::bind(("127.0.0.1", fwd_port)).is_err(),
            "mock backend must own 127.0.0.1:{fwd_port}"
        );
        tokio::spawn(async move {
            loop {
                let (mut s, _) = match http_backend.accept().await {
                    Ok(x) => x,
                    Err(_) => break,
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        .await;
                    let _ = s.shutdown().await;
                });
            }
        });

        // Occupy the wildcard port the way 3x-ui does on the exit host — but on
        // a different loopback address so the entry's forward listener can bind.
        let a = crate::keygen().unwrap();
        let b = crate::keygen().unwrap();
        let tunnel_port = free_port();

        let entry_cfg = mk_cfg(
            "entry", "reverse", &a, &b, &a, tunnel_port, fwd_port, "127.0.0.2", "gaming", String::new(),
        );
        // exit config carries fwd_ports/fwd_listen exactly like the panel sends it
        let exit_cfg = mk_cfg(
            "exit", "reverse", &b, &a, &a, tunnel_port, fwd_port, "127.0.0.1", "gaming",
            format!("127.0.0.1:{tunnel_port}"),
        );

        let eh = tokio::spawn(run(entry_cfg));
        tokio::time::sleep(Duration::from_millis(150)).await;
        let xh = tokio::spawn(run(exit_cfg));
        tokio::time::sleep(Duration::from_millis(400)).await;

        // must still be running (no early EADDRINUSE exit)
        assert!(!xh.is_finished(), "exit crashed: {}", "reverse exit must not bind fwd_port");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        let body = loop {
            match TcpStream::connect(("127.0.0.2", fwd_port)).await {
                Ok(mut s) => {
                    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
                    let mut out = Vec::new();
                    tokio::time::timeout(Duration::from_secs(4), s.read_to_end(&mut out))
                        .await
                        .expect("read timeout")
                        .unwrap();
                    break String::from_utf8_lossy(&out).to_string();
                }
                Err(e) => {
                    if tokio::time::Instant::now() >= deadline {
                        panic!("connect to entry fwd listener failed: {e}");
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        };
        assert!(body.starts_with("HTTP/1.1 200 OK"), "unexpected response: {body:?}");
        assert!(body.ends_with("ok"), "unexpected body: {body:?}");

        eh.abort();
        xh.abort();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    /// Regression for v1.5.3 live bug: httpupgrade through Cloudflare CDN
    /// (orange cloud, port 2053) gave `sessions: 0` because the transport
    /// spoke plaintext HTTP to the CDN HTTPS edge. With httpupgrade_tls the
    /// dialer does TLS(SNI=domain) -> HTTP upgrade (Host=domain) -> 101, and
    /// the exit origin accepts TLS too. Simulates cdn_ip by pointing `peer`
    /// at 127.0.0.1 while sni/host stay the proxied domain.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn httpupgrade_tls_with_host_and_cdn_ip_loopback() {
        let a = crate::keygen().unwrap();
        let b = crate::keygen().unwrap();
        let tunnel_port = free_port();
        let fwd_port = free_port();
        echo_server(fwd_port).await;

        let entry_cfg: Config = serde_json::from_value(json!({
            "role": "entry", "mode": "direct", "transport": "httpupgrade",
            "profile": "balanced",
            "listen": "",
            "peer": format!("127.0.0.1:{tunnel_port}"), // simulated clean CDN IP
            "key": a["key"], "peer_key": b["public"], "psk": a["psk"],
            "fwd_ports": fwd_port.to_string(), "fwd_listen": "127.0.0.2",
            "sni": "cdn.example.com", "ws_path": "/jooony",
            "httpupgrade_tls": true,
        }))
        .unwrap();
        let exit_cfg: Config = serde_json::from_value(json!({
            "role": "exit", "mode": "direct", "transport": "httpupgrade",
            "profile": "balanced",
            "listen": format!("127.0.0.1:{tunnel_port}"),
            "peer": "",
            "key": b["key"], "peer_key": a["public"], "psk": a["psk"],
            "fwd_ports": fwd_port.to_string(), "fwd_listen": "0.0.0.0",
            "sni": "cdn.example.com", "ws_path": "/jooony",
            "httpupgrade_tls": true,
        }))
        .unwrap();

        let eh = tokio::spawn(run(entry_cfg));
        let xh = tokio::spawn(run(exit_cfg));
        tokio::time::sleep(Duration::from_millis(400)).await;

        let got = tokio::time::timeout(Duration::from_secs(8), roundtrip(fwd_port, b"hello-cdn"))
            .await
            .unwrap_or_else(|_| panic!("httpupgrade+tls: timed out"))
            .unwrap_or_else(|e| panic!("httpupgrade+tls: {e}"));
        assert_eq!(&got, b"hello-cdn");

        eh.abort();
        xh.abort();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    /// v0.2.0 regression: when the exit is killed the entry's dialed session
    /// must hit EOF promptly (mux reader finishes, handle closes) so the dial
    /// loop decrements the sessions counter instead of parking in CLOSE-WAIT.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_session_closes_promptly_when_exit_dies() {
        let a = crate::keygen().unwrap();
        let b = crate::keygen().unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let (bk, bp, bpsk) = (
            b["key"].as_str().unwrap().to_string(),
            a["public"].as_str().unwrap().to_string(),
            a["psk"].as_str().unwrap().to_string(),
        );
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let kb = secure::Keys::parse(&bk, &bp, &bpsk).unwrap();
            let _ = secure::handshake(&mut s, &kb, false).await.unwrap();
            drop(s); // exit process killed
        });
        let ka = secure::Keys::parse(
            a["key"].as_str().unwrap(),
            b["public"].as_str().unwrap(),
            a["psk"].as_str().unwrap(),
        )
        .unwrap();
        let tr: Arc<dyn Transport> = Arc::new(crate::transport::TcpTransport);
        let dpi = DpiParams::resolve(profiles::get("balanced").unwrap(), &Default::default());
        let sess = dial_session(
            &tr,
            &addr,
            &ka,
            &dpi,
            "entry",
            Arc::new(TrafficStats::default()),
            Arc::new(SecStats::default()),
        )
        .await
        .unwrap();
        let handle = sess.handle.clone();
        tokio::time::timeout(Duration::from_secs(3), sess.reader)
            .await
            .expect("mux reader stuck after exit death")
            .unwrap();
        assert!(handle.is_closed(), "dead session handle not marked closed");
    }

    /// Full E2E over a UDP transport: TCP forward roundtrip then UDP forward
    /// roundtrip, mirroring loopback_direct/loopback_udp_over_tcp for the
    /// transport-agnostic Noise + mux stack.
    async fn run_transport_roundtrips(transport: &str) {
        // --- TCP forward roundtrip ---
        let a = crate::keygen().unwrap();
        let b = crate::keygen().unwrap();
        let tunnel_port = free_udp_port();
        let fwd_port = free_port();
        echo_server(fwd_port).await;
        let mk = |role: &str, my: &serde_json::Value, other: &serde_json::Value, peer: String| -> Config {
            serde_json::from_value(json!({
                "role": role,
                "mode": "direct",
                "transport": transport,
                "profile": "balanced",
                "listen": format!("127.0.0.1:{tunnel_port}"),
                "peer": peer,
                "key": my["key"],
                "peer_key": other["public"],
                "psk": a["psk"],
                "protocol": "tcp",
                "fwd_ports": fwd_port.to_string(),
                "fwd_listen": "127.0.0.2",
            }))
            .unwrap()
        };
        let entry_cfg = mk("entry", &a, &b, format!("127.0.0.1:{tunnel_port}"));
        let exit_cfg = mk("exit", &b, &a, String::new());
        let eh = tokio::spawn(run(entry_cfg));
        let xh = tokio::spawn(run(exit_cfg));
        tokio::time::sleep(Duration::from_millis(400)).await;
        let got = tokio::time::timeout(Duration::from_secs(15), roundtrip(fwd_port, b"hello-jooony"))
            .await
            .unwrap_or_else(|_| panic!("{transport}: tcp timed out"))
            .unwrap_or_else(|e| panic!("{transport}: tcp {e}"));
        assert_eq!(&got, b"hello-jooony", "{transport} tcp");
        eh.abort();
        xh.abort();
        tokio::time::sleep(Duration::from_millis(300)).await;

        // --- UDP forward roundtrip ---
        let a = crate::keygen().unwrap();
        let b = crate::keygen().unwrap();
        let tunnel_port = free_udp_port();
        let fwd_port = free_udp_port();
        let _echo = tokio::spawn(async move {
            let sock = UdpSocket::bind(("127.0.0.1", fwd_port)).await.unwrap();
            let mut buf = [0u8; 1500];
            loop {
                let (n, src) = match sock.recv_from(&mut buf).await {
                    Ok(x) => x,
                    Err(_) => return,
                };
                let _ = sock.send_to(&buf[..n], &src).await;
            }
        });
        let entry_cfg: Config = serde_json::from_value(json!({
            "role": "entry",
            "mode": "direct",
            "transport": transport,
            "protocol": "udp",
            "profile": "balanced",
            "listen": "127.0.0.1:0",
            "peer": format!("127.0.0.1:{tunnel_port}"),
            "key": a["key"],
            "peer_key": b["public"],
            "psk": a["psk"],
            "fwd_ports": fwd_port.to_string(),
            "fwd_listen": "127.0.0.2",
        }))
        .unwrap();
        let exit_cfg: Config = serde_json::from_value(json!({
            "role": "exit",
            "mode": "direct",
            "transport": transport,
            "protocol": "udp",
            "profile": "balanced",
            "listen": format!("127.0.0.1:{tunnel_port}"),
            "peer": "",
            "key": b["key"],
            "peer_key": a["public"],
            "psk": a["psk"],
            "fwd_ports": fwd_port.to_string(),
            "fwd_listen": "0.0.0.0",
        }))
        .unwrap();
        let eh = tokio::spawn(run(entry_cfg));
        let xh = tokio::spawn(run(exit_cfg));
        tokio::time::sleep(Duration::from_millis(800)).await;
        let client = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut got: Option<Vec<u8>> = None;
        while Instant::now() < deadline {
            let _ = client
                .send_to(b"udp-jooony-echo", ("127.0.0.2", fwd_port))
                .await;
            let mut buf = [0u8; 1500];
            match tokio::time::timeout(Duration::from_millis(500), client.recv_from(&mut buf)).await
            {
                Ok(Ok((n, _))) => {
                    got = Some(buf[..n].to_vec());
                    break;
                }
                _ => continue,
            }
        }
        assert_eq!(
            got.as_deref(),
            Some(&b"udp-jooony-echo"[..]),
            "{transport} udp roundtrip"
        );
        eh.abort();
        xh.abort();
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_kcp_tcp_and_udp() {
        run_transport_roundtrips("kcp").await;
    }

    /// Regression: in reverse mode the entry must bind the TCP forward
    /// listener on fwd_listen:<fwd_port> and pass bidirectional bytes
    /// end-to-end (client -> entry TCP forward port -> reverse tunnel ->
    /// exit 127.0.0.1:<fwd_port> -> client) for every tunnel transport
    /// (tcp, httpupgrade, kcp).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn loopback_reverse_forward_all_transports() {
        for transport in ["tcp", "httpupgrade", "kcp"] {
            let a = crate::keygen().unwrap();
            let b = crate::keygen().unwrap();
            let tunnel_port = free_port();
            let fwd_port = free_port();
            let payload = b"reverse-fwd-jooony";

            echo_server(fwd_port).await;
            let entry: Config = serde_json::from_value(serde_json::json!({
                "role": "entry", "mode": "reverse", "transport": transport,
                "profile": "balanced",
                "listen": format!("127.0.0.1:{tunnel_port}"),
                "peer": "",
                "key": a["key"], "peer_key": b["public"], "psk": b["psk"],
                "protocol": "tcp",
                "fwd_ports": fwd_port.to_string(),
                "fwd_listen": "127.0.0.2",
            }))
            .unwrap();
            let exit: Config = serde_json::from_value(serde_json::json!({
                "role": "exit", "mode": "reverse", "transport": transport,
                "profile": "balanced",
                "listen": "",
                "peer": format!("127.0.0.1:{tunnel_port}"),
                "key": b["key"], "peer_key": a["public"], "psk": b["psk"],
                "protocol": "tcp",
                "fwd_ports": fwd_port.to_string(),
                "fwd_listen": "0.0.0.0",
            }))
            .unwrap();
            let eh = tokio::spawn(run(entry));
            let xh = tokio::spawn(run(exit));
            tokio::time::sleep(Duration::from_millis(1000)).await;
            let got = tokio::time::timeout(Duration::from_secs(10), roundtrip(fwd_port, payload))
                .await
                .unwrap_or_else(|_| panic!("{transport} reverse tcp forward: timed out"))
                .unwrap_or_else(|e| panic!("{transport} reverse tcp forward: {e}"));
            assert_eq!(&got, payload, "{transport} reverse tcp forward payload mismatch");
            eh.abort();
            xh.abort();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// core 0.6.0: default protocol "both" must carry TCP AND UDP together
    /// through one tunnel, in direct AND reverse mode, over tcp, httpupgrade
    /// and kcp. Fresh ports per subtest (abort() leaves detached listeners
    /// alive, so ports are never reused across subtests).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn loopback_both_tcp_and_udp_direct_and_reverse() {
        for mode in ["direct", "reverse"] {
            for transport in ["tcp", "httpupgrade", "kcp"] {
                let a = crate::keygen().unwrap();
                let b = crate::keygen().unwrap();
                let tunnel_port = free_port();
                let fwd_port = free_port();
                echo_server(fwd_port).await;
                let _uecho = tokio::spawn(async move {
                    let sock = UdpSocket::bind(("127.0.0.1", fwd_port)).await.unwrap();
                    let mut buf = [0u8; 1500];
                    loop {
                        let (n, src) = match sock.recv_from(&mut buf).await {
                            Ok(x) => x,
                            Err(_) => return,
                        };
                        let _ = sock.send_to(&buf[..n], &src).await;
                    }
                });

                let (entry_peer, exit_peer) = if mode == "direct" {
                    (format!("127.0.0.1:{tunnel_port}"), String::new())
                } else {
                    (String::new(), format!("127.0.0.1:{tunnel_port}"))
                };
                // protocol omitted on purpose -> serde default "both"
                let entry: Config = serde_json::from_value(serde_json::json!({
                    "role": "entry", "mode": mode, "transport": transport,
                    "profile": "balanced",
                    "listen": format!("127.0.0.1:{tunnel_port}"),
                    "peer": entry_peer,
                    "key": a["key"], "peer_key": b["public"], "psk": b["psk"],
                    "fwd_ports": fwd_port.to_string(),
                    "fwd_listen": "127.0.0.2",
                }))
                .unwrap();
                let exit: Config = serde_json::from_value(serde_json::json!({
                    "role": "exit", "mode": mode, "transport": transport,
                    "profile": "balanced",
                    "listen": format!("127.0.0.1:{tunnel_port}"),
                    "peer": exit_peer,
                    "key": b["key"], "peer_key": a["public"], "psk": b["psk"],
                    "fwd_ports": fwd_port.to_string(),
                    "fwd_listen": "0.0.0.0",
                }))
                .unwrap();

                let eh = tokio::spawn(run(entry));
                let xh = tokio::spawn(run(exit));
                tokio::time::sleep(Duration::from_millis(700)).await;

                let got = tokio::time::timeout(Duration::from_secs(12), roundtrip(fwd_port, b"both-tcp"))
                    .await
                    .unwrap_or_else(|_| panic!("{mode}/{transport} tcp: timed out"))
                    .unwrap_or_else(|e| panic!("{mode}/{transport} tcp: {e}"));
                assert_eq!(&got, b"both-tcp", "{mode}/{transport} tcp payload");

                let client = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
                let deadline = Instant::now() + Duration::from_secs(12);
                let mut udp_ok = false;
                let mut buf = [0u8; 1500];
                while Instant::now() < deadline {
                    let _ = client
                        .send_to(b"both-udp", ("127.0.0.2", fwd_port))
                        .await;
                    if let Ok(Ok((n, _))) =
                        tokio::time::timeout(Duration::from_millis(500), client.recv_from(&mut buf))
                            .await
                    {
                        if &buf[..n] == b"both-udp" {
                            udp_ok = true;
                            break;
                        }
                    }
                }
                assert!(udp_ok, "{mode}/{transport} udp: no echo within deadline");

                eh.abort();
                xh.abort();
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    }

    /// core 0.6.1: a stateful UDP client session must keep ONE persistent mux
    /// UDP stream per client on the entry side and ONE persistent UdpSocket on
    /// the exit side, so multiple back-to-back datagrams (WireGuard-sized 148 B
    /// and Hysteria2/QUIC-sized ~1300 B) are never serialized behind a reply
    /// and the local service always sees the same source port. Covers direct
    /// AND reverse, protocol="both", transport=tcp (auto chain[0]),
    /// profile=adaptive.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn loopback_udp_multipacket_session() {
        const N: usize = 5;
        for mode in ["direct", "reverse"] {
            let a = crate::keygen().unwrap();
            let b = crate::keygen().unwrap();
            let tunnel_port = free_port();
            let fwd_port = free_port();

            let seen_ports: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
            let seen_ports_srv = seen_ports.clone();
            let _uecho = tokio::spawn(async move {
                let sock = UdpSocket::bind(("127.0.0.1", fwd_port)).await.unwrap();
                let mut buf = [0u8; 2048];
                loop {
                    let (n, src) = match sock.recv_from(&mut buf).await {
                        Ok(x) => x,
                        Err(_) => return,
                    };
                    seen_ports_srv.lock().unwrap().push(src.port());
                    let _ = sock.send_to(&buf[..n], &src).await;
                }
            });

            let (entry_peer, exit_peer) = if mode == "direct" {
                (format!("127.0.0.1:{tunnel_port}"), String::new())
            } else {
                (String::new(), format!("127.0.0.1:{tunnel_port}"))
            };
            // protocol omitted -> default "both"; transport tcp == auto chain[0]
            let entry: Config = serde_json::from_value(serde_json::json!({
                "role": "entry", "mode": mode, "transport": "tcp",
                "profile": "adaptive",
                "listen": format!("127.0.0.1:{tunnel_port}"),
                "peer": entry_peer,
                "key": a["key"], "peer_key": b["public"], "psk": a["psk"],
                "fwd_ports": fwd_port.to_string(),
                "fwd_listen": "127.0.0.2",
            }))
            .unwrap();
            let exit: Config = serde_json::from_value(serde_json::json!({
                "role": "exit", "mode": mode, "transport": "tcp",
                "profile": "adaptive",
                "listen": format!("127.0.0.1:{tunnel_port}"),
                "peer": exit_peer,
                "key": b["key"], "peer_key": a["public"], "psk": a["psk"],
                "fwd_ports": fwd_port.to_string(),
                "fwd_listen": "0.0.0.0",
            }))
            .unwrap();

            let eh = tokio::spawn(run(entry));
            let xh = tokio::spawn(run(exit));
            tokio::time::sleep(Duration::from_millis(700)).await;

            let client = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            // 5 back-to-back datagrams: alternating WireGuard-sized 148 B and
            // Hysteria2/QUIC-sized 1300 B.
            let mut payloads: Vec<Vec<u8>> = Vec::new();
            for i in 0..N {
                let len = if i % 2 == 0 { 148 } else { 1300 };
                let mut p = vec![0u8; len];
                for (k, b) in p.iter_mut().enumerate() {
                    *b = ((i * 31 + k) % 251) as u8;
                }
                payloads.push(p);
            }
            for p in &payloads {
                client.send_to(p, ("127.0.0.2", fwd_port)).await.unwrap();
            }

            let mut got: Vec<Vec<u8>> = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(12);
            let mut buf = [0u8; 2048];
            while got.len() < N && Instant::now() < deadline {
                if let Ok(Ok((n, _))) = tokio::time::timeout(
                    Duration::from_millis(500),
                    client.recv_from(&mut buf),
                )
                .await
                {
                    got.push(buf[..n].to_vec());
                }
            }

            assert_eq!(
                got.len(),
                N,
                "{mode}: expected {N} replies, got {}",
                got.len()
            );
            for p in &payloads {
                assert!(
                    got.iter().any(|r| r == p),
                    "{mode}: reply payload ({} bytes) missing or corrupted",
                    p.len()
                );
            }
            let ports = seen_ports.lock().unwrap().clone();
            assert_eq!(
                ports.len(),
                N,
                "{mode}: exit mock service saw {} datagrams, expected {N}",
                ports.len()
            );
            assert!(
                ports.iter().all(|p| *p == ports[0]),
                "{mode}: exit service saw differing source ports: {ports:?}"
            );

            eh.abort();
            xh.abort();
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

#[cfg(test)]
mod health_tests {
    use super::*;

    /// Health JSON must report the transport the sessions actually ride on.
    #[tokio::test]
    async fn health_reports_active_transport() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let gov = Arc::new(Governor::measure(""));
        let eng = Arc::new(AdaptiveEngine::load(&gov));
        let st = Health {
            role: "entry".into(),
            mode: "direct".into(),
            transport: "tcp".into(),
            profile: "balanced".into(),
            sessions: Arc::new(AtomicUsize::new(0)),
            started: Instant::now(),
            tr: Arc::new(crate::transport::TcpTransport),
            gov: Some(gov.clone()),
            adaptive: Some(eng),
            stripe_lanes: 4,
            pool: None,
            traffic: Arc::new(TrafficStats::default()),
            sec: Arc::new(SecStats::default()),
            ratio: Arc::new(Mutex::new(RatioBalancer::new(false, 1.0, 25, &gov))),
        };
        let addr = format!("127.0.0.1:{port}");
        tokio::spawn(async move { let _ = health_server(&addr, st).await; });
        tokio::time::sleep(Duration::from_millis(150)).await;
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        let txt = String::from_utf8_lossy(&buf);
        assert!(
            txt.contains("\"active_transport\":\"tcp\""),
            "health body missing active_transport: {txt}"
        );
        assert!(txt.contains("\"governor\""), "health missing governor: {txt}");
        assert!(txt.contains("\"mem_cap_bytes\""), "governor missing mem_cap_bytes: {txt}");
        assert!(txt.contains("\"adaptive\""), "health missing adaptive: {txt}");
        assert!(txt.contains("\"cooldowns\""), "adaptive missing cooldowns: {txt}");
        assert!(txt.contains("\"lanes\""), "health missing lanes: {txt}");
        assert!(txt.contains("\"tx_bytes\""), "health missing tx_bytes: {txt}");
        assert!(txt.contains("\"rekeys\""), "health missing rekeys: {txt}");
        assert!(txt.contains("\"replays_dropped\""), "health missing replays_dropped: {txt}");
        assert!(txt.contains("\"ratio\""), "health missing ratio: {txt}");
        assert!(
            txt.contains("\"active_profile\":\"balanced\""),
            "health missing active_profile: {txt}"
        );
        assert!(
            txt.contains("\"switch_reason\":\"manual\""),
            "health missing switch_reason: {txt}"
        );
    }
}

#[cfg(test)]
mod pool_tests {
    use super::*;
    use crate::transport::BoxIo;

    /// A client that arrives before the first session must be served instead
    /// of dropped: open_wait() keeps polling the pool.
    #[tokio::test]
    async fn open_wait_waits_for_first_session() {
        let pool = Arc::new(Pool::default());
        let (x, y) = tokio::io::duplex(64 * 1024);
        let p2 = pool.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            p2.add(mux::spawn(BoxIo::new(x), 1).handle);
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(y);
        });
        let s = open_wait(&pool, 8080, Duration::from_millis(1500)).await;
        assert!(s.is_some(), "open_wait gave up before the session appeared");
    }

    /// 0.3.0: striped lanes spread new streams across healthy lanes using
    /// least-loaded selection (ties round-robin), so a heavy download on one
    /// lane does not pin every new user stream to it.
    #[tokio::test]
    async fn striped_pool_spreads_streams_across_lanes() {
        let pool = Arc::new(Pool::default());
        let mut handles = Vec::new();
        let mut keep = Vec::new();
        for _ in 0..4 {
            let (x, y) = tokio::io::duplex(256 * 1024);
            let s = mux::spawn_tuned(BoxIo::new(x), 1, MuxTune::default());
            handles.push(s.handle.clone());
            pool.add(s.handle.clone());
            keep.push((s, y));
        }
        assert_eq!(pool.count(), 4);
        let mut streams = Vec::new();
        for i in 0..12u16 {
            let h = pool.pick().expect("pool has lanes");
            let st = h.open(8000 + i).expect("open on lane");
            streams.push(st);
        }
        for (i, h) in handles.iter().enumerate() {
            assert_eq!(h.load(), 3, "lane {i} load not balanced");
        }
        assert_eq!(streams.len(), 12);
        // a loaded lane is skipped in favor of idle ones
        // (drop one stream's lane count by opening on a specific handle)
        let extra = handles[0].open(9000).unwrap();
        let pick = pool.pick().unwrap();
        assert!(pick.load() <= 4);
        drop(extra);
        drop(streams);
        for (s, y) in keep {
            s.reader.abort();
            s.writer.abort();
            drop(y);
        }
    }

    /// No session ever shows up -> bounded wait, then None (no hang).
    #[tokio::test]
    async fn open_wait_gives_up_bounded() {
        let pool = Arc::new(Pool::default());
        let t0 = Instant::now();
        assert!(open_wait(&pool, 8080, Duration::from_millis(150)).await.is_none());
        assert!(t0.elapsed() >= Duration::from_millis(140));
        assert!(t0.elapsed() < Duration::from_secs(2));
    }


}
