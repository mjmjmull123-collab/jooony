//! Lightweight framed multiplexer: many `Stream`s over one encrypted session.
//!
//! Frame: [u8 type][u32 id][u32 len][payload]
//!   OPEN(payload = u16 port) / DATA / FIN / RST
//! No per-stream flow-control window; bounded per-stream queues (128 frames)
//! apply backpressure to the whole session. `ponytail`: fine for tunnel use,
//! add yamux-style windows if a single stream ever needs independent pacing.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::transport::BoxIo;

pub const T_OPEN: u8 = 1;
pub const T_DATA: u8 = 2;
pub const T_FIN: u8 = 3;
pub const T_RST: u8 = 4;
const HDR: usize = 9;
const MAX_FRAME: usize = 1 << 24;
const STREAM_Q: usize = 128;
pub const MAX_DATA: usize = 64 * 1024;

/// Aggregate payload byte counters shared by every lane of one tunnel.
#[derive(Default)]
pub struct TrafficStats {
    pub tx: AtomicU64,
    pub rx: AtomicU64,
}

impl TrafficStats {
    pub fn tx_bytes(&self) -> u64 {
        self.tx.load(Ordering::Relaxed)
    }
    pub fn rx_bytes(&self) -> u64 {
        self.rx.load(Ordering::Relaxed)
    }
}

/// Per-profile mux tuning (queue depths / max DATA payload).
#[derive(Debug, Clone, Copy)]
pub struct MuxTune {
    pub stream_q: usize,
    pub out_q: usize,
    pub max_data: usize,
}

impl Default for MuxTune {
    fn default() -> Self {
        MuxTune {
            stream_q: STREAM_Q,
            out_q: 512,
            max_data: MAX_DATA,
        }
    }
}

fn frame(typ: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(HDR + payload.len());
    v.push(typ);
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub struct MuxSession {
    pub handle: MuxHandle,
    pub incoming: Incoming,
    pub reader: JoinHandle<()>,
    pub writer: JoinHandle<()>,
}

pub struct Incoming(mpsc::Receiver<(u16, Stream)>);

impl Incoming {
    pub async fn recv(&mut self) -> Option<(u16, Stream)> {
        self.0.recv().await
    }
}

/// Cloneable opener handle for a live session.
#[derive(Clone)]
pub struct MuxHandle {
    tx: mpsc::Sender<Vec<u8>>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    next_id: Arc<AtomicU32>,
    closed: Arc<AtomicBool>,
    tune: MuxTune,
    stats: Arc<TrafficStats>,
}

impl MuxHandle {
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// Number of currently open streams on this lane (used for least-loaded
    /// spreading across striped lanes).
    pub fn load(&self) -> usize {
        lock(&self.streams).len()
    }

    pub fn open(&self, port: u16) -> Option<Stream> {
        self.open_kind(port, false)
    }

    /// Open a stream tagged as TCP (`udp=false`) or UDP (`udp=true`).
    /// The kind rides bit 1 of the stream id (ids step by 4), so the wire
    /// format of T_OPEN stays 2 bytes and older peers keep working: they
    /// treat the id as an opaque map key and ignore the bit.
    pub fn open_kind(&self, port: u16, udp: bool) -> Option<Stream> {
        if self.is_closed() {
            return None;
        }
        let base = self.next_id.fetch_add(4, Ordering::Relaxed);
        let id = base | if udp { 2 } else { 0 };
        let (dtx, drx) = mpsc::channel::<Vec<u8>>(self.tune.stream_q);
        lock(&self.streams).insert(id, dtx);
        if self.tx.try_send(frame(T_OPEN, id, &port.to_be_bytes())).is_err() {
            lock(&self.streams).remove(&id);
            return None;
        }
        Some(Stream::new(id, self.tx.clone(), drx, self.tune.max_data, self.stats.clone(), udp))
    }
}

/// `parity` = 1 for the stream-opening side (entry), 0 for the accepting side (exit).
pub fn spawn(io: BoxIo, parity: u32) -> MuxSession {
    spawn_tuned(io, parity, MuxTune::default())
}

pub fn spawn_tuned(io: BoxIo, parity: u32, tune: MuxTune) -> MuxSession {
    spawn_tuned_stats(io, parity, tune, Arc::new(TrafficStats::default()))
}

pub fn spawn_tuned_stats(
    io: BoxIo,
    parity: u32,
    tune: MuxTune,
    stats: Arc<TrafficStats>,
) -> MuxSession {
    let (r, w) = tokio::io::split(io);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(tune.out_q);
    let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let closed = Arc::new(AtomicBool::new(false));
    let (inc_tx, inc_rx) = mpsc::channel::<(u16, Stream)>(64);

    let mut w = w;
    let writer = tokio::spawn(async move {
        while let Some(f) = out_rx.recv().await {
            if w.write_all(&f).await.is_err() {
                break;
            }
            // drain whatever else is queued before flushing
            while let Ok(f2) = out_rx.try_recv() {
                if w.write_all(&f2).await.is_err() {
                    return;
                }
            }
            let _ = w.flush().await;
        }
    });

    let streams_r = streams.clone();
    let closed_r = closed.clone();
    let out_tx_r = out_tx.clone();
    let stream_q = tune.stream_q;
    let stats_r = stats.clone();
    let mut r = r;
    let reader = tokio::spawn(async move {
        loop {
            let mut hdr = [0u8; HDR];
            if r.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let typ = hdr[0];
            let id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
            let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
            if len > MAX_FRAME {
                break;
            }
            let mut payload = vec![0u8; len];
            if len > 0 && r.read_exact(&mut payload).await.is_err() {
                break;
            }
            match typ {
                T_OPEN => {
                    if len != 2 {
                        break;
                    }
                    let port = u16::from_be_bytes([payload[0], payload[1]]);
                    let (dtx, drx) = mpsc::channel::<Vec<u8>>(stream_q);
                    lock(&streams_r).insert(id, dtx);
                    let st = Stream::new(
                        id,
                        out_tx_r.clone(),
                        drx,
                        tune.max_data,
                        stats_r.clone(),
                        id & 2 != 0,
                    );
                    if inc_tx.send((port, st)).await.is_err() {
                        break;
                    }
                }
                T_DATA => {
                    stats_r.rx.fetch_add(payload.len() as u64, Ordering::Relaxed);
                    let tx = lock(&streams_r).get(&id).cloned();
                    if let Some(tx) = tx {
                        if tx.send(payload).await.is_err() {
                            lock(&streams_r).remove(&id);
                        }
                    }
                }
                T_FIN | T_RST => {
                    lock(&streams_r).remove(&id);
                }
                _ => break,
            }
        }
        closed_r.store(true, Ordering::Relaxed);
        // drop all senders -> every stream receiver returns EOF
        lock(&streams_r).clear();
    });

    MuxSession {
        handle: MuxHandle {
            tx: out_tx,
            streams,
            next_id: Arc::new(AtomicU32::new(parity)),
            closed,
            tune,
            stats,
        },
        incoming: Incoming(inc_rx),
        reader,
        writer,
    }
}

pub struct Stream {
    id: u32,
    out: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    max_data: usize,
    cur: Vec<u8>,
    pos: usize,
    fin: bool,
    waiting: bool,
    stats: Arc<TrafficStats>,
    udp: bool,
}

impl Stream {
    fn new(
        id: u32,
        out: mpsc::Sender<Vec<u8>>,
        rx: mpsc::Receiver<Vec<u8>>,
        max_data: usize,
        stats: Arc<TrafficStats>,
        udp: bool,
    ) -> Self {
        Stream {
            id,
            out,
            rx,
            max_data: max_data.min(MAX_DATA),
            cur: Vec::new(),
            pos: 0,
            fin: false,
            waiting: false,
            stats,
            udp,
        }
    }

    /// True when the opener tagged this stream as UDP (bit 1 of the id).
    pub fn is_udp(&self) -> bool {
        self.udp
    }

    /// Queue a frame; on a full queue register the task waker via a helper
    /// task awaiting `Sender::reserve`, so poll-based writers never stall.
    fn send_or_wait(&mut self, cx: &mut Context<'_>, f: Vec<u8>) -> Poll<std::io::Result<()>> {
        match self.out.try_send(f) {
            Ok(()) => {
                self.waiting = false;
                Poll::Ready(Ok(()))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "mux session closed",
            ))),
            Err(mpsc::error::TrySendError::Full(_)) => {
                if !self.waiting {
                    self.waiting = true;
                    let out = self.out.clone();
                    let waker = cx.waker().clone();
                    tokio::spawn(async move {
                        let _ = out.reserve().await;
                        waker.wake();
                    });
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.pos < self.cur.len() {
                let n = (self.cur.len() - self.pos).min(buf.remaining());
                if n == 0 {
                    return Poll::Ready(Ok(()));
                }
                let pos = self.pos;
                buf.put_slice(&self.cur[pos..pos + n]);
                self.pos += n;
                if self.pos >= self.cur.len() {
                    self.cur.clear();
                    self.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())), // EOF
                Poll::Ready(Some(v)) => {
                    self.cur = v;
                    self.pos = 0;
                }
            }
        }
    }
}


impl Stream {
    /// Send one complete datagram as a single Mux DATA frame, preserving
    /// message boundaries (UDP forwarding). Errors when the session is closed.
    pub async fn send_msg(&mut self, data: Vec<u8>) -> Result<(), std::io::Error> {
        self.stats
            .tx
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        let f = frame(T_DATA, self.id, &data);
        match self.out.send(f).await {
            Ok(()) => Ok(()),
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "mux session closed",
            )),
        }
    }

    /// Receive one complete datagram (one DATA frame payload), preserving
    /// message boundaries (UDP forwarding). Returns `None` when the session
    /// is closed.
    pub async fn recv_msg(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }

    /// Largest single DATA payload this stream accepts in one frame.
    pub fn max_msg_size(&self) -> usize {
        self.max_data
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(self.max_data);
        let id = self.id;
        match self.send_or_wait(cx, frame(T_DATA, id, &buf[..n])) {
            Poll::Ready(Ok(())) => {
                self.stats.tx.fetch_add(n as u64, Ordering::Relaxed);
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.fin {
            return Poll::Ready(Ok(()));
        }
        let id = self.id;
        match self.send_or_wait(cx, frame(T_FIN, id, &[])) {
            Poll::Ready(_) => {
                self.fin = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }

}

impl Drop for Stream {
    fn drop(&mut self) {
        if !self.fin {
            let _ = self.out.try_send(frame(T_RST, self.id, &[]));
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn mux_multiplexes_streams() {
        let (x, y) = tokio::io::duplex(256 * 1024);
        let a = spawn(BoxIo::new(x), 1);
        let mut b = spawn(BoxIo::new(y), 0);

        let mut s1 = a.handle.open(8080).unwrap();
        let mut s2 = a.handle.open(8443).unwrap();
        let (p1, mut r1) = tokio::time::timeout(Duration::from_secs(5), b.incoming.recv())
            .await
            .unwrap()
            .unwrap();
        let (p2, mut r2) = tokio::time::timeout(Duration::from_secs(5), b.incoming.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((p1, p2), (8080, 8443));

        s1.write_all(b"ping-one").await.unwrap();
        s2.write_all(b"ping-two").await.unwrap();
        let mut buf = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(5), r1.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"ping-one");
        tokio::time::timeout(Duration::from_secs(5), r2.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"ping-two");

        // reply direction + FIN -> EOF
        r1.write_all(b"pong").await.unwrap();
        r1.shutdown().await.unwrap();
        let mut pong = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), s1.read_exact(&mut pong))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&pong, b"pong");
        let mut eof = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), s1.read(&mut eof))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
        assert!(!a.handle.is_closed());

        a.reader.abort();
        b.reader.abort();
    }

    /// Traffic counters aggregate payload bytes (tx on writer, rx on reader).
    #[tokio::test]
    async fn traffic_stats_count_payload_bytes() {
        let (x, y) = tokio::io::duplex(64 * 1024);
        let sa = Arc::new(TrafficStats::default());
        let sb = Arc::new(TrafficStats::default());
        let a = spawn_tuned_stats(BoxIo::new(x), 1, MuxTune::default(), sa.clone());
        let mut b = spawn_tuned_stats(BoxIo::new(y), 0, MuxTune::default(), sb.clone());
        let mut s = a.handle.open(8080).unwrap();
        s.write_all(b"1234567").await.unwrap();
        let (_, mut r) = tokio::time::timeout(Duration::from_secs(5), b.incoming.recv())
            .await
            .unwrap()
            .unwrap();
        let mut buf = [0u8; 7];
        tokio::time::timeout(Duration::from_secs(5), r.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"1234567");
        assert_eq!(sa.tx_bytes(), 7);
        assert_eq!(sb.rx_bytes(), 7);
        // reply direction counts on the other side
        r.write_all(b"xy").await.unwrap();
        let mut rb = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut rb))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sb.tx_bytes(), 2);
        assert_eq!(sa.rx_bytes(), 2);
        a.reader.abort();
        b.reader.abort();
    }

    /// T_OPEN kind bit: UDP-opened streams arrive tagged `is_udp()`, TCP ones
    /// do not, and the id space still never collides between the two kinds.
    #[tokio::test]
    async fn open_kind_tags_udp_streams() {
        let (x, y) = tokio::io::duplex(64 * 1024);
        let a = spawn(BoxIo::new(x), 1);
        let mut b = spawn(BoxIo::new(y), 0);
        let _t1 = a.handle.open(8080).unwrap();
        let _u1 = a.handle.open_kind(8080, true).unwrap();
        let _t2 = a.handle.open(8443).unwrap();
        let _u2 = a.handle.open_kind(8443, true).unwrap();
        let names = [(8080u16, false), (8080, true), (8443, false), (8443, true)];
        for (port, udp) in names {
            let (p, st) = tokio::time::timeout(Duration::from_secs(5), b.incoming.recv())
                .await
                .expect("open frame in time")
                .expect("stream present");
            assert_eq!((p, st.is_udp()), (port, udp));
        }
        a.reader.abort();
        b.reader.abort();
    }
}
