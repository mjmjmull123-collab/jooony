//! Outer transport layer: `Transport` trait + tcp / tls / httpupgrade / ws / auto.
//! New transports (quic, dns, icmp, xdp) plug in by implementing `Transport`
//! and adding one match arm in `build()`.

use anyhow::{bail, Context, Result};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskCtx, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

use crate::config::Config;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Boxed, object-safe byte stream used across transport/secure/mux layers.
pub struct BoxIo(Box<dyn Io>);

impl BoxIo {
    pub fn new<T: Io + 'static>(t: T) -> Self {
        BoxIo(Box::new(t))
    }
}

impl AsyncRead for BoxIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoxIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_shutdown(cx)
    }
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait ListenerInner: Send {
    fn accept<'a>(&'a mut self) -> BoxFuture<'a, io::Result<BoxIo>>;
}

pub struct Listener(Box<dyn ListenerInner>);

impl Listener {
    pub async fn accept(&mut self) -> io::Result<BoxIo> {
        self.0.accept().await
    }
}

pub trait Transport: Send + Sync {
    fn name(&self) -> &'static str;
    fn dial<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<BoxIo>>;
    fn listen<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<Listener>>;
    /// Name of the transport actually in use for active sessions.
    /// Default: `self.name()`. `AutoTransport` overrides with the inner
    /// transport that successfully established the last session.
    fn active(&self) -> Option<&'static str> {
        Some(self.name())
    }
}

/// Bind a TCP listener on "ip:port" or "[ipv6]:port"; IPv6 wildcard is dual-stack.
pub async fn bind_tcp(addr: &str) -> io::Result<TcpListener> {
    let sa: SocketAddr = addr.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("listen address must be ip:port or [ipv6]:port, got '{addr}'"),
        )
    })?;
    // NOTE: tokio's TcpSocket exposes no set_only_v6; Linux defaults
    // net.ipv6.bindv6only=0 so [::] listeners accept IPv4-mapped clients too.
    let sock = match sa {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    let _ = sock.set_reuseaddr(true);
    sock.bind(sa)?;
    sock.listen(1024)
}

// ---------------------------------------------------------------- tcp

pub struct TcpTransport;

struct TcpL(TcpListener);

impl ListenerInner for TcpL {
    fn accept<'a>(&'a mut self) -> BoxFuture<'a, io::Result<BoxIo>> {
        Box::pin(async move {
            let (s, _) = self.0.accept().await?;
            let _ = s.set_nodelay(true);
            Ok(BoxIo::new(s))
        })
    }
}

impl Transport for TcpTransport {
    fn name(&self) -> &'static str {
        "tcp"
    }
    fn dial<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<BoxIo>> {
        Box::pin(async move {
            let s = TcpStream::connect(addr).await?;
            let _ = s.set_nodelay(true);
            Ok(BoxIo::new(s))
        })
    }
    fn listen<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<Listener>> {
        Box::pin(async move {
            let l = bind_tcp(addr).await?;
            Ok(Listener(Box::new(TcpL(l))))
        })
    }
}

// ---------------------------------------------------------------- tls

#[derive(Debug)]
struct AcceptAny {
    provider: rustls::crypto::CryptoProvider,
}

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Outer TLS is only a disguise; Noise IK inside authenticates the peer.
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn load_cert_key(cert_path: &str, key_path: &str) -> Result<(Vec<rustls::pki_types::CertificateDer<'static>>, rustls::pki_types::PrivateKeyDer<'static>)> {
    let cdata = std::fs::read(cert_path).with_context(|| format!("read tls_cert {cert_path}"))?;
    let certs: Vec<_> = rustls_pemfile::certs(&mut &cdata[..])
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse tls_cert PEM")?;
    if certs.is_empty() {
        bail!("tls_cert {cert_path} has no certificate");
    }
    let kdata = std::fs::read(key_path).with_context(|| format!("read tls_key {key_path}"))?;
    let key = rustls_pemfile::private_key(&mut &kdata[..])
        .context("parse tls_key PEM")?
        .ok_or_else(|| anyhow::anyhow!("tls_key {key_path} has no private key"))?;
    Ok((certs, key))
}

pub struct TlsTransport {
    sni: String,
    connector: tokio_rustls::TlsConnector,
    acceptor: Arc<rustls::ServerConfig>,
}

struct TlsL {
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl ListenerInner for TlsL {
    fn accept<'a>(&'a mut self) -> BoxFuture<'a, io::Result<BoxIo>> {
        Box::pin(async move {
            let (s, _) = self.listener.accept().await?;
            let tls = self.acceptor.accept(s).await?;
            Ok(BoxIo::new(tls))
        })
    }
}

impl TlsTransport {
    pub fn new(cfg: &Config) -> Result<Self> {
        // ring provider must be installed before building any rustls config
        let _ = rustls::crypto::ring::default_provider().install_default();
        let sni = if cfg.sni.trim().is_empty() {
            "localhost".to_string()
        } else {
            cfg.sni.trim().to_string()
        };
        let alpn: Vec<Vec<u8>> = if cfg.alpn.trim().is_empty() {
            Vec::new()
        } else {
            vec![cfg.alpn.trim().as_bytes().to_vec()]
        };

        // server side: provided PEM pair, else self-signed for `sni`
        let (certs, key) = if !cfg.tls_cert.trim().is_empty() && !cfg.tls_key.trim().is_empty() {
            load_cert_key(cfg.tls_cert.trim(), cfg.tls_key.trim())?
        } else {
            let ck = rcgen::generate_simple_self_signed(vec![sni.clone(), "localhost".to_string()])
                .context("self-signed cert")?;
            let cert = ck.cert.der().clone();
            let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.key_pair.serialize_der().into());
            (vec![cert], key)
        };
        let mut sc = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("tls server config")?;
        sc.alpn_protocols = alpn.clone();

        // client side: pin tls_cert when set, otherwise accept any (Noise IK authenticates)
        let mut cc = if cfg.tls_cert.trim().is_empty() {
            let provider = rustls::crypto::ring::default_provider();
            rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAny { provider }))
                .with_no_client_auth()
        } else {
            let cdata =
                std::fs::read(cfg.tls_cert.trim()).context("read tls_cert for pinning")?;
            let mut roots = rustls::RootCertStore::empty();
            for c in rustls_pemfile::certs(&mut &cdata[..]) {
                roots
                    .add(c.context("parse pinned tls_cert")?)
                    .context("add pinned cert")?;
            }
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth()
        };
        cc.alpn_protocols = alpn;

        Ok(TlsTransport {
            sni,
            connector: tokio_rustls::TlsConnector::from(Arc::new(cc)),
            acceptor: Arc::new(sc),
        })
    }
}

impl Transport for TlsTransport {
    fn name(&self) -> &'static str {
        "tls"
    }
    fn dial<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<BoxIo>> {
        Box::pin(async move {
            let tcp = TcpStream::connect(addr).await?;
            let _ = tcp.set_nodelay(true);
            let name = rustls::pki_types::ServerName::try_from(self.sni.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("bad sni: {e}")))?;
            let tls = self.connector.connect(name, tcp).await?;
            Ok(BoxIo::new(tls))
        })
    }
    fn listen<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<Listener>> {
        Box::pin(async move {
            let listener = bind_tcp(addr).await?;
            Ok(Listener(Box::new(TlsL {
                listener,
                acceptor: tokio_rustls::TlsAcceptor::from(self.acceptor.clone()),
            })))
        })
    }
}

// ---------------------------------------------------------------- httpupgrade

async fn read_http_head<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<String> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = r.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "httpupgrade: eof before headers",
            ));
        }
        buf.push(byte[0]);
        if buf.len() > 8192 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "httpupgrade: headers too large",
            ));
        }
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// RFC 6455 `Sec-WebSocket-Accept` = base64(sha1(key + GUID)). Returns the
/// complete header line (with CRLF) or "" when the request carried no
/// `Sec-WebSocket-Key`, so plain httpupgrade clients get the old reply.
/// Command strips sometimes reject a 101 without this header.
fn ws_accept(head: &str) -> String {
    let key = head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
            Some(v.trim())
        } else {
            None
        }
    });
    match key {
        Some(k) if !k.is_empty() => {
            let mut data = Vec::with_capacity(k.len() + WS_GUID.len());
            data.extend_from_slice(k.as_bytes());
            data.extend_from_slice(WS_GUID.as_bytes());
            let d = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &data);
            format!(
                "Sec-WebSocket-Accept: {}\r\n",
                crate::secure::b64(d.as_ref())
            )
        }
        _ => String::new(),
    }
}

pub struct HttpUpgrade {
    path: String,
    host: String,
    /// Set when cfg.httpupgrade_tls: the HTTP upgrade runs inside TLS so a
    /// Cloudflare orange-cloud / CDN (HTTPS ports) can terminate and forward
    /// it. The dialer still connects TCP to peer (which may be a clean CDN IP)
    /// while sending SNI = Host = `host` (the proxied domain).
    tls: Option<TlsTransport>,
}

struct UpgradeL {
    listener: TcpListener,
    acceptor: Option<tokio_rustls::TlsAcceptor>,
    path: String,
}



impl ListenerInner for UpgradeL {
    fn accept<'a>(&'a mut self) -> BoxFuture<'a, io::Result<BoxIo>> {
        Box::pin(async move {
            let (s, _) = self.listener.accept().await?;
            let _ = s.set_nodelay(true);
            let mut io: BoxIo = match &self.acceptor {
                Some(a) => BoxIo::new(a.accept(s).await?),
                None => BoxIo::new(s),
            };
            let head = read_http_head(&mut io).await?;
            // Cloudflare waits for HTTP/1.1 101 before forwarding Noise msg1,
            // so the reply goes out immediately after a valid upgrade request
            // is read — never held behind the Noise handshake. Invalid or
            // wrong-path probes are silently dropped (no 101 banner).
            if is_valid_upgrade(&head, &self.path) {
                let reply = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n{}\r\n",
                    ws_accept(&head)
                );
                io.write_all(reply.as_bytes()).await?;
                io.flush().await?;
                Ok(io)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "httpupgrade: not a websocket upgrade for this path",
                ))
            }
        })
    }
}

/// True when `head` is an HTTP/1.1 GET Upgrade request whose request-target
/// matches the listener path. Anything else (plain probes, wrong path,
/// missing Upgrade header) must be silently dropped, never answered with 101.
fn is_valid_upgrade(head: &str, path: &str) -> bool {
    let mut lines = head.lines();
    let Some(first) = lines.next() else { return false };
    let mut parts = first.split_whitespace();
    if parts.next() != Some("GET") || parts.next() != Some(path) {
        return false;
    }
    let mut upgrade = false;
    for line in lines {
        let (k, v) = match line.split_once(':') {
            Some(p) => p,
            None => continue,
        };
        let k = k.trim();
        let v = v.trim();
        if k.eq_ignore_ascii_case("connection")
            && v.split(',').any(|p| p.trim().eq_ignore_ascii_case("upgrade"))
        {
            upgrade = true;
        } else if k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket") {
            upgrade = true;
        }
    }
    upgrade
}

impl HttpUpgrade {
    pub fn new(cfg: &Config) -> Result<Self> {
        let tls = if cfg.is_httpupgrade_tls() {
            Some(TlsTransport::new(cfg)?)
        } else {
            None
        };
        Ok(HttpUpgrade {
            path: if cfg.ws_path.trim().is_empty() {
                "/".to_string()
            } else {
                cfg.ws_path.trim().to_string()
            },
            host: cfg.sni.trim().to_string(),
            tls,
        })
    }
}

/// Dial-side httpupgrade stream: the upgrade request is written lazily ahead
/// of the first payload bytes, and the HTTP response head is consumed lazily
/// on the first read. This lets the Noise initiator send its handshake before
/// the listener releases the `101` reply, so probes that fail the Noise
/// handshake receive zero bytes back.
struct UpgradeDial {
    inner: BoxIo,
    req: Vec<u8>,
    req_pos: usize,
    head: Vec<u8>,
    head_done: bool,
    pre: Vec<u8>,
    pre_pos: usize,
}

fn copy_pre(pre: &[u8], pos: &mut usize, buf: &mut ReadBuf<'_>) {
    if *pos < pre.len() && buf.remaining() > 0 {
        let n = (pre.len() - *pos).min(buf.remaining());
        buf.put_slice(&pre[*pos..*pos + n]);
        *pos += n;
    }
}

impl AsyncRead for UpgradeDial {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.pre_pos < this.pre.len() {
            copy_pre(&this.pre, &mut this.pre_pos, buf);
            return Poll::Ready(Ok(()));
        }
        while !this.head_done {
            let mut chunk = [0u8; 512];
            let mut rb = ReadBuf::new(&mut chunk);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "httpupgrade: eof before response",
                        )));
                    }
                    this.head.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = this.head.windows(4).position(|w| w == b"\r\n\r\n") {
                        let end = pos + 4;
                        let hdr = String::from_utf8_lossy(&this.head[..end]).to_string();
                        let status = hdr.lines().next().unwrap_or("");
                        if !status.contains(" 101") {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("httpupgrade: unexpected response '{status}'"),
                            )));
                        }
                        this.head_done = true;
                        this.pre = this.head[end..].to_vec();
                        this.pre_pos = 0;
                        this.head.clear();
                    } else if this.head.len() > 16 * 1024 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "httpupgrade: response header too large",
                        )));
                    }
                }
            }
        }
        if this.pre_pos < this.pre.len() {
            copy_pre(&this.pre, &mut this.pre_pos, buf);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for UpgradeDial {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        while this.req_pos < this.req.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.req[this.req_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "httpupgrade request write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => this.req_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_write(cx, &[]) {
            Poll::Ready(Ok(_)) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        let this = self.as_mut().get_mut();
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl Transport for HttpUpgrade {
    fn name(&self) -> &'static str {
        "httpupgrade"
    }
    fn dial<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<BoxIo>> {
        Box::pin(async move {
            let host = if self.host.is_empty() {
                addr.to_string()
            } else {
                self.host.clone()
            };
            let mut key = [0u8; 16];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut key);
            let req = format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36\r\nOrigin: https://{}\r\nReferer: https://{}/\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
                self.path,
                host,
                crate::secure::b64(&key),
                host,
                host
            );
            let mut io: BoxIo = if let Some(t) = &self.tls {
                let tcp = TcpStream::connect(addr).await?;
                let _ = tcp.set_nodelay(true);
                // SNI must be a bare hostname; strip :port if the user put one in sni
                let bare = host.split(':').next().unwrap_or(&host).trim().to_string();
                let name = rustls::pki_types::ServerName::try_from(bare)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("bad sni: {e}")))?;
                let tls = t.connector.connect(name, tcp).await.map_err(|e| {
                    io::Error::new(io::ErrorKind::Other, format!("httpupgrade tls: {e}"))
                })?;
                BoxIo::new(tls)
            } else {
                let tcp = TcpStream::connect(addr).await?;
                let _ = tcp.set_nodelay(true);
                BoxIo::new(tcp)
            };
            Ok(BoxIo::new(UpgradeDial {
                inner: io,
                req: req.into_bytes(),
                req_pos: 0,
                head: Vec::new(),
                head_done: false,
                pre: Vec::new(),
                pre_pos: 0,
            }))
        })
    }
    fn listen<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<Listener>> {
        Box::pin(async move {
            let l = bind_tcp(addr).await?;
            Ok(Listener(Box::new(UpgradeL {
                listener: l,
                acceptor: self.tls.as_ref().map(|t| tokio_rustls::TlsAcceptor::from(t.acceptor.clone())),
                path: self.path.clone(),
            })))
        })
    }
}

// ---------------------------------------------------------------- ws

async fn ws_io<S>(ws: tokio_tungstenite::WebSocketStream<S>) -> BoxIo
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let (mut sink, mut stream) = ws.split();
    let (a, b) = tokio::io::duplex(128 * 1024);
    let (mut pr, mut pw) = tokio::io::split(b);

    // plaintext -> ws binary frames (read side of the duplex pipe)
    tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match pr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if sink.send(Message::Binary(buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = sink.close().await;
    });

    // ws binary frames -> plaintext (write side of the duplex pipe)
    tokio::spawn(async move {
        loop {
            match stream.next().await {
                Some(Ok(Message::Binary(b))) => {
                    if pw.write_all(&b).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            }
        }
    });

    BoxIo::new(a)
}

pub struct WsTransport {
    path: String,
}

struct WsL(TcpListener);

impl ListenerInner for WsL {
    fn accept<'a>(&'a mut self) -> BoxFuture<'a, io::Result<BoxIo>> {
        Box::pin(async move {
            let (s, _) = self.0.accept().await?;
            let _ = s.set_nodelay(true);
            let ws = tokio_tungstenite::accept_async(s)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("ws accept: {e}")))?;
            Ok(ws_io(ws).await)
        })
    }
}

impl WsTransport {
    pub fn new(cfg: &Config) -> Self {
        WsTransport {
            path: if cfg.ws_path.trim().is_empty() {
                "/".to_string()
            } else {
                cfg.ws_path.trim().to_string()
            },
        }
    }
}

impl Transport for WsTransport {
    fn name(&self) -> &'static str {
        "ws"
    }
    fn dial<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<BoxIo>> {
        Box::pin(async move {
            let url = format!("ws://{}{}", addr, self.path);
            let (ws, _resp) = tokio_tungstenite::connect_async(url.as_str())
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("ws connect: {e}")))?;
            Ok(ws_io(ws).await)
        })
    }
    fn listen<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<Listener>> {
        Box::pin(async move {
            let l = bind_tcp(addr).await?;
            Ok(Listener(Box::new(WsL(l))))
        })
    }
}

// ---------------------------------------------------------------- kcp

/// Resolve "host:port" / "ip:port" to a SocketAddr (UDP transports need one).
async fn resolve_udp(addr: &str) -> io::Result<SocketAddr> {
    let mut it = tokio::net::lookup_host(addr).await.map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("resolve {addr}: {e}"),
        )
    })?;
    it.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("resolve {addr}: no address"),
        )
    })
}

fn kcp_config() -> kcp_tokio::KcpConfig {
    // Low-latency defaults: nodelay (fast_mode), stream framing, bounded
    // window + MTU so a session stays small under the Resource Governor.
    kcp_tokio::KcpConfig::default()
        .fast_mode()
        .stream_mode(true)
        .mtu(1200)
        .window_size(64, 128)
        .connect_timeout(Duration::from_secs(5))
        .keep_alive(Some(Duration::from_secs(15)))
}

pub struct KcpTransport;

struct KcpL {
    listener: kcp_tokio::KcpListener,
}

impl ListenerInner for KcpL {
    fn accept<'a>(&'a mut self) -> BoxFuture<'a, io::Result<BoxIo>> {
        Box::pin(async move {
            let (s, _peer) = self.listener.accept().await.map_err(|e| {
                io::Error::new(io::ErrorKind::Other, format!("kcp accept: {e}"))
            })?;
            Ok(BoxIo::new(s))
        })
    }
}

impl Transport for KcpTransport {
    fn name(&self) -> &'static str {
        "kcp"
    }
    fn dial<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<BoxIo>> {
        Box::pin(async move {
            let sa = resolve_udp(addr).await?;
            let s = kcp_tokio::KcpStream::connect(sa, kcp_config())
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("kcp connect: {e}")))?;
            Ok(BoxIo::new(s))
        })
    }
    fn listen<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<Listener>> {
        Box::pin(async move {
            let sa: SocketAddr = addr.parse().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("kcp listen addr: {addr}"),
                )
            })?;
            let l = kcp_tokio::KcpListener::bind(sa, kcp_config())
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("kcp bind: {e}")))?;
            Ok(Listener(Box::new(KcpL { listener: l })))
        })
    }
}

// ---------------------------------------------------------------- quic

const QUIC_ALPN: &[u8] = b"jooony-quic";

fn quic_transport_cfg() -> quinn::TransportConfig {
    // Bounded for the Resource Governor: <=8 bidi streams per connection, no
    // uni streams, 30 s idle timeout.
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_bidi_streams(8u32.into());
    t.max_concurrent_uni_streams(0u32.into());
    if let Ok(idle) = Duration::from_secs(30).try_into() {
        t.max_idle_timeout(Some(idle));
    }
    t
}

pub struct QuicTransport {
    sni: String,
    server_config: quinn::ServerConfig,
    client_config: quinn::ClientConfig,
}

struct QuicStream {
    _endpoint: quinn::Endpoint,
    _conn: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Fully qualified: quinn's inherent poll_read has a different error type.
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Fully qualified: quinn's inherent poll_write returns quinn::WriteError.
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

struct QuicL {
    endpoint: quinn::Endpoint,
}

impl ListenerInner for QuicL {
    fn accept<'a>(&'a mut self) -> BoxFuture<'a, io::Result<BoxIo>> {
        Box::pin(async move {
            let incoming = self.endpoint.accept().await.ok_or_else(|| {
                io::Error::new(io::ErrorKind::Other, "quic endpoint closed")
            })?;
            let conn = incoming.await.map_err(|e| {
                io::Error::new(io::ErrorKind::Other, format!("quic accept: {e}"))
            })?;
            let (send, recv) = conn.accept_bi().await.map_err(|e| {
                io::Error::new(io::ErrorKind::Other, format!("quic accept_bi: {e}"))
            })?;
            Ok(BoxIo::new(QuicStream {
                _endpoint: self.endpoint.clone(),
                _conn: conn,
                send,
                recv,
            }))
        })
    }
}

impl QuicTransport {
    pub fn new(cfg: &Config) -> Result<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let sni = if cfg.sni.trim().is_empty() {
            "localhost".to_string()
        } else {
            cfg.sni.trim().to_string()
        };
        // Server cert: provided PEM pair, else ephemeral self-signed. Inner
        // Noise IK remains the real identity check.
        let (certs, key) = if !cfg.tls_cert.trim().is_empty() && !cfg.tls_key.trim().is_empty() {
            load_cert_key(cfg.tls_cert.trim(), cfg.tls_key.trim())?
        } else {
            let ck = rcgen::generate_simple_self_signed(vec![sni.clone(), "localhost".to_string()])
                .context("quic self-signed cert")?;
            let cert = ck.cert.der().clone();
            let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.key_pair.serialize_der().into());
            (vec![cert], key)
        };
        let mut sc = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("quic server config")?;
        sc.alpn_protocols = vec![QUIC_ALPN.to_vec()];
        let qsc = quinn::crypto::rustls::QuicServerConfig::try_from(sc)
            .map_err(|e| anyhow::anyhow!("quic server config: {e}"))?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(qsc));
        server_config.transport = Arc::new(quic_transport_cfg());

        // Client: accept any cert (Noise authenticates) + matching ALPN.
        let provider = rustls::crypto::ring::default_provider();
        let mut cc = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny { provider }))
            .with_no_client_auth();
        cc.alpn_protocols = vec![QUIC_ALPN.to_vec()];
        let qcc = quinn::crypto::rustls::QuicClientConfig::try_from(cc)
            .map_err(|e| anyhow::anyhow!("quic client config: {e}"))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(qcc));
        client_config.transport_config(Arc::new(quic_transport_cfg()));

        Ok(QuicTransport {
            sni,
            server_config,
            client_config,
        })
    }
}

impl Transport for QuicTransport {
    fn name(&self) -> &'static str {
        "quic"
    }
    fn dial<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<BoxIo>> {
        Box::pin(async move {
            let sa = resolve_udp(addr).await?;
            let bind: SocketAddr = if sa.is_ipv4() {
                "0.0.0.0:0".parse().unwrap()
            } else {
                "[::]:0".parse().unwrap()
            };
            let mut endpoint = quinn::Endpoint::client(bind).map_err(|e| {
                io::Error::new(io::ErrorKind::Other, format!("quic endpoint: {e}"))
            })?;
            endpoint.set_default_client_config(self.client_config.clone());
            let conn = endpoint
                .connect(sa, &self.sni)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("quic connect: {e}")))?
                .await
                .map_err(|e| {
                    io::Error::new(io::ErrorKind::Other, format!("quic handshake: {e}"))
                })?;
            let (send, recv) = conn.open_bi().await.map_err(|e| {
                io::Error::new(io::ErrorKind::Other, format!("quic open_bi: {e}"))
            })?;
            Ok(BoxIo::new(QuicStream {
                _endpoint: endpoint,
                _conn: conn,
                send,
                recv,
            }))
        })
    }
    fn listen<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<Listener>> {
        Box::pin(async move {
            let sa: SocketAddr = addr.parse().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("quic listen addr: {addr}"),
                )
            })?;
            let endpoint = quinn::Endpoint::server(self.server_config.clone(), sa).map_err(|e| {
                io::Error::new(io::ErrorKind::Other, format!("quic server bind: {e}"))
            })?;
            Ok(Listener(Box::new(QuicL { endpoint })))
        })
    }
}

// ---------------------------------------------------------------- auto

pub struct AutoTransport {
    pub chain: Vec<Arc<dyn Transport>>,
    /// The inner transport that last established a session (real value from
    /// `dial()`). Set on every successful dial, cleared on total failure.
    pub active: std::sync::Mutex<Option<usize>>,
}

impl Transport for AutoTransport {
    fn name(&self) -> &'static str {
        "auto"
    }
    fn active(&self) -> Option<&'static str> {
        let g = self.active.lock().unwrap_or_else(|e| e.into_inner());
        match *g {
            Some(i) => self.chain.get(i).map(|t| t.name()),
            // listener side with `auto` serves on chain[0] (see listen())
            None => self.chain.first().map(|t| t.name()),
        }
    }
    fn dial<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<BoxIo>> {
        Box::pin(async move {
            let mut last = io::Error::new(io::ErrorKind::Other, "empty transport chain");
            for (i, t) in self.chain.iter().enumerate() {
                match t.dial(addr).await {
                    Ok(io) => {
                        let mut g = self.active.lock().unwrap_or_else(|e| e.into_inner());
                        *g = Some(i);
                        return Ok(io);
                    }
                    Err(e) => {
                        last = io::Error::new(e.kind(), format!("{}: {}", t.name(), e));
                    }
                }
            }
            Err(last)
        })
    }
    fn listen<'a>(&'a self, addr: &'a str) -> BoxFuture<'a, io::Result<Listener>> {
        Box::pin(async move {
            match self.chain.first() {
                Some(t) => t.listen(addr).await,
                None => Err(io::Error::new(io::ErrorKind::Other, "empty transport chain")),
            }
        })
    }
}

// ---------------------------------------------------------------- builder

pub fn build(cfg: &Config, names: &[String]) -> Result<Arc<dyn Transport>> {
    let mut chain: Vec<Arc<dyn Transport>> = Vec::new();
    for n in names {
        let t: Arc<dyn Transport> = match n.as_str() {
            "tcp" => Arc::new(TcpTransport),
            "tls" => Arc::new(TlsTransport::new(cfg)?),
            "httpupgrade" | "httpupgrade_tls" => Arc::new(HttpUpgrade::new(cfg)?),
            "ws" => Arc::new(WsTransport::new(cfg)),
            "kcp" => Arc::new(KcpTransport),
            "quic" => Arc::new(QuicTransport::new(cfg)?),
            other => bail!("unknown transport '{other}'"),
        };
        chain.push(t);
    }
    if chain.is_empty() {
        bail!("no transport configured");
    }
    if chain.len() == 1 {
        Ok(chain.remove(0))
    } else {
        Ok(Arc::new(AutoTransport { chain, active: std::sync::Mutex::new(None) }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6455 §1.3 example.
    #[test]
    fn ws_accept_matches_rfc6455_vector() {
        let head = "GET /jooony HTTP/1.1\r\nHost: cdn.example.com\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        assert_eq!(
            ws_accept(head),
            "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
        );
        // case-insensitive header name, and absent key -> empty suffix
        let lower = "GET / HTTP/1.1\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        assert!(ws_accept(lower).starts_with("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        assert_eq!(ws_accept("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), "");
    }

    /// Cloudflare waits for HTTP/1.1 101 before sending Noise msg1: the
    /// listener must answer immediately after reading the upgrade request,
    /// having received zero Noise bytes. Wrong-path probes are dropped.
    #[tokio::test]
    async fn httpupgrade_tls_sends_101_before_noise_msg1() {
        use crate::config::Config;
        use rand::RngCore;
        use std::sync::Arc;
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::TlsConnector;

        let (private, public) = crate::secure::keypair().unwrap();
        let cfg = Config {
            role: "exit".to_string(),
            mode: "direct".to_string(),
            transport: "httpupgrade".to_string(),
            chain: Vec::new(),
            profile: "adaptive".to_string(),
            listen: "".to_string(),
            peer: "".to_string(),
            key: crate::secure::b64(&private),
            peer_key: crate::secure::b64(&public),
            psk: "".to_string(),
            fwd_ports: "".to_string(),
            fwd_listen: "0.0.0.0".to_string(),
            sni: "localhost".to_string(),
            ws_path: "/jooony".to_string(),
            alpn: "http/1.1".to_string(),
            tls_cert: "".to_string(),
            tls_key: "".to_string(),
            httpupgrade_tls: true,
            tls: false,
            protocol: "tcp".to_string(),
            health_listen: "".to_string(),
            state_dir: "".to_string(),
            stripe_lanes: 0,
            ratio_balance: false,
            target_rx_ratio: 1.0,
            ratio_cap_mb_per_hour: 0,
            peer_v6: "".to_string(),
            listen_v6: "".to_string(),
            overrides: Default::default(),
        };
        let t = HttpUpgrade::new(&cfg).unwrap();

        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let addr = format!("127.0.0.1:{port}");

        let listener = Arc::new(tokio::sync::Mutex::new(t.listen(&addr).await.unwrap()));

        // Connection 1: valid upgrade — 101 must arrive before any Noise bytes.
        let l1 = listener.clone();
        let accepted1 = tokio::spawn(async move {
            let mut l = l1.lock().await;
            l.accept().await
        });
        let tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let provider = rustls::crypto::ring::default_provider();
        let cc = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny { provider }))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(cc));
        let mut io = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                tcp,
            )
            .await
            .unwrap();

        let mut keyb = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut keyb);
        let kb = crate::secure::b64(&keyb);
        let req = format!(
            "GET /jooony HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {kb}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        io.write_all(req.as_bytes()).await.unwrap();

        let mut rd = tokio::io::BufReader::new(io);
        let mut head = String::new();
        for _ in 0..64 {
            let mut line = String::new();
            if rd.read_line(&mut line).await.unwrap() == 0 {
                break;
            }
            head.push_str(&line);
            if head.ends_with("\r\n\r\n") {
                break;
            }
        }
        assert!(
            head.lines().next().unwrap_or_default().contains(" 101 "),
            "101 must be sent before any Noise msg1, got: {head}"
        );
        assert!(head.contains("Sec-WebSocket-Accept:"));
        assert!(accepted1.await.unwrap().is_ok());

        // Connection 2: wrong path — silent drop, no 101, connection closed.
        let l2 = listener.clone();
        let accepted2 = tokio::spawn(async move {
            let mut l = l2.lock().await;
            l.accept().await
        });
        let tcp2 = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let mut io2 = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                tcp2,
            )
            .await
            .unwrap();
        let bad = "GET /nope HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dropped\r\nSec-WebSocket-Version: 13\r\n\r\n";
        io2.write_all(bad.as_bytes()).await.unwrap();
        let mut buf = [0u8; 128];
        // Dropping the TLS stream without close_notify surfaces as
        // UnexpectedEof on the dialer — still a silent drop: zero bytes, no 101.
        let n = match io2.read(&mut buf).await {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => 0,
            Err(e) => panic!("wrong-path probe must be dropped silently, got: {e}"),
        };
        assert_eq!(n, 0, "wrong-path probe must not receive a 101");
        assert!(accepted2.await.unwrap().is_err());
    }

    /// KCP transport: real loopback UDP roundtrip through the transport layer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn kcp_loopback_roundtrip() {
        let tr = KcpTransport;
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let addr = format!("127.0.0.1:{port}");
        let mut listener = tr.listen(&addr).await.unwrap();
        let server = tokio::spawn(async move {
            let mut io = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = io.read(&mut buf).await.unwrap();
            io.write_all(&buf[..n]).await.unwrap();
            io.flush().await.unwrap();
        });
        let client = tokio::spawn(async move {
            let mut io = tr.dial(&addr).await.unwrap();
            io.write_all(b"hello-kcp").await.unwrap();
            io.flush().await.unwrap();
            let mut buf = [0u8; 64];
            let n = io.read(&mut buf).await.unwrap();
            buf[..n].to_vec()
        });
        let got = tokio::time::timeout(Duration::from_secs(15), client)
            .await
            .expect("kcp timed out")
            .unwrap();
        assert_eq!(&got, b"hello-kcp");
        let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
    }

    /// QUIC transport: real loopback UDP roundtrip (quinn + rustls ring).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_loopback_roundtrip() {
        let (private, public) = crate::secure::keypair().unwrap();
        let cfg: Config = serde_json::from_value(serde_json::json!({
            "role": "exit", "mode": "direct", "transport": "quic",
            "listen": "127.0.0.1:1", "peer": "",
            "key": crate::secure::b64(&private),
            "peer_key": crate::secure::b64(&public),
            "sni": "localhost"
        }))
        .unwrap();
        let tr = QuicTransport::new(&cfg).unwrap();
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let addr = format!("127.0.0.1:{port}");
        let mut listener = tr.listen(&addr).await.unwrap();
        let server = tokio::spawn(async move {
            let mut io = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = io.read(&mut buf).await.unwrap();
            io.write_all(&buf[..n]).await.unwrap();
            io.flush().await.unwrap();
            // graceful FIN + keep the connection alive until the peer reads
            let _ = io.shutdown().await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        });
        let client = tokio::spawn(async move {
            let mut io = tr.dial(&addr).await.unwrap();
            io.write_all(b"hello-quic").await.unwrap();
            io.flush().await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 64];
            while got.len() < b"hello-quic".len() {
                let n = io.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            got
        });
        let got = tokio::time::timeout(Duration::from_secs(15), client)
            .await
            .expect("quic timed out")
            .unwrap();
        assert_eq!(&got, b"hello-quic");
        let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
    }
}
