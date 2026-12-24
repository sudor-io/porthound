//! The only place that opens sockets. Scope, limits and timeouts are enforced here,
//! so no module or template can go around them.
use crate::model::{Proto, Target};
use anyhow::{Result, anyhow, bail};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use tokio_rustls::rustls;

/// Nothing we read from a server may be larger than this.
pub const MAX_READ: usize = 1 << 20;

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub struct Net {
    allowed: HashSet<(IpAddr, u16, Proto)>,
    timeout: Duration,
    global: Arc<Semaphore>,
    per_host: Mutex<HashMap<IpAddr, Arc<Semaphore>>>,
    host_limit: usize,
    pub connections: AtomicU64,
}

pub struct Permits(
    #[allow(dead_code)] OwnedSemaphorePermit,
    #[allow(dead_code)] OwnedSemaphorePermit,
);

impl Net {
    pub fn new(targets: &[Target], timeout: Duration, global: usize, host_limit: usize) -> Self {
        Net {
            allowed: targets.iter().map(|t| (t.ip, t.port, t.proto)).collect(),
            timeout,
            global: Arc::new(Semaphore::new(global.max(1))),
            per_host: Mutex::new(HashMap::new()),
            host_limit: host_limit.max(1),
            connections: AtomicU64::new(0),
        }
    }

    pub fn in_scope(&self, ip: IpAddr, port: u16) -> bool {
        self.allowed.contains(&(ip, port, Proto::Tcp))
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Callers must drop a connection before opening the next one. Otherwise ports that
    /// each hold one and wait for another can lock up a host. The lab test checks this
    /// by running with a limit of one.
    async fn permits(&self, ip: IpAddr, port: u16, proto: Proto) -> Result<Permits> {
        if !self.allowed.contains(&(ip, port, proto)) {
            bail!("{ip}:{port}/{proto} is not in scope");
        }
        let host = self
            .per_host
            .lock()
            .unwrap()
            .entry(ip)
            .or_insert_with(|| Arc::new(Semaphore::new(self.host_limit)))
            .clone();
        // Host first: a busy host must not hold global slots while it waits.
        let h = host.acquire_owned().await?;
        let g = self.global.clone().acquire_owned().await?;
        self.connections.fetch_add(1, Ordering::Relaxed);
        Ok(Permits(g, h))
    }

    pub async fn tcp(&self, ip: IpAddr, port: u16) -> Result<Conn> {
        let p = self.permits(ip, port, Proto::Tcp).await?;
        let s = timeout(self.timeout, TcpStream::connect(SocketAddr::new(ip, port)))
            .await
            .map_err(|_| anyhow!("connect timed out"))?
            .map_err(|e| anyhow!("connect failed: {e}"))?;
        let _ = s.set_nodelay(true);
        Ok(Conn {
            s: Box::new(s),
            to: self.timeout,
            buf: vec![],
            certs: vec![],
            tls13: false,
            _p: p,
        })
    }

    /// Send one datagram, wait for one reply. Retries once, because UDP drops packets.
    pub async fn udp(&self, ip: IpAddr, port: u16, data: &[u8]) -> Result<Vec<u8>> {
        let _p = self.permits(ip, port, Proto::Udp).await?;
        let bind: SocketAddr = if ip.is_ipv4() {
            "0.0.0.0:0".parse()?
        } else {
            "[::]:0".parse()?
        };
        let s = UdpSocket::bind(bind).await?;
        s.connect(SocketAddr::new(ip, port)).await?;
        let mut buf = vec![0u8; 65535];
        for _ in 0..2 {
            s.send(data).await?;
            match timeout(self.timeout, s.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                Ok(Err(e)) => bail!("udp: {e}"),
                Err(_) => {}
            }
        }
        bail!("no udp reply")
    }
}

pub struct Conn {
    s: Box<dyn Stream>,
    to: Duration,
    buf: Vec<u8>,
    /// Certificate chain, when this is a TLS connection.
    pub certs: Vec<Vec<u8>>,
    /// The server chose TLS 1.3 for this connection.
    pub tls13: bool,
    _p: Permits,
}

impl Conn {
    pub async fn send(&mut self, d: &[u8]) -> Result<()> {
        timeout(self.to, async {
            self.s.write_all(d).await?;
            self.s.flush().await
        })
        .await
        .map_err(|_| anyhow!("write timed out"))??;
        Ok(())
    }

    /// One read. Empty means the server closed the connection.
    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        let t = self.to;
        self.recv_in(t).await
    }

    pub async fn recv_in(&mut self, t: Duration) -> Result<Vec<u8>> {
        if !self.buf.is_empty() {
            return Ok(std::mem::take(&mut self.buf));
        }
        let mut b = vec![0u8; 16384];
        let n = timeout(t, self.s.read(&mut b))
            .await
            .map_err(|_| anyhow!("no reply (timed out)"))??;
        b.truncate(n);
        Ok(b)
    }

    pub async fn exact(&mut self, n: usize) -> Result<Vec<u8>> {
        if n > MAX_READ {
            bail!("reply too large ({n} bytes)");
        }
        let to = self.to;
        let mut out = std::mem::take(&mut self.buf);
        if out.len() >= n {
            self.buf = out.split_off(n);
            return Ok(out);
        }
        let have = out.len();
        out.resize(n, 0);
        timeout(to, self.s.read_exact(&mut out[have..]))
            .await
            .map_err(|_| anyhow!("no reply (timed out)"))?
            .map_err(|_| anyhow!("connection closed early"))?;
        Ok(out)
    }

    pub async fn line(&mut self) -> Result<String> {
        let end = tokio::time::Instant::now() + self.to;
        loop {
            if let Some(i) = self.buf.iter().position(|&b| b == b'\n') {
                let rest = self.buf.split_off(i + 1);
                let l = std::mem::replace(&mut self.buf, rest);
                return Ok(String::from_utf8_lossy(&l)
                    .trim_end_matches(['\r', '\n'])
                    .to_string());
            }
            if self.buf.len() > 16384 {
                bail!("line too long");
            }
            let left = end.saturating_duration_since(tokio::time::Instant::now());
            let have = std::mem::take(&mut self.buf);
            let r = self.recv_in(left).await;
            self.buf = have;
            let more = r?;
            if more.is_empty() {
                bail!("connection closed early");
            }
            self.buf.extend(more);
        }
    }

    /// Read until the server goes quiet, closes, or `max` bytes arrive.
    pub async fn drain(&mut self, first: Duration, quiet: Duration, max: usize) -> Vec<u8> {
        let end = tokio::time::Instant::now() + self.to * 2;
        let mut out = vec![];
        let mut wait = first;
        while out.len() < max.min(MAX_READ) {
            let left = end.saturating_duration_since(tokio::time::Instant::now());
            match self.recv_in(wait.min(left)).await {
                Ok(b) if !b.is_empty() => out.extend(b),
                _ => break,
            }
            wait = quiet;
        }
        out
    }

    /// Send, then collect the whole reply.
    pub async fn ask(&mut self, d: &[u8]) -> Result<Vec<u8>> {
        self.send(d).await?;
        let r = self.drain(self.to, Duration::from_millis(250), 65536).await;
        if r.is_empty() {
            bail!("no reply");
        }
        Ok(r)
    }

    /// Start TLS. Certificates are recorded, not trusted: judging them is a check's job.
    pub async fn tls(self, name: &str) -> Result<Conn> {
        use rustls::pki_types::ServerName;
        let sn = ServerName::try_from(name.to_string())
            .or_else(|_| ServerName::try_from("localhost".to_string()))?;
        let c = tokio_rustls::TlsConnector::from(tls_config());
        let s = timeout(self.to, c.connect(sn, self.s))
            .await
            .map_err(|_| anyhow!("TLS timed out"))?
            .map_err(|e| anyhow!("TLS failed: {e}"))?;
        let tls13 = s.get_ref().1.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
        let certs = s
            .get_ref()
            .1
            .peer_certificates()
            .unwrap_or_default()
            .iter()
            .map(|c| c.as_ref().to_vec())
            .collect();
        Ok(Conn {
            s: Box::new(s),
            to: self.to,
            buf: vec![],
            certs,
            tls13,
            _p: self._p,
        })
    }

    /// Hand the socket to another library, keeping the limits in force.
    pub fn into_parts(self) -> (Box<dyn Stream>, Permits) {
        (self.s, self._p)
    }
}

fn tls_config() -> Arc<rustls::ClientConfig> {
    static C: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        // Post-quantum key exchange does not matter here: no secret is ever sent.
        #[allow(deprecated)]
        let p = Arc::new(rustls::crypto::ring::default_provider());
        let schemes = p.signature_verification_algorithms.supported_schemes();
        Arc::new(
            rustls::ClientConfig::builder_with_provider(p)
                .with_safe_default_protocol_versions()
                .expect("static TLS config")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAny(schemes)))
                .with_no_client_auth(),
        )
    })
    .clone()
}

/// A scanner must be able to talk to servers with bad certificates.
#[derive(Debug)]
struct AcceptAny(Vec<rustls::SignatureScheme>);

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.clone()
    }
}
