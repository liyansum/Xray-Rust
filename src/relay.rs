use crate::{
    config::{Controller, Limits},
    mux::Stream,
    route::{Addr, Policy, Router, Target, Via},
    sniff,
    udp::Associations,
    users::User,
    vision::{Input, Output, Reader, Writer},
};
use anyhow::{Context as _, Result, bail};
use arc_swap::ArcSwap;
use shadowsocks::ProxyClientStream;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
    time::timeout,
};

pub struct Service {
    pub router: Arc<Router>,
    pub limits: Limits,
    pub ctrl: Controller,
    pub policy: ArcSwap<Policy>,
    pub xudp: Associations,
}
#[derive(Clone)]
pub struct Session {
    pub service: Arc<Service>,
    pub user: Arc<User>,
    pub source: SocketAddr,
}
impl Session {
    pub fn idle(&self) -> Duration {
        self.service.limits.idle()
    }
    pub async fn route(&self, addr: Addr, protocol: &str, udp: bool) -> Result<Target> {
        self.service
            .router
            .route(
                &self.service.policy.load_full(),
                self.source,
                addr,
                protocol,
                udp,
            )
            .await
    }
}

pub struct Activity {
    started: tokio::time::Instant,
    last: AtomicU64,
}
impl Default for Activity {
    fn default() -> Self {
        Self {
            started: tokio::time::Instant::now(),
            last: AtomicU64::new(0),
        }
    }
}
impl Activity {
    pub fn mark(&self) {
        self.last
            .store(self.started.elapsed().as_millis() as u64, Relaxed);
    }
    pub async fn expired(&self, idle: Duration) {
        loop {
            let prev = self.last.load(Relaxed);
            tokio::time::sleep_until(self.started + Duration::from_millis(prev) + idle).await;
            if self.last.load(Relaxed) == prev {
                return;
            }
        }
    }
}
pub enum Sink {
    Single(Writer),
    Stream(Stream),
}
impl Sink {
    pub async fn send(&mut self, data: &[u8]) -> Result<()> {
        match self {
            Self::Single(w) => w.send(data).await,
            Self::Stream(s) => s.send(data).await,
        }
    }
    pub async fn ready(&mut self) -> Result<()> {
        if let Self::Stream(s) = self {
            s.ready().await?
        }
        Ok(())
    }
    fn direct(&self) -> Option<&TcpStream> {
        match self {
            Self::Single(w) => w.direct(),
            _ => None,
        }
    }
    async fn shutdown(&mut self) {
        if let Self::Single(w) = self {
            let _ = w.shutdown().await;
        }
    }
}
async fn dial(addresses: &[SocketAddr], bind: Option<IpAddr>) -> Result<TcpStream> {
    let mut last = None;
    for addr in addresses {
        let connection = async {
            if let Some(ip) = bind {
                let socket = if ip.is_ipv4() {
                    TcpSocket::new_v4()?
                } else {
                    TcpSocket::new_v6()?
                };
                socket.bind((ip, 0).into())?;
                socket.connect(*addr).await
            } else {
                TcpStream::connect(*addr).await
            }
        };
        match timeout(Duration::from_secs(5), connection).await {
            Ok(Ok(socket)) => {
                socket.set_nodelay(true)?;
                return Ok(socket);
            }
            Ok(Err(e)) => last = Some(e),
            Err(_) => last = Some(io::ErrorKind::TimedOut.into()),
        }
    }
    Err(last
        .unwrap_or(io::ErrorKind::AddrNotAvailable.into())
        .into())
}
enum Remote {
    Raw(TcpStream),
    Wrapped(Input, Output),
}
impl Remote {
    async fn open(target: Target) -> Result<Self> {
        match target.via.as_ref() {
            Via::Direct { bind, .. } => Ok(Self::Raw(dial(&target.addresses, *bind).await?)),
            Via::Shadowsocks(ctx, server) => {
                let mut proxy =
                    ProxyClientStream::connect(ctx.clone(), server, target.addr).await?;
                // The Shadowsocks address must also be sent for server-first protocols.
                let _ = proxy.write(&[]).await?;
                let (r, w) = tokio::io::split(proxy);
                Ok(Self::Wrapped(Box::new(r), Box::new(w)))
            }
            Via::Block => bail!("blocked"),
        }
    }
}
async fn peek(reader: &mut Reader) -> Result<Vec<u8>> {
    let mut data = Vec::with_capacity(2048);
    let result = timeout(Duration::from_millis(150), async {
        while data.len() < 16384 && sniff::incomplete(&data) {
            if reader.read_buf(&mut data).await? == 0 {
                break;
            }
        }
        io::Result::Ok(())
    })
    .await;
    if let Ok(result) = result {
        result?
    }
    Ok(data)
}
pub async fn tcp(
    ctx: &Session,
    mut addr: Addr,
    mut reader: Reader,
    writer: &mut Sink,
) -> Result<()> {
    let mut protocol = "";
    let initial = if ctx.service.ctrl.disable_sniffing {
        vec![]
    } else {
        let data = peek(&mut reader).await?;
        (addr, protocol) = sniff::inspect(addr, &data);
        data
    };
    let remote = timeout(ctx.idle(), async {
        Remote::open(ctx.route(addr, protocol, false).await?).await
    })
    .await??;
    writer.ready().await?;
    let limits = ctx.service.limits;
    let meter = &ctx.user.meter;
    let activity = Activity::default();
    let mut plain;
    let mut encrypted;
    let (rx, tx, raw): (
        &mut (dyn AsyncRead + Send + Unpin),
        &mut (dyn AsyncWrite + Send + Unpin),
        _,
    ) = match remote {
        Remote::Raw(socket) => {
            // A duplicate is needed only for the Vision splice path.
            let descriptor = if reader.is_vision() {
                duplicate(&socket).ok()
            } else {
                None
            };
            plain = socket.into_split();
            (&mut plain.0, &mut plain.1, descriptor)
        }
        Remote::Wrapped(r, w) => {
            encrypted = (r, w);
            (&mut encrypted.0, &mut encrypted.1, None)
        }
    };
    let max = (limits.buffer_size.clamp(4, 64) * 1024).min(65535);
    let upload = async {
        if !initial.is_empty() {
            tx.write_all(&initial).await?;
            meter.up.fetch_add(initial.len() as u64, Relaxed);
            activity.mark();
        }
        drop(initial);
        let mut buffer = vec![0; 4096];
        loop {
            if let (Some(a), Some(b)) = (reader.direct(), raw.as_ref())
                && splice(a, b, &meter.up, &activity).await?
            {
                break;
            }
            let n = reader.read(&mut buffer).await?;
            if n == 0 {
                break;
            }
            tx.write_all(&buffer[..n]).await?;
            meter.up.fetch_add(n as u64, Relaxed);
            activity.mark();
            if n == buffer.len() && n < max {
                buffer.resize((n * 4).min(max), 0)
            }
        }
        tx.shutdown().await?;
        Result::<()>::Ok(())
    };
    let download = async {
        let mut buffer = vec![0; 4096];
        loop {
            if let (Some(a), Some(b)) = (raw.as_ref(), writer.direct())
                && splice(a, b, &meter.down, &activity).await?
            {
                break;
            }
            let n = rx.read(&mut buffer).await?;
            if n == 0 {
                break;
            }
            writer.send(&buffer[..n]).await?;
            meter.down.fetch_add(n as u64, Relaxed);
            activity.mark();
            if n == buffer.len() && n < max {
                buffer.resize((n * 4).min(max), 0)
            }
        }
        writer.shutdown().await;
        Result::<()>::Ok(())
    };
    run_pair(limits, &activity, upload, download).await
}
pub fn duplicate(socket: &TcpStream) -> io::Result<TcpStream> {
    TcpStream::from_std(socket2::SockRef::from(socket).try_clone()?.into())
}
pub async fn run_pair(
    limits: Limits,
    activity: &Activity,
    up: impl Future<Output = Result<()>>,
    down: impl Future<Output = Result<()>>,
) -> Result<()> {
    tokio::pin!(up, down);
    tokio::select! {
        res=&mut up=>{res?;if limits.downlink_only>0{timeout(Duration::from_secs(limits.downlink_only),down).await.context("downlink timeout")??}},
        res=&mut down=>{res?;if limits.uplink_only>0{timeout(Duration::from_secs(limits.uplink_only),up).await.context("uplink timeout")??}},
        _=activity.expired(limits.idle())=>bail!("idle timeout"),
    }
    Ok(())
}
#[cfg(target_os = "linux")]
async fn splice(
    from: &TcpStream,
    to: &TcpStream,
    bytes: &AtomicU64,
    activity: &Activity,
) -> io::Result<bool> {
    use rustix::pipe::{PipeFlags, SpliceFlags, pipe_with, splice};
    use tokio::io::Interest;
    let Ok((r, w)) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC) else {
        return Ok(false);
    };
    let flags = SpliceFlags::NONBLOCK | SpliceFlags::MOVE;
    loop {
        let n = from
            .async_io(Interest::READABLE, || {
                Ok(splice(from, None, &w, None, 65536, flags)?)
            })
            .await;
        let mut left = match n {
            Ok(0) => return Ok(true),
            Ok(n) => n,
            Err(e)
                if e.kind() == io::ErrorKind::InvalidInput
                    || e.kind() == io::ErrorKind::Unsupported =>
            {
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        while left > 0 {
            let n = to
                .async_io(Interest::WRITABLE, || {
                    Ok(splice(&r, None, to, None, left, flags)?)
                })
                .await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            bytes.fetch_add(n as u64, Relaxed);
            activity.mark();
            left -= n;
        }
        tokio::task::consume_budget().await;
    }
}
#[cfg(not(target_os = "linux"))]
async fn splice(
    _from: &TcpStream,
    _to: &TcpStream,
    _bytes: &AtomicU64,
    _activity: &Activity,
) -> io::Result<bool> {
    Ok(false)
}
