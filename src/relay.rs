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
use futures_util::{StreamExt, stream::FuturesUnordered};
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
    pub fn last_seen(&self) -> tokio::time::Instant {
        self.started + Duration::from_millis(self.last.load(Relaxed))
    }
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
    // An AnyTLS peer may close its stream while its upload is still draining.
    // Suppressed replies must not contribute to downstream billing.
    pub async fn send(&mut self, data: &[u8]) -> Result<bool> {
        match self {
            Self::Single(w) => w.send(data).await.map(|_| true),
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
const DIAL_DELAY: Duration = Duration::from_millis(250);
const DIAL_PARALLELISM: usize = 3;

async fn connect(addr: SocketAddr, bind: Option<IpAddr>) -> io::Result<TcpStream> {
    let attempt = async {
        if let Some(ip) = bind {
            let socket = if ip.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            socket.bind((ip, 0).into())?;
            socket.connect(addr).await
        } else {
            TcpStream::connect(addr).await
        }
    };
    let socket = timeout(Duration::from_secs(5), attempt).await??;
    socket.set_nodelay(true)?;
    Ok(socket)
}

// Routing groups addresses by family, preferred first. Interleave TCP only.
// Preserve the order within each family and drain either one if the other runs out.
fn dial_order(addresses: &[SocketAddr]) -> impl Iterator<Item = SocketAddr> + '_ {
    let prefer_v4 = addresses.first().is_some_and(SocketAddr::is_ipv4);
    let split = addresses.partition_point(|a| a.is_ipv4() == prefer_v4);
    let (primary, other) = addresses.split_at(split);
    let (mut primary, mut other) = (primary.iter(), other.iter());
    let mut slot = 0;
    std::iter::from_fn(move || {
        slot = (slot + 1) % 3;
        if slot == 0 {
            other.next().or_else(|| primary.next())
        } else {
            primary.next().or_else(|| other.next())
        }
    })
    .copied()
}

async fn dial<T, F: Future<Output = io::Result<T>>>(
    addresses: &[SocketAddr],
    attempt: impl Fn(SocketAddr) -> F,
) -> io::Result<T> {
    if let [addr] = addresses {
        return attempt(*addr).await;
    }
    let mut queue = dial_order(addresses).peekable();
    let mut pending = FuturesUnordered::new();
    let mut last = io::ErrorKind::AddrNotAvailable.into();
    loop {
        if let Some(addr) = queue.next() {
            pending.push(attempt(addr));
        }
        let can_add = pending.len() < DIAL_PARALLELISM && queue.peek().is_some();
        // Prefer an already completed connect over starting an extra handshake.
        // Failure frees a slot immediately. Returning drops all other sockets.
        tokio::select! {
            biased;
            result = pending.next() => match result {
                Some(Ok(socket)) => return Ok(socket),
                Some(Err(e)) => last = e,
                None => return Err(last),
            },
            _ = tokio::time::sleep(DIAL_DELAY), if can_add => {}
        }
    }
}
enum Remote {
    Raw(TcpStream),
    Wrapped(Input, Output),
}
impl Remote {
    async fn open(target: Target) -> Result<Self> {
        match target.via.as_ref() {
            Via::Direct { bind, .. } => Ok(Self::Raw(
                dial(&target.addresses, |addr| connect(addr, *bind)).await?,
            )),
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
    let mut limits = ctx.service.limits;
    if matches!(writer, Sink::Stream(s) if s.is_anytls()) {
        // AnyTLS upload EOF follows FIN and the last queued PSH. At that point
        // the peer has closed both directions, so there is no reply to await.
        limits.downlink_only = 0;
    }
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
            if !writer.send(&buffer[..n]).await? {
                // FIN is not a target EOF. Stop reading without triggering
                // UplinkOnly=0. run_pair drops this future on upload EOF or ConnIdle.
                drop(buffer);
                return std::future::pending().await;
            }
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
        res = &mut up => {
            res?;
            remaining(activity, limits.downlink_only, down).await.context("downlink")?;
        }
        res = &mut down => {
            res?;
            remaining(activity, limits.uplink_only, up).await.context("uplink")?;
        }
        _ = activity.expired(limits.idle()) => bail!("idle timeout"),
    }
    Ok(())
}
async fn remaining(
    activity: &Activity,
    seconds: u64,
    transfer: impl Future<Output = Result<()>>,
) -> Result<()> {
    if seconds == 0 {
        return Ok(());
    }
    // Start a fresh inactivity window at EOF, even after a long quiet period.
    activity.mark();
    tokio::select! {
        result = transfer => result,
        _ = activity.expired(Duration::from_secs(seconds)) => bail!("idle timeout"),
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn tcp_family_order_preserves_preference_and_leftovers() {
        let v4 = |n| SocketAddr::from(([127, 0, 0, n], 443));
        let v6 = |n| SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, n], 443));
        let order = |addrs: &[SocketAddr]| dial_order(addrs).collect::<Vec<_>>();
        assert_eq!(
            order(&[v4(1), v4(2), v4(3), v4(4), v6(1), v6(2)]),
            [v4(1), v4(2), v6(1), v4(3), v4(4), v6(2)]
        );
        assert_eq!(
            order(&[v6(1), v6(2), v6(3), v4(1)]),
            [v6(1), v6(2), v4(1), v6(3)]
        );
        for addrs in [
            vec![v4(1), v6(1), v6(2), v6(3)],
            vec![v6(1), v6(2), v6(3), v6(4)],
            vec![v4(1), v4(2), v4(3), v4(4)],
            vec![],
        ] {
            assert_eq!(order(&addrs), addrs);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn staggered_dial_caps_pending_and_drops_losers() {
        use std::cell::RefCell;
        use tokio::time::{Instant, sleep};
        let addrs = [1, 2, 3, 4, 5].map(|n| SocketAddr::from(([127, 0, 0, n], n as u16)));
        let start = Instant::now();
        let calls = RefCell::new(Vec::new());
        let guard = Arc::new(());
        let winner = dial(&addrs, |addr| {
            let active = guard.clone();
            let calls = &calls;
            async move {
                assert!(Arc::strong_count(&active) <= 4);
                calls
                    .borrow_mut()
                    .push((addr.port(), start.elapsed().as_millis()));
                match addr.port() {
                    1 => {
                        sleep(Duration::from_millis(1100)).await;
                        Err(io::ErrorKind::TimedOut.into())
                    }
                    4 => Ok(addr),
                    _ => std::future::pending().await,
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(winner, addrs[3]);
        assert_eq!(*calls.borrow(), [(1, 0), (2, 250), (3, 500), (4, 1100)]);
        assert_eq!(Arc::strong_count(&guard), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn dial_refusal_does_not_wait_and_fast_success_stops_queue() {
        let addrs = [1, 2, 3].map(|n| SocketAddr::from(([127, 0, 0, n], 443)));
        let start = tokio::time::Instant::now();
        let winner = dial(&addrs, |addr| async move {
            if addr == addrs[0] {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            assert_eq!(addr, addrs[1]);
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok(addr)
        })
        .await
        .unwrap();
        assert_eq!(winner, addrs[1]);
        assert_eq!(start.elapsed(), Duration::from_millis(100));
        let err = dial(&addrs, |_| async {
            Err::<(), _>(io::ErrorKind::ConnectionRefused.into())
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn fast_dial_stops_at_first_success_and_retries_on_refusal() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addrs = [first.local_addr().unwrap(), second.local_addr().unwrap()];
        let conn = dial(&addrs, |addr| connect(addr, None)).await.unwrap();
        assert_eq!(conn.peer_addr().unwrap(), addrs[0]);
        // Even a cancelled racing connect would leave an extra handshake here.
        assert!(
            timeout(Duration::from_millis(50), second.accept())
                .await
                .is_err()
        );
        drop(conn);
        drop(first);
        let fallback = dial(&addrs, |addr| connect(addr, Some(addrs[0].ip())))
            .await
            .unwrap();
        assert_eq!(fallback.peer_addr().unwrap(), addrs[1]);
        assert_eq!(
            second.accept().await.unwrap().1,
            fallback.local_addr().unwrap()
        );
    }

    #[tokio::test]
    async fn half_close_is_inactivity_in_either_direction() {
        let activity = Activity::default();
        let limits = Limits {
            uplink_only: 1,
            downlink_only: 1,
            ..Limits::default()
        };
        let active = || async {
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_millis(400)).await;
                activity.mark();
            }
            Ok(())
        };
        let (up, down) = tokio::join!(
            run_pair(limits, &activity, active(), async { Ok(()) }),
            run_pair(limits, &activity, async { Ok(()) }, active())
        );
        up.unwrap();
        down.unwrap();
        assert!(
            remaining(&activity, 1, std::future::pending())
                .await
                .is_err()
        );
        remaining(&activity, 0, async { panic!("zero must not poll") })
            .await
            .unwrap();
    }
}
