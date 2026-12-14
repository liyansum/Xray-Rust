use crate::{
    address::Format,
    relay::{Activity, Session, Sink},
    route::{Addr, Blocked, Target, Via},
    vision::Reader,
};
use anyhow::{Result, bail, ensure};
use shadowsocks::ProxySocket;
use std::{
    cell::RefCell,
    collections::HashMap,
    future::poll_fn,
    io,
    net::IpAddr,
    sync::{Arc, Mutex, atomic::Ordering::Relaxed},
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, ReadBuf},
    net::UdpSocket,
    sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub enum Framing {
    Fixed(Addr),
    Trojan,
    Uot,
    Xudp([u8; 8]),
}
impl Framing {
    async fn read(&self, r: &mut (impl AsyncRead + Unpin), buf: &mut Vec<u8>) -> Result<Addr> {
        let dest = match self {
            Self::Fixed(addr) => addr.clone(),
            Self::Trojan => Format::Socks.read(r).await?,
            Self::Uot => Format::Uot.read(r).await?,
            Self::Xudp(_) => Format::Vless.read(r).await?,
        };
        let size = r.read_u16().await? as usize;
        if matches!(self, Self::Trojan) {
            ensure!(r.read_u16().await? == 0x0d0a, "invalid UDP delimiter")
        }
        buf.resize(size, 0);
        r.read_exact(buf).await?;
        Ok(dest)
    }
    // Frame directly from the receive buffer. XUDP IDs belong to the current
    // stream and may change while a reply is queued for a detached association.
    fn reply(&self, src: Addr, data: &[u8]) -> Reply {
        let header = match self {
            Self::Trojan => src.serialized_len() + 4,
            Self::Uot => src.serialized_len() + 2,
            Self::Fixed(_) => 2,
            Self::Xudp(_) => 0,
        };
        let size = header + data.len();
        let mut bytes = if size <= SMALL_PACKET {
            PACKETS
                .with_borrow_mut(Vec::pop)
                .unwrap_or_else(|| Vec::with_capacity(SMALL_PACKET))
        } else {
            Vec::with_capacity(size)
        };
        match self {
            Self::Trojan => Format::Socks.put(&src, &mut bytes),
            Self::Uot => Format::Uot.put(&src, &mut bytes),
            _ => (),
        }
        if header != 0 {
            bytes.extend((data.len() as u16).to_be_bytes());
            if matches!(self, Self::Trojan) {
                bytes.extend(b"\r\n");
            }
        }
        bytes.extend_from_slice(data);
        Reply {
            bytes,
            xudp: (header == 0).then_some(src),
            len: data.len(),
        }
    }
}

const GROUP_QUEUE: usize = 64;
const FLOW_QUEUE: usize = 32;
const SMALL_PACKET: usize = 2048;
thread_local! {
    // Borrow only during a single synchronous poll, never across an await.
    static RECEIVE: RefCell<Vec<u8>> = RefCell::new(vec![0; 65536]);
    static PACKETS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}
struct Reply {
    bytes: Vec<u8>,
    xudp: Option<Addr>,
    len: usize,
}
impl Reply {
    async fn write(&self, sink: &mut Sink) -> Result<bool> {
        match (&self.xudp, sink) {
            (Some(src), Sink::Stream(s)) => s.packet(src, &self.bytes).await,
            (Some(_), _) => bail!("no mux stream"),
            (None, sink) => sink.send(&self.bytes).await,
        }
    }
    fn recycle(mut self) {
        if self.bytes.capacity() <= SMALL_PACKET {
            self.bytes.clear();
            PACKETS.with_borrow_mut(|pool| {
                if pool.len() < FLOW_QUEUE {
                    pool.push(self.bytes);
                }
            });
        }
    }
}
type Queued = (Reply, OwnedSemaphorePermit);

enum Socket {
    Direct(UdpSocket),
    Shadowsocks(Box<ProxySocket<shadowsocks::net::UdpSocket>>),
}
impl Socket {
    async fn open(t: &Target) -> Result<Self> {
        match t.via.as_ref() {
            Via::Block => bail!("blocked"),
            Via::Direct { bind, .. } => {
                let mut last = io::ErrorKind::AddrNotAvailable.into();
                for &dst in &t.addresses {
                    let local = bind.unwrap_or_else(|| {
                        if dst.is_ipv4() {
                            [0; 4].into()
                        } else {
                            [0; 16].into()
                        }
                    });
                    // Only retry local setup. A successful UDP connect does not
                    // establish reachability, and payloads must never be replayed.
                    let attempt = async {
                        let socket = UdpSocket::bind((local, 0)).await?;
                        socket.connect(dst).await?;
                        io::Result::Ok(socket)
                    };
                    match attempt.await {
                        Ok(socket) => return Ok(Self::Direct(socket)),
                        Err(e) => last = e,
                    }
                }
                Err(last.into())
            }
            Via::Shadowsocks(ctx, server) => Ok(Self::Shadowsocks(Box::new(
                ProxySocket::connect(ctx.clone(), server).await?,
            ))),
        }
    }
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        match self {
            Self::Direct(s) => {
                s.send(data).await?;
            }
            Self::Shadowsocks(s) => {
                s.send(dest, data).await?;
            }
        }
        Ok(())
    }
    fn poll_ready(&self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        match self {
            Self::Direct(s) => s.poll_recv_ready(cx).map_err(Into::into),
            Self::Shadowsocks(s) => s.poll_recv_ready(cx).map_err(Into::into),
        }
    }
    fn poll_reply(&self, cx: &mut Context<'_>, mode: &Framing) -> Poll<Result<Reply>> {
        RECEIVE.with_borrow_mut(|scratch| {
            let mut buf = ReadBuf::new(scratch);
            let (src, n) = match self {
                Self::Direct(s) => {
                    let src = ready!(s.poll_recv_from(cx, &mut buf))?;
                    (Addr::SocketAddress(src), buf.filled().len())
                }
                Self::Shadowsocks(s) => {
                    let (n, src, _) = ready!(s.poll_recv(cx, &mut buf))?;
                    (src, n)
                }
            };
            Poll::Ready(Ok(mode.reply(src, &buf.filled()[..n])))
        })
    }
}
const FLOW_IDLE: Duration = Duration::from_secs(60);
const DENIED_TTL: Duration = Duration::from_secs(1);
const MAX_DENIED: usize = 32;

struct TrackedSocket {
    socket: Socket,
    activity: Activity,
}
impl TrackedSocket {
    async fn forward(&self, mode: Framing, send: mpsc::Sender<Queued>) -> Result<()> {
        let credits = Arc::new(Semaphore::new(FLOW_QUEUE));
        loop {
            // Only readable sockets compete for FIFO group capacity. A hot
            // target cannot occupy every slot or hold an extra packet outside it.
            poll_fn(|cx| self.socket.poll_ready(cx)).await?;
            let credit = credits.clone().acquire_owned().await?;
            let slot = send.reserve().await?;
            // Readiness can be spurious. Poll once and return both permits
            // immediately on Pending rather than reserving space for idle peers.
            let result = poll_fn(|cx| Poll::Ready(self.socket.poll_reply(cx, &mode))).await;
            if let Poll::Ready(reply) = result {
                let reply = reply?;
                self.activity.mark();
                slot.send((reply, credit));
            }
        }
    }
}
struct Flow {
    destination: Addr,
    io: Arc<TrackedSocket>,
    task: tokio::task::AbortHandle,
}
impl Flow {
    fn active(&self) -> bool {
        !self.task.is_finished() && self.io.activity.last_seen().elapsed() <= FLOW_IDLE
    }
}
impl Drop for Flow {
    fn drop(&mut self) {
        self.task.abort()
    }
}
struct Group {
    flows: HashMap<Addr, Flow>,
    workers: JoinSet<()>,
    sender: mpsc::Sender<Queued>,
    replies: mpsc::Receiver<Queued>,
}
impl Default for Group {
    fn default() -> Self {
        let (sender, replies) = mpsc::channel(GROUP_QUEUE);
        Self {
            flows: HashMap::new(),
            workers: JoinSet::new(),
            sender,
            replies,
        }
    }
}
impl Group {
    async fn run(
        &mut self,
        ctx: &Session,
        r: &mut Reader,
        w: &mut Sink,
        mode: &Framing,
    ) -> Result<()> {
        let Self {
            flows,
            workers,
            sender,
            replies,
        } = self;
        let activity = Activity::default();
        let upload = async {
            let mut data = vec![];
            let mut policy = ctx.service.policy.load_full();
            let mut denied = HashMap::<(Addr, &'static str), Instant>::new();
            loop {
                let addr = mode.read(r, &mut data).await?;
                activity.mark();
                if !Arc::ptr_eq(&policy, &ctx.service.policy.load()) {
                    flows.clear();
                    denied.clear();
                    policy = ctx.service.policy.load_full();
                }
                if !flows.get(&addr).is_some_and(Flow::active) {
                    let key = if ctx.service.ctrl.disable_sniffing {
                        (addr.clone(), "")
                    } else {
                        crate::sniff::datagram(addr.clone(), &data)
                    };
                    if denied.get(&key).is_some_and(|at| at.elapsed() < DENIED_TTL) {
                        continue;
                    }
                    let t = match ctx
                        .service
                        .router
                        .route(&policy, ctx.source, key.0.clone(), key.1, true)
                        .await
                    {
                        Ok(t) => t,
                        Err(e) => {
                            if e.is::<Blocked>() {
                                if denied.len() >= MAX_DENIED {
                                    denied.retain(|_, at| at.elapsed() < DENIED_TTL);
                                }
                                if denied.len() < MAX_DENIED {
                                    denied.insert(key, Instant::now());
                                }
                            }
                            continue;
                        }
                    };
                    let Ok(socket) = Socket::open(&t).await else {
                        continue;
                    };
                    // A failed route or socket creation must never evict a healthy flow.
                    while workers.try_join_next().is_some() {}
                    flows.retain(|_, f| f.active());
                    if flows.len() >= 256
                        && let Some(old) = flows
                            .iter()
                            .min_by_key(|(_, f)| f.io.activity.last_seen())
                            .map(|(k, _)| k.clone())
                    {
                        flows.remove(&old);
                    }
                    let io = Arc::new(TrackedSocket {
                        socket,
                        activity: Activity::default(),
                    });
                    let incoming = io.clone();
                    let send = sender.clone();
                    let framing = mode.clone();
                    let task = workers.spawn(async move {
                        let _ = incoming.forward(framing, send).await;
                    });
                    flows.insert(
                        addr.clone(),
                        Flow {
                            destination: key.0,
                            io,
                            task,
                        },
                    );
                }
                let f = flows.get(&addr).unwrap();
                if f.io.socket.send(&f.destination, &data).await.is_err() {
                    flows.remove(&addr);
                    continue;
                }
                f.io.activity.mark();
                ctx.user.meter.up.fetch_add(data.len() as u64, Relaxed);
            }
            #[allow(unreachable_code)]
            Result::<()>::Ok(())
        };
        let download = async {
            while let Some((reply, credit)) = replies.recv().await {
                drop(credit);
                if reply.write(w).await? {
                    ctx.user.meter.down.fetch_add(reply.len as u64, Relaxed);
                    activity.mark();
                }
                reply.recycle();
            }
            Ok(())
        };
        tokio::select! {res=upload=>res,res=download=>res,_=activity.expired(ctx.idle())=>Ok(())}
    }
}

// A reattached XUDP stream takes exclusive ownership of the same socket group.
// The reply reader stays with each socket, even during the reconnect window.
#[derive(Hash, PartialEq, Eq, Clone, Copy)]
struct Key {
    user: u64,
    ip: IpAddr,
    id: [u8; 8],
}
struct Lease {
    group: Arc<AsyncMutex<Group>>,
    cancel: CancellationToken,
    version: u64,
}
#[derive(Default)]
pub struct Associations(Mutex<HashMap<Key, Lease>>);
struct Owner {
    service: std::sync::Weak<crate::relay::Service>,
    key: Key,
    version: u64,
}
impl Drop for Owner {
    fn drop(&mut self) {
        let (service, key, version) = (self.service.clone(), self.key, self.version);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            if let Some(s) = service.upgrade() {
                let mut map = s.xudp.0.lock().unwrap();
                if map.get(&key).is_some_and(|l| l.version == version) {
                    map.remove(&key);
                }
            }
        });
    }
}
pub async fn run(
    ctx: &Session,
    mut reader: Reader,
    writer: &mut Sink,
    mode: Framing,
) -> Result<()> {
    writer.ready().await?;
    if let Framing::Xudp(id) = mode
        && id != [0; 8]
    {
        let key = Key {
            user: ctx.user.generation,
            ip: ctx.source.ip(),
            id,
        };
        let (group, cancel, version) = {
            let mut map = ctx.service.xudp.0.lock().unwrap();
            let lease = map.entry(key).or_insert_with(|| Lease {
                group: Arc::default(),
                cancel: CancellationToken::new(),
                version: 0,
            });
            lease.cancel.cancel();
            lease.cancel = CancellationToken::new();
            lease.version += 1;
            (lease.group.clone(), lease.cancel.clone(), lease.version)
        };
        let _owner = Owner {
            service: Arc::downgrade(&ctx.service),
            key,
            version,
        };
        let mut group = timeout(ctx.idle(), group.lock()).await?;
        tokio::select! {biased;_=cancel.cancelled()=>Ok(()),res=group.run(ctx,&mut reader,writer,&mode)=>res}
    } else {
        Group::default().run(ctx, &mut reader, writer, &mode).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn setup_failure_tries_next_address_without_replay() {
        let dst = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = dst.local_addr().unwrap();
        let mut t = Target {
            via: Arc::new(Via::Direct {
                strategy: "useip".into(),
                bind: Some(Ipv4Addr::LOCALHOST.into()),
            }),
            addr: Addr::SocketAddress(addr),
            addresses: vec!["[::1]:1".parse().unwrap()],
        };
        assert!(Socket::open(&t).await.is_err());
        t.addresses.push(addr);
        let s = Socket::open(&t).await.unwrap();
        s.send(&t.addr, b"ok").await.unwrap();
        let mut buf = [0; 16];
        let (n, _) = timeout(Duration::from_secs(1), dst.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"ok");
        assert_eq!(
            dst.try_recv_from(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn hot_target_leaves_capacity_and_resumes_in_order() {
        let (tx, mut rx) = mpsc::channel(GROUP_QUEUE);
        let mut tasks = JoinSet::new();
        let mut peers = vec![];
        for _ in 0..2 {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            peer.connect(s.local_addr().unwrap()).await.unwrap();
            s.connect(peer.local_addr().unwrap()).await.unwrap();
            let io = TrackedSocket {
                socket: Socket::Direct(s),
                activity: Activity::default(),
            };
            let send = tx.clone();
            tasks.spawn(async move { io.forward(Framing::Xudp([0; 8]), send).await });
            peers.push(peer);
        }
        timeout(Duration::from_secs(2), async {
            for n in 0..FLOW_QUEUE + 8 {
                peers[0].send(&[n as u8]).await.unwrap();
            }
            while rx.len() < FLOW_QUEUE {
                tokio::task::yield_now().await
            }
            peers[1].send(&[255]).await.unwrap();
            while rx.len() <= FLOW_QUEUE {
                tokio::task::yield_now().await
            }
            assert_eq!(rx.len(), FLOW_QUEUE + 1);
            for n in (0..FLOW_QUEUE)
                .chain([255])
                .chain(FLOW_QUEUE..FLOW_QUEUE + 8)
            {
                let (packet, _credit) = rx.recv().await.unwrap();
                assert_eq!(packet.bytes, [n as u8]);
            }
        })
        .await
        .unwrap();
    }
}
