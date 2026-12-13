use crate::{
    address::Format,
    relay::{Activity, Session, Sink},
    route::{Addr, Target, Via},
    vision::Reader,
};
use anyhow::{Result, bail, ensure};
use shadowsocks::ProxySocket;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex, atomic::Ordering::Relaxed},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::UdpSocket,
    sync::{Mutex as AsyncMutex, mpsc},
    task::JoinSet,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;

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
    async fn write(
        &self,
        sink: &mut Sink,
        src: &Addr,
        data: &[u8],
        buf: &mut Vec<u8>,
    ) -> Result<()> {
        buf.clear();
        match self {
            Self::Trojan => Format::Socks.put(src, buf),
            Self::Uot => Format::Uot.put(src, buf),
            Self::Fixed(_) => (),
            Self::Xudp(_) => {
                if let Sink::Stream(s) = sink {
                    return s.packet(src, data).await;
                } else {
                    bail!("no mux stream")
                }
            }
        }
        buf.extend((data.len() as u16).to_be_bytes());
        if matches!(self, Self::Trojan) {
            buf.extend(b"\r\n");
        }
        buf.extend(data);
        sink.send(buf).await
    }
}
enum Socket {
    Direct(UdpSocket),
    Shadowsocks(Box<ProxySocket<shadowsocks::net::UdpSocket>>),
}
impl Socket {
    async fn open(t: &Target) -> Result<Self> {
        match t.via.as_ref() {
            Via::Block => bail!("blocked"),
            Via::Direct { bind, .. } => {
                let dst = t.addresses[0];
                let local = bind.unwrap_or_else(|| {
                    if dst.is_ipv4() {
                        [0; 4].into()
                    } else {
                        [0; 16].into()
                    }
                });
                let s = UdpSocket::bind((local, 0)).await?;
                s.connect(dst).await?;
                Ok(Self::Direct(s))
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
    async fn recv(&self, data: &mut [u8]) -> Result<(Addr, usize)> {
        match self {
            Self::Direct(s) => {
                let (n, src) = s.recv_from(data).await?;
                Ok((Addr::SocketAddress(src), n))
            }
            Self::Shadowsocks(s) => {
                let (n, src, _) = s.recv(data).await?;
                Ok((src, n))
            }
        }
    }
}
struct Flow {
    destination: Addr,
    socket: Arc<Socket>,
    task: tokio::task::AbortHandle,
    last: Instant,
}
impl Drop for Flow {
    fn drop(&mut self) {
        self.task.abort()
    }
}
struct Group {
    flows: HashMap<Addr, Flow>,
    workers: JoinSet<()>,
    sender: mpsc::Sender<(Addr, Vec<u8>)>,
    replies: mpsc::Receiver<(Addr, Vec<u8>)>,
}
impl Default for Group {
    fn default() -> Self {
        let (sender, replies) = mpsc::channel(32);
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
            loop {
                let addr = mode.read(r, &mut data).await?;
                activity.mark();
                if !Arc::ptr_eq(&policy, &ctx.service.policy.load()) {
                    flows.clear();
                    policy = ctx.service.policy.load_full();
                }
                if flows.get(&addr).is_none_or(|f| {
                    f.task.is_finished() || f.last.elapsed() > Duration::from_secs(60)
                }) {
                    while workers.try_join_next().is_some() {}
                    flows.retain(|_, f| {
                        !f.task.is_finished() && f.last.elapsed() <= Duration::from_secs(60)
                    });
                    if flows.len() >= 256
                        && let Some(old) = flows
                            .iter()
                            .min_by_key(|(_, f)| f.last)
                            .map(|(k, _)| k.clone())
                    {
                        flows.remove(&old);
                    }
                    let (destination, protocol) = if ctx.service.ctrl.disable_sniffing {
                        (addr.clone(), "")
                    } else {
                        crate::sniff::datagram(addr.clone(), &data)
                    };
                    let Ok(t) = ctx.route(destination.clone(), protocol, true).await else {
                        continue;
                    };
                    let Ok(socket) = Socket::open(&t).await else {
                        continue;
                    };
                    let socket = Arc::new(socket);
                    let incoming = socket.clone();
                    let send = sender.clone();
                    let task = workers.spawn(async move {
                        let mut buf = vec![0; 65536];
                        while let Ok((src, n)) = incoming.recv(&mut buf).await {
                            if send.send((src, buf[..n].to_vec())).await.is_err() {
                                break;
                            }
                        }
                    });
                    flows.insert(
                        addr.clone(),
                        Flow {
                            destination,
                            socket,
                            task,
                            last: Instant::now(),
                        },
                    );
                }
                let f = flows.get_mut(&addr).unwrap();
                f.last = Instant::now();
                if f.socket.send(&f.destination, &data).await.is_err() {
                    flows.remove(&addr);
                    continue;
                }
                ctx.user.meter.up.fetch_add(data.len() as u64, Relaxed);
            }
            #[allow(unreachable_code)]
            Result::<()>::Ok(())
        };
        let download = async {
            let mut buf = vec![];
            while let Some((src, bytes)) = replies.recv().await {
                mode.write(w, &src, &bytes, &mut buf).await?;
                ctx.user.meter.down.fetch_add(bytes.len() as u64, Relaxed);
                activity.mark();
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
