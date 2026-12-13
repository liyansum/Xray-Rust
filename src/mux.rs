use crate::{
    address::Format,
    relay::{self, Activity, Session, Sink},
    route::Addr,
    udp::{self, Framing},
    vision::{Reader, Writer},
};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use md5::{Digest, Md5};
use std::{collections::HashMap, io, time::Duration};
use tokio::{
    io::AsyncReadExt,
    sync::mpsc,
    task::{AbortHandle, JoinSet},
    time::timeout,
};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::io::StreamReader;

const PADDING:&[u8]=b"stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";
const UOT: &str = "sp.v2.udp-over-tcp.arpa";
const CONTROL: Duration = Duration::from_secs(5);

type Sender = mpsc::Sender<Vec<u8>>;
fn any(command: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + payload.len());
    out.push(command);
    out.extend(id.to_be_bytes());
    out.extend((payload.len() as u16).to_be_bytes());
    out.extend(payload);
    out
}
fn mux(id: u32, flags: u8, src: Option<&Addr>, data: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        8 + src.map_or(0, |s| 1 + s.serialized_len()) + data.map_or(0, <[u8]>::len),
    );
    out.extend([0, 0]);
    out.extend((id as u16).to_be_bytes());
    out.extend([if data.is_some() { 2 } else { 3 }, flags]);
    if let Some(s) = src {
        out.push(2);
        Format::Vless.put(s, &mut out)
    }
    let len = (out.len() - 2) as u16;
    out[..2].copy_from_slice(&len.to_be_bytes());
    if let Some(b) = data {
        out.extend((b.len() as u16).to_be_bytes());
        out.extend(b);
    }
    out
}

pub struct Stream {
    tx: Sender,
    id: u32,
    version: Option<u32>,
    acked: bool,
}
impl Stream {
    pub async fn ready(&mut self) -> Result<()> {
        if !self.acked && self.version.is_some_and(|v| v >= 2) {
            timeout(CONTROL, self.tx.send(any(7, self.id, &[]))).await??;
        }
        self.acked = true;
        Ok(())
    }
    pub async fn send(&self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(65535) {
            let frame = if self.version.is_some() {
                any(2, self.id, chunk)
            } else {
                mux(self.id, 1, None, Some(chunk))
            };
            self.tx.send(frame).await?;
        }
        Ok(())
    }
    pub async fn packet(&self, src: &Addr, data: &[u8]) -> Result<()> {
        self.tx.send(mux(self.id, 1, Some(src), Some(data))).await?;
        Ok(())
    }
    async fn finish(&self, failed: bool) {
        let _ = timeout(CONTROL, async {
            if self.version.is_some_and(|v| v >= 2) && !self.acked {
                let _ = self.tx.send(any(7, self.id, b"request failed")).await;
            }
            let fin = if self.version.is_some() {
                any(3, self.id, &[])
            } else {
                mux(self.id, if failed { 2 } else { 0 }, None, None)
            };
            let _ = self.tx.send(fin).await;
        })
        .await;
    }
}
struct Slot {
    tx: mpsc::Sender<io::Result<Bytes>>,
    task: AbortHandle,
    udp: Option<Addr>,
}
#[derive(Default)]
struct Streams {
    map: HashMap<u32, Slot>,
    tasks: JoinSet<u32>,
}
enum Request {
    Any,
    Tcp(Addr),
    Udp(Addr, [u8; 8]),
}
async fn handle(
    ctx: &Session,
    mut reader: Reader,
    sink: &mut Sink,
    request: Request,
) -> Result<()> {
    match request {
        Request::Any => {
            let (addr, udp) = timeout(ctx.service.limits.handshake(), async {
                let addr = Format::Socks.read(&mut reader).await?;
                let frame = if matches!(&addr,Addr::DomainNameAddress(h,_) if h==UOT) {
                    let connect = reader.read_u8().await?;
                    ensure!(connect <= 1, "invalid UoT connect flag");
                    let fixed = Format::Socks.read(&mut reader).await?;
                    Some(if connect == 1 {
                        Framing::Fixed(fixed)
                    } else {
                        Framing::Uot
                    })
                } else {
                    None
                };
                Ok::<_, anyhow::Error>((addr, frame))
            })
            .await??;
            if let Some(mode) = udp {
                udp::run(ctx, reader, sink, mode).await
            } else {
                relay::tcp(ctx, addr, reader, sink).await
            }
        }
        Request::Tcp(addr) => relay::tcp(ctx, addr, reader, sink).await,
        Request::Udp(_, global) => udp::run(ctx, reader, sink, Framing::Xudp(global)).await,
    }
}
impl Streams {
    fn collect(&mut self) {
        while let Some(result) = self.tasks.try_join_next() {
            if let Ok(id) = result
                && self.map.get(&id).is_some_and(|s| s.task.is_finished())
            {
                self.map.remove(&id);
            }
        }
    }
    fn open(&mut self, ctx: &Session, stream: Stream, request: Request) {
        let id = stream.id;
        if self.map.contains_key(&id) {
            return;
        }
        let (tx, rx) = mpsc::channel(1);
        let reader = Reader::new(Box::new(StreamReader::new(ReceiverStream::new(rx))));
        let ctx = ctx.clone();
        let udp = if let Request::Udp(addr, _) = &request {
            Some(addr.clone())
        } else {
            None
        };
        let task = self.tasks.spawn(async move {
            let mut sink = Sink::Stream(stream);
            let result = handle(&ctx, reader, &mut sink, request).await;
            if let Sink::Stream(stream) = sink {
                stream.finish(result.is_err()).await
            }
            id
        });
        self.map.insert(id, Slot { tx, task, udp });
    }
    fn close(&mut self, id: u32) {
        if let Some(slot) = self.map.remove(&id) {
            slot.task.abort()
        }
    }
    async fn push(&mut self, id: u32, data: Vec<u8>, dst: Option<Addr>) -> Result<()> {
        if let Some(slot) = self.map.get(&id) {
            let payload = if let Some(default) = &slot.udp {
                let mut bytes = Vec::with_capacity(
                    2 + data.len() + dst.as_ref().unwrap_or(default).serialized_len(),
                );
                Format::Vless.put(dst.as_ref().unwrap_or(default), &mut bytes);
                bytes.extend((data.len() as u16).to_be_bytes());
                bytes.extend(data);
                bytes
            } else {
                ensure!(dst.is_none(), "unexpected datagram on TCP stream");
                data
            };
            let _ = slot.tx.send(Ok(Bytes::from(payload))).await;
        }
        Ok(())
    }
}
async fn read_any(ctx: &Session, mut r: Reader, tx: Sender, activity: &Activity) -> Result<()> {
    let mut streams = Streams::default();
    let mut version = None;
    loop {
        let cmd = r.read_u8().await?;
        let id = r.read_u32().await?;
        let mut data = vec![0; r.read_u16().await? as usize];
        r.read_exact(&mut data).await?;
        activity.mark();
        streams.collect();
        match cmd {
            4 => {
                let settings = std::str::from_utf8(&data)
                    .unwrap_or_default()
                    .lines()
                    .filter_map(|s| s.split_once('='))
                    .collect::<HashMap<_, _>>();
                let v = settings
                    .get("v")
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or_default();
                if v == 0 || version.is_some() {
                    tx.send(any(5, 0, b"invalid AnyTLS settings")).await?;
                    return Ok(());
                }
                version = Some(v);
                let md5 = hex::encode(Md5::digest(PADDING));
                if settings.get("padding-md5").copied() != Some(&md5) {
                    tx.send(any(6, 0, PADDING)).await?;
                }
                if v >= 2 {
                    tx.send(any(10, 0, b"v=2")).await?;
                }
            }
            1 => {
                if version.is_none() {
                    tx.send(any(5, 0, b"client did not send its settings"))
                        .await?;
                    return Ok(());
                }
                ensure!(id != 0 && data.is_empty(), "bad SYN");
                streams.open(
                    ctx,
                    Stream {
                        tx: tx.clone(),
                        id,
                        version,
                        acked: false,
                    },
                    Request::Any,
                );
            }
            2 if !data.is_empty() => streams.push(id, data, None).await?,
            3 => streams.close(id),
            8 if version.is_some_and(|v| v >= 2) => tx.send(any(9, id, &[])).await?,
            _ => (),
        }
    }
}
async fn read_mux(
    ctx: &Session,
    mut r: Reader,
    tx: Sender,
    activity: &Activity,
    vision: bool,
) -> Result<()> {
    let mut streams = Streams::default();
    loop {
        let size = r.read_u16().await? as usize;
        ensure!((4..=512).contains(&size), "invalid mux header size");
        let mut meta = [0; 512];
        r.read_exact(&mut meta[..size]).await?;
        let mut header = &meta[..size];
        let id = header.read_u16().await? as u32;
        let status = header.read_u8().await?;
        let opts = header.read_u8().await?;
        let mut payload = None;
        if opts & 1 != 0 {
            let mut buf = vec![0; r.read_u16().await? as usize];
            r.read_exact(&mut buf).await?;
            payload = Some(buf);
        }
        activity.mark();
        streams.collect();
        let mut packet = None;
        match status {
            1 => {
                let network = header.read_u8().await?;
                let addr = Format::Vless.read(&mut header).await?;
                let request = match network {
                    1 if !vision => Request::Tcp(addr),
                    2 => Request::Udp(
                        addr,
                        header
                            .get(..8)
                            .and_then(|v| v.try_into().ok())
                            .unwrap_or_default(),
                    ),
                    _ => {
                        tx.send(mux(id, 2, None, None)).await?;
                        continue;
                    }
                };
                streams.open(
                    ctx,
                    Stream {
                        tx: tx.clone(),
                        id,
                        version: None,
                        acked: false,
                    },
                    request,
                );
            }
            2 => {
                if !streams.map.contains_key(&id) {
                    tx.send(mux(id, 0, None, None)).await?;
                    continue;
                }
                if header.first() == Some(&2) {
                    packet = Some(Format::Vless.read(&mut &header[1..]).await?);
                }
            }
            3 => {
                streams.close(id);
                continue;
            }
            4 => continue,
            _ => bail!("invalid mux status"),
        }
        if let Some(data) = payload {
            streams.push(id, data, packet).await?
        }
    }
}
pub async fn run(
    ctx: &Session,
    r: Reader,
    mut w: Writer,
    anytls: bool,
    vision: bool,
) -> Result<()> {
    let activity = Activity::default();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
    let input = async {
        if anytls {
            read_any(ctx, r, tx, &activity).await
        } else {
            read_mux(ctx, r, tx, &activity, vision).await
        }
    };
    let output = async {
        while let Some(mut frame) = rx.recv().await {
            while frame.len() < 32768
                && let Ok(next) = rx.try_recv()
            {
                frame.extend(next)
            }
            timeout(CONTROL, w.send(&frame))
                .await
                .context("mux write timeout")??;
            activity.mark();
        }
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! {
        result=async{tokio::try_join!(input,output)}=>result.map(|_|()),
        _=activity.expired(ctx.idle())=>Ok(()),
    }
}
