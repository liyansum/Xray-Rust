use crate::{
    address::Format,
    relay::{self, Activity, Session, Sink},
    route::Addr,
    udp::{self, Framing},
    vision::{Reader, Writer},
};
use anyhow::{Result, bail, ensure};
use bytes::Bytes;
use md5::{Digest, Md5};
use std::{
    cell::RefCell,
    collections::HashMap,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::Duration,
};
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
const STREAM_QUEUE: usize = 4;
const STREAM_STALL: Duration = Duration::from_secs(2);
// While a shared frame is outstanding only progress on the TLS socket
// refreshes ConnIdle. Inbound pings cannot keep a stuck writer alive.
struct Clock {
    activity: Arc<Activity>,
    writing: AtomicBool,
}
impl Clock {
    fn received(&self) {
        if !self.writing.load(Relaxed) {
            self.activity.mark();
        }
    }
    async fn write(&self, w: &mut Writer, frame: &[u8]) -> Result<()> {
        self.writing.store(true, Relaxed);
        self.activity.mark();
        w.send(frame).await?;
        self.writing.store(false, Relaxed);
        Ok(())
    }
}

type Sender = mpsc::Sender<Vec<u8>>;
type Payload = io::Result<Bytes>;
fn any(command: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + payload.len());
    out.push(command);
    out.extend(id.to_be_bytes());
    out.extend((payload.len() as u16).to_be_bytes());
    out.extend(payload);
    out
}

// XUDP replies need a new header for the current stream, even when their
// payload came from the UDP pool. Only keep small buffers between writes.
const SMALL_FRAME: usize = 2048;
const CACHED_FRAMES: usize = 8;
thread_local! {
    static XUDP_FRAMES: RefCell<Vec<Vec<u8>>> = const {RefCell::new(Vec::new())};
}

fn recycle_frame(mut frame: Vec<u8>) {
    if frame.capacity() == SMALL_FRAME {
        XUDP_FRAMES.with_borrow_mut(|pool| {
            if pool.len() < CACHED_FRAMES {
                frame.clear();
                pool.push(frame);
            }
        });
    }
}

fn mux(id: u32, flags: u8, src: Option<&Addr>, data: Option<&[u8]>) -> Vec<u8> {
    let size = 8 + src.map_or(0, |s| 1 + s.serialized_len()) + data.map_or(0, <[u8]>::len);
    let mut out = if src.is_some() && size <= SMALL_FRAME {
        XUDP_FRAMES
            .with_borrow_mut(Vec::pop)
            .unwrap_or_else(|| Vec::with_capacity(SMALL_FRAME))
    } else {
        Vec::with_capacity(size)
    };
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
    input: mpsc::WeakSender<Payload>,
}
impl Stream {
    pub fn is_anytls(&self) -> bool {
        self.version.is_some()
    }
    // The slot owns the only strong input sender. After a remote FIN the
    // reader still drains its queue, but no new replies belong to that ID.
    async fn emit(&self, frame: Vec<u8>) -> Result<bool> {
        if self.input.strong_count() != 0 {
            let permit = self.tx.reserve().await?;
            if self.input.strong_count() != 0 {
                permit.send(frame);
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub async fn ready(&mut self) -> Result<()> {
        if !self.acked && self.version.is_some_and(|v| v >= 2) {
            self.emit(any(7, self.id, &[])).await?;
        }
        self.acked = true;
        Ok(())
    }
    pub async fn send(&self, data: &[u8]) -> Result<bool> {
        for chunk in data.chunks(65535) {
            let frame = if self.version.is_some() {
                any(2, self.id, chunk)
            } else {
                mux(self.id, 1, None, Some(chunk))
            };
            if !self.emit(frame).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub async fn packet(&self, src: &Addr, data: &[u8]) -> Result<bool> {
        self.emit(mux(self.id, 1, Some(src), Some(data))).await
    }
    async fn finish(&self, failed: bool) {
        if self.version.is_some_and(|v| v >= 2) && !self.acked {
            let _ = self.emit(any(7, self.id, b"request failed")).await;
        }
        let fin = if self.version.is_some() {
            any(3, self.id, &[])
        } else {
            mux(self.id, if failed { 2 } else { 0 }, None, None)
        };
        let _ = self.emit(fin).await;
    }
}
struct Slot {
    tx: mpsc::Sender<Payload>,
    task: AbortHandle,
    udp: Option<Addr>,
}
struct Streams<'a> {
    output: &'a Sender,
    version: Option<u32>,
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
impl<'a> Streams<'a> {
    fn new(output: &'a Sender) -> Self {
        Self {
            output,
            version: None,
            map: HashMap::new(),
            tasks: JoinSet::new(),
        }
    }
    // Keep an in-progress read_exact pinned when a task completes. A reused
    // stream ID may already belong to another task by the time we join it.
    async fn read<T>(&mut self, frame: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::pin!(frame);
        loop {
            tokio::select! {
                biased;
                Some(result) = self.tasks.join_next_with_id(), if !self.tasks.is_empty() => {
                    match result {
                        Ok((task, id)) if self.map.get(&id).is_some_and(|s| s.task.id() == task) => {
                            self.map.remove(&id);
                        }
                        Err(e) if e.is_panic() => {
                            if let Some((&id, _)) = self.map.iter().find(|(_, s)| s.task.id() == e.id()) {
                                self.reject(id).await?;
                            }
                        }
                        // Explicit aborts always remove the slot first.
                        _ => (),
                    }
                }
                result = &mut frame => return result,
            }
        }
    }
    async fn reject(&mut self, id: u32) -> Result<()> {
        if let Some(slot) = self.map.remove(&id) {
            drop(slot.tx);
            slot.task.abort();
        }
        let end = if self.version.is_some() {
            any(3, id, &[])
        } else {
            mux(id, 2, None, None)
        };
        self.output.send(end).await?;
        Ok(())
    }
    fn open(&mut self, ctx: &Session, id: u32, request: Request) {
        if self.map.contains_key(&id) {
            return;
        }
        let (tx, rx) = mpsc::channel(STREAM_QUEUE);
        let stream = Stream {
            tx: self.output.clone(),
            id,
            version: self.version,
            acked: false,
            input: tx.downgrade(),
        };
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
        // AnyTLS needs an ordered EOF after all previously accepted PSH data.
        // VLESS Mux and XUDP retain their immediate cancellation semantics.
        if let Some(slot) = self.map.remove(&id)
            && self.version.is_none()
        {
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
                if dst.is_some() {
                    return self.reject(id).await;
                }
                data
            };
            // A full queue must not park the session reader indefinitely.
            // Never discard bytes and then continue the same stream.
            if let Err(mpsc::error::TrySendError::Full(item)) =
                slot.tx.try_send(Ok(Bytes::from(payload)))
                && timeout(STREAM_STALL, slot.tx.send(item)).await.is_err()
            {
                self.reject(id).await?;
                tracing::debug!(id, "closed stalled mux stream");
            }
        }
        Ok(())
    }
}
async fn read_any(ctx: &Session, mut r: Reader, tx: Sender, clock: &Clock) -> Result<()> {
    let mut streams = Streams::new(&tx);
    loop {
        let (cmd, id, data) = streams
            .read(async {
                let cmd = r.read_u8().await?;
                let id = r.read_u32().await?;
                let mut data = vec![0; r.read_u16().await? as usize];
                r.read_exact(&mut data).await?;
                Ok((cmd, id, data))
            })
            .await?;
        clock.received();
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
                if v == 0 || streams.version.is_some() {
                    tx.send(any(5, 0, b"invalid AnyTLS settings")).await?;
                    return Ok(());
                }
                streams.version = Some(v);
                let md5 = hex::encode(Md5::digest(PADDING));
                if settings.get("padding-md5").copied() != Some(&md5) {
                    tx.send(any(6, 0, PADDING)).await?;
                }
                if v >= 2 {
                    tx.send(any(10, 0, b"v=2")).await?;
                }
            }
            1 => {
                if streams.version.is_none() {
                    tx.send(any(5, 0, b"client did not send its settings"))
                        .await?;
                    return Ok(());
                }
                if id != 0 {
                    if data.is_empty() {
                        streams.open(ctx, id, Request::Any);
                    } else {
                        streams.reject(id).await?;
                    }
                }
            }
            2 if !data.is_empty() => streams.push(id, data, None).await?,
            3 => streams.close(id),
            8 if streams.version.is_some_and(|v| v >= 2) => tx.send(any(9, id, &[])).await?,
            _ => (),
        }
    }
}
async fn request(mut header: &[u8], vision: bool) -> Result<Request> {
    let network = header.read_u8().await?;
    let addr = Format::Vless.read(&mut header).await?;
    match network {
        1 if !vision => Ok(Request::Tcp(addr)),
        2 => Ok(Request::Udp(
            addr,
            header
                .get(..8)
                .and_then(|v| v.try_into().ok())
                .unwrap_or_default(),
        )),
        _ => bail!("invalid mux network"),
    }
}
async fn read_mux(
    ctx: &Session,
    mut r: Reader,
    tx: Sender,
    clock: &Clock,
    vision: bool,
) -> Result<()> {
    let mut streams = Streams::new(&tx);
    loop {
        let mut meta = [0; 512];
        let (size, payload) = streams
            .read(async {
                let size = r.read_u16().await? as usize;
                ensure!((4..=meta.len()).contains(&size), "invalid mux header size");
                r.read_exact(&mut meta[..size]).await?;
                let payload = if meta[3] & 1 != 0 {
                    let mut buf = vec![0; r.read_u16().await? as usize];
                    r.read_exact(&mut buf).await?;
                    Some(buf)
                } else {
                    None
                };
                Ok((size, payload))
            })
            .await?;
        clock.received();
        // Only isolate errors after consuming a complete, length-delimited frame.
        let id = u16::from_be_bytes([meta[0], meta[1]]) as u32;
        let header = &meta[4..size];
        let mut packet = None;
        match meta[2] {
            1 => {
                if streams.map.contains_key(&id) {
                    streams.reject(id).await?;
                    continue;
                }
                match request(header, vision).await {
                    Ok(req) => streams.open(ctx, id, req),
                    Err(_) => {
                        streams.reject(id).await?;
                        continue;
                    }
                }
            }
            2 => {
                if !streams.map.contains_key(&id) {
                    tx.send(mux(id, 0, None, None)).await?;
                    continue;
                }
                if header.first() == Some(&2) {
                    let Ok(addr) = Format::Vless.read(&mut &header[1..]).await else {
                        streams.reject(id).await?;
                        continue;
                    };
                    packet = Some(addr);
                }
            }
            3 => {
                streams.close(id);
                continue;
            }
            4 => continue,
            _ => {
                streams.reject(id).await?;
                continue;
            }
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
    activity: Arc<Activity>,
) -> Result<()> {
    let clock = Clock {
        activity,
        writing: AtomicBool::new(false),
    };
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
    let input = async {
        if anytls {
            read_any(ctx, r, tx, &clock).await
        } else {
            read_mux(ctx, r, tx, &clock, vision).await
        }
    };
    let output = async {
        while let Some(mut frame) = rx.recv().await {
            while frame.len() < 32768
                && let Ok(next) = rx.try_recv()
            {
                frame.extend_from_slice(&next);
                recycle_frame(next);
            }
            clock.write(&mut w, &frame).await?;
            recycle_frame(frame);
        }
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! {
        result=async{tokio::try_join!(input,output)}=>result.map(|_|()),
        _=clock.activity.expired(ctx.idle())=>Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xudp_reuses_small_frames_with_fresh_header_and_bounded_capacity() {
        let src = Addr::SocketAddress("127.0.0.1:53".parse().unwrap());
        let first = mux(1, 1, Some(&src), Some(&[0xaa; SMALL_FRAME - 16]));
        assert_eq!(first.len(), SMALL_FRAME);
        let ptr = first.as_ptr();
        recycle_frame(first);
        let next = mux(9, 1, Some(&src), Some(b"ok"));
        assert_eq!(next.as_ptr(), ptr);
        assert_eq!(
            next,
            [
                0, 12, 0, 9, 2, 1, 2, 0, 53, 1, 127, 0, 0, 1, 0, 2, b'o', b'k'
            ]
        );
        let mut batch = next;
        batch.extend_from_slice(&[0; SMALL_FRAME]);
        recycle_frame(batch);
        recycle_frame(mux(1, 1, Some(&src), Some(&[1; SMALL_FRAME - 15])));
        XUDP_FRAMES.with_borrow(|pool| assert!(pool.is_empty()));
        for _ in 0..CACHED_FRAMES + 2 {
            recycle_frame(Vec::with_capacity(SMALL_FRAME));
        }
        XUDP_FRAMES.with_borrow_mut(|pool| {
            assert_eq!(pool.len(), CACHED_FRAMES);
            pool.clear();
        });
    }

    #[tokio::test(start_paused = true)]
    async fn full_queue_expires_only_the_stalled_stream() {
        for version in [None, Some(2)] {
            let (out, mut events) = mpsc::channel(8);
            let mut streams = Streams::new(&out);
            streams.version = version;
            let mut inputs = vec![];
            for id in [1, 2] {
                let (tx, rx) = mpsc::channel(STREAM_QUEUE);
                let task = streams.tasks.spawn(std::future::pending());
                streams.map.insert(
                    id,
                    Slot {
                        tx,
                        task,
                        udp: None,
                    },
                );
                inputs.push(rx);
            }
            for n in 0..STREAM_QUEUE {
                streams.push(1, vec![n as u8], None).await.unwrap();
            }
            // If progress resumes before the deadline, retain all bytes in order.
            let (sent, first) =
                tokio::join!(streams.push(1, vec![STREAM_QUEUE as u8], None), async {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    inputs[0].recv().await
                });
            sent.unwrap();
            assert_eq!(first.unwrap().unwrap()[0], 0);
            assert!(events.is_empty());
            let start = tokio::time::Instant::now();
            timeout(STREAM_STALL * 2, streams.push(1, vec![9], None))
                .await
                .unwrap()
                .unwrap();
            assert!(start.elapsed() >= STREAM_STALL);
            assert!(!streams.map.contains_key(&1));
            let expected = if version.is_some() {
                any(3, 1, &[])
            } else {
                mux(1, 2, None, None)
            };
            assert_eq!(events.try_recv().unwrap(), expected);
            for n in 1..=STREAM_QUEUE {
                assert_eq!(inputs[0].try_recv().unwrap().unwrap()[0], n as u8);
            }
            assert!(inputs[0].is_closed());
            streams.push(2, vec![42], None).await.unwrap();
            assert_eq!(inputs[1].try_recv().unwrap().unwrap()[0], 42);
            assert!(events.is_empty());
        }
    }

    #[tokio::test]
    async fn panic_during_partial_frame_reaps_only_matching_slot() {
        use tokio::io::AsyncWriteExt;
        let (tx, mut output) = mpsc::channel(8);
        let mut streams = Streams::new(&tx);
        let (mut r, mut w) = tokio::io::duplex(4);
        w.write_all(&[0x12]).await.unwrap();
        let (start, wait) = tokio::sync::oneshot::channel();
        let task = streams.tasks.spawn(async move {
            wait.await.unwrap();
            panic!("simulated worker failure");
        });
        let (input, _rx) = mpsc::channel(1);
        streams.map.insert(
            1,
            Slot {
                tx: input,
                task,
                udp: None,
            },
        );
        let peer = async {
            start.send(()).unwrap();
            assert_eq!(output.recv().await.unwrap(), mux(1, 2, None, None));
            w.write_all(&[0x34]).await.unwrap();
        };
        let read = streams.read(async { Ok(r.read_u16().await?) });
        let (n, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(biased; read, peer)
        })
        .await
        .unwrap();
        assert_eq!(n.unwrap(), 0x1234);
        assert!(streams.map.is_empty());

        streams.tasks.spawn(async { panic!("previous generation") });
        let (input, _rx) = mpsc::channel(1);
        let task = streams.tasks.spawn(std::future::pending());
        streams.map.insert(
            1,
            Slot {
                tx: input,
                task,
                udp: None,
            },
        );
        streams
            .read(async {
                tokio::task::yield_now().await;
                Ok(())
            })
            .await
            .unwrap();
        assert!(streams.map.contains_key(&1));
        assert!(output.is_empty());
    }
}
