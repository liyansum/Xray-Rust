//! Vision framing. Only the encapsulated direction uses TLS after its peer
//! independently switches to direct copy.
use crate::sniff;
use anyhow::Result;
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{
        TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
};

pub type Input = Box<dyn AsyncRead + Unpin + Send>;
pub type Output = Box<dyn AsyncWrite + Unpin + Send>;

struct Decode {
    tcp: bool,
    uuid: [u8; 16],
    header: [u8; 21],
    filled: usize,
    content: usize,
    padding: usize,
    direct: bool,
    done: bool,
    raw: OwnedReadHalf,
    end: Option<Arc<AtomicBool>>,
}
pub struct Reader {
    inner: Input,
    vision: Option<Decode>,
}
impl Reader {
    pub fn new(inner: Input) -> Self {
        Self {
            inner,
            vision: None,
        }
    }
    pub fn is_vision(&self) -> bool {
        self.vision.is_some()
    }
    pub fn direct(&self) -> Option<&TcpStream> {
        self.vision
            .as_ref()
            .filter(|v| v.direct)
            .map(|v| v.raw.as_ref())
    }
}
fn read_part(input: &mut Input, cx: &mut Context<'_>, data: &mut [u8]) -> Poll<io::Result<usize>> {
    let mut part = ReadBuf::new(data);
    ready!(Pin::new(input).poll_read(cx, &mut part))?;
    match part.filled().len() {
        0 => Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
        n => Poll::Ready(Ok(n)),
    }
}
impl AsyncRead for Reader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Self { inner, vision } = self.get_mut();
        let Some(v) = vision else {
            return Pin::new(inner).poll_read(cx, out);
        };
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if v.direct {
                return Pin::new(&mut v.raw).poll_read(cx, out);
            }
            if v.done {
                return Pin::new(inner).poll_read(cx, out);
            }
            if v.filled < 21 {
                v.filled += ready!(read_part(inner, cx, &mut v.header[v.filled..]))?;
                if v.filled < 21 {
                    continue;
                }
                if v.header[..16] != v.uuid || v.header[16] > 2 {
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
                v.content = u16::from_be_bytes([v.header[17], v.header[18]]) as usize;
                v.padding = u16::from_be_bytes([v.header[19], v.header[20]]) as usize;
            }
            if v.content > 0 {
                let n = out.remaining().min(v.content);
                let n = ready!(read_part(inner, cx, out.initialize_unfilled_to(n)))?;
                v.content -= n;
                out.advance(n);
                return Poll::Ready(Ok(()));
            }
            if v.padding > 0 {
                let mut scratch = [0; 1024];
                v.padding -= ready!(read_part(inner, cx, &mut scratch[..v.padding.min(1024)]))?;
                continue;
            }
            match v.header[16] {
                0 => v.filled = 16,
                1 => {
                    v.done = true;
                    // Signal only after the entire End frame, including padding.
                    if let Some(end) = v.end.take() {
                        end.store(true, Relaxed);
                    }
                }
                2 if v.tcp => v.direct = true,
                2 => return Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
                _ => unreachable!(),
            }
        }
    }
}

#[derive(Default)]
struct Probe {
    header: [u8; 5],
    pos: usize,
    remaining: usize,
    checked: usize,
    hello: Vec<u8>,
    negotiated: Option<bool>,
}
#[derive(Debug, PartialEq)]
enum Action {
    Continue,
    End,
    Direct(usize),
}
impl Probe {
    // Only buffer ServerHello. Count complete records, never search ciphertext.
    fn feed(&mut self, data: &[u8]) -> Action {
        self.checked += data.len();
        if self.checked > 128 * 1024 {
            return Action::End;
        }
        let mut offset = 0;
        while offset < data.len() {
            if self.pos < 5 {
                let n = (5 - self.pos).min(data.len() - offset);
                self.header[self.pos..self.pos + n].copy_from_slice(&data[offset..offset + n]);
                self.pos += n;
                offset += n;
                if !(20..=23).contains(&self.header[0]) || self.pos > 1 && self.header[1] != 3 {
                    return Action::End;
                }
                if self.pos < 5 {
                    break;
                }
                self.remaining = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                if self.remaining > 18432 || !(1..=3).contains(&self.header[2]) {
                    return Action::End;
                }
            }
            let n = self.remaining.min(data.len() - offset);
            if self.header[0] == 22 && self.negotiated.is_none() {
                self.hello.extend(&data[offset..offset + n]);
                if self.hello.len() >= 4 {
                    let h = &self.hello;
                    let size = u32::from_be_bytes([0, h[1], h[2], h[3]]) as usize;
                    if h[0] != 2 || size > 65535 {
                        return Action::End;
                    }
                    if h.len() >= 4 + size {
                        self.negotiated = Some(sniff::server_tls13(&h[4..4 + size]));
                        self.hello = vec![];
                    }
                }
            }
            self.remaining -= n;
            offset += n;
            if self.remaining == 0 {
                self.pos = 0;
                if self.header[0] == 23 {
                    let size = u16::from_be_bytes([self.header[3], self.header[4]]);
                    return if self.negotiated == Some(true) && (17..=16640).contains(&size) {
                        Action::Direct(offset)
                    } else {
                        Action::End
                    };
                }
            }
        }
        Action::Continue
    }
}
struct Encode {
    first: Option<[u8; 16]>,
    probe: Probe,
    tcp: bool,
    direct: bool,
    done: bool,
    raw: OwnedWriteHalf,
}
pub struct Writer {
    inner: Output,
    vision: Option<Encode>,
    vless: bool,
}
impl Writer {
    pub fn new(inner: Output, vless: bool) -> Self {
        Self {
            inner,
            vless,
            vision: None,
        }
    }
    pub fn direct(&self) -> Option<&TcpStream> {
        self.vision
            .as_ref()
            .filter(|v| v.direct)
            .map(|v| v.raw.as_ref())
    }
    pub async fn send(&mut self, data: &[u8]) -> Result<()> {
        if let Some(v) = &mut self.vision {
            if v.direct {
                v.raw.write_all(data).await?;
                return Ok(());
            }
            if !v.done {
                let action = if v.tcp {
                    v.probe.feed(data)
                } else {
                    Action::End
                };
                let end = match action {
                    Action::Direct(n) => n,
                    _ => data.len(),
                };
                let mut buf = Vec::with_capacity(end + 1450);
                if std::mem::take(&mut self.vless) {
                    buf.extend([0, 0]);
                }
                if let Some(id) = v.first.take() {
                    buf.extend(id);
                }
                let chunks = data[..end].chunks(8100);
                let total = chunks.len();
                for (i, chunk) in chunks.enumerate() {
                    let command = if i + 1 < total {
                        0
                    } else {
                        match action {
                            Action::Continue => 0,
                            Action::End => 1,
                            Action::Direct(_) => 2,
                        }
                    };
                    let n = chunk.len();
                    let padding = if n < 900 && action != Action::End {
                        900 - n + fastrand::usize(..500)
                    } else {
                        fastrand::usize(..256).min(8171 - n)
                    };
                    buf.push(command);
                    buf.extend((n as u16).to_be_bytes());
                    buf.extend((padding as u16).to_be_bytes());
                    buf.extend(chunk);
                    buf.resize(buf.len() + padding, 0);
                }
                self.inner.write_all(&buf).await?;
                self.inner.flush().await?;
                v.done = action != Action::Continue;
                v.direct = matches!(action, Action::Direct(_));
                if v.direct {
                    v.raw.write_all(&data[end..]).await?
                }
                return Ok(());
            }
        }
        if std::mem::take(&mut self.vless) {
            let mut buf = Vec::with_capacity(2 + data.len());
            buf.extend([0, 0]);
            buf.extend(data);
            self.inner.write_all(&buf).await?;
        } else {
            self.inner.write_all(data).await?
        }
        self.inner.flush().await?;
        Ok(())
    }
    pub async fn shutdown(&mut self) -> io::Result<()> {
        if let Some(v) = &mut self.vision
            && v.direct
        {
            return v.raw.shutdown().await;
        }
        self.inner.shutdown().await
    }
}
pub fn enable(
    reader: &mut Reader,
    writer: &mut Writer,
    raw: TcpStream,
    uuid: [u8; 16],
    tcp: bool,
    end: Option<Arc<AtomicBool>>,
) {
    let (rx, tx) = raw.into_split();
    reader.vision = Some(Decode {
        tcp,
        uuid,
        header: [0; 21],
        filled: 0,
        content: 0,
        padding: 0,
        direct: false,
        done: false,
        raw: rx,
        end,
    });
    writer.vision = Some(Encode {
        first: Some(uuid),
        probe: Probe::default(),
        tcp,
        direct: false,
        done: false,
        raw: tx,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn only_a_complete_uplink_end_releases_record_reads() {
        use futures_util::FutureExt;
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for command in [1, 2] {
            let raw = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let mut peer = listener.accept().await.unwrap().0;
            let (mut tx, rx) = tokio::io::duplex(128);
            let mut reader = Reader::new(Box::new(rx));
            let mut writer = Writer::new(Box::new(tokio::io::sink()), false);
            let end = Arc::new(AtomicBool::new(false));
            enable(
                &mut reader,
                &mut writer,
                raw,
                [0; 16],
                true,
                Some(end.clone()),
            );
            // A downlink End must not change the uplink mode.
            writer.send(b"HTTP/1.1 200 OK").await.unwrap();
            tx.write_all(&[0; 16]).await.unwrap();
            tx.write_all(&[0, 0, 1, 0, 0, 42, command, 0, 1, 0, 2, 43, 0])
                .await
                .unwrap();
            assert_eq!(reader.read_u8().await.unwrap(), 42);
            assert_eq!(reader.read_u8().await.unwrap(), 43);
            assert!(reader.read_u8().now_or_never().is_none());
            assert!(!end.load(Relaxed));
            tx.write_all(&[0, 44]).await.unwrap();
            peer.write_all(&[45]).await.unwrap();
            assert_eq!(
                reader.read_u8().await.unwrap(),
                if command == 1 { 44 } else { 45 }
            );
            assert_eq!(end.load(Relaxed), command == 1);
            assert_eq!(reader.direct().is_some(), command == 2);
        }
    }

    fn flight() -> Vec<u8> {
        let mut hello = vec![3, 3];
        hello.resize(34, 0);
        hello.extend([0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
        let mut records = vec![
            22,
            3,
            3,
            0,
            hello.len() as u8 + 4,
            2,
            0,
            0,
            hello.len() as u8,
        ];
        records.extend(hello);
        records.extend([20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 17]);
        records.extend([0; 17]);
        records
    }
    #[test]
    fn direct_boundary_at_every_split() {
        let mut records = flight();
        let boundary = records.len();
        records.extend([0x17, 3, 3, 0, 23]);
        for pos in 0..boundary {
            let mut probe = Probe::default();
            assert_eq!(probe.feed(&records[..pos]), Action::Continue);
            assert_eq!(probe.feed(&records[pos..]), Action::Direct(boundary - pos));
        }
    }
    #[test]
    fn malformed_or_non_tls_never_switches() {
        assert_eq!(Probe::default().feed(b"GET /"), Action::End);
        assert_eq!(Probe::default().feed(&[22, 3, 3, 255, 255]), Action::End);
        let mut tls12 = flight();
        tls12[54] = 3;
        assert_eq!(Probe::default().feed(&tls12), Action::End);
    }
}
