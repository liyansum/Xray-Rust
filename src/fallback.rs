use crate::{
    config::{Controller, Limits},
    relay::{self, Activity},
    vision::{Reader, Writer},
};
use anyhow::{Context, Result, bail, ensure};
use std::net::{IpAddr, SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

const MAGIC: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
pub struct Peer {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub sni: String,
    pub alpn: String,
}
impl Peer {
    pub async fn new(s: &mut TcpStream, proxy: bool) -> Result<Self> {
        let mut peer = Self {
            src: s.peer_addr()?,
            dst: s.local_addr()?,
            sni: String::new(),
            alpn: String::new(),
        };
        if !proxy {
            return Ok(peer);
        }
        let mut prefix = [0; 12];
        s.read_exact(&mut prefix).await?;
        if prefix.starts_with(b"PROXY ") {
            let mut line = prefix.to_vec();
            while !line.ends_with(b"\r\n") {
                ensure!(line.len() < 108, "long PROXY line");
                line.push(s.read_u8().await?);
            }
            let fields: Vec<_> = std::str::from_utf8(&line)?
                .split_ascii_whitespace()
                .collect();
            if fields.get(1) == Some(&"UNKNOWN") {
                return Ok(peer);
            }
            ensure!(
                fields.len() == 6 && matches!(fields[1], "TCP4" | "TCP6"),
                "invalid PROXY line"
            );
            peer.src = SocketAddr::new(fields[2].parse()?, fields[4].parse()?);
            peer.dst = SocketAddr::new(fields[3].parse()?, fields[5].parse()?);
        } else {
            ensure!(prefix == MAGIC, "missing PROXY header");
            let command = s.read_u8().await?;
            let kind = s.read_u8().await?;
            let mut data = vec![0; s.read_u16().await? as usize];
            s.read_exact(&mut data).await?;
            if command == 0x20 {
                return Ok(peer);
            }
            ensure!(command == 0x21, "bad PROXY v2 command");
            let mut body = data.as_slice();
            let (source, destination) = match kind {
                0x11 => (
                    IpAddr::from(body.read_u32().await?.to_be_bytes()),
                    IpAddr::from(body.read_u32().await?.to_be_bytes()),
                ),
                0x21 => (
                    IpAddr::from(body.read_u128().await?.to_be_bytes()),
                    IpAddr::from(body.read_u128().await?.to_be_bytes()),
                ),
                _ => bail!("invalid PROXY family"),
            };
            peer.src = SocketAddr::new(source, body.read_u16().await?);
            peer.dst = SocketAddr::new(destination, body.read_u16().await?);
        }
        Ok(peer)
    }
    fn proxy_header(&self, version: u8) -> Vec<u8> {
        let (src, dst) = (self.src.ip(), self.dst.ip());
        let mut data = vec![];
        if version == 1 {
            if src.is_ipv4() != dst.is_ipv4() {
                return b"PROXY UNKNOWN\r\n".to_vec();
            }
            let version = if src.is_ipv4() { 4 } else { 6 };
            return format!(
                "PROXY TCP{version} {src} {dst} {} {}\r\n",
                self.src.port(),
                self.dst.port()
            )
            .into_bytes();
        }
        if version == 2 {
            data.extend(MAGIC);
            match (src, dst) {
                (IpAddr::V4(s), IpAddr::V4(d)) => {
                    data.extend([0x21, 0x11, 0, 12]);
                    data.extend(s.octets());
                    data.extend(d.octets());
                }
                (IpAddr::V6(s), IpAddr::V6(d)) => {
                    data.extend([0x21, 0x21, 0, 36]);
                    data.extend(s.octets());
                    data.extend(d.octets());
                }
                _ => {
                    data.extend([0x20, 0, 0, 0]);
                    return data;
                }
            }
            data.extend(self.src.port().to_be_bytes());
            data.extend(self.dst.port().to_be_bytes());
        }
        data
    }
}
pub async fn run(
    c: &Controller,
    limits: Limits,
    peer: &Peer,
    first: Vec<u8>,
    mut rx: Reader,
    mut tx: Writer,
) -> Result<()> {
    ensure!(c.enable_fallback, "unknown request");
    let path = first
        .split(|&c| c == b' ')
        .nth(1)
        .and_then(|v| v.split(|&c| c == b'?').next())
        .unwrap_or_default();
    let rule = c
        .fall_back_configs
        .iter()
        .flatten()
        .filter_map(|f| {
            let sni = f.sni.as_deref().unwrap_or_default().to_ascii_lowercase();
            let alpn = f.alpn.as_deref().unwrap_or_default();
            let p = f.path.as_deref().unwrap_or_default();
            if !(sni.is_empty()
                || peer.sni == sni
                || peer
                    .sni
                    .strip_suffix(&sni)
                    .is_some_and(|v| v.ends_with('.')))
            {
                return None;
            }
            if !alpn.is_empty() && alpn != peer.alpn || !p.is_empty() && p.as_bytes() != path {
                return None;
            }
            Some(((sni.len(), alpn.len(), p.len()), f))
        })
        .max_by_key(|(priority, _)| *priority)
        .context("no fallback")?
        .1;
    let (mut r, mut w): (crate::vision::Input, crate::vision::Output) =
        if rule.dest.starts_with('/') {
            let s = timeout(
                limits.handshake(),
                tokio::net::UnixStream::connect(&rule.dest),
            )
            .await
            .context("Unix fallback connect timeout")??;
            let (r, w) = s.into_split();
            (Box::new(r), Box::new(w))
        } else {
            let s = timeout(limits.handshake(), TcpStream::connect(&rule.dest)).await??;
            let (r, w) = s.into_split();
            (Box::new(r), Box::new(w))
        };
    let activity = Activity::default();
    let up = async {
        w.write_all(&peer.proxy_header(rule.proxy_protocol_ver))
            .await?;
        w.write_all(&first).await?;
        let mut buf = vec![0; 8192];
        loop {
            let n = rx.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            w.write_all(&buf[..n]).await?;
            activity.mark()
        }
        w.shutdown().await?;
        Ok(())
    };
    let down = async {
        let mut buf = vec![0; 8192];
        loop {
            let n = r.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            tx.send(&buf[..n]).await?;
            activity.mark()
        }
        tx.shutdown().await?;
        Ok(())
    };
    relay::run_pair(limits, &activity, up, down).await
}
