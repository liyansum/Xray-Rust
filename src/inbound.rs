use crate::{
    address::Format,
    fallback::{self, Peer},
    mux,
    relay::{self, Service, Session, Sink},
    route::Addr,
    tls::RecordIo,
    udp::{self, Framing},
    users::{User, Users},
    vision::{self, Reader, Writer},
};
use anyhow::{Context, Result, bail, ensure};
use arc_swap::ArcSwap;
use prost::Message;
use std::sync::{Arc, atomic::AtomicBool};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

#[derive(Message)]
struct Addons {
    #[prost(string, tag = "1")]
    flow: String,
}
enum Body {
    Tcp(Addr),
    Udp(Framing),
    Mux {
        anytls: bool,
        activity: Arc<relay::Activity>,
    },
}
enum Protocol {
    Trojan,
    Any,
    Vless,
}
struct Request {
    user: Arc<User>,
    body: Body,
    vision: bool,
    vless: bool,
}
struct Prelude {
    request: Option<Request>,
    rest: Vec<u8>,
}

fn identify(first: &[u8], users: &Users, tls: bool) -> Option<(Protocol, Arc<User>, usize)> {
    if tls
        && first.len() >= 32
        && let Some(user) = users.anytls.get(&first[..32])
    {
        return Some((Protocol::Any, user.clone(), 32));
    }
    if first.len() >= 58
        && first[56..58] == *b"\r\n"
        && let Some(user) = users.trojan.get(&first[..56])
    {
        return Some((Protocol::Trojan, user.clone(), 58));
    }
    if tls
        && first.len() >= 17
        && first[0] == 0
        && let Some(user) = users.vless.get(&first[1..17])
    {
        return Some((Protocol::Vless, user.clone(), 17));
    }
    None
}
async fn parse(
    io: &mut (impl AsyncRead + Unpin),
    users: &ArcSwap<Users>,
    tls: bool,
    tls13: bool,
) -> Result<Prelude> {
    let mut first = Vec::with_capacity(2048);
    let (protocol, user, skip) = loop {
        ensure!(io.read_buf(&mut first).await? > 0, "empty handshake");
        if let Some(matched) = identify(&first, &users.load(), tls) {
            break matched;
        }
        // Fragment handling depends only on public syntax, never on registered prefixes.
        let trojan = first.len() < 58
            && first
                .iter()
                .take(56)
                .all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'))
            && first.get(56).is_none_or(|c| *c == 13);
        let binary = tls
            && first.len() < 32
            && (first[0] == 0
                || first
                    .iter()
                    .any(|c| !c.is_ascii_graphic() && !c.is_ascii_whitespace()));
        if !trojan && !binary {
            return Ok(Prelude {
                request: None,
                rest: first,
            });
        }
    };
    let mut r = first[skip..].chain(io);
    let vless = matches!(protocol, Protocol::Vless);
    let mut vision = false;
    let body = match protocol {
        Protocol::Trojan => {
            let cmd = r.read_u8().await?;
            let addr = Format::Socks.read(&mut r).await?;
            ensure!(r.read_u16().await? == 0x0d0a, "bad Trojan delimiter");
            match cmd {
                1 => Body::Tcp(addr),
                3 => Body::Udp(Framing::Trojan),
                _ => bail!("unknown Trojan command"),
            }
        }
        Protocol::Vless => {
            let mut addons = vec![0; r.read_u8().await? as usize];
            r.read_exact(&mut addons).await?;
            vision = match Addons::decode(&*addons)?.flow.as_str() {
                "" => false,
                "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => true,
                _ => bail!("unsupported flow"),
            };
            ensure!(!vision || tls13, "Vision requires TLS 1.3");
            match r.read_u8().await? {
                1 => Body::Tcp(Format::Vless.read(&mut r).await?),
                2 => Body::Udp(Framing::Fixed(Format::Vless.read(&mut r).await?)),
                3 => Body::Mux {
                    anytls: false,
                    activity: Arc::default(),
                },
                _ => bail!("unknown VLESS command"),
            }
        }
        Protocol::Any => {
            let len = r.read_u16().await? as u64;
            ensure!(
                tokio::io::copy(&mut (&mut r).take(len), &mut tokio::io::sink()).await? == len,
                "short AnyTLS padding"
            );
            Body::Mux {
                anytls: true,
                activity: Arc::default(),
            }
        }
    };
    let remaining = r.into_inner().0.len();
    let start = first.len() - remaining;
    if remaining > 0 {
        first.copy_within(start.., 0)
    }
    first.truncate(remaining);
    Ok(Prelude {
        request: Some(Request {
            user,
            body,
            vision,
            vless,
        }),
        rest: first,
    })
}

struct Accepted {
    peer: Peer,
    prelude: Prelude,
    reader: Reader,
    writer: Writer,
}
fn split(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    peer: Peer,
    mut prelude: Prelude,
    raw: Option<TcpStream>,
    vision_end: Option<Arc<AtomicBool>>,
) -> Accepted {
    let (r, w) = tokio::io::split(io);
    let mut reader = if prelude.request.is_some() && !prelude.rest.is_empty() {
        Reader::new(Box::new(
            std::io::Cursor::new(std::mem::take(&mut prelude.rest).into_boxed_slice()).chain(r),
        ))
    } else {
        Reader::new(Box::new(r))
    };
    let mut writer = Writer::new(
        Box::new(w),
        prelude.request.as_ref().is_some_and(|req| req.vless),
    );
    if let (Some(raw), Some(req)) = (raw, &prelude.request) {
        vision::enable(
            &mut reader,
            &mut writer,
            raw,
            req.user.uuid,
            matches!(req.body, Body::Tcp(_)),
            vision_end,
        );
    }
    Accepted {
        peer,
        prelude,
        reader,
        writer,
    }
}
async fn handshake(
    mut socket: TcpStream,
    acceptor: Option<TlsAcceptor>,
    proxy: bool,
    users: &ArcSwap<Users>,
) -> Result<Accepted> {
    socket.set_nodelay(true)?;
    let mut peer = Peer::new(&mut socket, proxy).await?;
    if let Some(tls) = acceptor {
        let mut stream = tls.accept(RecordIo::new(socket)).await?;
        let (_, session) = stream.get_ref();
        tracing::debug!(version=?session.protocol_version(),group=?session.negotiated_key_exchange_group().map(|g|g.name()),"TLS negotiated");
        let tls13 = session.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
        peer.sni = session
            .server_name()
            .unwrap_or_default()
            .to_ascii_lowercase();
        peer.alpn =
            String::from_utf8_lossy(session.alpn_protocol().unwrap_or_default()).to_string();
        let prelude = parse(&mut crate::tls::OneRecord(&mut stream), users, true, tls13).await?;
        if let Some(Request {
            body: Body::Mux { activity, .. },
            ..
        }) = &prelude.request
        {
            stream.get_mut().0.write_activity = Some(activity.clone());
        }
        let io = &mut stream.get_mut().0;
        let vision = prelude.request.as_ref().filter(|req| req.vision);
        io.limited = vision.is_some_and(|req| matches!(req.body, Body::Tcp(_)));
        let raw = vision.map(|_| relay::duplicate(&io.socket)).transpose()?;
        let end = io.limited.then(Arc::default);
        io.vision_end.clone_from(&end);
        Ok(split(stream, peer, prelude, raw, end))
    } else {
        let prelude = parse(&mut socket, users, false, false).await?;
        Ok(split(socket, peer, prelude, None, None))
    }
}

pub async fn serve(
    socket: TcpStream,
    acceptor: Option<TlsAcceptor>,
    service: Arc<Service>,
    users: Arc<ArcSwap<Users>>,
) -> Result<()> {
    let Accepted {
        peer,
        prelude,
        reader,
        writer,
    } = timeout(
        service.limits.handshake(),
        handshake(socket, acceptor, service.ctrl.enable_proxy_protocol, &users),
    )
    .await
    .context("handshake timeout")??;
    let Some(req) = prelude.request else {
        return fallback::run(
            &service.ctrl,
            service.limits,
            &peer,
            prelude.rest,
            reader,
            writer,
        )
        .await;
    };
    drop(prelude.rest);
    let _device = req.user.admit(peer.src.ip()).context("device limit")?;
    let ctx = Session {
        service,
        user: req.user,
        source: peer.src,
    };
    tokio::select! {
        biased;
        _=ctx.user.revoke.cancelled()=>Ok(()),
        result=async{
            match req.body{
                Body::Tcp(addr)=>relay::tcp(&ctx,addr,reader,&mut Sink::Single(writer)).await,
                Body::Udp(mode)=>udp::run(&ctx,reader,&mut Sink::Single(writer),mode).await,
                Body::Mux { anytls, activity } => mux::run(&ctx, reader, writer, anytls, req.vision, activity).await,
            }
        }=>result,
    }
}
