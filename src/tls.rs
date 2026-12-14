use crate::config::Cert;
use anyhow::{Context as _, Result};
use rustls::{
    ServerConfig,
    pki_types::ServerName,
    server::{ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    fs::File,
    io::{self, BufReader},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_rustls::TlsAcceptor;

#[derive(Debug)]
struct Resolver {
    key: Arc<CertifiedKey>,
    strict: bool,
}
impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if self.strict {
            let name = ServerName::try_from(hello.server_name()?).ok()?;
            let certificate = ParsedCertificate::try_from(self.key.end_entity_cert().ok()?).ok()?;
            rustls::client::verify_server_name(&certificate, &name).ok()?;
        }
        Some(self.key.clone())
    }
}
pub fn load(cert: &Cert) -> Result<Option<TlsAcceptor>> {
    if !cert.tls() {
        return Ok(None);
    }
    let certs = rustls_pemfile::certs(&mut BufReader::new(
        File::open(&cert.cert_file).context("open CertFile")?,
    ))
    .collect::<io::Result<Vec<_>>>()?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(
        File::open(&cert.key_file).context("open KeyFile")?,
    ))?
    .context("missing private key")?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let key = Arc::new(CertifiedKey::from_der(certs, key, &provider)?);
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Resolver {
            key,
            strict: cert.reject_unknown_sni,
        }));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    if cert.disable_session_resumption {
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
    } else {
        config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new()?;
        config.send_tls13_tickets = 1;
    }
    Ok(Some(TlsAcceptor::from(Arc::new(config))))
}

// Do not let rustls read past a TLS record into raw Vision data. Until the
// flow is known, limit each read to the current header or record body.
pub struct RecordIo {
    pub socket: TcpStream,
    pub limited: bool,
    pub vision_end: Option<Arc<AtomicBool>>,
    pub write_activity: Option<Arc<crate::relay::Activity>>,
    header: [u8; 5],
    pos: usize,
    remaining: usize,
}
impl RecordIo {
    pub fn new(socket: TcpStream) -> Self {
        Self {
            socket,
            limited: true,
            vision_end: None,
            write_activity: None,
            header: [0; 5],
            pos: 0,
            remaining: 0,
        }
    }
}
impl AsyncRead for RecordIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // An uplink End keeps this direction in TLS permanently. Finish any
        // partial record before allowing rustls to read across boundaries.
        if this.limited
            && this.pos == 0
            && this.remaining == 0
            && this
                .vision_end
                .as_ref()
                .is_some_and(|end| end.load(Relaxed))
        {
            this.limited = false;
            this.vision_end = None;
        }
        if !this.limited {
            return Pin::new(&mut this.socket).poll_read(cx, out);
        }
        let limit = if this.remaining == 0 {
            5 - this.pos
        } else {
            this.remaining
        };
        let cap = out.remaining().min(limit);
        let mut tmp = ReadBuf::new(out.initialize_unfilled_to(cap));
        ready!(Pin::new(&mut this.socket).poll_read(cx, &mut tmp))?;
        let n = tmp.filled().len();
        if this.remaining == 0 {
            this.header[this.pos..this.pos + n].copy_from_slice(tmp.filled());
            this.pos += n;
            if this.pos == 5 {
                this.remaining = u16::from_be_bytes([this.header[3], this.header[4]]) as usize;
                this.pos = 0;
            }
        } else {
            this.remaining -= n;
        }
        out.advance(n);
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for RecordIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.socket).poll_write(cx, buf))?;
        if n > 0
            && let Some(activity) = &self.write_activity
        {
            activity.mark();
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        true
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.socket).poll_write_vectored(cx, bufs))?;
        if n > 0
            && let Some(activity) = &self.write_activity
        {
            activity.mark();
        }
        Poll::Ready(Ok(n))
    }
}

// TlsStream::poll_read may batch multiple records. While looking for the
// application header use AsyncBufRead, which exposes only the current plaintext.
pub struct OneRecord<'a>(pub &'a mut tokio_rustls::server::TlsStream<RecordIo>);
impl AsyncRead for OneRecord<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        use tokio::io::AsyncBufRead;
        let input = ready!(Pin::new(&mut *self.0).poll_fill_buf(cx))?;
        let n = input.len().min(out.remaining());
        out.put_slice(&input[..n]);
        Pin::new(&mut *self.0).consume(n);
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn vision_end_waits_for_an_outer_record_boundary() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for split in [2, 5, 7] {
            let mut peer = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let mut io = RecordIo::new(listener.accept().await.unwrap().0);
            let end = Arc::new(AtomicBool::new(false));
            io.vision_end = Some(end.clone());
            let record = [23, 3, 3, 0, 4, 1, 2, 3, 4];
            peer.write_all(&record).await.unwrap();
            peer.write_all(&record).await.unwrap();
            let mut data = [0; 9];
            io.read_exact(&mut data[..split]).await.unwrap();
            end.store(true, Relaxed);
            io.read_exact(&mut data[split..]).await.unwrap();
            assert_eq!(data, record);
            assert!(io.limited);
            io.read_exact(&mut data).await.unwrap();
            assert_eq!(data, record);
            assert!(!io.limited && io.vision_end.is_none());
        }
    }

    #[test]
    fn hybrid_kx_available() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }
}
