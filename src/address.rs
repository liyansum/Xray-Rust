use crate::route::Addr;
use anyhow::{Result, bail, ensure};
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Clone, Copy, PartialEq)]
pub enum Format {
    Socks,
    Vless,
    Uot,
}
impl Format {
    fn types(self) -> [u8; 3] {
        match self {
            Self::Socks => [1, 3, 4],
            Self::Vless => [1, 2, 3],
            Self::Uot => [0, 2, 1],
        }
    }
    pub async fn read(self, r: &mut (impl AsyncRead + Unpin)) -> Result<Addr> {
        let mut port = 0;
        if self == Self::Vless {
            port = r.read_u16().await?
        }
        let kind = r.read_u8().await?;
        let [v4, domain, v6] = self.types();
        let mut raw = [0u8; 255];
        let n = if kind == v4 {
            4
        } else if kind == v6 {
            16
        } else if kind == domain {
            r.read_u8().await? as usize
        } else {
            bail!("invalid address family")
        };
        r.read_exact(&mut raw[..n]).await?;
        if self != Self::Vless {
            port = r.read_u16().await?
        }
        let ip = if kind == v4 {
            IpAddr::from(<[u8; 4]>::try_from(&raw[..4])?)
        } else if kind == v6 {
            IpAddr::from(<[u8; 16]>::try_from(&raw[..16])?)
        } else {
            return host(std::str::from_utf8(&raw[..n])?, port);
        };
        Ok(Addr::SocketAddress(SocketAddr::new(
            ip.to_canonical(),
            port,
        )))
    }
    pub fn put(self, addr: &Addr, out: &mut Vec<u8>) {
        if self == Self::Vless {
            out.extend(addr.port().to_be_bytes());
        }
        let [v4, domain, v6] = self.types();
        match addr {
            Addr::SocketAddress(SocketAddr::V4(s)) => {
                out.push(v4);
                out.extend(s.ip().octets());
            }
            Addr::SocketAddress(SocketAddr::V6(s)) => {
                out.push(v6);
                out.extend(s.ip().octets());
            }
            Addr::DomainNameAddress(name, _) => {
                out.extend([domain, name.len() as u8]);
                out.extend(name.as_bytes());
            }
        }
        if self != Self::Vless {
            out.extend(addr.port().to_be_bytes());
        }
    }
}
pub fn host(name: &str, port: u16) -> Result<Addr> {
    let name = name.trim_end_matches('.');
    ensure!(
        !name.is_empty() && name.len() <= 253 && !name.bytes().any(|b| b <= 32 || b == 127),
        "invalid domain"
    );
    Ok(match name.parse::<IpAddr>() {
        Ok(ip) => Addr::SocketAddress(SocketAddr::new(ip.to_canonical(), port)),
        Err(_) => {
            ensure!(!name.contains(['/', ':', '@']), "invalid domain");
            Addr::DomainNameAddress(name.to_ascii_lowercase(), port)
        }
    })
}
