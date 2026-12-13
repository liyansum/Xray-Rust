use crate::{config, matcher::Domains};
use anyhow::{Context, Result, ensure};
use hickory_resolver::{
    TokioResolver,
    config::{LookupIpStrategy, NameServerConfig, ResolverConfig},
    name_server::TokioConnectionProvider,
    proto::xfer::Protocol,
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::Path,
    time::Duration,
};

#[derive(Deserialize)]
#[serde(untagged)]
pub enum Server {
    Simple(String),
    Detailed {
        address: String,
        port: Option<u16>,
        #[serde(default)]
        domains: Vec<String>,
    },
}
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct DnsConfig {
    servers: Vec<Server>,
    hosts: HashMap<String, serde_json::Value>,
    query_strategy: String,
}
pub struct Dns {
    servers: Vec<(Option<Domains>, TokioResolver)>,
    hosts: HashMap<String, Vec<IpAddr>>,
}
impl Dns {
    pub fn new(c: &config::Config) -> Result<Self> {
        let cfg: DnsConfig = config::json(&c.dns_config_path)?;
        let mut hosts = HashMap::new();
        for (name, values) in cfg.hosts {
            let addresses = match values {
                serde_json::Value::String(s) => vec![s.parse()?],
                v => serde_json::from_value(v)?,
            };
            hosts.insert(
                name.trim_start_matches("full:").to_ascii_lowercase(),
                addresses,
            );
        }
        Self::build(cfg.servers, &c.assets, hosts, &cfg.query_strategy)
    }
    pub fn extra(servers: Vec<Server>, assets: &Path) -> Result<Self> {
        Self::build(servers, assets, HashMap::new(), "")
    }
    fn build(
        servers: Vec<Server>,
        assets: &Path,
        hosts: HashMap<String, Vec<IpAddr>>,
        strategy: &str,
    ) -> Result<Self> {
        let mut all = vec![];
        for srv in servers {
            let (address, port, domains) = match srv {
                Server::Simple(s) => (s, None, vec![]),
                Server::Detailed {
                    address,
                    port,
                    domains,
                } => (address, port, domains),
            };
            let mut builder = if address == "localhost" {
                TokioResolver::builder_tokio()?
            } else {
                let mut rc = ResolverConfig::new();
                let (tcp, addr) = address
                    .strip_prefix("tcp://")
                    .map_or((false, address.as_str()), |v| (true, v));
                let addr = addr.trim_start_matches("udp://");
                let socket = addr
                    .parse::<SocketAddr>()
                    .or_else(|_| {
                        addr.parse()
                            .map(|ip| SocketAddr::new(ip, port.unwrap_or(53)))
                    })
                    .context("DNS requires a plain IP, IP:port, tcp://IP or localhost")?;
                if !tcp {
                    rc.add_name_server(NameServerConfig::new(socket, Protocol::Udp));
                }
                rc.add_name_server(NameServerConfig::new(socket, Protocol::Tcp));
                TokioResolver::builder_with_config(rc, TokioConnectionProvider::default())
            };
            let opts = builder.options_mut();
            opts.ip_strategy = match strategy.to_ascii_lowercase().as_str() {
                "useipv4" => LookupIpStrategy::Ipv4Only,
                "useipv6" => LookupIpStrategy::Ipv6Only,
                _ => LookupIpStrategy::Ipv4AndIpv6,
            };
            opts.timeout = Duration::from_secs(3);
            opts.cache_size = 4096;
            opts.attempts = 2;
            all.push((
                if domains.is_empty() {
                    None
                } else {
                    Some(Domains::new(&domains, assets)?)
                },
                builder.build(),
            ));
        }
        Ok(Self {
            servers: all,
            hosts,
        })
    }
    pub async fn lookup(&self, name: &str, panel: &Self) -> Result<Vec<IpAddr>> {
        if let Some(addrs) = self.hosts.get(name) {
            return Ok(addrs.clone());
        }
        let servers = panel.servers.iter().chain(&self.servers);
        for matched in [true, false] {
            for (domains, resolver) in servers.clone() {
                if domains.as_ref().is_some_and(|d| d.matches(name)) != matched {
                    continue;
                }
                if let Ok(result) = resolver.lookup_ip(name).await {
                    let list: Vec<_> = result.iter().map(|ip| ip.to_canonical()).collect();
                    if !list.is_empty() {
                        return Ok(list);
                    }
                }
            }
        }
        ensure!(servers.count() == 0, "configured DNS lookup failed");
        system(name).await
    }
}
pub async fn system(name: &str) -> Result<Vec<IpAddr>> {
    Ok(tokio::net::lookup_host((name, 0))
        .await?
        .map(|a| a.ip().to_canonical())
        .collect())
}
