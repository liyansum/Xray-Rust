use crate::{
    config::{self, Config, Controller},
    dns::{self, Dns},
    matcher::{Domains, Networks},
};
use anyhow::{Context, Result, bail, ensure};
use regex::RegexSet;
use serde::Deserialize;
pub use shadowsocks::relay::socks5::Address as Addr;
use shadowsocks::{ServerConfig, context::SharedContext};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct RouteConfig {
    domain_strategy: String,
    rules: Vec<RuleConfig>,
    domain_matcher: Option<String>,
}
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct RuleConfig {
    #[serde(rename = "type")]
    kind: String,
    rule_tag: String,
    outbound_tag: String,
    domain: Vec<String>,
    ip: Vec<String>,
    port: Option<serde_json::Value>,
    network: String,
    protocol: Vec<String>,
    inbound_tag: Vec<String>,
    source: Vec<String>,
    source_port: Option<serde_json::Value>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Outbound {
    tag: String,
    protocol: String,
    send_through: Option<IpAddr>,
    #[serde(default)]
    settings: Settings,
}
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Settings {
    domain_strategy: String,
    servers: Vec<Server>,
}
#[derive(Deserialize)]
struct Server {
    address: String,
    port: u16,
    method: String,
    password: String,
}

pub enum Via {
    Direct {
        strategy: String,
        bind: Option<IpAddr>,
    },
    Block,
    Shadowsocks(SharedContext, Box<ServerConfig>),
}

/// Only explicit policy decisions may be reused after a failed UDP route.
#[derive(Debug)]
pub struct Blocked(&'static str);
impl std::fmt::Display for Blocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Blocked {}

impl Via {
    fn direct(strategy: &str, bind: Option<IpAddr>) -> Result<Self> {
        let strategy = strategy.to_ascii_lowercase();
        ensure!(
            matches!(
                strategy.as_str(),
                "" | "asis"
                    | "useip"
                    | "useipv4"
                    | "useipv6"
                    | "useipv4v6"
                    | "useipv6v4"
                    | "forceip"
                    | "forceipv4"
                    | "forceipv6"
                    | "forceipv4v6"
                    | "forceipv6v4"
            ),
            "unsupported domain strategy"
        );
        Ok(Self::Direct {
            strategy,
            bind: bind.filter(|ip| !ip.is_unspecified()),
        })
    }
    fn build(out: Outbound) -> Result<Self> {
        match out.protocol.to_ascii_lowercase().as_str() {
            "blackhole" | "block" => Ok(Self::Block),
            "direct" | "freedom" => Self::direct(&out.settings.domain_strategy, out.send_through),
            "shadowsocks" => {
                ensure!(
                    out.settings.servers.len() == 1 && out.send_through.is_none(),
                    "expected one Shadowsocks server without sendThrough"
                );
                let s = out.settings.servers.into_iter().next().unwrap();
                ensure!(
                    s.port != 0 && !s.password.is_empty() && !s.address.is_empty(),
                    "invalid Shadowsocks settings"
                );
                let cipher = s
                    .method
                    .parse()
                    .map_err(|_| anyhow::anyhow!("unsupported Shadowsocks cipher"))?;
                let addr = match s.address.parse::<IpAddr>() {
                    Ok(ip) => shadowsocks::ServerAddr::SocketAddr(SocketAddr::new(ip, s.port)),
                    Err(_) => shadowsocks::ServerAddr::DomainName(s.address, s.port),
                };
                let server = ServerConfig::new(addr, s.password, cipher)
                    .map_err(|_| anyhow::anyhow!("invalid Shadowsocks settings"))?;
                Ok(Self::Shadowsocks(
                    shadowsocks::context::Context::new_shared(
                        shadowsocks::config::ServerType::Local,
                    ),
                    Box::new(server),
                ))
            }
            _ => bail!("unsupported outbound protocol {}", out.protocol),
        }
    }
}
pub struct Policy {
    pub tag: String,
    pub audit: RegexSet,
    pub extra_dns: Dns,
    pub default: Arc<Via>,
}
impl Policy {
    pub fn default_outbound(c: &Controller) -> Result<Arc<Via>> {
        let strategy = if c.enable_dns {
            c.dns_type.as_deref().unwrap_or("UseIP")
        } else {
            "AsIs"
        };
        Ok(Arc::new(Via::direct(strategy, c.send_ip)?))
    }
}

#[derive(Default)]
struct Ports(Vec<(u16, u16)>);
impl Ports {
    fn parse(input: Option<serde_json::Value>) -> Result<Self> {
        let mut ports = vec![];
        if let Some(v) = input {
            let port = v
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| v.to_string());
            for part in port.split(',') {
                let part = part.trim();
                let (a, b) = part.split_once('-').unwrap_or((part, part));
                let pair = (a.parse()?, b.parse()?);
                ensure!(pair.0 <= pair.1, "invalid port range");
                ports.push(pair)
            }
        }
        Ok(Self(ports))
    }
    fn includes(&self, n: u16) -> bool {
        self.0.is_empty() || self.0.iter().any(|(a, b)| (*a..=*b).contains(&n))
    }
}
struct Rule {
    via: Arc<Via>,
    tag: String,
    domains: Option<Domains>,
    ips: Option<Networks>,
    src: Option<Networks>,
    ports: Ports,
    src_ports: Ports,
    networks: Vec<String>,
    protocol: Vec<String>,
    inbound: Vec<String>,
}

pub struct Router {
    pub dns: Dns,
    rules: Vec<Rule>,
    strategy: String,
}
pub struct Target {
    pub via: Arc<Via>,
    pub addr: Addr,
    pub addresses: Vec<SocketAddr>,
}
impl Router {
    pub fn new(config: &Config) -> Result<Self> {
        let mut via = HashMap::new();
        for out in config::json::<Vec<Outbound>>(&config.outbound_config_path)? {
            ensure!(
                via.insert(out.tag.clone(), Arc::new(Via::build(out)?))
                    .is_none(),
                "duplicate outbound tag"
            );
        }
        for node in &config.nodes {
            Policy::default_outbound(&node.controller_config)?;
        }
        let rc: RouteConfig = config::json(&config.route_config_path)?;
        let strategy = rc.domain_strategy.to_ascii_lowercase();
        ensure!(
            matches!(
                strategy.as_str(),
                "" | "asis" | "ipifnonmatch" | "ipondemand"
            ),
            "unknown routing strategy"
        );
        let mut rules = vec![];
        let nets = |list: &[String], dir: &Path| {
            if list.is_empty() {
                Ok(None)
            } else {
                Networks::new(list, dir).map(Some)
            }
        };
        for r in rc.rules {
            ensure!(
                r.kind.is_empty() || r.kind == "field",
                "unsupported route type"
            );
            let domains = if r.domain.is_empty() {
                None
            } else {
                Some(Domains::new(&r.domain, &config.assets)?)
            };
            let networks = r
                .network
                .split(',')
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .map(str::to_owned)
                .collect();
            rules.push(Rule {
                via: via
                    .get(&r.outbound_tag)
                    .with_context(|| format!("unknown outbound tag {}", r.outbound_tag))?
                    .clone(),
                tag: r.outbound_tag,
                domains,
                ips: nets(&r.ip, &config.assets)?,
                src: nets(&r.source, &config.assets)?,
                ports: Ports::parse(r.port)?,
                src_ports: Ports::parse(r.source_port)?,
                networks,
                protocol: r.protocol,
                inbound: r.inbound_tag,
            });
        }
        Ok(Self {
            dns: Dns::new(config)?,
            rules,
            strategy,
        })
    }
    pub fn len(&self) -> usize {
        self.rules.len()
    }
    fn pick(&self, query: &Query, ips: &[IpAddr]) -> Option<&Rule> {
        self.rules.iter().find(|r| {
            (r.networks.is_empty() || r.networks.iter().any(|n| n == query.network))
                && (r.protocol.is_empty()
                    || r.protocol.iter().any(|p| query.protocol.starts_with(p)))
                && (r.inbound.is_empty() || r.inbound.iter().any(|t| t == query.tag))
                && r.ports.includes(query.port)
                && r.src_ports.includes(query.source.port())
                && r.src.as_ref().is_none_or(|m| m.matches(query.source.ip()))
                && r.domains
                    .as_ref()
                    .is_none_or(|d| !query.name.is_empty() && d.matches(query.name))
                && r.ips
                    .as_ref()
                    .is_none_or(|m| ips.iter().any(|ip| m.matches(*ip)))
        })
    }
    pub async fn route(
        &self,
        policy: &Policy,
        source: SocketAddr,
        addr: Addr,
        protocol: &str,
        udp: bool,
    ) -> Result<Target> {
        ensure!(addr.port() > 0, "invalid port");
        let network = if udp { "udp" } else { "tcp" };
        ensure!(
            policy.audit.is_empty() || !policy.audit.is_match(&format!("{network}:{addr}")),
            Blocked("blocked by audit rule")
        );
        let mut ips = vec![];
        let name = match &addr {
            Addr::DomainNameAddress(host, _) => host.as_str(),
            Addr::SocketAddress(s) => {
                ips.push(s.ip());
                ""
            }
        };
        let query = Query {
            name,
            tag: &policy.tag,
            source,
            network,
            protocol,
            port: addr.port(),
        };
        let mut selected = self.pick(&query, &ips);
        if !name.is_empty()
            && (self.strategy == "ipondemand"
                || (self.strategy == "ipifnonmatch" && selected.is_none()))
        {
            ips = self.dns.lookup(name, &policy.extra_dns).await?;
            selected = self.pick(&query, &ips);
        }
        let (tag, via) = selected.map_or((policy.tag.as_str(), &policy.default), |r| {
            (&*r.tag, &r.via)
        });
        tracing::info!(target:"access",%source,%network,%addr,%tag);
        match via.as_ref() {
            Via::Block => bail!(Blocked("blocked by route")),
            Via::Shadowsocks(..) => ips.clear(),
            Via::Direct { strategy, bind } => {
                if !name.is_empty() {
                    if ips.is_empty() {
                        ips = if strategy.is_empty() || strategy == "asis" {
                            dns::system(name).await?
                        } else {
                            self.dns.lookup(name, &policy.extra_dns).await?
                        }
                    }
                    if strategy.ends_with("ipv4") {
                        ips.retain(IpAddr::is_ipv4)
                    }
                    if strategy.ends_with("ipv6") {
                        ips.retain(IpAddr::is_ipv6)
                    }
                }
                if ips.len() > 1 {
                    let mut seen = HashSet::with_capacity(ips.len());
                    ips.retain(|ip| seen.insert(*ip));
                    // UseIP prefers IPv4. Respect explicit IPv6-first outbounds.
                    ips.sort_by_key(|ip| ip.is_ipv6() != strategy.ends_with("6v4"));
                }
                if let Some(bind) = bind {
                    ips.retain(|ip| ip.is_ipv4() == bind.is_ipv4())
                }
                ensure!(!ips.is_empty(), "no suitable address")
            }
        }
        let addresses = ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, addr.port()))
            .collect();
        Ok(Target {
            via: via.clone(),
            addr,
            addresses,
        })
    }
}
struct Query<'a> {
    name: &'a str,
    tag: &'a str,
    source: SocketAddr,
    network: &'a str,
    protocol: &'a str,
    port: u16,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cidr_merge_and_domain_boundaries() {
        let dir = Path::new(".");
        let nets = Networks::new(
            &[
                "10.0.0.0/8".into(),
                "10.0.1.0/24".into(),
                "2001:db8::/32".into(),
            ],
            dir,
        )
        .unwrap();
        assert!(nets.matches("10.2.3.4".parse().unwrap()));
        assert!(!nets.matches("11.2.3.4".parse().unwrap()));
        assert!(nets.matches("2001:db8::1".parse().unwrap()));
        let domains = Domains::new(
            &[
                "domain:example.com".into(),
                "full:a.b".into(),
                "regexp:^test[0-9]$".into(),
            ],
            dir,
        )
        .unwrap();
        for name in ["example.com", "www.example.com", "a.b", "test3"] {
            assert!(domains.matches(name))
        }
        for name in ["nonexample.com", "www.a.b", "test33"] {
            assert!(!domains.matches(name))
        }
    }
    #[tokio::test]
    #[ignore = "requires local deployment files, no network access"]
    async fn supplied_config() {
        let cfg = Config::read(Path::new("XrayR/config.yml"), Some(Path::new("XrayR"))).unwrap();
        let router = Router::new(&cfg).unwrap();
        assert_eq!(router.len(), 9);
        let check = |name, protocol, ip, expected| {
            let q = Query {
                tag: "test",
                name,
                protocol,
                source: "127.0.0.1:1234".parse().unwrap(),
                network: "tcp",
                port: 443,
            };
            let ips = vec![ip];
            assert_eq!(router.pick(&q, &ips).map(|r| r.tag.as_str()), expected);
        };
        let public = "192.0.2.3".parse().unwrap();
        for name in [
            "netflix.com",
            "disneyplus.com",
            "hbo.com",
            "openai.com",
            "tiktok.com",
        ] {
            check(name, "", public, Some("cloudflare-warp"));
        }
        check("taobao.com", "", public, Some("block"));
        check("", "bittorrent", public, Some("block"));
        check("", "", "10.1.2.3".parse().unwrap(), Some("block"));
        check(
            "",
            "",
            "114.114.114.114".parse().unwrap(),
            Some("cloudflare-warp"),
        );
        check("example.com", "", public, None);
        let policy = Policy {
            tag: "test".into(),
            default: Policy::default_outbound(&cfg.nodes[0].controller_config).unwrap(),
            audit: RegexSet::empty(),
            extra_dns: Dns::extra(vec![], Path::new(".")).unwrap(),
        };
        for udp in [true, false] {
            let src = "127.0.0.1:8080".parse().unwrap();
            let warp = router
                .route(
                    &policy,
                    src,
                    Addr::DomainNameAddress("netflix.com".into(), 443),
                    "",
                    udp,
                )
                .await
                .unwrap();
            assert!(matches!(&*warp.via, Via::Shadowsocks(..)));
            let direct = router
                .route(
                    &policy,
                    src,
                    Addr::SocketAddress(SocketAddr::new(public, 443)),
                    "",
                    udp,
                )
                .await
                .unwrap();
            assert!(matches!(&*direct.via, Via::Direct { .. }));
        }
    }
}
