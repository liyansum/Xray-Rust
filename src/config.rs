use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Config {
    #[serde(default)]
    pub log: Log,
    pub dns_config_path: Option<PathBuf>,
    pub route_config_path: Option<PathBuf>,
    pub outbound_config_path: Option<PathBuf>,
    inbound_config_path: Option<PathBuf>,
    #[serde(default)]
    pub connection_config: Limits,
    pub nodes: Vec<Node>,
    #[serde(skip)]
    pub assets: PathBuf,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
pub struct Log {
    pub level: String,
    pub access_path: Option<PathBuf>,
    pub error_path: Option<PathBuf>,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(default, rename_all = "PascalCase")]
pub struct Limits {
    pub handshake: u64,
    pub conn_idle: u64,
    pub uplink_only: u64,
    pub downlink_only: u64,
    pub buffer_size: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            handshake: 4,
            conn_idle: 300,
            uplink_only: 2,
            downlink_only: 4,
            buffer_size: 64,
        }
    }
}
impl Limits {
    pub fn idle(self) -> Duration {
        Duration::from_secs(self.conn_idle)
    }
    pub fn handshake(self) -> Duration {
        Duration::from_secs(self.handshake)
    }
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct Node {
    panel_type: String,
    pub api_config: Api,
    pub controller_config: Controller,
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct Api {
    pub api_host: String,
    pub api_key: String,
    #[serde(rename = "NodeID")]
    pub node_id: u64,
    node_type: String,
    #[serde(default)]
    pub timeout: u64,
    #[serde(default)]
    pub device_limit: usize,
    pub rule_list_path: Option<PathBuf>,
}
#[derive(Deserialize, Clone, Default)]
#[serde(default, rename_all = "PascalCase")]
pub struct Controller {
    #[serde(rename = "ListenIP")]
    pub listen_ip: Option<IpAddr>,
    #[serde(rename = "SendIP")]
    pub send_ip: Option<IpAddr>,
    pub update_periodic: u64,
    pub device_online_min_traffic: u64,
    pub disable_upload_traffic: bool,
    pub disable_get_rule: bool,
    pub disable_sniffing: bool,
    pub enable_proxy_protocol: bool,
    pub enable_fallback: bool,
    pub fall_back_configs: Option<Vec<Fallback>>,
    #[serde(rename = "EnableDNS")]
    pub enable_dns: bool,
    #[serde(rename = "DNSType")]
    pub dns_type: Option<String>,
    pub cert_config: Cert,
    global_device_limit_config: Option<Global>,
}
#[derive(Deserialize, Clone)]
struct Global {
    #[serde(rename = "Enable", default)]
    enable: bool,
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct Fallback {
    #[serde(rename = "SNI")]
    pub sni: Option<String>,
    pub alpn: Option<String>,
    pub path: Option<String>,
    pub dest: String,
    #[serde(default)]
    pub proxy_protocol_ver: u8,
}

#[derive(Deserialize, Clone, Default)]
#[serde(default, rename_all = "PascalCase")]
pub struct Cert {
    pub cert_mode: String,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub reject_unknown_sni: bool,
    pub disable_session_resumption: bool,
}
impl Cert {
    pub fn tls(&self) -> bool {
        self.cert_mode.eq_ignore_ascii_case("file")
    }
}

impl Config {
    pub fn read(path: &Path, assets: Option<&Path>) -> Result<Self> {
        let data = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let mut c: Self = serde_yaml::from_slice(&data)
            .map_err(|err| anyhow::anyhow!("invalid configuration near {:?}", err.location()))?;
        let dir = path.parent().unwrap_or(Path::new("."));
        c.assets = assets.unwrap_or(dir).to_owned();
        let resolve = |p: &mut Option<PathBuf>| {
            if let Some(file) = p {
                if file.as_os_str().is_empty() {
                    *p = None;
                } else if let (Some(base), Ok(rel)) = (assets, file.strip_prefix("/etc/XrayR")) {
                    *file = base.join(rel)
                } else if file.is_relative() {
                    *file = dir.join(&*file)
                }
            }
        };
        resolve(&mut c.route_config_path);
        resolve(&mut c.outbound_config_path);
        resolve(&mut c.dns_config_path);
        resolve(&mut c.inbound_config_path);
        ensure!(
            c.inbound_config_path.is_none(),
            "custom inbounds were removed. Leave InboundConfigPath empty"
        );
        let l = c.connection_config;
        ensure!(
            l.handshake > 0 && l.conn_idle > 0,
            "Handshake and ConnIdle must be positive"
        );
        ensure!(!c.nodes.is_empty(), "no nodes");
        for n in &mut c.nodes {
            let api = &mut n.api_config;
            resolve(&mut api.rule_list_path);
            ensure!(
                matches!(
                    n.panel_type.to_lowercase().as_str(),
                    "newv2board" | "v2board"
                ) && api.node_type.eq_ignore_ascii_case("trojan"),
                "expected NewV2board/V2board Trojan node"
            );
            ensure!(
                reqwest::Url::parse(&api.api_host).is_ok_and(|u| matches!(
                    u.scheme(),
                    "http" | "https"
                ) && u.has_host()
                    && u.query().is_none()
                    && u.fragment().is_none())
                    && !api.api_key.is_empty(),
                "invalid ApiHost or empty ApiKey"
            );
            if api.timeout == 0 {
                api.timeout = 30;
            }
            let ctrl = &mut n.controller_config;
            if ctrl.update_periodic == 0 {
                ctrl.update_periodic = 60;
            }
            ensure!(
                !ctrl
                    .global_device_limit_config
                    .as_ref()
                    .is_some_and(|g| g.enable),
                "Redis device limit removed"
            );
            let cert = &mut ctrl.cert_config;
            ensure!(
                cert.tls() || cert.cert_mode.eq_ignore_ascii_case("none"),
                "CertMode must be file or none"
            );
            if cert.tls() {
                for file in [&mut cert.cert_file, &mut cert.key_file] {
                    ensure!(!file.as_os_str().is_empty(), "missing CertFile or KeyFile");
                    if file.is_relative() {
                        *file = dir.join(&*file);
                    }
                }
            }
            if ctrl.enable_fallback {
                let rules = ctrl
                    .fall_back_configs
                    .as_mut()
                    .context("missing FallBackConfigs")?;
                ensure!(!rules.is_empty(), "empty FallBackConfigs");
                for f in rules {
                    ensure!(
                        f.proxy_protocol_ver <= 2 && !f.dest.is_empty(),
                        "invalid fallback"
                    );
                    if let Ok(port) = f.dest.parse::<u16>() {
                        ensure!(port > 0, "invalid fallback port");
                        f.dest = format!("127.0.0.1:{port}");
                    }
                }
            }
        }
        Ok(c)
    }
}

pub fn json<T: serde::de::DeserializeOwned + Default>(path: &Option<PathBuf>) -> Result<T> {
    let Some(p) = path else {
        return Ok(T::default());
    };
    let data = fs::read(p).with_context(|| format!("read {}", p.display()))?;
    serde_json::from_slice(&data)
        .map_err(|e| anyhow::anyhow!("invalid {} at {}:{}", p.display(), e.line(), e.column()))
}
