//! Commit ETags only after successful validation and publication.
use crate::{
    config::Node,
    dns::{Dns, Server},
    route::Policy,
    users::{Counts, Meter, Snapshot, Users},
};
use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwap;
use regex::RegexSet;
use reqwest::{
    Client, Method, StatusCode,
    header::{ETAG, HeaderValue, IF_NONE_MATCH},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::HashMap,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::oneshot;

#[derive(Deserialize)]
struct Settings {
    server_port: u16,
    routes: Option<Vec<PanelRule>>,
}
#[derive(Deserialize)]
struct PanelRule {
    action: String,
    #[serde(rename = "match", default)]
    patterns: Vec<String>,
    action_value: Option<String>,
}
#[derive(Deserialize)]
struct Alive {
    alive: Counts,
}
type Tag = Option<HeaderValue>;
// Only the old node's unacknowledged work crosses a committed reload.
// Never share live device counters with a replacement still being prepared.
#[derive(Default)]
pub struct Unreported {
    traffic: HashMap<u64, [u64; 2]>,
    alive: HashMap<u64, Vec<IpAddr>>,
}
impl Unreported {
    pub fn is_empty(&self) -> bool {
        self.traffic.is_empty() && self.alive.is_empty()
    }
}
// Restores a drained snapshot on HTTP errors and on cancellation during reload.
struct Report<'a> {
    meters: &'a HashMap<u64, Arc<Meter>>,
    traffic: HashMap<u64, [u64; 2]>,
}
impl Drop for Report<'_> {
    fn drop(&mut self) {
        for (id, bytes) in self.traffic.drain() {
            self.meters[&id].restore(bytes);
        }
    }
}
pub struct Panel {
    client: Client,
    pub node: Node,
    assets: PathBuf,
    config_tag: Tag,
    user_tag: Tag,
    embedded: bool,
    pub users: Arc<ArcSwap<Users>>,
    meters: HashMap<u64, Arc<Meter>>,
    pending: HashMap<u64, Vec<IpAddr>>,
}
pub struct Update {
    pub port: u16,
    pub policy: Policy,
    tag: Tag,
}

pub fn local_rules(node: &Node) -> Result<Vec<String>> {
    if node.controller_config.disable_get_rule {
        return Ok(vec![]);
    }
    let Some(path) = &node.api_config.rule_list_path else {
        return Ok(vec![]);
    };
    let rules = std::fs::read_to_string(path)?
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    RegexSet::new(&rules)?;
    Ok(rules)
}

impl Panel {
    pub fn new(node: Node, assets: &Path) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(node.api_config.timeout))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            client,
            node,
            assets: assets.into(),
            config_tag: None,
            user_tag: None,
            embedded: false,
            users: Arc::new(ArcSwap::from_pointee(Users::default())),
            meters: HashMap::new(),
            pending: HashMap::new(),
        })
    }
    fn request(&self, m: Method, path: &str) -> reqwest::RequestBuilder {
        let a = &self.node.api_config;
        self.client
            .request(
                m,
                format!(
                    "{}/api/v1/server/UniProxy/{path}",
                    a.api_host.trim_end_matches('/')
                ),
            )
            .query(&[
                ("node_type", "trojan"),
                ("node_id", &a.node_id.to_string()),
                ("token", &a.api_key),
            ])
    }
    async fn get<T: DeserializeOwned>(&self, path: &str, tag: &Tag) -> Result<Option<(T, Tag)>> {
        let mut req = self.request(Method::GET, path);
        if let Some(old) = tag {
            req = req.header(IF_NONE_MATCH, old);
        }
        let response = req.send().await.map_err(reqwest::Error::without_url)?;
        if response.status() == StatusCode::NOT_MODIFIED {
            ensure!(tag.is_some(), "unexpected 304 from {path}");
            return Ok(None);
        }
        ensure!(
            response.status().is_success(),
            "GET {path} failed ({})",
            response.status()
        );
        let tag = response.headers().get(ETAG).cloned();
        let payload = response
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("invalid {path} response"))?;
        Ok(Some((payload, tag)))
    }
    async fn post(&self, path: &str, body: &impl Serialize) -> Result<()> {
        let response = self
            .request(Method::POST, path)
            .json(body)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        let status = response.status();
        if path == "alive"
            && matches!(
                status,
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
            )
        {
            return Ok(());
        }
        ensure!(status.is_success(), "POST {path} failed ({status})");
        let result: serde_json::Value = response
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("invalid {path} acknowledgement"))?;
        ensure!(
            result.get("data").and_then(|d| d.as_bool()) != Some(false)
                && result.get("success").and_then(|d| d.as_bool()) != Some(false),
            "panel rejected {path}"
        );
        Ok(())
    }
    pub async fn config(&self) -> Result<Option<Update>> {
        let Some((s, tag)) = self.get::<Settings>("config", &self.config_tag).await? else {
            return Ok(None);
        };
        let port = s.server_port;
        ensure!(port > 0, "invalid server_port");
        let c = &self.node.controller_config;
        let mut rules = local_rules(&self.node)?;
        let mut dns = vec![];
        for r in s.routes.unwrap_or_default() {
            match r.action.as_str() {
                "block" if !c.disable_get_rule => {
                    rules.extend(r.patterns.into_iter().filter(|p| !p.trim().is_empty()))
                }
                "dns" => dns.push(Server::Detailed {
                    address: r.action_value.context("no DNS server")?,
                    port: None,
                    domains: r.patterns,
                }),
                _ => (),
            }
        }
        let policy = Policy {
            tag: format!(
                "Trojan_{}_{}",
                c.listen_ip.unwrap_or([0, 0, 0, 0].into()),
                port
            ),
            default: Policy::default_outbound(c)?,
            audit: RegexSet::new(rules).context("panel block rules")?,
            extra_dns: Dns::extra(dns, &self.assets)?,
        };
        Ok(Some(Update { port, policy, tag }))
    }
    pub fn commit(&mut self, update: Update) -> Policy {
        self.config_tag = update.tag;
        update.policy
    }

    pub async fn refresh_users(&mut self) -> Result<()> {
        let changed = self.get::<Snapshot>("user", &self.user_tag).await?;
        if let Some((snapshot, tag)) = changed {
            let old = self.users.load_full();
            let (next, alive) =
                old.build(snapshot, self.node.api_config.device_limit, &self.meters)?;
            self.embedded = alive.is_some();
            if let Some(counts) = alive {
                next.set_counts(&counts);
            } else if !next.by_id.is_empty()
                && let Some(alive) = self.alive().await
            {
                next.set_counts(&alive);
            }
            for user in next.by_id.values() {
                self.meters.insert(user.id, user.meter.clone());
            }
            let next = Arc::new(next);
            self.users.store(next.clone());
            old.retire(&next);
            self.user_tag = tag;
        } else if !self.embedded
            && let Some(counts) = self.alive().await
        {
            self.users.load().set_counts(&counts)
        }
        Ok(())
    }
    async fn alive(&self) -> Option<Counts> {
        match self.get::<Alive>("alivelist", &None).await {
            Ok(Some((resp, _))) => Some(resp.alive),
            _ => {
                tracing::warn!("alivelist unavailable, keeping previous counts");
                None
            }
        }
    }
    pub fn into_unreported(self) -> Unreported {
        let mut remaining = Unreported {
            alive: self.pending,
            ..Default::default()
        };
        if !self.node.controller_config.disable_upload_traffic {
            for (id, meter) in self.meters {
                let bytes = meter.take_bytes();
                if bytes != [0, 0] {
                    remaining.traffic.insert(id, bytes);
                }
            }
        }
        remaining
    }
    pub async fn report(&mut self, prior: &mut oneshot::Receiver<Unreported>) {
        // A fresh listener can accept connections while the retiring one reports.
        // The supervisor joins the old task before permitting another reload/stop.
        if let Ok(old) = prior.try_recv() {
            if !self.node.controller_config.disable_upload_traffic {
                for (id, bytes) in old.traffic {
                    self.meters.entry(id).or_default().restore(bytes);
                }
            }
            for (id, ips) in old.alive {
                self.pending.entry(id).or_default().extend(ips);
            }
        }
        let c = &self.node.controller_config;
        let mut traffic = HashMap::new();
        for (&id, meter) in &self.meters {
            let (bytes, ips) = meter.drain();
            let total = bytes[0].saturating_add(bytes[1]);
            if total > 0 && !c.disable_upload_traffic {
                traffic.insert(id, bytes);
            }
            if !ips.is_empty() && total >= c.device_online_min_traffic.saturating_mul(1000) {
                self.pending.entry(id).or_default().extend(ips);
            }
        }
        if !traffic.is_empty() {
            let mut report = Report {
                meters: &self.meters,
                traffic,
            };
            match self.post("push", &report.traffic).await {
                Ok(()) => report.traffic.clear(),
                Err(err) => tracing::warn!(%err,"retaining unreported traffic"),
            }
        }
        if !self.pending.is_empty() {
            for ips in self.pending.values_mut() {
                ips.sort_unstable();
                ips.dedup();
            }
            match self.post("alive", &self.pending).await {
                Ok(()) => self.pending.clear(),
                Err(e) => tracing::warn!(%e,"retaining online report"),
            }
        }
        self.meters
            .retain(|_, m| Arc::strong_count(m) > 1 || !m.empty());
    }
}
