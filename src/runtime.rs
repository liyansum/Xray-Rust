use crate::{
    config::{Config, Node},
    inbound,
    panel::{Panel, Unreported},
    relay::Service,
    route::Router,
    tls,
};
use anyhow::{Context, Result, anyhow};
use arc_swap::ArcSwap;
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{
    net::TcpListener,
    signal::unix::{Signal, SignalKind, signal},
    sync::{oneshot, watch},
    task::{JoinHandle, JoinSet},
    time::{self, MissedTickBehavior},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

type Listener = Arc<TcpListener>;
type Listeners = HashMap<SocketAddr, Listener>;
struct Ready {
    panel: Panel,
    service: Arc<Service>,
    listener: Listener,
    acceptor: Option<TlsAcceptor>,
}
struct Running {
    stop: CancellationToken,
    listener: watch::Receiver<Listener>,
    // All supported nodes are UniProxy Trojan nodes. Listener ports may change.
    identity: (String, u64),
    from_old: Option<oneshot::Sender<Unreported>>,
    task: JoinHandle<Unreported>,
}
fn address(node: &Node, port: u16) -> SocketAddr {
    SocketAddr::new(
        node.controller_config.listen_ip.unwrap_or([0; 4].into()),
        port,
    )
}

async fn prepare(config: &Config, router: Arc<Router>, old: &[Running]) -> Result<Vec<Ready>> {
    let mut reuse = Listeners::new();
    for existing in old {
        let socket = existing.listener.borrow().clone();
        reuse.insert(socket.local_addr()?, socket);
    }
    let mut nodes = vec![];
    for node in &config.nodes {
        let acceptor = tls::load(&node.controller_config.cert_config)?;
        let mut panel = Panel::new(node.clone(), &config.assets)?;
        let change = panel.config().await?.context("no initial node config")?;
        panel.refresh_users().await?;
        let addr = address(node, change.port);
        let listener = match reuse.remove(&addr) {
            Some(socket) => socket,
            None => Arc::new(
                TcpListener::bind(addr)
                    .await
                    .with_context(|| format!("bind {addr}"))?,
            ),
        };
        let policy = ArcSwap::from_pointee(panel.commit(change));
        let service = Arc::new(Service {
            ctrl: node.controller_config.clone(),
            router: router.clone(),
            limits: config.connection_config,
            policy,
            xudp: Default::default(),
        });
        nodes.push(Ready {
            listener,
            service,
            acceptor,
            panel,
        })
    }
    Ok(nodes)
}

type Stamp = Option<(SystemTime, u64)>;

struct ReloadFailure {
    stamp: Stamp,
    delay: Duration,
    retry_at: time::Instant,
}
impl ReloadFailure {
    fn record(previous: Option<Self>, stamp: Stamp, now: time::Instant) -> Self {
        let delay = match previous {
            Some(last) if last.stamp == stamp => (last.delay * 2).min(Duration::from_secs(30)),
            _ => Duration::from_secs(2),
        };
        Self {
            stamp,
            delay,
            retry_at: now + delay,
        }
    }
    fn waiting(&self, stamp: Stamp, now: time::Instant) -> bool {
        self.stamp == stamp && now < self.retry_at
    }
}

fn stamp(file: &Path) -> Stamp {
    let metadata = std::fs::metadata(file).ok()?;
    Some((metadata.modified().ok()?, metadata.len()))
}

fn start(ready: Ready) -> Running {
    let Ready {
        mut panel,
        service,
        listener,
        mut acceptor,
    } = ready;
    let api = &panel.node.api_config;
    let identity = (api.api_host.trim_end_matches('/').to_owned(), api.node_id);
    let (from_old, mut prior) = oneshot::channel();
    let stop = CancellationToken::new();
    let cancelled = stop.clone();
    let (tx, listener) = watch::channel(listener);
    let mut incoming = listener.clone();
    let task = tokio::spawn(async move {
        let users = panel.users.clone();
        let mut connections = JoinSet::new();
        let id = panel.node.api_config.node_id;
        let accept = async {
            let cert = &service.ctrl.cert_config;
            let timestamps = || (stamp(&cert.cert_file), stamp(&cert.key_file));
            let mut last = timestamps();
            let mut refresh = time::interval(Duration::from_secs(3));
            let mut socket = incoming.borrow_and_update().clone();
            tracing::info!(id,addr=?socket.local_addr(),users=users.load().by_id.len(),"listening");
            loop {
                tokio::select! {
                    result=socket.accept()=>match result{
                        Ok((client,_))=>{
                            let (tls,node,users)=(acceptor.clone(),service.clone(),users.clone());
                            connections.spawn(async move{
                                if let Err(e)=inbound::serve(client,tls,node,users).await{tracing::debug!(%e,"connection closed")}
                            });
                        }
                        Err(e)=>{tracing::warn!(%e,"accept failed");time::sleep(Duration::from_millis(150)).await;}
                    },
                    Some(res)=connections.join_next(),if !connections.is_empty()=>if let Err(e)=res{tracing::error!(%e,"connection task failed")},
                    _=incoming.changed()=>socket=incoming.borrow_and_update().clone(),
                    _=refresh.tick(),if cert.tls()=>{
                        let now=timestamps();
                        if now!=last{
                            match tls::load(cert){
                                Ok(tls)=>{acceptor=tls;last=now;tracing::info!(id,"certificate reloaded")}
                                Err(e)=>tracing::warn!(%e,"keeping previous certificate"),
                            }
                        }
                    }
                }
            }
        };
        let update = async {
            let mut tick = time::interval(Duration::from_secs(service.ctrl.update_periodic));
            tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
            tick.tick().await;
            loop {
                tokio::select! {_=cancelled.cancelled()=>break,_=tick.tick()=>()}
                let change = async {
                    if let Some(update) = panel.config().await? {
                        let addr = address(&panel.node, update.port);
                        let new = if tx.borrow().local_addr()? != addr {
                            Some(Arc::new(TcpListener::bind(addr).await?))
                        } else {
                            None
                        };
                        service.policy.store(Arc::new(panel.commit(update)));
                        if let Some(new) = new {
                            tx.send_replace(new);
                            tracing::info!(id,%addr,"listener changed")
                        }
                    }
                    Result::<()>::Ok(())
                };
                if let Err(e) = change.await {
                    tracing::warn!(id,%e,"node update failed")
                }
                if let Err(e) = panel.refresh_users().await {
                    tracing::warn!(id,%e,"user update failed")
                }
                panel.report(&mut prior).await;
            }
        };
        tokio::select! {_=accept=>(),_=update=>(),_=cancelled.cancelled()=>()}
        connections.shutdown().await;
        let _ = time::timeout(Duration::from_secs(5), panel.report(&mut prior)).await;
        panel.into_unreported()
    });
    Running {
        stop,
        listener,
        identity,
        from_old: Some(from_old),
        task,
    }
}

async fn stop(nodes: Vec<Running>, replacements: &mut [Running]) {
    let mut counts = HashMap::new();
    for n in nodes.iter().chain(replacements.iter()) {
        *counts.entry(n.identity.clone()).or_insert(0usize) += 1;
    }
    for n in &nodes {
        n.stop.cancel();
    }
    for n in nodes {
        match n.task.await {
            Ok(rest) if !rest.is_empty() => {
                // Transfer only between an unambiguous old/new pair. A deleted
                // node or an unrelated panel with the same UID must never match.
                if counts[&n.identity] == 2
                    && let Some(new) = replacements.iter_mut().find(|r| r.identity == n.identity)
                    && let Some(tx) = new.from_old.take()
                    && tx.send(rest).is_ok()
                {
                    continue;
                }
                tracing::warn!(
                    id = n.identity.1,
                    "unreported data has no unique replacement"
                );
            }
            Err(err) => tracing::error!(%err,"node task failed"),
            _ => (),
        }
    }
}
fn signals() -> Result<[Signal; 3]> {
    Ok([
        signal(SignalKind::terminate())?,
        signal(SignalKind::interrupt())?,
        signal(SignalKind::hangup())?,
    ])
}

pub async fn run(
    path: PathBuf,
    assets: Option<PathBuf>,
    cfg: Config,
    router: Router,
) -> Result<()> {
    let signals = signals()?;
    let last = stamp(&path);
    let nodes = prepare(&cfg, Arc::new(router), &[])
        .await?
        .into_iter()
        .map(start)
        .collect::<Vec<_>>();
    drop(cfg);
    supervise(path, assets, last, nodes, signals).await
}

async fn supervise(
    path: PathBuf,
    assets: Option<PathBuf>,
    mut last: Stamp,
    mut nodes: Vec<Running>,
    [mut term, mut interrupt, mut reload]: [Signal; 3],
) -> Result<()> {
    let mut tick = time::interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut failure: Option<ReloadFailure> = None;
    let outcome = loop {
        let next_stamp = tokio::select! {
            _=term.recv()=>break Ok(()),
            _=interrupt.recv()=>break Ok(()),
            _=reload.recv()=>{
                failure = None;
                stamp(&path)
            },
            _=tick.tick()=>{
                if nodes.iter().any(|n| n.task.is_finished()) {
                    break Err(anyhow!("node stopped unexpectedly"));
                }
                let current = stamp(&path);
                if current == last {
                    failure = None;
                    continue;
                }
                if failure.as_ref().is_some_and(|f| f.waiting(current, time::Instant::now())) {
                    continue;
                }
                current
            }
        };
        let prepare_reload = async {
            let updated = Config::read(&path, assets.as_deref())?;
            let router = Arc::new(Router::new(&updated)?);
            prepare(&updated, router, &nodes).await
        };
        match prepare_reload.await {
            Ok(ready) => {
                let previous = std::mem::take(&mut nodes);
                for n in &previous {
                    n.stop.cancel()
                }
                nodes = ready.into_iter().map(start).collect();
                stop(previous, &mut nodes).await;
                last = next_stamp;
                failure = None;
                tracing::info!("configuration reloaded");
            }
            Err(e) => {
                let f = ReloadFailure::record(failure, next_stamp, time::Instant::now());
                tracing::error!(%e,retry_secs=f.delay.as_secs(),"reload rejected, previous nodes retained");
                failure = Some(f);
            }
        }
    };
    stop(nodes, &mut []).await;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_delay_is_capped_and_applies_only_to_the_failed_revision() {
        let now = time::Instant::now();
        let changed = Some((SystemTime::UNIX_EPOCH, 12));
        let mut last = None;
        for n in [2, 4, 8, 16, 30, 30] {
            let failure = ReloadFailure::record(last, None, now);
            assert_eq!(failure.delay.as_secs(), n);
            assert!(failure.waiting(None, now));
            assert!(!failure.waiting(None, now + Duration::from_secs(n)));
            assert!(!failure.waiting(changed, now));
            last = Some(failure);
        }
        assert_eq!(ReloadFailure::record(last, changed, now).delay.as_secs(), 2);
    }

    #[tokio::test]
    async fn failed_node_still_joins_the_healthy_node() {
        let socket = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let (_, listener) = watch::channel(socket);
        let finished = CancellationToken::new();
        let make_node = |id| {
            let stop = CancellationToken::new();
            let cancelled = stop.clone();
            let finished = finished.clone();
            Running {
                stop,
                listener: listener.clone(),
                identity: ("test".into(), id),
                from_old: None,
                task: tokio::spawn(async move {
                    if id == 2 {
                        cancelled.cancelled().await;
                        tokio::task::yield_now().await;
                        finished.cancel();
                    }
                    Unreported::default()
                }),
            }
        };
        let nodes = vec![make_node(1), make_node(2)];
        while !nodes[0].task.is_finished() {
            tokio::task::yield_now().await;
        }
        let result = supervise(PathBuf::new(), None, None, nodes, signals().unwrap()).await;
        assert_eq!(result.unwrap_err().to_string(), "node stopped unexpectedly");
        assert!(finished.is_cancelled());
    }
}
