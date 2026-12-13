use crate::{
    config::{Config, Node},
    inbound,
    panel::Panel,
    relay::Service,
    route::Router,
    tls,
};
use anyhow::{Context, Result, ensure};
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
    signal::unix::{SignalKind, signal},
    sync::watch,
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
    task: JoinHandle<()>,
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

fn stamp(file: &Path) -> Option<(SystemTime, u64)> {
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
                panel.report().await;
            }
        };
        tokio::select! {_=accept=>(),_=update=>(),_=cancelled.cancelled()=>()}
        connections.shutdown().await;
        let _ = time::timeout(Duration::from_secs(5), panel.report()).await;
    });
    Running {
        stop,
        listener,
        task,
    }
}
async fn stop(nodes: Vec<Running>) {
    for n in &nodes {
        n.stop.cancel();
    }
    for n in nodes {
        if let Err(err) = n.task.await {
            tracing::error!(%err,"node task failed")
        }
    }
}
pub async fn run(
    path: PathBuf,
    assets: Option<PathBuf>,
    cfg: Config,
    router: Router,
) -> Result<()> {
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut reload = signal(SignalKind::hangup())?;
    let mut last = stamp(&path);
    let mut nodes = prepare(&cfg, Arc::new(router), &[])
        .await?
        .into_iter()
        .map(start)
        .collect::<Vec<_>>();
    drop(cfg);
    let mut tick = time::interval(Duration::from_secs(2));
    loop {
        tokio::select! {
            _=term.recv()=>break,
            _=interrupt.recv()=>break,
            _=reload.recv()=>(),
            _=tick.tick()=>{
                ensure!(nodes.iter().all(|n|!n.task.is_finished()),"node stopped unexpectedly");
                if stamp(&path)==last{continue}
            }
        }
        let next_stamp = stamp(&path);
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
                stop(previous).await;
                last = next_stamp;
                tracing::info!("configuration reloaded");
            }
            Err(e) => tracing::error!(%e,"reload rejected, previous nodes retained"),
        }
    }
    stop(nodes).await;
    Ok(())
}
