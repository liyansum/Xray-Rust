mod address;
mod config;
mod dns;
mod fallback;
mod inbound;
mod matcher;
mod mux;
mod panel;
mod relay;
mod route;
mod runtime;
mod sniff;
mod tls;
mod udp;
mod users;
mod vision;

use anyhow::{Context, Result, bail};
use std::{
    fs::OpenOptions,
    path::{Path, PathBuf},
};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{
    filter::{LevelFilter, filter_fn},
    prelude::*,
};

fn logging(log: &config::Log) -> Result<Vec<WorkerGuard>> {
    let level = match log.level.to_lowercase().as_str() {
        "none" => LevelFilter::OFF,
        "error" => LevelFilter::ERROR,
        "info" => LevelFilter::INFO,
        "debug" => LevelFilter::DEBUG,
        "warning" | "warn" | "" => LevelFilter::WARN,
        _ => bail!("unknown Log.Level"),
    };
    if level == LevelFilter::OFF {
        return Ok(vec![]);
    }
    fn open(path: &Option<PathBuf>) -> Result<Box<dyn std::io::Write + Send>> {
        if let Some(path) = path
            && !path.as_os_str().is_empty()
        {
            Ok(Box::new(
                OpenOptions::new().create(true).append(true).open(path)?,
            ))
        } else {
            Ok(Box::new(std::io::stderr()))
        }
    }
    let (error, eg) = tracing_appender::non_blocking(open(&log.error_path)?);
    let (access, ag) = tracing_appender::non_blocking(open(&log.access_path)?);
    let events = tracing_subscriber::fmt::layer()
        .with_writer(error)
        .with_ansi(false)
        .with_filter(filter_fn(|m| m.target().starts_with("XrayR")))
        .with_filter(level);
    let requests = tracing_subscriber::fmt::layer()
        .with_writer(access)
        .with_ansi(false)
        .with_filter(filter_fn(|m| m.target() == "access"));
    tracing_subscriber::registry()
        .with(events)
        .with(requests)
        .init();
    Ok(vec![eg, ag])
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut path = PathBuf::from("config.yml");
    let mut assets = None;
    let mut check = false;
    let mut check_cert = true;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => path = PathBuf::from(args.next().context("missing config path")?),
            "--asset-dir" => {
                assets = Some(PathBuf::from(
                    args.next().context("missing asset directory")?,
                ))
            }
            "--check" => check = true,
            "--skip-cert" => check_cert = false,
            "version" | "--version" | "-V" => {
                println!("XrayR Rust {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                println!(
                    "XrayR [-c config.yml] [--asset-dir DIR] [--check [--skip-cert]]\nXrayR version"
                );
                return Ok(());
            }
            s if s.starts_with("--config=") => path = Path::new(&s[9..]).to_owned(),
            _ => bail!("unknown option. Use --help"),
        }
    }
    if !check_cert && !check {
        bail!("--skip-cert requires --check")
    }
    let cfg = config::Config::read(&path, assets.as_deref())?;
    let router = route::Router::new(&cfg)?;
    if check {
        for n in &cfg.nodes {
            panel::local_rules(n)?;
            if check_cert {
                tls::load(&n.controller_config.cert_config)?;
            }
        }
        println!(
            "OK  nodes={} rules={} certificate={} panel=offline",
            cfg.nodes.len(),
            router.len(),
            if check_cert { "checked" } else { "skipped" }
        );
        return Ok(());
    }
    let _log = logging(&cfg.log)?;
    runtime::run(path, assets, cfg, router).await
}
