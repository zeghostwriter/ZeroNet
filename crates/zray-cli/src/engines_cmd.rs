//! `zray engines` and `zray gamedns` CLI subcommands.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;

use anyhow::{bail, Context, Result};
use zero_dns::gamedns::{
    builtin_resolvers, race_resolvers, GameDnsServer, GameDnsServerConfig, RaceOptions,
    DEFAULT_GAME_DNS_PORT,
};
use zero_engines::catalog::{catalog_json, EngineId};
use zero_engines::config::EngineBundleConfig;
use zero_runtime::engines::engine_runner_check;

pub fn run_engines(args: &[String]) -> Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    match sub {
        "list" => {
            println!("{:<3} {:<18} {:<18} {:<14} TITLE", "#", "ID", "GROUP", "TIER");
            for id in EngineId::CONCRETE {
                let m = id.meta();
                let folded = if m.folded_under.is_some() { "*" } else { "" };
                println!(
                    "{:<3} {:<18} {:<18} {:<14} {}{folded}",
                    m.number,
                    m.id.as_str(),
                    m.core_group,
                    format!("{:?}", m.support_tier),
                    m.title
                );
            }
            println!("\nTotal: {} variants (1 meta + 25 visible + 5 folded*)", EngineId::ALL.len());
            Ok(())
        }
        "json" => {
            println!("{}", catalog_json());
            Ok(())
        }
        "validate" => {
            let file = args
                .get(1)
                .context("usage: zray engines validate <bundle.json>")?;
            let text = std::fs::read_to_string(Path::new(file))
                .with_context(|| format!("reading {file}"))?;
            let bundle = EngineBundleConfig::from_json(&text)
                .with_context(|| format!("parsing EngineBundleConfig from {file}"))?;
            let mut has_error = false;
            for err in bundle.validate_global() {
                eprintln!("[global] {err}");
                has_error = true;
            }
            let mut configured = 0usize;
            for id in EngineId::CONCRETE {
                let st = engine_runner_check(&bundle, id).map_err(|e| anyhow::anyhow!(e))?;
                if st.configured {
                    configured += 1;
                } else if let Some(err) = st.last_error {
                    println!("  [unconfigured] {:<18} {err}", id.as_str());
                }
            }
            println!(
                "Validated {file}: {configured}/{} concrete engines ready",
                EngineId::CONCRETE.len()
            );
            if has_error {
                bail!("global engine bundle validation failed");
            }
            Ok(())
        }
        other => bail!("unknown engines subcommand {other:?}; try list, json, or validate <file>"),
    }
}

pub fn run_gamedns(args: &[String]) -> Result<()> {
    let mut port = DEFAULT_GAME_DNS_PORT;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" | "-p" => {
                let val = args.get(i + 1).context("--port requires a value")?;
                port = val.parse::<u16>().context("invalid --port value")?;
                i += 2;
            }
            other => bail!("unknown gamedns flag {other:?}; try --port N"),
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building Tokio runtime for gamedns")?;
    rt.block_on(async move {
        let resolvers = builtin_resolvers();
        eprintln!("Racing {} Game DNS resolvers...", resolvers.len());
        let ranked = race_resolvers(&resolvers, &RaceOptions::default()).await;
        let healthy: Vec<SocketAddr> = ranked
            .iter()
            .filter(|s| s.is_healthy())
            .map(|s| s.resolver.addr)
            .collect();
        for s in ranked.iter().take(5) {
            let ms = s
                .median_ms
                .map(|m| format!("{m} ms"))
                .unwrap_or_else(|| "timeout".into());
            eprintln!("  {:<16} {:<16} {ms}", s.resolver.name, s.resolver.addr);
        }
        let upstreams = if healthy.is_empty() {
            resolvers.into_iter().map(|r| r.addr).collect()
        } else {
            healthy
        };
        let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let server = GameDnsServer::bind(GameDnsServerConfig {
            bind_addr,
            upstreams,
            ..GameDnsServerConfig::default()
        })
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
        println!("Game DNS proxy listening on {}", server.local_addr());
        let handle = server.spawn();
        tokio::signal::ctrl_c().await.ok();
        handle.shutdown().await.map_err(|e| anyhow::anyhow!(e))?;
        Ok(())
    })
}
