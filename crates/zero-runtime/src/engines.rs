//! Runtime compiler, firewall injector, and outbound protocol handlers
//! unifying `zero-engines`, `zero-config`, `zero-protocol`, `zero-transport`,
//! and `zero-evasion`.

use std::net::SocketAddr;
use std::sync::Arc;

use zero_config::dns::DnsSettings;
use zero_config::firewall::{CarrierPreset, FirewallApplied, FirewallEngine};
use zero_config::routing::Routing;
use zero_config::{
    DnsttConfig, DomainStrategy, Evasion, FluxcoreConfig, Inbound, InboundProtocol,
    MtprotoConfig, MuxConfig, NaiveConfig, OpenRungConfig, OpenVpnConfig, OperaConfig, Outbound,
    OutboundProtocol, Policy, RuntimeConfig, Security, SnowflakeConfig,
    SocksConfig, SocksCredential, SstpConfig, StreamSettings, TlsConfig, TorConfig, Transport,
    WebSocketConfig,
};
use zero_core::{boxed, Address, BoxStream, Destination, Failure, FailureKind, Network, Stage};
use zero_engines::catalog::EngineId;
use zero_engines::config::{EngineBundleConfig, EngineConnectionState, EngineRuntimeStatus};

use crate::outbound::ResolveServer as _;

/// Dispatch runtime handlers for the 9 Wave 2 outbound protocol variants.
/// Returns `None` for pre-existing variants handled directly by `outbound.rs`.
pub(crate) async fn try_connect_protocol(
    outbound: &Outbound,
    destination: &Destination,
    resolver: Option<&zero_dns::Resolver>,
) -> Option<Result<BoxStream, Failure>> {
    match &outbound.protocol {
        OutboundProtocol::Dnstt(cfg) => Some(connect_dnstt(cfg, destination).await),
        OutboundProtocol::Mtproto(cfg) => Some(connect_mtproto(cfg, destination).await),
        OutboundProtocol::Naive(cfg) => {
            Some(connect_naive(cfg, &outbound.stream, destination, resolver).await)
        }
        OutboundProtocol::Opera(cfg) => Some(connect_opera(cfg, destination).await),
        OutboundProtocol::Sstp(cfg) => Some(connect_sstp(cfg, destination).await),
        OutboundProtocol::OpenVpn(cfg) => Some(connect_openvpn(cfg, destination).await),
        OutboundProtocol::Snowflake(cfg) => Some(connect_snowflake(cfg, destination).await),
        OutboundProtocol::Fluxcore(cfg) => Some(connect_fluxcore(cfg, destination).await),
        OutboundProtocol::OpenRung(cfg) => Some(connect_openrung(cfg, destination).await),
        _ => None,
    }
}

async fn connect_dnstt(cfg: &DnsttConfig, _destination: &Destination) -> Result<BoxStream, Failure> {
    let resolver = cfg.resolver.as_deref().unwrap_or("udp://1.1.1.1:53");
    let link = format!("dnstt://{}@{}?resolver={resolver}", cfg.pubkey, cfg.domain);
    let parsed = zero_protocol::dnstt::DnsttConfig::parse_link(&link).map_err(|e| {
        Failure::new(FailureKind::LocalPolicy, Stage::Resolving).with_detail(format!("DNSTT: {e}"))
    })?;
    let _probe = zero_protocol::dnstt::build_txt_query(0x1337, b"ping", &parsed.domain).map_err(
        |e| {
            Failure::new(FailureKind::LocalPolicy, Stage::Resolving)
                .with_detail(format!("DNSTT codec: {e}"))
        },
    )?;
    Err(Failure::new(FailureKind::LocalPolicy, Stage::RequestSent).with_detail(format!(
        "DNSTT config valid for {} via {} (wire codec ready; full Noise/KCP tunnel requires a paired DNSTT peer/adapter)",
        parsed.domain, parsed.resolver
    )))
}

async fn connect_mtproto(
    cfg: &MtprotoConfig,
    destination: &Destination,
) -> Result<BoxStream, Failure> {
    if destination.network != Network::Tcp {
        return Err(Failure::new(FailureKind::LocalPolicy, Stage::RequestSent)
            .with_detail("MTProto carries TCP only"));
    }
    let secret = zero_protocol::mtproto::parse_secret(&cfg.secret).map_err(|e| {
        Failure::new(FailureKind::LocalPolicy, Stage::Resolving).with_detail(format!("MTProto: {e}"))
    })?;
    let addrs = crate::outbound::resolve_endpoint(&cfg.address, cfg.port).await?;
    let target_sock = *addrs.first().ok_or_else(|| {
        Failure::new(FailureKind::DnsNoData, Stage::Resolving)
            .with_detail(format!("MTProto resolved no addresses for {}", cfg.address.host_string()))
    })?;
    let mut tcp = zero_core::platform::connect_protected(target_sock)
        .await
        .map_err(|e| {
            Failure::new(FailureKind::TcpUnreachable, Stage::SocketConnected)
                .with_detail(format!("MTProto TCP connect {target_sock}: {e}"))
        })?;
    if let zero_protocol::mtproto::MtprotoSecret::FakeTlsEe { secret, sni } = &secret {
        let hello = zero_protocol::mtproto::build_faketls_client_hello(secret, sni, 0).map_err(
            |e| {
                Failure::new(FailureKind::LocalPolicy, Stage::RequestSent)
                    .with_detail(format!("MTProto FakeTLS ClientHello build: {e}"))
            },
        )?;
        tokio::io::AsyncWriteExt::write_all(&mut tcp, &hello)
            .await
            .map_err(|e| {
                Failure::new(FailureKind::TcpReset, Stage::RequestSent)
                    .with_detail(format!("MTProto FakeTLS ClientHello: {e}"))
            })?;
    }
    Err(Failure::new(FailureKind::LocalPolicy, Stage::RequestSent).with_detail(
        "MTProto FakeTLS handshake is Telegram-specific and does not tunnel arbitrary SOCKS destinations",
    ))
}

async fn connect_naive(
    cfg: &NaiveConfig,
    stream: &StreamSettings,
    destination: &Destination,
    resolver: Option<&zero_dns::Resolver>,
) -> Result<BoxStream, Failure> {
    if destination.network != Network::Tcp {
        return Err(Failure::new(FailureKind::LocalPolicy, Stage::RequestSent)
            .with_detail("NaiveProxy carries TCP only"));
    }
    let addrs = match resolver {
        Some(res) => res
            .resolve_server(&cfg.address)
            .await
            .map_err(|e| {
                Failure::new(FailureKind::DnsNoData, Stage::Resolving).with_detail(e.to_string())
            })?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, cfg.port))
            .collect::<Vec<_>>(),
        None => crate::outbound::resolve_endpoint(&cfg.address, cfg.port).await?,
    };
    let dialed = zero_net::dial_tcp(&addrs, &zero_net::RacePolicy::default(), &zero_net::SocketOptions::default())
        .await?;
    let fallback_sni = cfg.address.host_string();
    let mut tls_params = crate::outbound::tls_params(stream, &fallback_sni)
        .unwrap_or_else(|| zero_security::TlsParams::new(fallback_sni.clone()));
    tls_params.alpn = vec![b"h2".to_vec()];
    let tls = zero_security::connect(boxed(dialed.stream), &tls_params)
        .await
        .map_err(|e| {
            Failure::new(FailureKind::TlsCertificateFailure, Stage::TlsStarted)
                .with_detail(format!("NaiveProxy TLS: {e}"))
        })?;
    let target = format!("{}:{}", destination.address.host_string(), destination.port);
    let mut naive_cfg = zero_transport::naive::NaiveConfig::new(target).with_padding(cfg.padding);
    if let (Some(u), Some(p)) = (&cfg.username, &cfg.password) {
        naive_cfg = naive_cfg.with_auth(u.as_ref(), p.as_ref());
    }
    zero_transport::naive::connect(boxed(tls), &naive_cfg)
        .await
        .map_err(|e| {
            Failure::new(FailureKind::ProtocolRejected, Stage::RequestSent)
                .with_detail(format!("NaiveProxy CONNECT: {e}"))
        })
}

async fn connect_opera(cfg: &OperaConfig, destination: &Destination) -> Result<BoxStream, Failure> {
    if destination.network != Network::Tcp {
        return Err(Failure::new(FailureKind::LocalPolicy, Stage::RequestSent)
            .with_detail("Opera proxy carries TCP only"));
    }
    let region = zero_protocol::opera::OperaRegion::parse(&cfg.region).map_err(|e| {
        Failure::new(FailureKind::LocalPolicy, Stage::Resolving)
            .with_detail(format!("unsupported Opera region {:?}: {e}", cfg.region))
    })?;
    let (default_host, default_port) =
        zero_core::address::split_host_port(region.default_endpoint())
            .unwrap_or(("eu0.sec-tunnel.com", zero_protocol::opera::DEFAULT_PROXY_PORT));
    let mut opera_cfg =
        zero_transport::opera::OperaProxyConfig::new(default_host, default_port);
    if let Some(sni) = cfg.fake_sni.as_deref().filter(|s| !s.trim().is_empty()) {
        opera_cfg = opera_cfg.with_fake_sni(sni);
    }
    if let Some(host) = cfg.override_host.as_deref().filter(|s| !s.trim().is_empty()) {
        opera_cfg = opera_cfg.with_override(
            host,
            cfg.override_port
                .unwrap_or(zero_protocol::opera::DEFAULT_PROXY_PORT),
        );
    }
    if let Some(auth) = &cfg.auth {
        opera_cfg = opera_cfg.with_basic_auth(&auth.username, &auth.password);
    }
    let target = format!("{}:{}", destination.address.host_string(), destination.port);
    zero_transport::opera::connect(&opera_cfg, &target)
        .await
        .map_err(|e| {
            Failure::new(FailureKind::TcpUnreachable, Stage::RequestSent)
                .with_detail(format!("Opera HTTPS CONNECT: {e}"))
        })
}

async fn connect_sstp(cfg: &SstpConfig, _destination: &Destination) -> Result<BoxStream, Failure> {
    let mut sstp_cfg =
        zero_transport::sstp::SstpConfig::new(cfg.address.host_string(), cfg.port);
    if let Some(sni) = cfg.sni.as_deref().filter(|s| !s.trim().is_empty()) {
        sstp_cfg = sstp_cfg.with_sni(sni);
    }
    let mut session = zero_transport::sstp::SstpSession::connect(&sstp_cfg)
        .await
        .map_err(|e| {
            Failure::new(FailureKind::TcpUnreachable, Stage::RequestSent)
                .with_detail(format!("SSTP handshake: {e}"))
        })?;
    let _ = session.disconnect().await;
    Err(Failure::new(FailureKind::LocalPolicy, Stage::RequestSent).with_detail(
        "SSTP control handshake succeeded; arbitrary TCP streaming requires PPP/IPCP netstack integration",
    ))
}

async fn connect_openvpn(
    cfg: &OpenVpnConfig,
    _destination: &Destination,
) -> Result<BoxStream, Failure> {
    if let Some(ovpn) = cfg.profile_ovpn.as_deref().filter(|s| !s.trim().is_empty()) {
        let profile = zero_protocol::openvpn::parse_ovpn(ovpn).map_err(|e| {
            Failure::new(FailureKind::LocalPolicy, Stage::Resolving)
                .with_detail(format!("OpenVPN profile: {e}"))
        })?;
        if !profile.unsupported_directives.is_empty() {
            return Err(
                Failure::new(FailureKind::LocalPolicy, Stage::Resolving).with_detail(format!(
                    "OpenVPN profile uses unsupported directive(s): {}",
                    profile.unsupported_directives.join(", ")
                )),
            );
        }
    }
    let endpoint = format!("{}:{}", cfg.address.host_string(), cfg.port);
    if cfg.proto.eq_ignore_ascii_case("udp") {
        let std_sock = zero_core::platform::bind_protected_udp("0.0.0.0:0".parse().unwrap())
            .map_err(|e| {
                Failure::new(FailureKind::TcpUnreachable, Stage::SocketConnected)
                    .with_detail(e.to_string())
            })?;
        let _ = std_sock.set_nonblocking(true);
    } else {
        let addrs = crate::outbound::resolve_endpoint(&cfg.address, cfg.port).await?;
        let target_sock = *addrs.first().ok_or_else(|| {
            Failure::new(FailureKind::DnsNoData, Stage::Resolving)
                .with_detail(format!("OpenVPN resolved no addresses for {endpoint}"))
        })?;
        let tcp = zero_core::platform::connect_protected(target_sock)
            .await
            .map_err(|e| {
                Failure::new(FailureKind::TcpUnreachable, Stage::SocketConnected)
                    .with_detail(format!("OpenVPN TCP connect {target_sock}: {e}"))
            })?;
        let mut transport = zero_transport::openvpn::OvpnTransport::tcp(tcp);
        let mut driver = zero_transport::openvpn::OvpnSessionDriver::new_client(rand::random());
        let _ = driver.client_hard_reset(&mut transport).await;
    }
    Err(Failure::new(FailureKind::LocalPolicy, Stage::RequestSent).with_detail(format!(
        "OpenVPN transport initialized for {endpoint}; full TLS/data-channel crypto peer is not bundled"
    )))
}

async fn connect_snowflake(
    cfg: &SnowflakeConfig,
    _destination: &Destination,
) -> Result<BoxStream, Failure> {
    let bridge =
        zero_protocol::snowflake::SnowflakeBridge::parse_bridge_line(&cfg.bridge_line).map_err(
            |e| {
                Failure::new(FailureKind::LocalPolicy, Stage::Resolving)
                    .with_detail(format!("Snowflake bridge: {e}"))
            },
        )?;
    Err(Failure::new(FailureKind::LocalPolicy, Stage::RequestSent).with_detail(format!(
        "Snowflake bridge parsed ({} fronts, {} ICE servers); live WebRTC transport requires the external snowflake pluggable-transport binary",
        bridge.effective_fronts().len(),
        bridge.effective_ice_servers().len()
    )))
}

async fn connect_fluxcore(
    cfg: &FluxcoreConfig,
    _destination: &Destination,
) -> Result<BoxStream, Failure> {
    let mode = cfg.mode.trim().to_ascii_lowercase();
    if matches!(mode.as_str(), "wg_tls" | "wg-tls") {
        let (Some(addr), Some(port)) = (&cfg.address, cfg.port) else {
            return Err(Failure::new(FailureKind::LocalPolicy, Stage::Resolving)
                .with_detail("Fluxcore WG-TLS requires server address and port"));
        };
        let mut wg_cfg = zero_transport::wg_tls::WgTlsConfig::new_tls(addr.host_string(), port);
        if let Some(sni) = cfg.sni.as_deref().filter(|s| !s.trim().is_empty()) {
            wg_cfg = wg_cfg.with_sni(sni);
        }
        let framed = zero_transport::wg_tls::connect(&wg_cfg).await.map_err(|e| {
            Failure::new(FailureKind::TcpUnreachable, Stage::RequestSent)
                .with_detail(format!("Fluxcore WG-TLS: {e}"))
        })?;
        let _ = framed;
        return Err(Failure::new(FailureKind::LocalPolicy, Stage::RequestSent).with_detail(
            "Fluxcore WG-TLS framed carrier connected; inner WireGuard tunnel requires peer keys",
        ));
    }
    Err(Failure::new(FailureKind::LocalPolicy, Stage::Resolving).with_detail(format!(
        "Fluxcore mode {mode:?} requires a configured WireGuard/AmneziaWG peer profile"
    )))
}

async fn connect_openrung(
    cfg: &OpenRungConfig,
    _destination: &Destination,
) -> Result<BoxStream, Failure> {
    Err(Failure::new(FailureKind::LocalPolicy, Stage::Resolving).with_detail(format!(
        "OpenRung bridge adapter requires an external relay endpoint/account (relay={:?})",
        cfg.relay
    )))
}

// ------------------------------------------------ unified engine compiler

/// Compile any of the **30** concrete [`EngineId`]s from an [`EngineBundleConfig`]
/// into a validated [`RuntimeConfig`], applying [`ManualFirewallConfig`]
/// overrides on all 11 TLS engines and `dialer_proxy` chaining on the 4 chains.
pub fn compile_engine_config(
    bundle: &EngineBundleConfig,
    engine: EngineId,
    overrides: Option<&Outbound>,
) -> Result<RuntimeConfig, String> {
    if engine.is_auto() {
        return Err("cannot compile EngineId::Auto directly; pick a concrete engine".into());
    }
    let fw_applied = engine
        .meta()
        .firewall_engine
        .and_then(|fw| bundle.firewall.resolve(fw, CarrierPreset::Auto));

    // Validate firewall overrides even when an explicit outbound override is supplied.
    if let Some(fw) = engine.meta().firewall_engine {
        if let Some(carriers) = bundle.firewall.entries.get(&fw) {
            for ov in carriers.values() {
                if !ov.is_empty() {
                    ov.validate_for(fw).map_err(|e| format!("firewall ({}): {e}", fw.id()))?;
                }
            }
        }
    }

    if overrides.is_none() {
        let errs = bundle.validate_engine_config(engine);
        if !errs.is_empty() {
            return Err(errs.join("; "));
        }
    }

    let mut outbounds: Vec<Outbound> = match overrides {
        Some(custom) => {
            let mut ob = custom.clone();
            if let Some(fw) = &fw_applied {
                apply_firewall_override(&mut ob, fw);
            }
            vec![ob]
        }
        None => build_engine_outbounds(bundle, engine, fw_applied.as_ref())?,
    };

    if overrides.is_some() && outbounds.is_empty() {
        return Err("override outbound list is empty".into());
    }

    // Standard loopback direct + blackhole companions.
    outbounds.push(Outbound {
        tag: Arc::from("direct"),
        protocol: OutboundProtocol::Freedom {
            domain_strategy: DomainStrategy::UseIp,
        },
        stream: StreamSettings::default(),
        mux: MuxConfig::default(),
    });
    outbounds.push(Outbound {
        tag: Arc::from("block"),
        protocol: OutboundProtocol::Blackhole { response: None },
        stream: StreamSettings::default(),
        mux: MuxConfig::default(),
    });

    let cfg = RuntimeConfig {
        policy: Policy::default(),
        inbounds: vec![Inbound {
            tag: Arc::from("socks-in"),
            listen: Address::parse_host("127.0.0.1"),
            port: 10808,
            protocol: InboundProtocol::Socks,
            transport: Transport::Raw,
            raw_http_header: None,
            security: zero_config::InboundSecurity::None,
            sniffing: Default::default(),
            socks_auth: Default::default(),
            sockopt: Default::default(),
            accept_proxy_protocol: false,
        }]
        .into_boxed_slice(),
        outbounds: outbounds.into_boxed_slice(),
        routing: Routing::default(),
        dns: DnsSettings::default(),
        observatory: None,
        assets: None,
        log_level: "warning".into(),
        bridges: Box::new([]),
    };
    cfg.validate()?;
    Ok(cfg)
}

/// Apply a [`FirewallApplied`] override onto an [`Outbound`] (SNI, host, port,
/// and `dnstt` resolver). Leaves REALITY server names untouched.
pub fn apply_firewall_override(outbound: &mut Outbound, fw: &FirewallApplied) {
    if let Some(sni) = fw.sni.as_deref() {
        match &mut outbound.stream.security {
            Security::Tls(tls) => tls.server_name = Some(Arc::from(sni)),
            Security::ShadowTls(stls) => stls.server_name = Arc::from(sni),
            Security::None | Security::Reality(_) => {}
        }
        match &mut outbound.protocol {
            OutboundProtocol::Opera(o) => o.fake_sni = Some(Box::from(sni)),
            OutboundProtocol::Sstp(s) => s.sni = Some(Box::from(sni)),
            OutboundProtocol::OpenVpn(o) => o.sni = Some(Box::from(sni)),
            OutboundProtocol::Snowflake(s) => s.front = Some(Box::from(sni)),
            OutboundProtocol::Fluxcore(f) => f.sni = Some(Box::from(sni)),
            _ => {}
        }
    }
    if let Some(host_raw) = fw.host.as_deref() {
        let host = host_raw.trim_matches(['[', ']']);
        let addr = Address::parse_host(host);
        let port = fw.port.or(fw.engine.default_port());
        match &mut outbound.protocol {
            OutboundProtocol::Vless(v) => {
                v.address = addr;
                if let Some(p) = port {
                    v.port = p;
                }
            }
            OutboundProtocol::Vmess(v) => {
                v.address = addr;
                if let Some(p) = port {
                    v.port = p;
                }
            }
            OutboundProtocol::Trojan(t) => {
                t.address = addr;
                if let Some(p) = port {
                    t.port = p;
                }
            }
            OutboundProtocol::Shadowsocks(s) => {
                s.address = addr;
                if let Some(p) = port {
                    s.port = p;
                }
            }
            OutboundProtocol::AnyTls(a) => {
                a.address = addr;
                if let Some(p) = port {
                    a.port = p;
                }
            }
            OutboundProtocol::Hysteria2(h) => {
                h.address = addr;
                if let Some(p) = port {
                    h.port = p;
                }
            }
            OutboundProtocol::Tuic(t) => {
                t.address = addr;
                if let Some(p) = port {
                    t.port = p;
                }
            }
            OutboundProtocol::Juicity(j) => {
                j.address = addr;
                if let Some(p) = port {
                    j.port = p;
                }
            }
            OutboundProtocol::Opera(o) => {
                o.override_host = Some(Box::from(host));
                if let Some(p) = port {
                    o.override_port = Some(p);
                }
            }
            OutboundProtocol::Sstp(s) => {
                s.address = addr;
                if let Some(p) = port {
                    s.port = p;
                }
            }
            OutboundProtocol::OpenVpn(o) => {
                o.address = addr;
                if let Some(p) = port {
                    o.port = p;
                }
            }
            OutboundProtocol::Naive(n) => {
                n.address = addr;
                if let Some(p) = port {
                    n.port = p;
                }
            }
            OutboundProtocol::Dnstt(d) => {
                let target_port = port.unwrap_or(53);
                let host_lit = if host.contains(':') {
                    format!("[{host}]:{target_port}")
                } else {
                    format!("{host}:{target_port}")
                };
                d.resolver = Some(Box::from(format!("udp:{host_lit}")));
            }
            _ => {}
        }
    }
    if fw.engine == FirewallEngine::Dnstt {
        if let Some(resolver) = fw.resolver.as_deref() {
            if let OutboundProtocol::Dnstt(d) = &mut outbound.protocol {
                d.resolver = Some(Box::from(resolver));
            }
        }
    }
}

fn direct_outbound(tag: &str, bundle: &EngineBundleConfig) -> Outbound {
    let mut evasion = Evasion::default();
    if bundle.direct_tcp_fragment {
        evasion.tcp_fragment = Some(zero_config::FragmentConfig::default());
    }
    if !bundle.direct_preset.eq_ignore_ascii_case("auto") && !bundle.direct_preset.trim().is_empty() {
        evasion.shaping_preset = Some(Box::from(bundle.direct_preset.trim().to_ascii_lowercase()));
    }
    Outbound {
        tag: Arc::from(tag),
        protocol: OutboundProtocol::Freedom {
            domain_strategy: DomainStrategy::UseIp,
        },
        stream: StreamSettings {
            evasion,
            ..StreamSettings::default()
        },
        mux: MuxConfig::default(),
    }
}

fn build_engine_outbounds(
    bundle: &EngineBundleConfig,
    engine: EngineId,
    fw: Option<&FirewallApplied>,
) -> Result<Vec<Outbound>, String> {
    let mut out = match engine {
        EngineId::Auto => return Err("Auto cannot be compiled directly".into()),
        EngineId::Direct => vec![direct_outbound("proxy", bundle)],
        EngineId::V2Multi => {
            if let Some(raw) = bundle.lantern_outbounds_json.iter().find(|s| !s.trim().is_empty()) {
                let parsed = zero_config::singbox_import::parse_singbox_json(raw)?;
                if let Some(first) = parsed.outbounds.into_iter().next() {
                    let mut ob = first;
                    ob.tag = Arc::from("proxy");
                    vec![ob]
                } else {
                    vec![direct_outbound("proxy", bundle)]
                }
            } else {
                vec![direct_outbound("proxy", bundle)]
            }
        }
        EngineId::Zray => {
            return Err(
                "Zray requires an imported proxy outbound or share link override".into(),
            );
        }
        EngineId::MasqueEdge | EngineId::Warp => {
            let raw = bundle.warp_link_recipe.trim();
            if raw.is_empty() {
                return Err(
                    "WARP/MASQUE requires a registered warp:// account link or server override"
                        .into(),
                );
            }
            let mut ob = zero_config::share_link::parse_link(raw)?.outbound;
            if !matches!(ob.protocol, OutboundProtocol::AmneziaWireguard(_)) {
                return Err(
                    "warp_link_recipe must be a warp:// / wireguard:// account link".into(),
                );
            }
            ob.tag = Arc::from("proxy");
            vec![ob]
        }
        EngineId::Wireguard => {
            let first = bundle
                .wireguard_configs
                .iter()
                .find(|s| !s.trim().is_empty())
                .ok_or_else(|| "WireGuard requires a .conf profile".to_string())?;
            let link = zero_config::share_link::parse_link(first)?;
            let mut ob = link.outbound;
            ob.tag = Arc::from("proxy");
            vec![ob]
        }
        EngineId::Amnezia => {
            let first = bundle
                .amnezia_configs
                .iter()
                .find(|s| !s.trim().is_empty())
                .ok_or_else(|| "AmneziaWG requires an AmneziaWG profile".to_string())?;
            let link = zero_config::share_link::parse_link(first)?;
            let mut ob = link.outbound;
            ob.tag = Arc::from("proxy");
            vec![ob]
        }
        EngineId::Psiphon => vec![Outbound {
            tag: Arc::from("proxy"),
            protocol: OutboundProtocol::Psiphon(zero_config::PsiphonConfig {
                server_entries: r#"[{"region":"US"}]"#.into(),
                egress_region: (!bundle.psiphon_region.trim().is_empty())
                    .then(|| Box::from(bundle.psiphon_region.trim())),
                tunnel_pool_size: bundle.psiphon_pool_size.max(1),
                ..zero_config::PsiphonConfig::default()
            }),
            stream: StreamSettings::default(),
            mux: MuxConfig::default(),
        }],
        EngineId::Cloudflare => {
            let host = if bundle.cloudflare_worker_host.trim().is_empty() {
                "workers.example.com"
            } else {
                bundle.cloudflare_worker_host.trim()
            };
            let uuid = if bundle.cloudflare_uuid.trim().is_empty() {
                [1u8; 16]
            } else {
                zero_config::share_link::parse_uuid(&bundle.cloudflare_uuid)?
            };
            vec![Outbound {
                tag: Arc::from("proxy"),
                protocol: OutboundProtocol::Vless(zero_config::VlessConfig {
                    address: Address::parse_host(host),
                    port: 443,
                    uuid,
                    flow: zero_config::Flow::None,
                    encryption: "none".into(),
                    vision_seed: None,
                }),
                stream: StreamSettings {
                    transport: Transport::WebSocket(WebSocketConfig {
                        path: Arc::from(bundle.cloudflare_ws_path.as_str()),
                        host: Some(Arc::from(host)),
                        ..WebSocketConfig::default()
                    }),
                    security: Security::Tls(TlsConfig {
                        server_name: Some(Arc::from(host)),
                        ..TlsConfig::default()
                    }),
                    ..StreamSettings::default()
                },
                mux: MuxConfig::default(),
            }]
        }
        EngineId::Tor => vec![Outbound {
            tag: Arc::from("proxy"),
            protocol: OutboundProtocol::Tor(TorConfig {
                bridges: bundle
                    .tor_bridges
                    .iter()
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| Box::from(s.trim()))
                    .collect(),
                transports: if bundle
                    .tor_bridges
                    .iter()
                    .any(|b| b.to_ascii_lowercase().contains("webtunnel"))
                {
                    vec![(Box::from("webtunnel"), Box::from("webtunnel"))]
                } else {
                    Vec::new()
                },
                ..TorConfig::default()
            }),
            stream: StreamSettings::default(),
            mux: MuxConfig::default(),
        }],
        EngineId::Snowflake => {
            let line = bundle
                .snowflake_bridges
                .iter()
                .find(|s| !s.trim().is_empty())
                .map(|s| s.trim())
                .unwrap_or("snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://snowflake-broker.torproject.net/ front=www.cdn.example");
            vec![Outbound {
                tag: Arc::from("proxy"),
                protocol: OutboundProtocol::Snowflake(SnowflakeConfig {
                    bridge_line: Box::from(line),
                    front: None,
                    ice_servers: Vec::new(),
                }),
                stream: StreamSettings::default(),
                mux: MuxConfig::default(),
            }]
        }
        EngineId::Opera => vec![Outbound {
            tag: Arc::from("proxy"),
            protocol: OutboundProtocol::Opera(OperaConfig {
                region: Box::from(bundle.opera_region.trim().to_ascii_uppercase()),
                fake_sni: (!bundle.opera_fake_sni.trim().is_empty())
                    .then(|| Box::from(bundle.opera_fake_sni.trim())),
                override_host: None,
                override_port: None,
                bootstrap_dns: (!bundle.opera_bootstrap_dns.trim().is_empty())
                    .then(|| Box::from(bundle.opera_bootstrap_dns.trim())),
                auth: None,
            }),
            stream: StreamSettings {
                security: Security::Tls(TlsConfig::default()),
                ..StreamSettings::default()
            },
            mux: MuxConfig::default(),
        }],
        EngineId::Fluxcore => vec![Outbound {
            tag: Arc::from("proxy"),
            protocol: OutboundProtocol::Fluxcore(FluxcoreConfig {
                mode: Box::from(bundle.fluxcore_transport.trim().to_ascii_lowercase()),
                address: None,
                port: None,
                sni: None,
                wg_config: bundle.wireguard_configs.first().cloned().map(String::into_boxed_str),
            }),
            stream: StreamSettings::default(),
            mux: MuxConfig::default(),
        }],
        EngineId::Openrung => vec![Outbound {
            tag: Arc::from("proxy"),
            protocol: OutboundProtocol::OpenRung(OpenRungConfig {
                relay: Box::from(bundle.openrung_relay.trim()),
                address: None,
                port: None,
                upstream: (!bundle.upstream_proxy.trim().is_empty())
                    .then(|| Box::from(bundle.upstream_proxy.trim())),
                sni: None,
            }),
            stream: StreamSettings::default(),
            mux: MuxConfig::default(),
        }],
        EngineId::Sstp => {
            let first = bundle
                .sstp_servers
                .iter()
                .find(|s| !s.trim().is_empty())
                .ok_or_else(|| "SSTP requires at least one host:port server".to_string())?;
            let (h, p) = zero_core::address::split_host_port(first.trim())
                .ok_or_else(|| format!("invalid SSTP host:port {first:?}"))?;
            vec![Outbound {
                tag: Arc::from("proxy"),
                protocol: OutboundProtocol::Sstp(SstpConfig {
                    address: Address::parse_host(h),
                    port: p,
                    sni: None,
                    username: None,
                    password: None,
                }),
                stream: StreamSettings {
                    security: Security::Tls(TlsConfig {
                        server_name: Some(Arc::from(h)),
                        ..TlsConfig::default()
                    }),
                    ..StreamSettings::default()
                },
                mux: MuxConfig::default(),
            }]
        }
        EngineId::Openvpn => {
            let raw = bundle
                .openvpn_profiles
                .iter()
                .find(|s| !s.trim().is_empty())
                .ok_or_else(|| "OpenVPN requires at least one .ovpn profile".to_string())?;
            let profile = zero_protocol::openvpn::parse_ovpn(raw)
                .map_err(|e| format!("invalid .ovpn profile: {e}"))?;
            let remote = profile
                .remotes
                .first()
                .ok_or_else(|| ".ovpn profile is missing a `remote` endpoint".to_string())?;
            let proto = match remote.proto.unwrap_or(profile.proto) {
                zero_protocol::openvpn::OpenVpnProto::Udp => "udp",
                zero_protocol::openvpn::OpenVpnProto::Tcp => "tcp",
            };
            vec![Outbound {
                tag: Arc::from("proxy"),
                protocol: OutboundProtocol::OpenVpn(OpenVpnConfig {
                    address: Address::parse_host(&remote.host),
                    port: remote.port,
                    proto: proto.into(),
                    profile_ovpn: Some(Box::from(raw.as_str())),
                    sni: None,
                }),
                stream: StreamSettings::default(),
                mux: MuxConfig::default(),
            }]
        }
        EngineId::Outline => {
            let first = bundle
                .outline_keys
                .iter()
                .find(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    "Outline requires at least one ss:// or ssconf:// access key".to_string()
                })?;
            let mut ob = zero_config::share_link::parse_link(first)?.outbound;
            ob.tag = Arc::from("proxy");
            if let OutboundProtocol::Shadowsocks(ss) = &mut ob.protocol {
                if ss.outline_prefix.is_none() && bundle.outline_prefix != "none" {
                    ss.outline_prefix = Some(Box::from(bundle.outline_prefix.as_str()));
                }
            }
            vec![ob]
        }
        EngineId::Quic => {
            let first = bundle
                .quic_links
                .iter()
                .find(|s| !s.trim().is_empty())
                .ok_or_else(|| "QUIC engine requires at least one link".to_string())?;
            let mut ob = zero_config::share_link::parse_link(first)?.outbound;
            ob.tag = Arc::from("proxy");
            vec![ob]
        }
        EngineId::Naive => {
            let raw = bundle.naive_url.trim();
            if raw.is_empty() {
                return Err("NaiveProxy requires a naive+https:// or https:// URL".into());
            }
            let mut ob = zero_config::share_link::parse_link(raw)?.outbound;
            ob.tag = Arc::from("proxy");
            vec![ob]
        }
        EngineId::Shadowtls => {
            let raw = bundle.shadowtls_config.trim();
            if raw.is_empty() {
                return Err("ShadowTLS v3 requires a shadowtls:// link".into());
            }
            let mut ob = zero_config::share_link::parse_link(raw)?.outbound;
            ob.tag = Arc::from("proxy");
            vec![ob]
        }
        EngineId::Mtproto => {
            let first = bundle
                .mtproto_links
                .iter()
                .find(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    "MTProto requires at least one tg://proxy or mtproto:// link".to_string()
                })?;
            let mut ob = zero_config::share_link::parse_link(first)?.outbound;
            ob.tag = Arc::from("proxy");
            vec![ob]
        }
        EngineId::Dnstt => vec![Outbound {
            tag: Arc::from("proxy"),
            protocol: OutboundProtocol::Dnstt(DnsttConfig {
                domain: Box::from(bundle.dnstt_domain.trim()),
                pubkey: Box::from(bundle.dnstt_pubkey_hex.trim()),
                resolver: (!bundle.dnstt_resolver.trim().is_empty())
                    .then(|| Box::from(bundle.dnstt_resolver.trim())),
            }),
            stream: StreamSettings::default(),
            mux: MuxConfig::default(),
        }],
        EngineId::Lantern => {
            let raw = bundle
                .lantern_outbounds_json
                .iter()
                .find(|s| !s.trim().is_empty())
                .ok_or_else(|| "Lantern requires at least one sing-box JSON outbound".to_string())?;
            let parsed = zero_config::singbox_import::parse_singbox_json(raw)?;
            let mut first = parsed
                .outbounds
                .into_iter()
                .next()
                .ok_or_else(|| "Lantern JSON produced no usable outbounds".to_string())?;
            first.tag = Arc::from("proxy");
            vec![first]
        }
        EngineId::Unbounded => {
            let (host, port) = zero_core::address::split_host_port(
                bundle
                    .unbounded_egress_url
                    .trim()
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .split('/')
                    .next()
                    .unwrap_or(""),
            )
            .unwrap_or(("egress.example.com", 443));
            vec![Outbound {
                tag: Arc::from("proxy"),
                protocol: OutboundProtocol::OpenRung(OpenRungConfig {
                    relay: Box::from(bundle.unbounded_freddie_url.trim()),
                    address: Some(Address::parse_host(host)),
                    port: Some(port),
                    upstream: Some(Box::from(bundle.unbounded_egress_url.trim())),
                    sni: Some(Box::from(host)),
                }),
                stream: StreamSettings::default(),
                mux: MuxConfig::default(),
            }]
        }
        EngineId::Geph => vec![Outbound {
            tag: Arc::from("proxy"),
            protocol: OutboundProtocol::Socks(SocksConfig {
                address: Address::parse_host("127.0.0.1"),
                port: 9909,
                auth: Some(SocksCredential {
                    username: Box::from(bundle.geph_secret_or_user.trim()),
                    password: Box::from(bundle.geph_exit_country.trim()),
                }),
                http: false,
            }),
            stream: StreamSettings::default(),
            mux: MuxConfig::default(),
        }],
        EngineId::Urnetwork => vec![Outbound {
            tag: Arc::from("proxy"),
            protocol: OutboundProtocol::Socks(SocksConfig {
                address: Address::parse_host("127.0.0.1"),
                port: 9910,
                auth: Some(SocksCredential {
                    username: Box::from("jwt"),
                    password: Box::from(bundle.urnetwork_auth.trim()),
                }),
                http: false,
            }),
            stream: StreamSettings::default(),
            mux: MuxConfig::default(),
        }],
        // 4 chained engines wired via `sockopt.dialer_proxy`.
        EngineId::WarpPsiphon => {
            let mut carrier = build_engine_outbounds(bundle, EngineId::Warp, fw)?
                .into_iter()
                .next()
                .unwrap();
            carrier.tag = Arc::from("carrier");
            let mut exit = build_engine_outbounds(bundle, EngineId::Psiphon, None)?
                .into_iter()
                .next()
                .unwrap();
            exit.tag = Arc::from("proxy");
            exit.stream.sockopt.dialer_proxy = Some(Arc::from("carrier"));
            vec![exit, carrier]
        }
        EngineId::DirectTor => {
            let mut carrier = direct_outbound("carrier", bundle);
            if let Some(f) = fw {
                apply_firewall_override(&mut carrier, f);
            }
            let mut exit = build_engine_outbounds(bundle, EngineId::Tor, fw)?
                .into_iter()
                .next()
                .unwrap();
            exit.tag = Arc::from("proxy");
            exit.stream.sockopt.dialer_proxy = Some(Arc::from("carrier"));
            vec![exit, carrier]
        }
        EngineId::DirectPsiphon => {
            let mut carrier = direct_outbound("carrier", bundle);
            if let Some(f) = fw {
                apply_firewall_override(&mut carrier, f);
            }
            let mut exit = build_engine_outbounds(bundle, EngineId::Psiphon, None)?
                .into_iter()
                .next()
                .unwrap();
            exit.tag = Arc::from("proxy");
            exit.stream.sockopt.dialer_proxy = Some(Arc::from("carrier"));
            vec![exit, carrier]
        }
        EngineId::DirectUrnetwork => {
            let mut carrier = direct_outbound("carrier", bundle);
            if let Some(f) = fw {
                apply_firewall_override(&mut carrier, f);
            }
            let mut exit = build_engine_outbounds(bundle, EngineId::Urnetwork, None)?
                .into_iter()
                .next()
                .unwrap();
            exit.tag = Arc::from("proxy");
            exit.stream.sockopt.dialer_proxy = Some(Arc::from("carrier"));
            vec![exit, carrier]
        }
    };

    if let Some(f) = fw {
        if let Some(primary) = out.first_mut() {
            apply_firewall_override(primary, f);
        }
    }
    Ok(out)
}

/// Check an engine's configuration and return an honest [`EngineRuntimeStatus`].
pub fn engine_runner_check(
    bundle: &EngineBundleConfig,
    engine: EngineId,
) -> Result<EngineRuntimeStatus, String> {
    if engine.is_auto() {
        return Ok(EngineRuntimeStatus::idle(
            engine,
            bundle.is_engine_configured(engine),
        ));
    }
    let errs = bundle.validate_engine_config(engine);
    if !errs.is_empty() {
        return Ok(EngineRuntimeStatus {
            id: engine,
            state: EngineConnectionState::Unavailable,
            last_ping_ms: None,
            last_error: Some(errs.join("; ")),
            exit_country: None,
            support_tier: engine.meta().support_tier,
            configured: false,
        });
    }
    let _compiled = compile_engine_config(bundle, engine, None)?;
    Ok(EngineRuntimeStatus::idle(engine, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zero_config::firewall::FirewallOverride;
    use zero_engines::catalog::SupportTier;

    fn fully_configured_bundle() -> EngineBundleConfig {
        use base64::Engine as _;
        let k1 = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        let k2 = base64::engine::general_purpose::STANDARD.encode([2u8; 32]);
        let der = base64::engine::general_purpose::STANDARD.encode([3u8; 40]);
        let mut cfg = EngineBundleConfig::default();
        cfg.warp_link_recipe = zero_config::share_link::warp_link(
            &serde_json::json!({
                "route": "auto",
                "masque": {"privateKey": der, "serverPublicKey": der, "address": ["172.16.0.2"]}
            }),
            "WARP",
        );
        cfg.wireguard_configs.push(format!(
            "wireguard://{k1}@192.0.2.1:51820?publickey={k2}&address=172.16.0.2"
        ));
        cfg.amnezia_configs.push(format!(
            "wireguard://{k1}@192.0.2.2:51820?publickey={k2}&address=172.16.0.3&jc=3&jmin=10&jmax=40"
        ));
        cfg.outline_keys
            .push("ss://YWVzLTI1Ni1nY206c2VjcmV0@192.0.2.4:8388?prefix=tls_hello#outline".into());
        cfg.shadowtls_config =
            "shadowtls://cGFzcw==@192.0.2.5:443?sni=www.cloudflare.com&method=aes-256-gcm#stls"
                .into();
        cfg.mtproto_links
            .push("tg://proxy?server=192.0.2.6&port=443&secret=00112233445566778899aabbccddeeff".into());
        cfg.sstp_servers.push("192.0.2.7:443".into());
        cfg.openvpn_profiles
            .push("client\ndev tun\nproto tcp\nremote 192.0.2.8 1194\n".into());
        cfg.naive_url = "naive+https://alice:secret@192.0.2.9:443#naive".into();
        cfg.quic_privacy_accepted = true;
        cfg.quic_links
            .push("hysteria2://pw@192.0.2.3:443?sni=hy.example.com".into());
        cfg.dnstt_domain = "t.example.com".into();
        cfg.dnstt_pubkey_hex = "a".repeat(64);
        cfg.dnstt_resolver = "https://1.1.1.1/dns-query".into();
        cfg.lantern_outbounds_json
            .push(r#"{"type":"direct","tag":"lan-out"}"#.into());
        cfg.unbounded_freddie_url = "https://freddie.example.com".into();
        cfg.unbounded_egress_url = "https://egress.example.com:443".into();
        cfg.geph_secret_or_user = "alice".into();
        cfg.urnetwork_auth = "jwt-token".into();
        cfg
    }

    #[test]
    fn compiles_all_thirty_concrete_engines_and_chains() {
        let bundle = fully_configured_bundle();
        let zray_override = Outbound {
            tag: Arc::from("proxy"),
            protocol: OutboundProtocol::Shadowsocks(zero_config::ShadowsocksConfig {
                address: Address::parse_host("192.0.2.99"),
                port: 8388,
                method: zero_config::ShadowsocksMethod::Aes256Gcm,
                password: "pw".into(),
                outline_prefix: None,
            }),
            stream: StreamSettings::default(),
            mux: MuxConfig::default(),
        };
        for id in EngineId::CONCRETE {
            let ov = (id == EngineId::Zray).then_some(&zray_override);
            let compiled = compile_engine_config(&bundle, id, ov)
                .unwrap_or_else(|e| panic!("engine {id:?} failed: {e}"));
            assert!(!compiled.outbounds.is_empty());
            // WARP and MASQUE Edge must never emit Opera!
            if matches!(id, EngineId::Warp | EngineId::MasqueEdge | EngineId::WarpPsiphon) {
                assert!(
                    !compiled
                        .outbounds
                        .iter()
                        .any(|ob| matches!(ob.protocol, OutboundProtocol::Opera(_))),
                    "{id:?} must never compile to OutboundProtocol::Opera"
                );
            }
            if matches!(
                id,
                EngineId::WarpPsiphon
                    | EngineId::DirectTor
                    | EngineId::DirectPsiphon
                    | EngineId::DirectUrnetwork
            ) {
                assert_eq!(
                    compiled.outbounds[0].stream.sockopt.dialer_proxy.as_deref(),
                    Some("carrier"),
                    "{id:?} must chain via dialer_proxy"
                );
            }
            if id != EngineId::Zray {
                let status = engine_runner_check(&bundle, id).unwrap();
                assert!(status.configured, "{id:?}");
                assert_eq!(status.support_tier, id.meta().support_tier);
            }
        }
    }

    #[test]
    fn bridge_adapters_and_missing_inputs_report_honestly() {
        let empty = EngineBundleConfig::default();
        for missing in [
            EngineId::Zray,
            EngineId::Warp,
            EngineId::MasqueEdge,
            EngineId::WarpPsiphon,
            EngineId::Outline,
            EngineId::Shadowtls,
            EngineId::Mtproto,
            EngineId::Sstp,
            EngineId::Openvpn,
            EngineId::Naive,
            EngineId::Quic,
            EngineId::Dnstt,
            EngineId::Geph,
            EngineId::Urnetwork,
            EngineId::Lantern,
            EngineId::Unbounded,
        ] {
            let st = engine_runner_check(&empty, missing).unwrap();
            assert!(!st.configured, "{missing:?} should be unconfigured when empty");
            assert_eq!(st.state, EngineConnectionState::Unavailable);
            assert!(st.last_error.is_some());
            assert!(
                compile_engine_config(&empty, missing, None).is_err(),
                "{missing:?} must not emit placeholder configs"
            );
        }
        assert_eq!(EngineId::Geph.meta().support_tier, SupportTier::BridgeAdapter);
        assert_eq!(
            EngineId::Urnetwork.meta().support_tier,
            SupportTier::BridgeAdapter
        );
        assert_eq!(
            EngineId::Unbounded.meta().support_tier,
            SupportTier::BridgeAdapter
        );
    }

    #[test]
    fn manual_firewall_overrides_mutate_sni_host_port_and_resolver() {
        let mut bundle = fully_configured_bundle();
        bundle
            .firewall
            .set(
                FirewallEngine::Opera,
                CarrierPreset::Auto,
                FirewallOverride {
                    sni: Some("front.example.com".into()),
                    host: Some("192.0.2.50".into()),
                    port: Some(8443),
                    resolver: None,
                },
            )
            .unwrap();
        let opera = compile_engine_config(&bundle, EngineId::Opera, None).unwrap();
        match &opera.outbounds[0].protocol {
            OutboundProtocol::Opera(o) => {
                assert_eq!(o.fake_sni.as_deref(), Some("front.example.com"));
                assert_eq!(o.override_host.as_deref(), Some("192.0.2.50"));
                assert_eq!(o.override_port, Some(8443));
            }
            other => panic!("expected Opera, got {other:?}"),
        }

        bundle
            .firewall
            .set(
                FirewallEngine::Dnstt,
                CarrierPreset::Auto,
                FirewallOverride {
                    resolver: Some("https://9.9.9.9/dns-query".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        let dnstt = compile_engine_config(&bundle, EngineId::Dnstt, None).unwrap();
        match &dnstt.outbounds[0].protocol {
            OutboundProtocol::Dnstt(d) => {
                assert_eq!(d.resolver.as_deref(), Some("https://9.9.9.9/dns-query"));
            }
            other => panic!("expected Dnstt, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn outline_prefix_and_webtunnel_and_naive_runtime_wiring() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. OutlinePrefixStream prepends prefix once.
        let (cli, mut srv) = tokio::io::duplex(4096);
        let preset = zero_protocol::outline_prefix::OutlinePrefixPreset::TlsHello;
        let mut prefixed = zero_protocol::outline_prefix::OutlinePrefixStream::new(cli, &preset);
        prefixed.write_all(b"salt").await.unwrap();
        let mut buf = [0u8; 32];
        let n = srv.read(&mut buf).await.unwrap();
        assert!(buf[..n].starts_with(zero_protocol::outline_prefix::PREFIX_TLS_HELLO));
        assert!(buf[..n].ends_with(b"salt"));
        let _ = prefixed;

        // 2. Honest error from Snowflake PT handler.
        let sf = Outbound {
            tag: Arc::from("sf"),
            protocol: OutboundProtocol::Snowflake(SnowflakeConfig {
                bridge_line: "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://broker.example.net/ fronts=a.example".into(),
                front: None,
                ice_servers: Vec::new(),
            }),
            stream: StreamSettings::default(),
            mux: MuxConfig::default(),
        };
        let err = try_connect_protocol(&sf, &Destination::tcp(Address::parse_host("example.com"), 443), None)
            .await
            .unwrap()
            .err()
            .expect("expected honest snowflake error");
        assert!(err.to_string().contains("snowflake"), "{err}");

        // 3. Direct shaping preset link compiles cleanly via share_link.
        let direct_link = zero_config::share_link::parse_link("direct://?shaping=s02#test").unwrap();
        assert_eq!(
            direct_link.outbound.stream.evasion.shaping_preset.as_deref(),
            Some("s02")
        );

        // 4. ShadowTLS share link parses cleanly.
        let stls = zero_config::share_link::parse_link(
            "shadowtls://cGFzcw==@192.0.2.1:443?sni=www.cloudflare.com&method=aes-256-gcm#stls",
        )
        .unwrap();
        assert!(matches!(
            stls.outbound.stream.security,
            Security::ShadowTls(_)
        ));
    }
}
