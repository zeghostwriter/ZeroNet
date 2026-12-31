//! Game DNS resolver racer and local UDP DNS proxy server.
//!
//! Races public and anti-sanction DNS resolvers over real UDP A-queries for
//! game platform domains, ranks them by median latency and reliability, and
//! forwards local UDP DNS queries to the fastest healthy upstream with
//! automatic failover on timeout or `SERVFAIL`/`REFUSED`.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

use crate::{probe_udp, ResolveError};

/// Default loopback port for the local Game DNS UDP proxy.
pub const DEFAULT_GAME_DNS_PORT: u16 = 10853;

/// Maximum number of custom user-supplied resolvers accepted by
/// [`parse_user_resolvers`].
pub const MAX_USER_RESOLVERS: usize = 64;

/// Default gaming platform domains used to race resolvers.
pub const DEFAULT_PROBE_DOMAINS: &[&str] = &[
    "api.steampowered.com",
    "epicgames.com",
    "pubgmobile.com",
    "callofduty.com",
    "ea.com",
];

const MAX_CONCURRENT_FORWARDS: usize = 256;
const UDP_PROXY_BUF: usize = 4096;

/// Category label for a Game DNS resolver entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsCategory {
    GamingIr,
    BypassIr,
    Public,
    User,
}

/// One candidate UDP DNS resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameDnsResolver {
    pub addr: SocketAddr,
    pub name: String,
    pub category: DnsCategory,
}

impl GameDnsResolver {
    pub fn new(addr: SocketAddr, name: impl Into<String>, category: DnsCategory) -> Self {
        Self {
            addr,
            name: name.into(),
            category,
        }
    }
}

/// Built-in catalog of public, gaming, and Iranian anti-sanction DNS resolvers.
pub fn builtin_resolvers() -> Vec<GameDnsResolver> {
    let entry = |ip: &str, name: &str, category: DnsCategory| {
        let addr = SocketAddr::new(ip.parse::<IpAddr>().expect("valid built-in DNS IP"), 53);
        GameDnsResolver::new(addr, name, category)
    };
    vec![
        entry("1.1.1.1", "Cloudflare", DnsCategory::Public),
        entry("8.8.8.8", "Google", DnsCategory::Public),
        entry("9.9.9.9", "Quad9", DnsCategory::Public),
        entry("10.202.10.10", "Radar Game", DnsCategory::GamingIr),
        entry("10.202.10.11", "Radar Game 2", DnsCategory::GamingIr),
        entry("78.157.42.100", "Electro", DnsCategory::GamingIr),
        entry("78.157.42.101", "Electro 2", DnsCategory::GamingIr),
        entry("178.22.122.100", "Shecan", DnsCategory::BypassIr),
        entry("185.51.200.2", "Shecan 2", DnsCategory::BypassIr),
        entry("10.202.10.202", "403.online", DnsCategory::BypassIr),
        entry("10.202.10.102", "403.online 2", DnsCategory::BypassIr),
        entry("185.55.226.26", "Begzar", DnsCategory::BypassIr),
        entry("185.55.225.25", "Begzar 2", DnsCategory::BypassIr),
    ]
}

/// Parse user-supplied IPv4/IPv6 DNS resolvers, one per line.
///
/// Accepts `<ip>`, `<ip:port>`, `[ipv6]`, or `[ipv6]:port`, followed optionally
/// by a human-readable label. Blank lines, `#` comments, invalid lines, and
/// duplicates (by `SocketAddr`) are skipped; capped at [`MAX_USER_RESOLVERS`].
pub fn parse_user_resolvers(text: &str) -> Vec<GameDnsResolver> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        if out.len() >= MAX_USER_RESOLVERS {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(token) = parts.next() else {
            continue;
        };
        let Some(addr) = parse_resolver_addr(token) else {
            continue;
        };
        if !seen.insert(addr) {
            continue;
        }
        let name = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(40).collect::<String>())
            .unwrap_or_else(|| addr.ip().to_string());
        out.push(GameDnsResolver::new(addr, name, DnsCategory::User));
    }
    out
}

fn parse_resolver_addr(token: &str) -> Option<SocketAddr> {
    if let Ok(sock) = token.parse::<SocketAddr>() {
        return (sock.port() > 0).then_some(sock);
    }
    let unbracketed = token
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(token);
    let ip: IpAddr = unbracketed.parse().ok()?;
    Some(SocketAddr::new(ip, 53))
}

/// Latency and reliability result for one raced resolver.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolverScore {
    pub resolver: GameDnsResolver,
    /// Per-domain RTT in milliseconds (`None` on timeout, error, or empty answer).
    pub samples_ms: Vec<Option<u64>>,
    /// Fraction of probe queries that returned at least one address (`0.0..=1.0`).
    pub success_rate: f64,
    /// Median RTT across successful samples.
    pub median_ms: Option<u64>,
    /// Ranking cost (lower is better); adds a 1000 ms penalty scaled by packet loss.
    pub cost: f64,
}

impl ResolverScore {
    /// Compute a score from raw per-domain RTT samples.
    pub fn from_samples(resolver: GameDnsResolver, samples_ms: Vec<Option<u64>>) -> Self {
        let mut ok: Vec<u64> = samples_ms.iter().copied().flatten().collect();
        let success_rate = if samples_ms.is_empty() {
            0.0
        } else {
            ok.len() as f64 / samples_ms.len() as f64
        };
        let median_ms = if ok.is_empty() {
            None
        } else {
            ok.sort_unstable();
            Some(ok[(ok.len() - 1) / 2])
        };
        let cost = median_ms
            .map(|ms| ms as f64 + (1.0 - success_rate) * 1000.0)
            .unwrap_or(f64::INFINITY);
        Self {
            resolver,
            samples_ms,
            success_rate,
            median_ms,
            cost,
        }
    }

    pub fn is_healthy(&self) -> bool {
        self.median_ms.is_some()
    }
}

/// Parameters controlling [`race_resolvers`].
#[derive(Debug, Clone)]
pub struct RaceOptions {
    pub domains: Vec<String>,
    pub timeout: Duration,
    pub concurrency: usize,
}

impl Default for RaceOptions {
    fn default() -> Self {
        Self {
            domains: DEFAULT_PROBE_DOMAINS
                .iter()
                .map(|d| (*d).to_string())
                .collect(),
            timeout: Duration::from_millis(1500),
            concurrency: 8,
        }
    }
}

/// Probe `resolvers` concurrently over real UDP DNS A-queries and return
/// [`ResolverScore`]s sorted best-first (healthy by cost/latency, then failed).
pub async fn race_resolvers(
    resolvers: &[GameDnsResolver],
    options: &RaceOptions,
) -> Vec<ResolverScore> {
    if resolvers.is_empty() {
        return Vec::new();
    }
    let domains: Arc<[String]> = options.domains.clone().into();
    let per_query_timeout = options.timeout;
    let permits = Arc::new(Semaphore::new(options.concurrency.max(1)));
    let mut set = JoinSet::new();

    for resolver in resolvers.iter().cloned() {
        let domains = Arc::clone(&domains);
        let permits = Arc::clone(&permits);
        set.spawn(async move {
            let _permit = permits.acquire_owned().await.ok();
            let mut samples = Vec::with_capacity(domains.len());
            for domain in domains.iter() {
                match probe_udp(resolver.addr, domain, per_query_timeout).await {
                    Ok((addrs, elapsed)) if !addrs.is_empty() => {
                        samples.push(Some(elapsed.as_millis() as u64));
                    }
                    _ => samples.push(None),
                }
            }
            ResolverScore::from_samples(resolver, samples)
        });
    }

    let mut scores = Vec::with_capacity(resolvers.len());
    while let Some(joined) = set.join_next().await {
        if let Ok(score) = joined {
            scores.push(score);
        }
    }
    sort_scores(&mut scores);
    scores
}

fn sort_scores(scores: &mut [ResolverScore]) {
    scores.sort_by(|a, b| {
        a.cost
            .total_cmp(&b.cost)
            .then_with(|| {
                a.median_ms
                    .unwrap_or(u64::MAX)
                    .cmp(&b.median_ms.unwrap_or(u64::MAX))
            })
            .then_with(|| a.resolver.addr.cmp(&b.resolver.addr))
    });
}

/// Configuration for [`GameDnsServer`].
#[derive(Debug, Clone)]
pub struct GameDnsServerConfig {
    pub bind_addr: SocketAddr,
    pub upstreams: Vec<SocketAddr>,
    pub upstream_timeout: Duration,
    pub max_failover_attempts: usize,
}

impl Default for GameDnsServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_GAME_DNS_PORT)),
            upstreams: builtin_resolvers().into_iter().map(|r| r.addr).collect(),
            upstream_timeout: Duration::from_millis(1500),
            max_failover_attempts: 4,
        }
    }
}

/// Local UDP DNS proxy server forwarding queries to the fastest healthy
/// upstream resolver with automatic failover on timeout or `SERVFAIL`/`REFUSED`.
pub struct GameDnsServer {
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
    upstreams: Arc<RwLock<Vec<SocketAddr>>>,
    upstream_timeout: Duration,
    max_failover_attempts: usize,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

/// Handle returned by [`GameDnsServer::spawn`] to update upstreams or stop the server.
pub struct GameDnsHandle {
    local_addr: SocketAddr,
    upstreams: Arc<RwLock<Vec<SocketAddr>>>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<Result<(), ResolveError>>,
}

impl GameDnsHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn upstreams(&self) -> Vec<SocketAddr> {
        self.upstreams
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn set_upstreams(&self, upstreams: Vec<SocketAddr>) {
        *self.upstreams.write().unwrap_or_else(|p| p.into_inner()) = upstreams;
    }

    /// Signal graceful shutdown and wait for the accept loop to finish.
    pub async fn shutdown(self) -> Result<(), ResolveError> {
        let _ = self.shutdown_tx.send(true);
        self.task
            .await
            .map_err(|e| ResolveError::Transport(format!("game dns task failed: {e}")))?
    }
}

impl GameDnsServer {
    /// Bind the local UDP socket (port `0` selects an ephemeral loopback port).
    pub async fn bind(config: GameDnsServerConfig) -> Result<Self, ResolveError> {
        let socket = UdpSocket::bind(config.bind_addr)
            .await
            .map_err(|e| ResolveError::Transport(format!("bind {}: {e}", config.bind_addr)))?;
        let local_addr = socket
            .local_addr()
            .map_err(|e| ResolveError::Transport(e.to_string()))?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Ok(Self {
            socket: Arc::new(socket),
            local_addr,
            upstreams: Arc::new(RwLock::new(config.upstreams)),
            upstream_timeout: config.upstream_timeout,
            max_failover_attempts: config.max_failover_attempts.max(1),
            shutdown_tx,
            shutdown_rx,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn upstreams(&self) -> Vec<SocketAddr> {
        self.upstreams
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn set_upstreams(&self, upstreams: Vec<SocketAddr>) {
        *self.upstreams.write().unwrap_or_else(|p| p.into_inner()) = upstreams;
    }

    /// Trigger graceful shutdown for a server running via [`Self::run`].
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Spawn the server on the current Tokio runtime and return a [`GameDnsHandle`].
    pub fn spawn(self) -> GameDnsHandle {
        let local_addr = self.local_addr;
        let upstreams = Arc::clone(&self.upstreams);
        let shutdown_tx = self.shutdown_tx.clone();
        let task = tokio::spawn(self.run());
        GameDnsHandle {
            local_addr,
            upstreams,
            shutdown_tx,
            task,
        }
    }

    /// Run the UDP proxy loop until [`Self::shutdown`] is signaled.
    pub async fn run(mut self) -> Result<(), ResolveError> {
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_FORWARDS));
        let mut buf = vec![0u8; UDP_PROXY_BUF];
        loop {
            tokio::select! {
                changed = self.shutdown_rx.changed() => {
                    if changed.is_err() || *self.shutdown_rx.borrow() {
                        break;
                    }
                }
                recv = self.socket.recv_from(&mut buf) => {
                    let (len, peer) = recv.map_err(|e| ResolveError::Transport(e.to_string()))?;
                    if len < 12 || (buf[2] & 0x80) != 0 {
                        continue;
                    }
                    let query = buf[..len].to_vec();
                    let socket = Arc::clone(&self.socket);
                    let upstreams = self.upstreams();
                    let wait = self.upstream_timeout;
                    let max_attempts = self.max_failover_attempts;
                    let Ok(permit) = permits.clone().try_acquire_owned() else {
                        continue;
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        let reply = forward_with_failover(&query, &upstreams, wait, max_attempts).await;
                        let _ = socket.send_to(&reply, peer).await;
                    });
                }
            }
        }
        Ok(())
    }
}

async fn forward_with_failover(
    query: &[u8],
    upstreams: &[SocketAddr],
    wait: Duration,
    max_attempts: usize,
) -> Vec<u8> {
    let mut last_error_reply: Option<Vec<u8>> = None;
    for &upstream in upstreams.iter().take(max_attempts) {
        if let Ok(reply) = forward_one(query, upstream, wait).await {
            let rcode = reply[3] & 0x0f;
            if rcode == 2 || rcode == 5 {
                // SERVFAIL or REFUSED: fail over to the next resolver.
                last_error_reply = Some(reply);
                continue;
            }
            return reply;
        }
    }
    last_error_reply.unwrap_or_else(|| build_servfail(query))
}

async fn forward_one(
    query: &[u8],
    upstream: SocketAddr,
    wait: Duration,
) -> Result<Vec<u8>, ResolveError> {
    let bind: SocketAddr = if upstream.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let io = |e: std::io::Error| ResolveError::Transport(e.to_string());
    let std_sock = zero_core::platform::bind_protected_udp(bind).map_err(io)?;
    std_sock.set_nonblocking(true).map_err(io)?;
    let sock = UdpSocket::from_std(std_sock).map_err(io)?;
    let started = Instant::now();
    sock.send_to(query, upstream).await.map_err(io)?;
    let mut buf = vec![0u8; UDP_PROXY_BUF];
    loop {
        let left = wait
            .checked_sub(started.elapsed())
            .ok_or_else(|| ResolveError::Transport(format!("{upstream} timed out")))?;
        let (len, from) = timeout(left, sock.recv_from(&mut buf))
            .await
            .map_err(|_| ResolveError::Transport(format!("{upstream} timed out")))?
            .map_err(io)?;
        if from != upstream || len < 12 {
            continue;
        }
        // Match transaction ID and ensure QR bit is set (response).
        if buf[0] == query[0] && buf[1] == query[1] && (buf[2] & 0x80) != 0 {
            buf.truncate(len);
            return Ok(buf);
        }
    }
}

/// Build a minimal `SERVFAIL` response mirroring the query ID and question section.
fn build_servfail(query: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(query.len().max(12));
    if query.len() < 12 {
        out.resize(12, 0);
        out[2] = 0x80;
        out[3] = 0x82;
        return out;
    }
    let rd = query[2] & 0x01;
    out.extend_from_slice(&query[..2]);
    out.push(0x80 | rd);
    out.push(0x82); // RA=1, RCODE=SERVFAIL (2)
    out.extend_from_slice(&query[4..6]); // QDCOUNT
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN, NS, AR = 0
    // Copy the question section when well-formed.
    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    let mut offset = 12;
    let mut valid = true;
    for _ in 0..qdcount {
        match crate::skip_name(query, offset) {
            Ok(end) if end + 4 <= query.len() => offset = end + 4,
            _ => {
                valid = false;
                break;
            }
        }
    }
    if valid {
        out.extend_from_slice(&query[12..offset]);
    } else {
        out[4] = 0;
        out[5] = 0;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn spawn_mock_dns(
        delay: Duration,
        rcode: u8,
        answer_ip: Option<[u8; 4]>,
    ) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            loop {
                let Ok((len, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                if len < 12 {
                    continue;
                }
                let mut reply = buf[..len].to_vec();
                reply[2] = 0x81;
                reply[3] = 0x80 | (rcode & 0x0f);
                if let Some(ip) = answer_ip {
                    reply[6] = 0;
                    reply[7] = 1;
                    reply.extend_from_slice(&[
                        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ip[0], ip[1], ip[2], ip[3],
                    ]);
                } else {
                    reply[6] = 0;
                    reply[7] = 0;
                }
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let _ = sock.send_to(&reply, peer).await;
            }
        });
        addr
    }

    #[test]
    fn builtin_catalog_and_default_domains_present() {
        let catalog = builtin_resolvers();
        for expected in [
            "1.1.1.1",
            "8.8.8.8",
            "9.9.9.9",
            "10.202.10.10",
            "78.157.42.100",
            "178.22.122.100",
            "10.202.10.202",
            "185.55.226.26",
        ] {
            assert!(
                catalog.iter().any(|r| r.addr.ip().to_string() == expected),
                "missing built-in resolver {expected}"
            );
        }
        assert_eq!(DEFAULT_PROBE_DOMAINS.len(), 5);
        assert!(DEFAULT_PROBE_DOMAINS.contains(&"api.steampowered.com"));
        assert!(DEFAULT_PROBE_DOMAINS.contains(&"ea.com"));
    }

    #[test]
    fn parses_user_ipv4_and_ipv6_resolvers_with_cap() {
        let mut lines = String::from(
            "# comment\n\
             invalid line\n\
             192.0.2.1 Primary\n\
             192.0.2.1 Duplicate\n\
             192.0.2.2:5353 CustomPort\n\
             2001:db8::53 V6Bare\n\
             [2001:db8::54]:8053 V6Port\n",
        );
        for i in 1..=80 {
            lines.push_str(&format!("198.51.100.{i} Extra{i}\n"));
        }
        let parsed = parse_user_resolvers(&lines);
        assert_eq!(parsed.len(), MAX_USER_RESOLVERS);
        assert_eq!(parsed[0].addr, "192.0.2.1:53".parse().unwrap());
        assert_eq!(parsed[0].name, "Primary");
        assert_eq!(parsed[1].addr, "192.0.2.2:5353".parse().unwrap());
        assert_eq!(parsed[2].addr, "[2001:db8::53]:53".parse().unwrap());
        assert_eq!(parsed[3].addr, "[2001:db8::54]:8053".parse().unwrap());
    }

    #[test]
    fn score_penalizes_loss_and_sorts_healthy_first() {
        let mk = |ip: &str, samples: Vec<Option<u64>>| {
            ResolverScore::from_samples(
                GameDnsResolver::new(ip.parse().unwrap(), ip, DnsCategory::Public),
                samples,
            )
        };
        let mut scores = vec![
            mk("192.0.2.3:53", vec![None, None]),
            mk("192.0.2.2:53", vec![Some(10), None]),
            mk("192.0.2.1:53", vec![Some(40), Some(50)]),
        ];
        sort_scores(&mut scores);
        assert_eq!(scores[0].resolver.addr, "192.0.2.1:53".parse().unwrap());
        assert_eq!(scores[1].resolver.addr, "192.0.2.2:53".parse().unwrap());
        assert!(!scores[2].is_healthy());
        assert!(scores[2].cost.is_infinite());
    }

    #[tokio::test]
    async fn race_resolvers_ranks_fastest_healthy_first() {
        let slow = spawn_mock_dns(Duration::from_millis(80), 0, Some([203, 0, 113, 2])).await;
        let fast = spawn_mock_dns(Duration::from_millis(2), 0, Some([203, 0, 113, 1])).await;
        let servfail = spawn_mock_dns(Duration::ZERO, 2, None).await;

        let candidates = vec![
            GameDnsResolver::new(slow, "slow", DnsCategory::Public),
            GameDnsResolver::new(servfail, "broken", DnsCategory::Public),
            GameDnsResolver::new(fast, "fast", DnsCategory::GamingIr),
        ];
        let options = RaceOptions {
            domains: vec!["api.steampowered.com".into(), "ea.com".into()],
            timeout: Duration::from_millis(300),
            concurrency: 3,
        };
        let ranked = race_resolvers(&candidates, &options).await;
        assert_eq!(ranked.len(), 3);
        assert_eq!(ranked[0].resolver.name, "fast");
        assert!(ranked[0].is_healthy());
        assert_eq!(ranked[1].resolver.name, "slow");
        assert!(ranked[1].is_healthy());
        assert_eq!(ranked[2].resolver.name, "broken");
        assert!(!ranked[2].is_healthy());
    }

    #[tokio::test]
    async fn server_forwards_and_fails_over_on_servfail_and_timeout() {
        let dead_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_sock.local_addr().unwrap();
        // Keep bound and silent so packets time out deterministically.
        let servfail_addr = spawn_mock_dns(Duration::ZERO, 2, None).await;
        let healthy_addr = spawn_mock_dns(Duration::ZERO, 0, Some([198, 51, 100, 77])).await;

        let server = GameDnsServer::bind(GameDnsServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            upstreams: vec![servfail_addr, dead_addr, healthy_addr],
            upstream_timeout: Duration::from_millis(120),
            max_failover_attempts: 3,
        })
        .await
        .unwrap();
        let proxy_addr = server.local_addr();
        let handle = server.spawn();

        let (ips, _) = probe_udp(proxy_addr, "epicgames.com", Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(ips, vec![IpAddr::from([198, 51, 100, 77])]);

        // Live upstream replacement returns SERVFAIL when list is empty.
        handle.set_upstreams(Vec::new());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let q = crate::build_query(0x4242, "ea.com", crate::QueryType::A).unwrap();
        client.send_to(&q, proxy_addr).await.unwrap();
        let mut resp = [0u8; 512];
        let (len, _) = timeout(Duration::from_secs(1), client.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(len >= 12);
        assert_eq!(&resp[..2], &[0x42, 0x42]);
        assert_eq!(resp[3] & 0x0f, 2); // SERVFAIL

        handle.shutdown().await.unwrap();
        drop(dead_sock);
    }
}
