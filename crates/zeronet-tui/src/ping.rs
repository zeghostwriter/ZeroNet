//! TCP handshake latency probes for the node list.
//!
//! The list used to show `---` for every node because nothing ever measured
//! them. This probes each node's advertised `address:port` with a plain TCP
//! connect and reports the handshake round-trip, which is the latency that
//! actually matters for a proxy endpoint — it includes the path to the server
//! but none of the proxy negotiation, so it is comparable across protocols.
//!
//! Probes run concurrently and report results as they arrive, so the list
//! fills in progressively rather than all at once at the end.

use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::sync::mpsc::UnboundedSender;

/// Per-probe timeout. Anything slower than this is not a usable endpoint.
pub const PING_TIMEOUT: Duration = Duration::from_millis(2500);

/// How long the post-connect traffic check may take.
pub const REAL_DELAY_TIMEOUT: Duration = Duration::from_secs(10);

/// Where the traffic check goes: a tiny endpoint that answers 204. Google's,
/// not Cloudflare's: configs served by Cloudflare Workers cannot reach
/// Cloudflare addresses, and failed this check while working.
const PROBE_HOST: &str = "www.gstatic.com";

/// Send one real HTTPS request through the local SOCKS port and time it end
/// to end: SOCKS handshake, the proxy's dial to its server, the server's dial
/// to the probe, a certificate-verified TLS handshake, and the response.
///
/// A connected engine proves only that the local listeners are up. This is
/// what proves a profile actually carries traffic, which is the question the
/// user is asking when a browser set to the system proxy cannot load a page.
/// It is HTTPS because that is what browsers need: some servers answer plain
/// HTTP but cannot carry a TLS session, and a plain-HTTP check passed them
/// while every site failed with "secure connection not available".
pub async fn real_delay(socks_port: u16) -> Result<Duration, String> {
    tokio::time::timeout(REAL_DELAY_TIMEOUT, real_delay_inner(socks_port))
        .await
        .map_err(|_| format!("no answer within {}s", REAL_DELAY_TIMEOUT.as_secs()))?
}

async fn real_delay_inner(socks_port: u16) -> Result<Duration, String> {
    let (elapsed, body, status) = socks_get(socks_port, PROBE_HOST, "/generate_204").await?;
    if !(status.starts_with('2') || status.starts_with('3')) {
        return Err(format!("the probe answered with HTTP {status}, not 204"));
    }
    let _ = body;
    Ok(elapsed)
}

/// The address the far end saw, and how long the request took.
#[derive(Debug, Clone, PartialEq)]
pub struct ExitProbe {
    pub ip: String,
    pub first_byte: Duration,
}

/// Ask one endpoint, through the local tunnel, what address it saw.
///
/// User-initiated only: the ledger row starts as "not checked" and this runs
/// when the person asks for it. The endpoint is named in the source, the
/// request carries no identifier, and nothing is stored beyond the address it
/// answered with and the time it took.
pub async fn exit_ip(socks_port: u16) -> Result<ExitProbe, String> {
    const EXIT_HOST: &str = "api.ipify.org";
    let (first_byte, body, status) = tokio::time::timeout(
        REAL_DELAY_TIMEOUT,
        socks_get(socks_port, EXIT_HOST, "/"),
    )
    .await
    .map_err(|_| format!("no answer within {}s", REAL_DELAY_TIMEOUT.as_secs()))??;
    if !status.starts_with('2') {
        return Err(format!("the exit check answered with HTTP {status}"));
    }
    let text = String::from_utf8_lossy(&body);
    let candidate = text.trim();
    let ip: std::net::IpAddr = candidate
        .parse()
        .map_err(|_| "the exit check answered with something that is not an address".to_string())?;
    Ok(ExitProbe {
        ip: ip.to_string(),
        first_byte,
    })
}

/// SOCKS5 connect, TLS, one GET. Returns the time to the first response byte,
/// the body (capped), and the status code.
async fn socks_get(
    socks_port: u16,
    host: &str,
    path: &str,
) -> Result<(Duration, Vec<u8>, String), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let started = Instant::now();
    let mut stream = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .map_err(|e| format!("the local proxy port {socks_port} is not answering: {e}"))?;
    let _ = stream.set_nodelay(true);

    // Greeting (no authentication), then CONNECT by name so the request is
    // resolved at the far end, as a browser's would be. Both go in one write:
    // the local proxy answers them without waiting on the server.
    let mut request = vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&443u16.to_be_bytes());
    stream
        .write_all(&request)
        .await
        .map_err(|e| format!("writing to the local proxy: {e}"))?;

    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .await
        .map_err(|e| format!("the local proxy closed the connection: {e}"))?;
    if greeting != [0x05, 0x00] {
        return Err("the local proxy refused the SOCKS greeting".into());
    }
    let mut reply = [0u8; 4];
    stream
        .read_exact(&mut reply)
        .await
        .map_err(|e| format!("the local proxy closed the connection: {e}"))?;
    if reply[1] == 0x04 {
        return Err(
            "the server could not be reached: check that it is running and not blocked here".into(),
        );
    }
    if reply[1] != 0x00 {
        return Err(format!(
            "the proxy could not open a connection (SOCKS code {})",
            reply[1]
        ));
    }
    let skip = match reply[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| e.to_string())?;
            len[0] as usize + 2
        }
        other => return Err(format!("the local proxy sent address type {other}")),
    };
    let mut bound = vec![0u8; skip];
    stream
        .read_exact(&mut bound)
        .await
        .map_err(|e| e.to_string())?;

    let server_name = rustls_pki_types::ServerName::try_from(host)
        .map_err(|e| e.to_string())?
        .to_owned();
    let mut tls = tokio_rustls::TlsConnector::from(probe_tls_config())
        .connect(server_name, stream)
        .await
        .map_err(|e| format!("no secure connection through the server: {e}"))?;
    tls.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .map_err(|e| format!("the secure connection dropped: {e}"))?;

    let mut head = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tls
            .read(&mut chunk)
            .await
            .map_err(|e| format!("the server dropped the connection: {e}"))?;
        if n == 0 {
            return Err("the server closed the connection without answering".into());
        }
        head.extend_from_slice(&chunk[..n]);
        if head.len() > 4096 {
            break;
        }
    }
    let first_byte = started.elapsed();
    let split = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|at| at + 4)
        .unwrap_or(head.len());
    let header = String::from_utf8_lossy(&head[..split]);
    let status = header
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_string();
    let mut body = head[split..].to_vec();
    // The body is a few bytes for both callers; the cap is there so a wrong
    // endpoint cannot stream without bound.
    while body.len() < 16 * 1024 {
        match tls.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    Ok((first_byte, body, status))
}

/// Verifying client config for the traffic check, built once.
fn probe_tls_config() -> std::sync::Arc<rustls::ClientConfig> {
    static CONFIG: std::sync::OnceLock<std::sync::Arc<rustls::ClientConfig>> =
        std::sync::OnceLock::new();
    std::sync::Arc::clone(CONFIG.get_or_init(|| {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        std::sync::Arc::new(
            rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("ring supports the default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
        )
    }))
}

/// How many probes may be in flight at once.
const MAX_CONCURRENT_PROBES: usize = 16;

/// Result of probing one config row.
#[derive(Debug, Clone, Copy)]
pub struct PingResult {
    pub config_id: i64,
    /// Handshake round-trip, or `None` if the endpoint did not answer.
    pub latency_ms: Option<f64>,
}

/// A node to probe.
#[derive(Debug, Clone)]
pub struct PingTarget {
    pub config_id: i64,
    pub host: String,
    pub port: u16,
}

/// Measure the TCP handshake time to `host:port`.
///
/// Returns `None` on timeout, DNS failure, or refusal — the caller renders
/// those identically (a dash), and distinguishing them would only add noise
/// to a latency column.
///
/// Name resolution happens first and is *not* part of the reading: timing
/// `connect((host, port))` as one step folded a cold DNS lookup — often the
/// slowest part on a censored network, and cached a moment later — into the
/// number shown as the node's latency. Both steps share the one `timeout`.
pub async fn tcp_ping(host: &str, port: u16, timeout: Duration) -> Option<f64> {
    // A placeholder address from a config that was imported without a real
    // endpoint would otherwise spend the whole timeout failing to resolve.
    if host.is_empty() || host == "proxy" || host == "localhost" && port == 0 {
        return None;
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let addr = match host.parse::<std::net::IpAddr>() {
        Ok(ip) => std::net::SocketAddr::new(ip, port),
        Err(_) => {
            // The runtime's own lookup, not the system's alone: an ISP
            // resolver answers a filtered name with a block page (a dead
            // address, in IPv4 and in IPv6 form), and a ping to that reads
            // as an unreachable server while the tunnel, which resolves
            // properly, works. IPv4 first, as on a phone with no IPv6.
            let mut resolved = tokio::time::timeout_at(
                deadline,
                zero_runtime::outbound::resolve_endpoint(
                    &zero_core::Address::parse_host(host),
                    port,
                ),
            )
            .await
            .ok()?
            .ok()?;
            resolved.sort_by_key(|address| address.is_ipv6());
            *resolved.first()?
        }
    };

    let started = Instant::now();
    match tokio::time::timeout_at(deadline, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            let elapsed = started.elapsed();
            // Drop the socket immediately; we only wanted the handshake.
            drop(stream);
            Some(elapsed.as_secs_f64() * 1000.0)
        }
        Ok(Err(_)) | Err(_) => None,
    }
}

/// Probe every target, emitting each result as it lands.
///
/// Concurrency is capped so that a subscription with hundreds of nodes does
/// not open hundreds of sockets at once — which on a censored network is
/// itself a conspicuous traffic pattern, quite apart from the file-descriptor
/// cost.
///
/// Targets sharing an endpoint are probed once and the reading fanned out:
/// feeds commonly list one server many times under different paths or
/// names, and connecting to it once per row multiplied exactly the traffic
/// the cap above exists to limit.
pub async fn ping_all(targets: Vec<PingTarget>, tx: UnboundedSender<PingResult>) {
    use futures::stream::{self, StreamExt};

    let mut groups: Vec<((String, u16), Vec<i64>)> = Vec::new();
    let mut index: std::collections::HashMap<(String, u16), usize> =
        std::collections::HashMap::new();
    for target in targets {
        let key = (target.host.to_ascii_lowercase(), target.port);
        match index.get(&key) {
            Some(&i) => groups[i].1.push(target.config_id),
            None => {
                index.insert(key.clone(), groups.len());
                groups.push((key, vec![target.config_id]));
            }
        }
    }

    stream::iter(groups)
        .for_each_concurrent(MAX_CONCURRENT_PROBES, |((host, port), ids)| {
            let tx = tx.clone();
            async move {
                let latency_ms = tcp_ping(&host, port, PING_TIMEOUT).await;
                for config_id in ids {
                    let _ = tx.send(PingResult {
                        config_id,
                        latency_ms,
                    });
                }
            }
        })
        .await;
}

/// A short bar visualising a latency reading, for the node table's ping cell.
///
/// The scale is fixed rather than relative to the fastest node on the list:
/// a relative scale would make the best of a bad set look excellent.
pub fn latency_bar(latency_ms: Option<f64>, width: usize) -> String {
    let Some(ms) = latency_ms else {
        return " ".repeat(width);
    };
    // 0 ms fills the bar, 400 ms and beyond leaves it empty.
    let ratio = (1.0 - (ms / 400.0)).clamp(0.0, 1.0);
    let filled = ((ratio * width as f64).round() as usize).min(width);
    let mut bar = "▇".repeat(filled);
    bar.push_str(&"·".repeat(width - filled));
    bar
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Live: the watchdog's check through a real engine with a direct route.
    /// `cargo test -p zeronet-tui real_delay_live -- --ignored`
    #[tokio::test]
    #[ignore]
    async fn real_delay_live_completes_a_verified_https_request() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = serde_json::json!({
            "inbounds": [{"tag": "socks", "listen": "127.0.0.1", "port": port, "protocol": "socks"}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "dns": {"servers": ["8.8.8.8"]},
        });
        let (generation, _) =
            zero_config::compile_config(&config, zero_core::GenerationId(1)).unwrap();
        let server = std::sync::Arc::new(zero_runtime::Server::new(zero_runtime::ServerConfig {
            config: std::sync::Arc::clone(&generation.config),
            generation: generation.id,
        }));
        let running = std::sync::Arc::clone(&server);
        let task = tokio::spawn(async move {
            let _ = running.run().await;
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        let delay = real_delay(port)
            .await
            .expect("verified HTTPS through the engine");
        println!("real_delay over HTTPS: {delay:?}");
        task.abort();
    }

    /// A stand-in for the engine's SOCKS port: answers the greeting and the
    /// CONNECT, then plays the far end of the probe with `status`.
    async fn fake_socks(status: &'static str) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(&[5, 0, 5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                .await
                .unwrap();
            s.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes())
                .await
                .unwrap();
        });
        port
    }

    #[tokio::test]
    async fn a_path_that_answers_plain_http_where_tls_belongs_is_not_working() {
        // The servers behind "secure connection not available": the tunnel
        // opens and something answers, but not with a real TLS session. The
        // old plain-HTTP check counted this 204 as a working path.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let port = fake_socks("204 No Content").await;
        let error = real_delay(port).await.unwrap_err();
        assert!(error.contains("secure connection"), "{error}");
    }

    #[tokio::test]
    async fn real_delay_reports_a_broken_path_in_words() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        // Nothing listening at all.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        assert!(real_delay(port)
            .await
            .unwrap_err()
            .contains("not answering"));
    }

    #[tokio::test]
    async fn ping_measures_a_live_listener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            // Accept a couple of connections so the probe completes.
            for _ in 0..2 {
                let _ = listener.accept().await;
            }
        });

        let ms = tcp_ping("127.0.0.1", addr.port(), PING_TIMEOUT).await;
        assert!(ms.is_some(), "loopback listener should answer");
        assert!(ms.unwrap() < 2500.0);
    }

    #[tokio::test]
    async fn ping_returns_none_for_a_closed_port() {
        // Bound but never listening: connecting is refused, and no test
        // running in parallel can be handed this port in the meantime (a
        // dropped listener's port can be, which made this test flaky).
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = socket.local_addr().unwrap().port();

        let ms = tcp_ping("127.0.0.1", port, Duration::from_millis(300)).await;
        assert!(ms.is_none());
        drop(socket);
    }

    #[tokio::test]
    async fn placeholder_hosts_short_circuit() {
        let started = Instant::now();
        assert!(tcp_ping("proxy", 443, PING_TIMEOUT).await.is_none());
        assert!(tcp_ping("", 443, PING_TIMEOUT).await.is_none());
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "placeholder hosts must not wait for the timeout"
        );
    }

    #[tokio::test]
    async fn ping_all_reports_one_result_per_target() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        });

        let targets = vec![
            PingTarget {
                config_id: 1,
                host: "127.0.0.1".into(),
                port,
            },
            PingTarget {
                config_id: 2,
                host: "proxy".into(),
                port: 443,
            },
        ];
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        ping_all(targets, tx).await;

        let mut seen = Vec::new();
        while let Ok(r) = rx.try_recv() {
            seen.push(r);
        }
        assert_eq!(seen.len(), 2);
        assert!(seen
            .iter()
            .any(|r| r.config_id == 1 && r.latency_ms.is_some()));
        assert!(seen
            .iter()
            .any(|r| r.config_id == 2 && r.latency_ms.is_none()));
    }

    #[tokio::test]
    async fn rows_sharing_an_endpoint_are_probed_once() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let targets = (1..=5)
            .map(|id| PingTarget {
                config_id: id,
                host: "127.0.0.1".into(),
                port,
            })
            .collect();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        ping_all(targets, tx).await;

        let mut ids = Vec::new();
        while let Ok(r) = rx.try_recv() {
            assert!(r.latency_ms.is_some());
            ids.push(r.config_id);
        }
        ids.sort();
        assert_eq!(ids, vec![1, 2, 3, 4, 5], "every row still gets its reading");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn latency_bar_scales_with_the_reading() {
        assert_eq!(latency_bar(Some(0.0), 6), "▇▇▇▇▇▇");
        assert_eq!(latency_bar(Some(500.0), 6), "······");
        assert_eq!(latency_bar(None, 6), "      ");
        // Mid-range readings land in between.
        let mid = latency_bar(Some(200.0), 6);
        assert!(mid.contains('▇') && mid.contains('·'), "got {mid:?}");
    }

    #[test]
    fn latency_bar_always_has_the_requested_width() {
        for ms in [0.0, 50.0, 133.0, 399.0, 400.0, 10_000.0] {
            assert_eq!(latency_bar(Some(ms), 8).chars().count(), 8, "ms={ms}");
        }
    }
}
