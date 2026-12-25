//! The four probes behind a leak test.
//!
//! Each function measures one thing and returns the sentence that will be
//! shown, or the reason nothing could be measured. None of them decides
//! whether the answer is good news: [`crate::leak::evaluate`] builds the
//! verdicts and refuses a pass that has no evidence. The split is deliberate.
//! A probe that judged its own answer would be the easiest place in the app to
//! hide a lie.
//!
//! Everything here is blocking `std::net`, so a caller runs it on a worker
//! thread and a test can drive it with a loopback socket and no runtime. The
//! probes are only ever started by an explicit user action: they dial a named
//! endpoint and reveal the address that arrives there, which is the least
//! information any honest answer to "what does the world see" requires.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::leak::{ExitObservation, Observation};

/// The endpoint that answers "what address do you see". It is named here so
/// the interface can say which endpoint was asked instead of "the internet".
pub const EXIT_HOST: &str = "api.ipify.org";
/// The exit endpoint answers plain HTTP on this port, which keeps the two
/// address probes comparable: neither of them needs a TLS handshake.
pub const EXIT_PORT: u16 = 80;

/// A well-known IPv6 address to dial. Cloudflare's public resolver, chosen
/// because it answers on 443 and a completed TCP handshake proves a route
/// exists without trusting a certificate or parsing a body.
pub const IPV6_TARGET: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
pub const IPV6_PORT: u16 = 443;

/// What the local SOCKS proxy listens on. Passed in, never guessed: the
/// engine knows its own port and the caller reads it from there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    pub connect: Duration,
    pub read: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(6),
            read: Duration::from_secs(6),
        }
    }
}

/// Run all four probes. This is what the interface calls when a person asks
/// for a leak test, and it is the only way an [`ExitObservation`] with every
/// field filled is produced.
pub fn observe(socks_port: u16, timeouts: Timeouts) -> ExitObservation {
    ExitObservation {
        tunneled: Some(tunneled_exit_ip(socks_port, timeouts)),
        direct: Some(direct_exit_ip(timeouts)),
        ipv6_tunneled: Some(tunneled_ipv6(socks_port, timeouts)),
        ipv6_direct: Some(direct_ipv6(timeouts)),
    }
}

/// What address this machine appears as when nothing is in the way.
pub fn direct_exit_ip(timeouts: Timeouts) -> Observation {
    let Some(address) = resolve(EXIT_HOST, EXIT_PORT, timeouts.connect) else {
        return Err(format!(
            "{EXIT_HOST} did not resolve within {:?}",
            timeouts.connect
        ));
    };
    let mut stream = match TcpStream::connect_timeout(&address, timeouts.connect) {
        Ok(stream) => stream,
        Err(error) => {
            return Err(format!(
                "a direct connect to {EXIT_HOST}:{EXIT_PORT} failed: {error}"
            ))
        }
    };
    let _ = stream.set_read_timeout(Some(timeouts.read));
    let _ = stream.set_write_timeout(Some(timeouts.read));
    match exit_address_over(&mut stream) {
        Ok(ip) => Ok(ip),
        Err(error) => Err(format!("directly: {error}")),
    }
}

/// The same question asked through the local proxy, over the same protocol,
/// so the two answers are comparable.
pub fn tunneled_exit_ip(socks_port: u16, timeouts: Timeouts) -> Observation {
    let mut stream = socks_connect(socks_port, Target::Name(EXIT_HOST), EXIT_PORT, timeouts)?;
    match exit_address_over(&mut stream) {
        Ok(ip) => Ok(ip),
        Err(error) => Err(format!("through the tunnel: {error}")),
    }
}

/// Whether IPv6 leaves this machine without a tunnel.
pub fn direct_ipv6(timeouts: Timeouts) -> Observation {
    let target = SocketAddr::from((IPV6_TARGET, IPV6_PORT));
    match TcpStream::connect_timeout(&target, timeouts.connect) {
        Ok(stream) => {
            drop(stream);
            Ok(format!(
                "a direct connect to [{IPV6_TARGET}]:{IPV6_PORT} completed"
            ))
        }
        Err(error) => Err(format!(
            "a direct connect to [{IPV6_TARGET}]:{IPV6_PORT} failed: {error}"
        )),
    }
}

/// Whether the local proxy can carry IPv6, proven by its own reply code.
pub fn tunneled_ipv6(socks_port: u16, timeouts: Timeouts) -> Observation {
    match socks_connect(socks_port, Target::Ipv6(IPV6_TARGET), IPV6_PORT, timeouts) {
        Ok(stream) => {
            drop(stream);
            Ok(format!(
                "the proxy connected to [{IPV6_TARGET}]:{IPV6_PORT} over IPv6 (SOCKS reply 0x00)"
            ))
        }
        Err(error) => Err(error),
    }
}

/// What a SOCKS request may name: a host for the far end to resolve, or a
/// literal address. The IPv6 probe uses the literal so no name resolution can
/// stand between the question and the answer.
#[derive(Debug, Clone, Copy)]
enum Target<'a> {
    Name(&'a str),
    Ipv6(Ipv6Addr),
}

fn resolve(host: &str, port: u16, timeout: Duration) -> Option<SocketAddr> {
    // `to_socket_addrs` has no timeout of its own, and a resolver that hangs is
    // exactly what a censored network produces. The caller's own deadline is
    // enforced on the connect that follows, so the bound here is best effort:
    // IPv4 first, because a v6 answer to a name is useless on a machine with
    // no v6 route and would turn a working probe into a timeout.
    let _ = timeout;
    let mut addresses: Vec<SocketAddr> = (host, port).to_socket_addrs().ok()?.collect();
    addresses.sort_by_key(|address| address.is_ipv6());
    addresses.into_iter().next()
}

fn socks_connect(
    socks_port: u16,
    target: Target<'_>,
    port: u16,
    timeouts: Timeouts,
) -> Result<TcpStream, String> {
    let proxy = SocketAddr::from(([127, 0, 0, 1], socks_port));
    let mut stream = TcpStream::connect_timeout(&proxy, timeouts.connect)
        .map_err(|error| format!("the local proxy port {socks_port} is not answering: {error}"))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeouts.read));
    let _ = stream.set_write_timeout(Some(timeouts.read));

    let mut request = vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00];
    match target {
        Target::Name(host) => {
            let bytes = host.as_bytes();
            let len = u8::try_from(bytes.len())
                .map_err(|_| format!("the host name is too long for SOCKS: {host}"))?;
            request.push(0x03);
            request.push(len);
            request.extend_from_slice(bytes);
        }
        Target::Ipv6(address) => {
            request.push(0x04);
            request.extend_from_slice(&address.octets());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&request)
        .map_err(|error| format!("writing to the local proxy: {error}"))?;

    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .map_err(|error| format!("the local proxy closed the connection: {error}"))?;
    if greeting != [0x05, 0x00] {
        return Err("the local proxy refused the SOCKS greeting".into());
    }
    let mut reply = [0u8; 4];
    stream
        .read_exact(&mut reply)
        .map_err(|error| format!("the local proxy closed the connection: {error}"))?;
    // The bound address is drained before anything else so a strict proxy does
    // not see a reset while it is still writing its reply.
    let skip = match reply[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|error| format!("reading the bound address: {error}"))?;
            len[0] as usize + 2
        }
        other => return Err(format!("the local proxy sent address type {other}")),
    };
    let mut bound = vec![0u8; skip];
    stream
        .read_exact(&mut bound)
        .map_err(|error| format!("reading the bound address: {error}"))?;

    match reply[1] {
        0x00 => Ok(stream),
        0x04 => {
            Err("the proxy could not reach the endpoint: host unreachable (SOCKS code 0x04)".into())
        }
        other => Err(format!(
            "the proxy could not open a connection (SOCKS code {other:#04x})"
        )),
    }
}

/// One `GET /` over an already-connected stream, then the body read as an
/// address. A block page, a proxy error or an HTML error must never be read as
/// an address, which is why the parse is strict.
fn exit_address_over(stream: &mut TcpStream) -> Result<String, String> {
    stream
        .write_all(
            format!(
                "GET / HTTP/1.1\r\nHost: {EXIT_HOST}\r\nConnection: close\r\nAccept: text/plain\r\n\r\n"
            )
            .as_bytes(),
        )
        .map_err(|error| format!("writing the request: {error}"))?;
    let mut answer = Vec::with_capacity(512);
    let mut chunk = [0u8; 256];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                answer.extend_from_slice(&chunk[..read]);
                if answer.len() >= 2048 {
                    break;
                }
            }
            Err(error) => {
                if answer.is_empty() {
                    return Err(format!("no answer: {error}"));
                }
                break;
            }
        }
    }
    if answer.is_empty() {
        return Err("the endpoint closed the connection without answering".into());
    }
    parse_exit_answer(&String::from_utf8_lossy(&answer))
}

fn parse_exit_answer(answer: &str) -> Result<String, String> {
    let (head, body) = answer
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("{EXIT_HOST} answered without a complete header"))?;
    let status = head
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "the answer has no status line".to_string())?;
    if !status.starts_with('2') {
        return Err(format!("{EXIT_HOST} answered with HTTP {status}"));
    }
    let candidate = body.trim();
    candidate
        .parse::<IpAddr>()
        .map(|ip| ip.to_string())
        .map_err(|_| {
            let preview: String = candidate.chars().take(60).collect();
            format!("{EXIT_HOST} answered with something that is not an address: {preview}")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    /// What a fake proxy saw: greeting, connect header, address, port.
    #[derive(Debug)]
    struct Seen {
        greeting: [u8; 3],
        connect: [u8; 3],
        address_type: u8,
        address: Vec<u8>,
        port: [u8; 2],
    }

    fn read_seen(stream: &mut TcpStream) -> Seen {
        let mut greeting = [0u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).unwrap();
        let mut address = Vec::new();
        match header[3] {
            0x01 => {
                address.resize(4, 0);
                stream.read_exact(&mut address).unwrap();
            }
            0x04 => {
                address.resize(16, 0);
                stream.read_exact(&mut address).unwrap();
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).unwrap();
                // The length byte is kept in the recorded address so an
                // assertion can check it, which means it must not be read
                // twice: `address` holds len then exactly `len` host bytes.
                address.push(len[0]);
                let mut host = vec![0u8; len[0] as usize];
                stream.read_exact(&mut host).unwrap();
                address.extend_from_slice(&host);
            }
            other => panic!("unexpected address type {other}"),
        }
        let mut port = [0u8; 2];
        stream.read_exact(&mut port).unwrap();
        Seen {
            greeting,
            connect: [header[0], header[1], header[2]],
            address_type: header[3],
            address,
            port,
        }
    }

    /// A loopback proxy that answers the greeting, records the request, and
    /// replies with `code`. The read timeout keeps a broken test from hanging
    /// the suite.
    fn fake_socks(code: u8) -> (u16, thread::JoinHandle<Seen>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let seen = read_seen(&mut stream);
            stream.write_all(&[0x05, 0x00]).unwrap();
            stream
                .write_all(&[0x05, code, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90])
                .unwrap();
            seen
        });
        (port, handle)
    }

    #[test]
    fn the_v6_probe_asks_for_the_literal_and_shows_the_reply_code() {
        let (port, handle) = fake_socks(0x07);
        let answer = tunneled_ipv6(port, Timeouts::default());
        let seen = handle.join().unwrap();
        let error = answer.unwrap_err();
        assert!(error.contains("0x07"), "the code is shown: {error}");
        assert_eq!(seen.greeting, [0x05, 0x01, 0x00], "greeting");
        assert_eq!(seen.connect, [0x05, 0x01, 0x00], "connect header");
        assert_eq!(seen.address_type, 0x04, "IPv6 address type");
        assert_eq!(seen.address, IPV6_TARGET.octets(), "the literal");
        assert_eq!(seen.port, IPV6_PORT.to_be_bytes(), "the port");
    }

    #[test]
    fn a_completed_v6_connect_is_reported_with_its_evidence() {
        let (port, handle) = fake_socks(0x00);
        let answer = tunneled_ipv6(port, Timeouts::default()).unwrap();
        handle.join().unwrap();
        assert!(answer.contains("2606:4700:4700::1111"), "names the target");
        assert!(answer.contains("0x00"), "names the reply");
    }

    #[test]
    fn a_dead_local_port_is_a_reason_not_a_verdict() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let error = tunneled_ipv6(port, Timeouts::default()).unwrap_err();
        assert!(
            error.contains(&port.to_string()),
            "the port is named: {error}"
        );
    }

    #[test]
    fn the_socks_request_names_the_exit_host_for_the_far_end() {
        let (port, handle) = fake_socks(0x00);
        let _ = tunneled_exit_ip(port, Timeouts::default());
        let seen = handle.join().unwrap();
        assert_eq!(seen.greeting, [0x05, 0x01, 0x00], "greeting");
        assert_eq!(seen.address_type, 0x03, "a name, not a literal");
        assert_eq!(seen.address[0] as usize, EXIT_HOST.len(), "length byte");
        assert_eq!(&seen.address[1..], EXIT_HOST.as_bytes());
        assert_eq!(seen.port, EXIT_PORT.to_be_bytes(), "the exit port");
    }

    #[test]
    fn the_tunneled_exit_probe_sends_a_plain_request_and_reports_the_body() {
        // A proxy that completes the handshake and then answers the HTTP
        // request itself, so the request path is exercised end to end.
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let _ = read_seen(&mut stream);
            stream.write_all(&[0x05, 0x00]).unwrap();
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .unwrap();
            let mut request = [0u8; 256];
            let read = stream.read(&mut request).unwrap();
            String::from_utf8_lossy(&request[..read]).to_string()
        });
        let answer = tunneled_exit_ip(port, Timeouts::default());
        let request = handle.join().unwrap();
        assert!(
            request.starts_with("GET / HTTP/1.1\r\n"),
            "request: {request}"
        );
        assert!(
            request.contains("Host: api.ipify.org"),
            "request: {request}"
        );
        // The fake never sends a body, so the honest answer is a reason.
        assert!(
            answer.is_err(),
            "a silent endpoint must not read as an exit"
        );
        assert!(answer.unwrap_err().contains("through the tunnel"));
    }

    #[test]
    fn a_block_page_is_never_read_as_an_address() {
        let blocked = "HTTP/1.1 200 OK\r\nContent-Length: 21\r\n\r\n<html>blocked</html>";
        let error = parse_exit_answer(blocked).unwrap_err();
        assert!(error.contains("not an address"), "{error}");
    }

    #[test]
    fn a_real_answer_is_trimmed_and_checked() {
        let good = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n198.51.100.4";
        assert_eq!(parse_exit_answer(good).unwrap(), "198.51.100.4");
    }

    #[test]
    fn an_error_status_is_reported_with_its_code() {
        let error = parse_exit_answer("HTTP/1.1 429 Too Many Requests\r\n\r\n").unwrap_err();
        assert!(error.contains("429"), "{error}");
    }
}

#[cfg(test)]
mod live {
    use super::*;

    /// The one test that leaves the machine, ignored by default so a test run
    /// on a plane or in CI without network still passes. It asks the real
    /// endpoint and prints what came back, which is how the probe's behaviour
    /// was checked against the world rather than against a fake.
    #[test]
    #[ignore = "dials api.ipify.org; run with --ignored"]
    fn the_direct_probe_reports_a_real_address() {
        let answer = direct_exit_ip(Timeouts::default());
        println!("direct: {answer:?}");
        let address = answer.expect("the direct probe should answer on a working network");
        assert!(
            address.parse::<IpAddr>().is_ok(),
            "an address, not a sentence: {address}"
        );
    }

    /// With nothing listening on the proxy port, the tunneled probe must say
    /// so instead of returning an address or a verdict.
    #[test]
    #[ignore = "dials api.ipify.org; run with --ignored"]
    fn the_tunneled_probe_states_a_dead_port() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let answer = tunneled_exit_ip(port, Timeouts::default());
        println!("tunneled: {answer:?}");
        let reason = answer.expect_err("a dead port must be a reason, not an answer");
        assert!(reason.contains("not answering"), "{reason}");
    }

    /// The observation the interface would evaluate, printed in full.
    #[test]
    #[ignore = "dials api.ipify.org; run with --ignored"]
    fn a_full_observation_is_honest_with_no_tunnel() {
        let observation = observe(1, Timeouts::default());
        println!("{observation:#?}");
        let report = crate::leak::evaluate(&observation);
        for check in report.checks() {
            println!(
                "{}: {} — {}",
                check.name,
                check.verdict.label(),
                check.detail
            );
            assert!(!check.detail.is_empty());
        }
        // Nothing here can pass: there is no tunnel, so no comparison.
        assert_ne!(report.overall(), crate::leak::Verdict::Pass);
    }
}
