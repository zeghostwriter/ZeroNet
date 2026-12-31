//! SOCKS5 `UDP ASSOCIATE` (RFC 1928) client helper.
//!
//! Negotiates `CMD = 0x03` over TCP (with optional RFC 1929 username/password
//! authentication), monitors the TCP control connection so a drop immediately
//! terminates pending UDP reads, and encodes/decodes RFC 1928 UDP datagram
//! headers for IPv4, IPv6, and domain destinations.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zero_core::{Address, Destination, Network};

pub const SOCKS5_VERSION: u8 = 0x05;
pub const AUTH_NONE: u8 = 0x00;
pub const AUTH_USERPASS: u8 = 0x02;
pub const AUTH_NO_ACCEPTABLE: u8 = 0xff;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;
const MAX_DOMAIN_LEN: usize = 255;

/// Optional RFC 1929 username/password credentials for the SOCKS5 control channel.
#[derive(Clone, PartialEq, Eq)]
pub struct Socks5Auth {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for Socks5Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks5Auth")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Encode the RFC 1928 UDP request header:
/// `[RSV=0x00][RSV=0x00][FRAG=0x00][ATYP][DST.ADDR][DST.PORT]`.
pub fn encode_udp_header(destination: &Destination) -> Result<Vec<u8>, String> {
    if destination.network != Network::Udp {
        return Err("SOCKS5 UDP header requires a UDP destination".into());
    }
    let mut out = Vec::with_capacity(22);
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    encode_addr_into(&destination.address, destination.port, &mut out)?;
    Ok(out)
}

/// Encode a full RFC 1928 UDP datagram frame (header + payload).
pub fn encode_udp_datagram(destination: &Destination, payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = encode_udp_header(destination)?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode an RFC 1928 UDP datagram frame into `(source/destination, payload)`.
///
/// Fragmented datagrams (`FRAG != 0`) are rejected cleanly.
pub fn decode_udp_datagram(bytes: &[u8]) -> Result<(Destination, Vec<u8>), String> {
    if bytes.len() < 4 {
        return Err("SOCKS5 UDP datagram is truncated".into());
    }
    if bytes[0] != 0x00 || bytes[1] != 0x00 {
        return Err("SOCKS5 UDP datagram has non-zero reserved bytes".into());
    }
    if bytes[2] != 0x00 {
        return Err(format!(
            "fragmented SOCKS5 UDP datagrams are not supported (frag={})",
            bytes[2]
        ));
    }
    let (addr, port, payload_offset) = decode_addr(&bytes[3..])?;
    let payload = bytes[3 + payload_offset..].to_vec();
    Ok((Destination::udp(addr, port), payload))
}

fn encode_addr_into(address: &Address, port: u16, out: &mut Vec<u8>) -> Result<(), String> {
    match address {
        Address::Ip(IpAddr::V4(ip)) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Address::Ip(IpAddr::V6(ip)) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(domain) => {
            let b = domain.as_bytes();
            if b.is_empty() || b.len() > MAX_DOMAIN_LEN {
                return Err("SOCKS5 domain length must be in 1..=255".into());
            }
            out.push(ATYP_DOMAIN);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

fn decode_addr(bytes: &[u8]) -> Result<(Address, u16, usize), String> {
    let atyp = *bytes
        .first()
        .ok_or_else(|| "SOCKS5 address type missing".to_string())?;
    match atyp {
        ATYP_IPV4 => {
            if bytes.len() < 1 + 4 + 2 {
                return Err("SOCKS5 IPv4 address truncated".into());
            }
            let ip = Ipv4Addr::new(bytes[1], bytes[2], bytes[3], bytes[4]);
            let port = u16::from_be_bytes([bytes[5], bytes[6]]);
            Ok((Address::Ip(IpAddr::V4(ip)), port, 7))
        }
        ATYP_IPV6 => {
            if bytes.len() < 1 + 16 + 2 {
                return Err("SOCKS5 IPv6 address truncated".into());
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[1..17]);
            let port = u16::from_be_bytes([bytes[17], bytes[18]]);
            Ok((Address::Ip(IpAddr::V6(Ipv6Addr::from(octets))), port, 19))
        }
        ATYP_DOMAIN => {
            if bytes.len() < 2 {
                return Err("SOCKS5 domain length missing".into());
            }
            let len = bytes[1] as usize;
            if len == 0 {
                return Err("SOCKS5 domain is empty".into());
            }
            let end = 2 + len + 2;
            if bytes.len() < end {
                return Err("SOCKS5 domain address truncated".into());
            }
            let host = std::str::from_utf8(&bytes[2..2 + len])
                .map_err(|_| "SOCKS5 domain is not UTF-8".to_string())?;
            let port = u16::from_be_bytes([bytes[2 + len], bytes[2 + len + 1]]);
            Ok((Address::parse_host(host), port, end))
        }
        other => Err(format!("invalid SOCKS5 address type {other:#x}")),
    }
}

/// Active SOCKS5 `UDP ASSOCIATE` session coupled to its TCP control stream.
pub struct Socks5UdpAssociation {
    udp: UdpSocket,
    relay_addr: SocketAddr,
    alive: Arc<AtomicBool>,
    alive_rx: watch::Receiver<bool>,
    monitor: JoinHandle<()>,
}

impl Drop for Socks5UdpAssociation {
    fn drop(&mut self) {
        self.monitor.abort();
    }
}

impl Socks5UdpAssociation {
    /// Connect to a SOCKS5 server over TCP, negotiate `UDP ASSOCIATE`
    /// (`CMD = 0x03`), bind a local protected UDP socket, and start monitoring
    /// TCP control-stream liveness.
    pub async fn associate(server: SocketAddr, auth: Option<&Socks5Auth>) -> Result<Self, String> {
        let mut tcp = zero_core::platform::connect_protected(server)
            .await
            .map_err(|e| format!("SOCKS5 connect: {e}"))?;
        let _ = tcp.set_nodelay(true);

        // Method negotiation.
        if auth.is_some() {
            tcp.write_all(&[SOCKS5_VERSION, 0x02, AUTH_NONE, AUTH_USERPASS])
                .await
                .map_err(|e| format!("SOCKS5 greeting write: {e}"))?;
        } else {
            tcp.write_all(&[SOCKS5_VERSION, 0x01, AUTH_NONE])
                .await
                .map_err(|e| format!("SOCKS5 greeting write: {e}"))?;
        }
        let mut method_reply = [0u8; 2];
        tcp.read_exact(&mut method_reply)
            .await
            .map_err(|e| format!("SOCKS5 greeting reply: {e}"))?;
        if method_reply[0] != SOCKS5_VERSION {
            return Err(format!("unexpected SOCKS version {}", method_reply[0]));
        }
        match method_reply[1] {
            AUTH_NONE => {}
            AUTH_USERPASS => {
                let creds = auth.ok_or("SOCKS5 server demanded username/password auth")?;
                auth_userpass(&mut tcp, creds).await?;
            }
            AUTH_NO_ACCEPTABLE => return Err("SOCKS5 server rejected all auth methods".into()),
            other => return Err(format!("SOCKS5 server selected unsupported method {other:#x}")),
        }

        // Send UDP ASSOCIATE request with unspecified client address/port.
        let mut req = vec![SOCKS5_VERSION, CMD_UDP_ASSOCIATE, 0x00];
        let bind_hint = if server.is_ipv6() {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        encode_addr_into(&Address::Ip(bind_hint), 0, &mut req)?;
        tcp.write_all(&req)
            .await
            .map_err(|e| format!("SOCKS5 UDP ASSOCIATE write: {e}"))?;

        let relay_addr = read_associate_reply(&mut tcp, server.ip()).await?;

        let udp_bind: SocketAddr = if relay_addr.is_ipv6() {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        };
        let std_udp = zero_core::platform::bind_protected_udp(udp_bind)
            .map_err(|e| format!("SOCKS5 local UDP bind: {e}"))?;
        std_udp
            .set_nonblocking(true)
            .map_err(|e| format!("SOCKS5 UDP nonblocking: {e}"))?;
        let udp = UdpSocket::from_std(std_udp).map_err(|e| format!("SOCKS5 UDP wrap: {e}"))?;

        let alive = Arc::new(AtomicBool::new(true));
        let (alive_tx, alive_rx) = watch::channel(true);
        let monitor = spawn_control_monitor(tcp, Arc::clone(&alive), alive_tx);

        Ok(Self {
            udp,
            relay_addr,
            alive,
            alive_rx,
            monitor,
        })
    }

    pub fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    /// Wait until the TCP control connection drops.
    pub async fn closed(&self) {
        let mut rx = self.alive_rx.clone();
        while *rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }

    /// Send one encapsulated UDP datagram to `destination` via the SOCKS5 relay.
    pub async fn send_to(&self, destination: &Destination, payload: &[u8]) -> Result<usize, String> {
        if !self.is_alive() {
            return Err("SOCKS5 UDP association control connection closed".into());
        }
        let frame = encode_udp_datagram(destination, payload)?;
        self.udp
            .send_to(&frame, self.relay_addr)
            .await
            .map_err(|e| format!("SOCKS5 UDP send: {e}"))
    }

    /// Receive and decode one UDP datagram from the relay, returning an error
    /// promptly if the TCP control connection drops while waiting.
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(Destination, Vec<u8>), String> {
        if !self.is_alive() {
            return Err("SOCKS5 UDP association control connection closed".into());
        }
        let mut rx = self.alive_rx.clone();
        tokio::select! {
            res = self.udp.recv_from(buf) => {
                let (n, _from) = res.map_err(|e| format!("SOCKS5 UDP recv: {e}"))?;
                decode_udp_datagram(&buf[..n])
            }
            _ = async move {
                while *rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            } => {
                Err("SOCKS5 UDP association control connection closed".into())
            }
        }
    }

    /// Send one UDP datagram and wait for one response within `timeout`.
    pub async fn exchange(
        &self,
        destination: &Destination,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<(Destination, Vec<u8>), String> {
        self.send_to(destination, payload).await?;
        let mut buf = vec![0u8; 65535];
        tokio::time::timeout(timeout, self.recv_from(&mut buf))
            .await
            .map_err(|_| "SOCKS5 UDP response timed out".to_string())?
    }
}

async fn auth_userpass(tcp: &mut TcpStream, auth: &Socks5Auth) -> Result<(), String> {
    let u = auth.username.as_bytes();
    let p = auth.password.as_bytes();
    if u.len() > 255 || p.len() > 255 {
        return Err("SOCKS5 username/password exceeds 255 bytes".into());
    }
    let mut msg = Vec::with_capacity(3 + u.len() + p.len());
    msg.push(0x01); // RFC 1929 version
    msg.push(u.len() as u8);
    msg.extend_from_slice(u);
    msg.push(p.len() as u8);
    msg.extend_from_slice(p);
    tcp.write_all(&msg)
        .await
        .map_err(|e| format!("SOCKS5 auth write: {e}"))?;
    let mut reply = [0u8; 2];
    tcp.read_exact(&mut reply)
        .await
        .map_err(|e| format!("SOCKS5 auth reply: {e}"))?;
    if reply[0] != 0x01 || reply[1] != 0x00 {
        return Err(format!("SOCKS5 authentication failed (status={:#x})", reply[1]));
    }
    Ok(())
}

async fn read_associate_reply(tcp: &mut TcpStream, server_ip: IpAddr) -> Result<SocketAddr, String> {
    let mut head = [0u8; 4];
    tcp.read_exact(&mut head)
        .await
        .map_err(|e| format!("SOCKS5 UDP ASSOCIATE reply header: {e}"))?;
    if head[0] != SOCKS5_VERSION {
        return Err(format!("unexpected SOCKS5 reply version {}", head[0]));
    }
    if head[1] != 0x00 {
        return Err(format!("SOCKS5 UDP ASSOCIATE failed (rep={:#x})", head[1]));
    }
    let (addr, port) = match head[3] {
        ATYP_IPV4 => {
            let mut body = [0u8; 6];
            tcp.read_exact(&mut body)
                .await
                .map_err(|e| format!("SOCKS5 reply IPv4: {e}"))?;
            let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            (Address::Ip(IpAddr::V4(ip)), u16::from_be_bytes([body[4], body[5]]))
        }
        ATYP_IPV6 => {
            let mut body = [0u8; 18];
            tcp.read_exact(&mut body)
                .await
                .map_err(|e| format!("SOCKS5 reply IPv6: {e}"))?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&body[..16]);
            (
                Address::Ip(IpAddr::V6(Ipv6Addr::from(octets))),
                u16::from_be_bytes([body[16], body[17]]),
            )
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            tcp.read_exact(&mut len)
                .await
                .map_err(|e| format!("SOCKS5 reply domain len: {e}"))?;
            let mut body = vec![0u8; len[0] as usize + 2];
            tcp.read_exact(&mut body)
                .await
                .map_err(|e| format!("SOCKS5 reply domain: {e}"))?;
            let dlen = len[0] as usize;
            let host = std::str::from_utf8(&body[..dlen])
                .map_err(|_| "SOCKS5 reply domain is not UTF-8".to_string())?;
            let port = u16::from_be_bytes([body[dlen], body[dlen + 1]]);
            (Address::parse_host(host), port)
        }
        other => return Err(format!("invalid SOCKS5 reply address type {other:#x}")),
    };
    if port == 0 {
        return Err("SOCKS5 UDP ASSOCIATE returned port 0".into());
    }
    match addr {
        Address::Ip(ip) if ip.is_unspecified() => Ok(SocketAddr::new(server_ip, port)),
        Address::Ip(ip) => Ok(SocketAddr::new(ip, port)),
        Address::Domain(domain) => tokio::net::lookup_host((&*domain, port))
            .await
            .map_err(|e| format!("SOCKS5 relay DNS lookup: {e}"))?
            .next()
            .ok_or_else(|| format!("SOCKS5 relay domain {domain} resolved to no addresses")),
    }
}

fn spawn_control_monitor(
    mut tcp: TcpStream,
    alive: Arc<AtomicBool>,
    alive_tx: watch::Sender<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut sink = [0u8; 64];
        loop {
            match tcp.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => continue,
            }
        }
        alive.store(false, Ordering::Release);
        let _ = alive_tx.send(false);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn encodes_and_decodes_rfc1928_udp_datagrams_for_all_address_types() {
        let cases = [
            Destination::udp(Address::Ip("192.0.2.1".parse().unwrap()), 53),
            Destination::udp(Address::Ip("2001:db8::42".parse().unwrap()), 443),
            Destination::udp(Address::domain("resolver.example"), 5353),
        ];
        for dst in cases {
            let encoded = encode_udp_datagram(&dst, b"hello-udp").unwrap();
            assert_eq!(&encoded[..3], &[0, 0, 0]);
            let (decoded, payload) = decode_udp_datagram(&encoded).unwrap();
            assert_eq!(decoded, dst);
            assert_eq!(payload, b"hello-udp");
        }
    }

    #[test]
    fn rejects_invalid_and_fragmented_datagrams() {
        assert!(decode_udp_datagram(&[0, 0]).is_err());
        assert!(decode_udp_datagram(&[0, 0, 1, 1, 1, 2, 3, 4, 0, 53]).is_err());
        assert!(decode_udp_datagram(&[0, 0, 0, 9, 0, 0]).is_err());
        assert!(decode_udp_datagram(&[0, 0, 0, ATYP_DOMAIN, 5, b'a', b'b']).is_err());
        assert!(decode_udp_datagram(&[0, 0, 0, ATYP_IPV4, 1, 2, 3]).is_err());
        assert!(encode_udp_datagram(&Destination::tcp(Address::domain("x.com"), 80), b"hi").is_err());
        let long = "a".repeat(256);
        assert!(encode_udp_datagram(&Destination::udp(Address::domain(long), 53), b"hi").is_err());
    }

    #[tokio::test]
    async fn udp_associate_loopback_auth_unspecified_relay_and_control_drop() {
        let tcp_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_srv.local_addr().unwrap();
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_srv.local_addr().unwrap().port();
        let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (mut sock, _) = tcp_srv.accept().await.unwrap();
            let mut greeting = [0u8; 4];
            sock.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x02, 0x00, 0x02]);
            // Select username/password auth.
            sock.write_all(&[0x05, 0x02]).await.unwrap();
            let mut auth_head = [0u8; 2];
            sock.read_exact(&mut auth_head).await.unwrap();
            let mut user = vec![0u8; auth_head[1] as usize];
            sock.read_exact(&mut user).await.unwrap();
            let mut plen = [0u8; 1];
            sock.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; plen[0] as usize];
            sock.read_exact(&mut pass).await.unwrap();
            assert_eq!(&user, b"alice");
            assert_eq!(&pass, b"secret");
            sock.write_all(&[0x01, 0x00]).await.unwrap();

            // Read UDP ASSOCIATE request (IPv4).
            let mut req = [0u8; 10];
            sock.read_exact(&mut req).await.unwrap();
            assert_eq!(req[0], SOCKS5_VERSION);
            assert_eq!(req[1], CMD_UDP_ASSOCIATE);
            // Reply with unspecified IP 0.0.0.0 to exercise server-IP substitution.
            let mut rep = vec![0x05, 0x00, 0x00, ATYP_IPV4, 0, 0, 0, 0];
            rep.extend_from_slice(&udp_port.to_be_bytes());
            sock.write_all(&rep).await.unwrap();

            // Echo one encapsulated UDP datagram.
            let mut buf = [0u8; 1024];
            let (n, peer) = udp_srv.recv_from(&mut buf).await.unwrap();
            let (dst, payload) = decode_udp_datagram(&buf[..n]).unwrap();
            assert_eq!(payload, b"ping-socks");
            let reply = encode_udp_datagram(&dst, b"pong-socks").unwrap();
            udp_srv.send_to(&reply, peer).await.unwrap();

            // Wait until test requests control-channel close.
            let _ = drop_rx.await;
            drop(sock);
        });

        let assoc = Socks5UdpAssociation::associate(
            tcp_addr,
            Some(&Socks5Auth {
                username: "alice".into(),
                password: "secret".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(assoc.relay_addr(), SocketAddr::new(tcp_addr.ip(), udp_port));
        assert!(assoc.is_alive());

        let dst = Destination::udp(Address::domain("dns.test"), 53);
        let (src, payload) = assoc
            .exchange(&dst, b"ping-socks", Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(src, dst);
        assert_eq!(payload, b"pong-socks");

        // Closing the TCP control stream must promptly fail a pending recv_from.
        let recv_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let res = assoc.recv_from(&mut buf).await;
            (res, assoc.is_alive())
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = drop_tx.send(());
        let (res, alive) = tokio::time::timeout(Duration::from_secs(2), recv_task)
            .await
            .unwrap()
            .unwrap();
        assert!(res.is_err());
        assert!(!alive);
        server.await.unwrap();
    }
}
