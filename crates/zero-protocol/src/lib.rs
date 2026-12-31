//! `zero-protocol` — proxy protocol encodings.
//!
//! These modules encode and decode wire formats. They never open sockets,
//! never resolve names and never choose a route; they are handed a stream and
//! a destination (RESEARCH-01 §2).

pub mod amnezia;
pub mod anytls;
pub mod dnstt;
pub mod first_flight;
mod io_util;
mod json;
pub mod masterdns;
pub mod mtproto;
pub mod mux;
pub mod openvpn;
pub mod opera;
pub mod outline_prefix;
pub mod proxy_protocol;
pub mod reverse;
pub mod shadowsocks;
pub mod shadowsocks2022;
pub mod snowflake;
pub mod socks;
pub mod sstp;
pub mod tide;
pub mod trojan;
pub mod vision;
pub mod vless;
pub mod vless_encryption;
pub mod vmess;
pub mod wg_server;
pub mod wg_stack;
