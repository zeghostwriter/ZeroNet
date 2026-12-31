//! Where Psiphon's network lives, and the key that proves a server entry came
//! from it.
//!
//! A Psiphon client owns no servers. It fetches a list, and accepts an entry
//! only if the network's signature over that entry verifies against the
//! public key below. Both values here are constants of the network, not
//! secrets of a user, and a client that gets either wrong never connects — in
//! a way that looks exactly like being censored. So they are pinned, with
//! their sources, rather than guessed or fetched at run time: fetching the
//! key from the same network it is meant to authenticate is not a check.
//!
//! Cross-checked 2026-12-07: the URL and the key appear identically in
//! `bepass-org/oblivion` (`native/oblivion_core/src/psiphon.rs`),
//! `CluvexStudio/Aether` (`aether/src/psiphon.rs`), and two published
//! `psiphon.config` files (`IRNova/Nova-Server`, `SpherionOS/PsiphonLinux`);
//! 128 public files carry the same base64 prefix. Decoded, the key is a
//! 548-byte DER `SubjectPublicKeyInfo` holding an RSA 4096-bit modulus
//! (`openssl pkey -pubin -inform DER`), i.e. a v1.5 RSA signature key, not an
//! Ed25519 one.
//!
//! **Known gap, on purpose.** [`crate::server_entry::ServerEntry::verify_signature`]
//! verifies with Ed25519, so it cannot check an entry this key signed: a list
//! fetched with these defaults is refused, and the client fails closed. The
//! values stay pinned here so that the verifier learns RSA PKCS#1 v1.5 from
//! verified inputs instead of from memory.

/// Where the network publishes its out-of-band server list: gzip-compressed
/// entries, each with its own signature. The doubled slash is Psiphon's, and
/// is kept byte for byte because the URL is used as given.
pub const REMOTE_SERVER_LIST_URL: &str =
    "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed";

/// The base64 `SubjectPublicKeyInfo` DER that signs server entries (RSA 4096).
pub const SERVER_ENTRY_PUBLIC_KEY: &str = concat!(
    "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH",
    "5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5",
    "OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42Kcot",
    "LFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6",
    "/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7G",
    "stZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1O",
    "geF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8",
    "u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz",
    "31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xal",
    "KxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=",
);

/// The handshake's `PropagationChannelId`: Psiphon's own value for a client
/// that is not distributed by a partner.
pub const PROPAGATION_CHANNEL_ID: &str = "FFFFFFFFFFFFFFFF";

/// The handshake's `SponsorId`; the placeholder means "no sponsor".
pub const SPONSOR_ID: &str = "FFFFFFFFFFFFFFFF";

#[cfg(test)]
mod tests {
    use super::*;

    /// The list URL is the network's own S3 path. A typo here is a client that
    /// silently never finds a server, so pin the shape, not just the text.
    #[test]
    fn the_list_url_is_the_networks_s3_path() {
        assert!(REMOTE_SERVER_LIST_URL.starts_with("https://s3.amazonaws.com//psiphon/"));
        assert!(REMOTE_SERVER_LIST_URL.ends_with("/server_list_compressed"));
    }

    /// The key must decode as a DER SubjectPublicKeyInfo for RSA, not merely
    /// be a long string: a wrong key fails closed at connect time, where it is
    /// indistinguishable from being blocked.
    #[test]
    fn the_pinned_key_decodes_as_an_rsa_subject_public_key_info() {
        use base64::Engine as _;
        let der = base64::engine::general_purpose::STANDARD
            .decode(SERVER_ENTRY_PUBLIC_KEY)
            .expect("the pinned key is valid base64");
        assert_eq!(der.len(), 548, "RSA 4096 SPKI is 548 bytes");
        // SEQUENCE, length 0x0220, AlgorithmIdentifier, rsaEncryption OID.
        assert_eq!(
            &der[..12],
            &[0x30, 0x82, 0x02, 0x20, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86],
            "not a SubjectPublicKeyInfo with rsaEncryption"
        );
    }

    /// Both identifiers are Psiphon's 16-hex-character placeholders; the
    /// handshake validates their shape before anything else.
    #[test]
    fn the_identifiers_are_sixteen_hex_characters() {
        for value in [PROPAGATION_CHANNEL_ID, SPONSOR_ID] {
            assert_eq!(value.len(), 16);
            assert!(value.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }
}
