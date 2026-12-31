//! Reusable SHA-256 certificate and chain pinning verifiers for rustls.
//!
//! Supports hex (raw, colon-separated, or `sha256:`-prefixed) and base64
//! (standard or URL-safe, padded or unpadded, or `sha256/`-prefixed) 32-byte
//! SHA-256 digests of DER-encoded X.509 certificates.
//!
//! Pinning **fails closed**: if no certificate permitted by [`PinMode`] matches
//! one of the configured digests, verification fails with [`PinError::Mismatch`].
//! An empty pin list is rejected rather than silently disabling verification.
//!
//! [`DangerousNoVerify`] is intentionally opt-in and should only be built
//! when the user explicitly sets `allow_insecure: true` and no pins are given.

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::{CertificateError, DigitallySignedStruct, Error as RustlsError, OtherError, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};

/// Length of a SHA-256 certificate digest in bytes.
pub const SHA256_LEN: usize = 32;

/// Which certificate(s) in the peer's presented chain are checked against the
/// configured SHA-256 pins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PinMode {
    /// Only the end-entity (leaf) certificate must match a pin.
    EndEntity,
    /// The end-entity certificate or any intermediate certificate in the chain
    /// may match a pin.
    AnyInChain,
}

/// Errors produced when parsing pins or verifying certificates against pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinError {
    /// No pins were supplied where pinning was requested.
    EmptyPins,
    /// A pin string was not a valid hex or base64 SHA-256 digest.
    MalformedPin { input: String, reason: &'static str },
    /// No certificate in the scope permitted by [`PinMode`] matched any pin.
    Mismatch { mode: PinMode },
}

impl fmt::Display for PinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPins => f.write_str("certificate pin list is empty"),
            Self::MalformedPin { input, reason } => {
                write!(f, "malformed SHA-256 certificate pin {input:?}: {reason}")
            }
            Self::Mismatch { mode } => match mode {
                PinMode::EndEntity => {
                    f.write_str("server leaf certificate SHA-256 does not match any configured pin")
                }
                PinMode::AnyInChain => {
                    f.write_str("no certificate in server chain matches any configured SHA-256 pin")
                }
            },
        }
    }
}

impl std::error::Error for PinError {}

/// Compute the raw SHA-256 digest of a DER-encoded certificate.
pub fn cert_sha256(cert: &CertificateDer<'_>) -> [u8; SHA256_LEN] {
    Sha256::digest(cert.as_ref()).into()
}

/// Parse one SHA-256 certificate pin from hex or base64.
///
/// Accepted forms:
/// - 64 ASCII hex digits (upper or lower case), optionally separated by `:` or whitespace;
/// - standard or URL-safe base64 encoding of 32 bytes (with or without `=` padding);
/// - optional leading `sha256:` or `sha256/` prefix (case-insensitive).
pub fn parse_sha256_pin(raw: &str) -> Result<[u8; SHA256_LEN], PinError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PinError::MalformedPin {
            input: raw.to_string(),
            reason: "pin is empty",
        });
    }
    let body = strip_sha256_prefix(trimmed);
    if body.is_empty() {
        return Err(PinError::MalformedPin {
            input: raw.to_string(),
            reason: "digest after sha256 prefix is empty",
        });
    }

    // Try hex first if every non-separator character is ASCII hex.
    let stripped_hex: String = body
        .chars()
        .filter(|c| *c != ':' && !c.is_ascii_whitespace())
        .collect();
    let has_hex_sep = body.contains(':') || body.contains(' ');
    let all_hex = !stripped_hex.is_empty() && stripped_hex.bytes().all(|b| b.is_ascii_hexdigit());
    if all_hex && (stripped_hex.len() == SHA256_LEN * 2 || has_hex_sep) {
        let bytes = hex::decode(&stripped_hex).map_err(|_| PinError::MalformedPin {
            input: raw.to_string(),
            reason: "invalid hex digest",
        })?;
        return bytes.try_into().map_err(|_| PinError::MalformedPin {
            input: raw.to_string(),
            reason: "hex digest must decode to exactly 32 bytes",
        });
    }

    // Otherwise decode as base64 (standard or URL-safe, with or without padding).
    let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&compact)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&compact))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&compact))
        .map_err(|_| PinError::MalformedPin {
            input: raw.to_string(),
            reason: "not valid hex or base64",
        })?;

    decoded.try_into().map_err(|_| PinError::MalformedPin {
        input: raw.to_string(),
        reason: "digest must decode to exactly 32 bytes",
    })
}

/// Parse a non-empty list of SHA-256 certificate pins from hex or base64 strings.
pub fn parse_sha256_pins<I, S>(pins: I) -> Result<Vec<[u8; SHA256_LEN]>, PinError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut parsed = Vec::new();
    for pin in pins {
        parsed.push(parse_sha256_pin(pin.as_ref())?);
    }
    if parsed.is_empty() {
        return Err(PinError::EmptyPins);
    }
    Ok(parsed)
}

fn strip_sha256_prefix(input: &str) -> &str {
    if input.len() >= 7 && input[..7].eq_ignore_ascii_case("sha256:") {
        input[7..].trim()
    } else if input.len() >= 7 && input[..7].eq_ignore_ascii_case("sha256/") {
        input[7..].trim()
    } else {
        input
    }
}

/// High-level TLS certificate verification policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinPolicy {
    /// Standard CA verification (default).
    Verified,
    /// Fail-closed SHA-256 pinning (takes precedence over `allow_insecure`).
    Pinned {
        pins: Vec<[u8; SHA256_LEN]>,
        mode: PinMode,
    },
    /// Disable certificate chain/name verification (only when explicitly opted in).
    DangerousNoVerify,
}

impl PinPolicy {
    /// Build a policy from user-provided pin strings and an explicit `allow_insecure` flag.
    ///
    /// Pins always take precedence over `allow_insecure`. If no pins are provided and
    /// `allow_insecure` is `false`, returns [`PinPolicy::Verified`].
    pub fn from_options<I, S>(
        raw_pins: I,
        mode: PinMode,
        allow_insecure: bool,
    ) -> Result<Self, PinError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed = Vec::new();
        for raw in raw_pins {
            parsed.push(parse_sha256_pin(raw.as_ref())?);
        }
        if !parsed.is_empty() {
            Ok(Self::Pinned { pins: parsed, mode })
        } else if allow_insecure {
            Ok(Self::DangerousNoVerify)
        } else {
            Ok(Self::Verified)
        }
    }

    /// Apply this policy directly onto [`crate::TlsParams`], using the
    /// signature-verification algorithms matching `tls.profile`.
    pub fn apply_to_tls(&self, tls: &mut crate::TlsParams) -> Result<(), PinError> {
        let algorithms = tls
            .profile
            .aws_provider()
            .signature_verification_algorithms;
        match self {
            Self::Pinned { pins, mode } => {
                let verifier = PinVerifier::new(pins.clone(), *mode, algorithms)?;
                tls.insecure = false;
                tls.verifier = Some(Arc::new(verifier));
            }
            Self::DangerousNoVerify => {
                let verifier = DangerousNoVerify::new_explicit(algorithms);
                tls.insecure = true;
                tls.verifier = Some(Arc::new(verifier));
            }
            Self::Verified => {
                tls.insecure = false;
            }
        }
        Ok(())
    }
}

/// A [`ServerCertVerifier`] that enforces SHA-256 pinning on the end-entity
/// certificate or any certificate in the presented chain.
///
/// Handshake signatures are always verified using the configured crypto
/// algorithms (or inner verifier). When `inner` is supplied and `mode` is
/// [`PinMode::AnyInChain`], an intermediate match still runs `inner` to
/// validate chain/name constraints; leaf matches succeed directly so self-signed
/// pinned servers work without `allow_insecure`.
#[derive(Clone)]
pub struct PinVerifier {
    pins: Arc<[[u8; SHA256_LEN]]>,
    mode: PinMode,
    algorithms: WebPkiSupportedAlgorithms,
    inner: Option<Arc<dyn ServerCertVerifier>>,
}

impl fmt::Debug for PinVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex_pins: Vec<String> = self.pins.iter().map(hex::encode).collect();
        f.debug_struct("PinVerifier")
            .field("mode", &self.mode)
            .field("pins", &hex_pins)
            .field("has_inner", &self.inner.is_some())
            .finish()
    }
}

impl PinVerifier {
    /// Create a verifier checking raw SHA-256 certificate digests directly.
    ///
    /// Fails with [`PinError::EmptyPins`] when `pins` is empty.
    pub fn new(
        pins: Vec<[u8; SHA256_LEN]>,
        mode: PinMode,
        algorithms: WebPkiSupportedAlgorithms,
    ) -> Result<Self, PinError> {
        if pins.is_empty() {
            return Err(PinError::EmptyPins);
        }
        Ok(Self {
            pins: pins.into(),
            mode,
            algorithms,
            inner: None,
        })
    }

    /// Create a verifier from hex or base64 pin strings.
    pub fn from_strings<I, S>(
        pins: I,
        mode: PinMode,
        algorithms: WebPkiSupportedAlgorithms,
    ) -> Result<Self, PinError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::new(parse_sha256_pins(pins)?, mode, algorithms)
    }

    /// Attach an inner [`ServerCertVerifier`] used to validate chain and name
    /// when [`PinMode::AnyInChain`] matches an intermediate certificate.
    pub fn with_inner(mut self, inner: Arc<dyn ServerCertVerifier>) -> Self {
        self.inner = Some(inner);
        self
    }

    /// Check whether a single DER certificate matches any configured pin.
    pub fn matches_cert(&self, cert: &CertificateDer<'_>) -> bool {
        let digest = cert_sha256(cert);
        self.pins.iter().any(|pin| pin == &digest)
    }

    /// Return the configured pinning mode.
    pub fn mode(&self) -> PinMode {
        self.mode
    }

    /// Return the configured SHA-256 digests.
    pub fn pins(&self) -> &[[u8; SHA256_LEN]] {
        &self.pins
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if self.matches_cert(end_entity) {
            return Ok(ServerCertVerified::assertion());
        }
        match self.mode {
            PinMode::EndEntity => Err(RustlsError::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(PinError::Mismatch { mode: self.mode })),
            ))),
            PinMode::AnyInChain => {
                if !intermediates.iter().any(|c| self.matches_cert(c)) {
                    return Err(RustlsError::InvalidCertificate(CertificateError::Other(
                        OtherError(Arc::new(PinError::Mismatch { mode: self.mode })),
                    )));
                }
                if let Some(inner) = &self.inner {
                    inner.verify_server_cert(
                        end_entity,
                        intermediates,
                        server_name,
                        ocsp_response,
                        now,
                    )
                } else {
                    Ok(ServerCertVerified::assertion())
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        if let Some(inner) = &self.inner {
            inner.verify_tls12_signature(message, cert, dss)
        } else {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        if let Some(inner) = &self.inner {
            inner.verify_tls13_signature(message, cert, dss)
        } else {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        if let Some(inner) = &self.inner {
            inner.supported_verify_schemes()
        } else {
            self.algorithms.supported_schemes()
        }
    }
}

/// Explicit opt-in verifier that skips certificate chain and hostname checks.
///
/// Handshake signatures are still verified against the presented certificate.
/// Construct this **only** when the user explicitly opted into
/// `allow_insecure: true` and no certificate pins are configured.
#[derive(Debug, Clone)]
pub struct DangerousNoVerify {
    algorithms: WebPkiSupportedAlgorithms,
}

impl DangerousNoVerify {
    /// Construct only when `allow_insecure` is explicitly `true`.
    pub fn if_allowed(
        allow_insecure: bool,
        algorithms: WebPkiSupportedAlgorithms,
    ) -> Option<Self> {
        allow_insecure.then_some(Self { algorithms })
    }

    /// Construct directly for an explicit user opt-in path.
    pub fn new_explicit(algorithms: WebPkiSupportedAlgorithms) -> Self {
        Self { algorithms }
    }
}

impl ServerCertVerifier for DangerousNoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::pem::PemObject;

    const LEAF_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBlTCCATugAwIBAgIUGS+8Fs1U1nZuhCCERiq/cE2I/EwwCgYIKoZIzj0EAwIw\nEzERMA8GA1UEAwwIZG5zLnRlc3QwIBcNMjYwOTIzMDM0MjE0WhgPMjEyNjA4MzAw\nMzQyMTRaMBMxETAPBgNVBAMMCGRucy50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0D\nAQcDQgAE4SqQn7qEa4DtfdAqi9OaEwN90Nw7fFYqJZpApbzJvAx1SEqxXCzJyCEB\na8NVtrWewNSLFBsFbk6lRLJoZU/NkKNrMGkwHQYDVR0OBBYEFJK+70IhxQ31fNnu\nfzTg7k6NSpO9MB8GA1UdIwQYMBaAFJK+70IhxQ31fNnufzTg7k6NSpO9MBkGA1Ud\nEQQSMBCCCGRucy50ZXN0hwR/AAABMAwGA1UdEwEB/wQCMAAwCgYIKoZIzj0EAwID\nSAAwRQIgNg84WOdtnUk+Q6MYOs83T0huf9SA6szJaAKPxRL6vf8CIQDqMr+gBsfi\n5i5jHcRxCnpNYCzjPGH0FgdOY12pKnFHpQ==\n-----END CERTIFICATE-----";
    const OTHER_CERT_PEM: &[u8] =
        include_bytes!("../../zero-runtime/tests/fixtures/big-decoy-cert.pem");

    fn test_algorithms() -> WebPkiSupportedAlgorithms {
        rustls::crypto::ring::default_provider().signature_verification_algorithms
    }

    fn leaf_cert() -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(LEAF_CERT_PEM.as_bytes()).unwrap()
    }

    fn other_cert() -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(OTHER_CERT_PEM).unwrap()
    }

    #[test]
    fn parses_hex_and_base64_pins_in_supported_formats() {
        let cert = leaf_cert();
        let expected = cert_sha256(&cert);

        let hex_lower = hex::encode(expected);
        let hex_upper = hex_lower.to_ascii_uppercase();
        let hex_colons = expected
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        let b64_std = base64::engine::general_purpose::STANDARD.encode(expected);
        let b64_no_pad = base64::engine::general_purpose::STANDARD_NO_PAD.encode(expected);
        let b64_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(expected);

        for candidate in [
            hex_lower.clone(),
            hex_upper,
            hex_colons,
            format!("sha256:{hex_lower}"),
            format!("SHA256/{b64_std}"),
            b64_std,
            b64_no_pad,
            b64_url,
        ] {
            assert_eq!(
                parse_sha256_pin(&candidate).unwrap(),
                expected,
                "failed to parse {candidate}"
            );
        }
    }

    #[test]
    fn rejects_malformed_and_empty_pins() {
        for bad in [
            "",
            "   ",
            "sha256:",
            "sha256/",
            "abcd",
            "zzzz",
            "00:11:22",
            &"a".repeat(63),
            &"a".repeat(65),
            "not-base64-!!!",
            &base64::engine::general_purpose::STANDARD.encode([1u8; 31]),
            &base64::engine::general_purpose::STANDARD.encode([1u8; 33]),
        ] {
            assert!(
                parse_sha256_pin(bad).is_err(),
                "expected malformed pin error for {bad:?}"
            );
        }
        assert_eq!(
            parse_sha256_pins::<_, &str>([]).unwrap_err(),
            PinError::EmptyPins
        );
        assert_eq!(
            PinVerifier::new(vec![], PinMode::EndEntity, test_algorithms()).unwrap_err(),
            PinError::EmptyPins
        );
    }

    #[test]
    fn end_entity_pin_accepts_match_and_rejects_mismatch() {
        let leaf = leaf_cert();
        let other = other_cert();
        let server_name = ServerName::try_from("dns.test").unwrap();
        let now = UnixTime::now();

        let good = PinVerifier::new(
            vec![cert_sha256(&leaf)],
            PinMode::EndEntity,
            test_algorithms(),
        )
        .unwrap();
        assert!(good
            .verify_server_cert(&leaf, &[], &server_name, &[], now)
            .is_ok());

        let wrong = PinVerifier::new(
            vec![cert_sha256(&other)],
            PinMode::EndEntity,
            test_algorithms(),
        )
        .unwrap();
        assert!(wrong
            .verify_server_cert(&leaf, &[], &server_name, &[], now)
            .is_err());

        // Matching only an intermediate must fail under EndEntity mode.
        assert!(wrong
            .verify_server_cert(&leaf, &[other], &server_name, &[], now)
            .is_err());
    }

    #[test]
    fn chain_pin_accepts_intermediate_match_and_rejects_unpinned_chain() {
        let leaf = leaf_cert();
        let intermediate = other_cert();
        let server_name = ServerName::try_from("dns.test").unwrap();
        let now = UnixTime::now();

        let chain_verifier = PinVerifier::new(
            vec![cert_sha256(&intermediate)],
            PinMode::AnyInChain,
            test_algorithms(),
        )
        .unwrap();

        // Fails when intermediate is missing.
        assert!(chain_verifier
            .verify_server_cert(&leaf, &[], &server_name, &[], now)
            .is_err());

        // Succeeds when pinned intermediate is present in chain.
        assert!(chain_verifier
            .verify_server_cert(&leaf, &[intermediate.clone()], &server_name, &[], now)
            .is_ok());

        // Fails when neither leaf nor intermediate matches.
        let unpinned =
            PinVerifier::new(vec![[0x42u8; 32]], PinMode::AnyInChain, test_algorithms()).unwrap();
        assert!(unpinned
            .verify_server_cert(&leaf, &[intermediate], &server_name, &[], now)
            .is_err());
    }

    #[test]
    fn policy_prefers_pins_over_insecure_and_requires_explicit_opt_in() {
        let leaf = leaf_cert();
        let pin = hex::encode(cert_sha256(&leaf));

        assert_eq!(
            PinPolicy::from_options::<_, &str>([], PinMode::EndEntity, false).unwrap(),
            PinPolicy::Verified
        );
        assert_eq!(
            PinPolicy::from_options::<_, &str>([], PinMode::EndEntity, true).unwrap(),
            PinPolicy::DangerousNoVerify
        );
        assert!(matches!(
            PinPolicy::from_options([pin], PinMode::AnyInChain, true).unwrap(),
            PinPolicy::Pinned {
                mode: PinMode::AnyInChain,
                ..
            }
        ));
        assert!(DangerousNoVerify::if_allowed(false, test_algorithms()).is_none());
        assert!(DangerousNoVerify::if_allowed(true, test_algorithms()).is_some());
    }
}
