//! Carrier contract.
//!
//! `capnp-wt` runs Cap'n Proto RPC exclusively over QUIC: WebTransport
//! (HTTP/3 + QUIC) everywhere, and iroh (QUIC addressed by Ed25519 public
//! key) between native peers. Legacy TCP, WebSocket, HTTP/1.1, and HTTP/2
//! carriers are explicitly rejected.

/// Carrier identifiers explicitly forbidden for the Cap'n Proto RPC surface.
pub const REJECTED_CARRIERS: &[&str] = &[
    "tcp",
    "websocket",
    "ws",
    "wss",
    "http1",
    "http/1.1",
    "http2",
    "h2",
];

/// Acceptable transport carriers for the Cap'n Proto RPC message stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SupportedCarrier {
    /// WebTransport over HTTP/3 + QUIC, on native hosts and in browsers.
    WebTransport,
    /// iroh: QUIC addressed by Ed25519 public key, with relays. Native hosts
    /// only, behind the `iroh` feature.
    Iroh,
}

impl SupportedCarrier {
    /// Returns `true` if `name` refers to a carrier explicitly excluded from the
    /// Cap'n Proto RPC surface (ASCII case-insensitive).
    #[must_use]
    pub fn is_rejected(name: &str) -> bool {
        REJECTED_CARRIERS
            .iter()
            .any(|rejected| rejected.eq_ignore_ascii_case(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_carriers_are_rejected() {
        for forbidden in REJECTED_CARRIERS {
            assert!(
                SupportedCarrier::is_rejected(forbidden),
                "{forbidden} must be rejected"
            );
            assert!(
                SupportedCarrier::is_rejected(&forbidden.to_ascii_uppercase()),
                "uppercase {forbidden} must be rejected"
            );
        }
    }

    #[test]
    fn webtransport_and_iroh_are_not_rejected() {
        assert!(!SupportedCarrier::is_rejected("webtransport"));
        assert!(!SupportedCarrier::is_rejected("WebTransport"));
        assert!(!SupportedCarrier::is_rejected("wt"));
        assert!(!SupportedCarrier::is_rejected("iroh"));
    }
}
