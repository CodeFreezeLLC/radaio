//! The one TLS client configuration: rustls on aws-lc-rs, Mozilla's root store (`webpki-roots`), built once.
//! The WebSocket link uses it through tungstenite's `Connector`; the blocking REST client (`ureq`) is configured
//! with the same root-store crate by its default feature, so both transports trust exactly the same roots.
use std::sync::{Arc, OnceLock};

/// The shared client configuration (TLS 1.2 and 1.3, no client certificate).
#[allow(
    clippy::expect_used,
    reason = "the provider is aws-lc-rs and the versions are rustls's defaults; this cannot fail at runtime"
)]
pub(crate) fn client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("aws-lc-rs supports TLS 1.2 and 1.3")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_config_builds_with_mozillas_roots() {
        let c = client_config();
        assert!(Arc::ptr_eq(&c, &client_config()), "built once");
        assert!(webpki_roots::TLS_SERVER_ROOTS.len() > 100);
    }

    /// Network: a real handshake against the production relay host. The WebSocket upgrade is refused without a
    /// token (an HTTP answer), which is only reachable after a successful TLS handshake under our roots.
    #[test]
    #[ignore = "needs the network; run by hand: cargo test -p radaio tls -- --ignored"]
    fn tls_handshake_against_the_relay_host() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let err = rt
            .block_on(tokio_tungstenite::connect_async_tls_with_config(
                "wss://app.radaio.io/v1/ws",
                None,
                false,
                Some(tokio_tungstenite::Connector::Rustls(client_config())),
            ))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            err.contains("HTTP error") || err.is_empty(),
            "expected an HTTP-level refusal after TLS, got: {err}"
        );
    }
}
