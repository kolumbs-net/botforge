//! The HTTPS client for calls out: to model providers and the sign-in server.

use std::sync::Arc;
use std::time::Duration;

/// A client that reports HTTP error statuses as replies, not as errors.
pub fn client(timeout: Duration) -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .tls_config(tls)
        .build()
        .into()
}
