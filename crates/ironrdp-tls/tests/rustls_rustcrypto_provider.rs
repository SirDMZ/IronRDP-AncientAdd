//! The crypto provider `rustls_client_config` uses with the `rustls-rustcrypto` feature and no other provider feature.
//!
//! RustCrypto must become the process-level default, because reqwest, sspi's network client and the WebSocket
//! transport build their own rustls configurations from that default.
//! The process-level default is global and set only once: this file holds a single test so that it owns its process.

#![allow(unused_crate_dependencies)]
#![cfg(all(
    feature = "rustls-rustcrypto",
    not(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))
))]

use std::sync::Arc;

use ironrdp_tls::CertificateValidation;
use tokio_rustls::rustls::crypto::CryptoProvider;

/// Providers cannot be compared, but each has its own random source type, whose `Debug` output differs.
fn random_source(provider: &CryptoProvider) -> String {
    format!("{:?}", provider.secure_random)
}

// oracle: contract `ironrdp_tls::rustls_client_config` docs (with `rustls-rustcrypto` alone, RustCrypto is installed as the process-level default and used)
#[test]
fn client_config_installs_rustcrypto_as_the_process_default() {
    assert!(CryptoProvider::get_default().is_none());

    let config = ironrdp_tls::rustls_client_config(
        CertificateValidation::DangerouslyAcceptInvalidCertificate,
        "localhost",
        None,
    )
    .expect("build the client configuration");

    let installed = CryptoProvider::get_default().expect("a process-level default after building a configuration");
    assert!(Arc::ptr_eq(config.crypto_provider(), installed));
    assert_eq!(random_source(installed), random_source(&rustls_rustcrypto::provider()));
}
