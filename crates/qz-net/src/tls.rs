//! TLS client configuration.
//!
//! Library choice: rustls (aws-lc-rs provider) with `rustls-platform-verifier`. rustls gives a memory-safe TLS stack whose
//! configuration is fully explicit (protocol versions, ALPN, no session resumption); the platform verifier hands the
//! certificate chain to Windows (`CertGetCertificateChain` / `CertVerifyCertificateChainPolicy`), so trust follows
//! the machine's certificate store, including roots Windows fetches on demand, enterprise roots, revocation and
//! distrust decisions, exactly as for other Windows programs. SChannel through `native-tls` would also use the
//! store, but offers no way to verify against an explicit root set in tests and less control over the handshake.
//!
//! There is no option that disables verification. Tests that need a trusted server use a root set containing only
//! their throwaway CA, which is verified by rustls' WebPKI verifier with the same strictness.

use std::sync::Arc;

use rustls::ClientConfig;
use rustls::client::Resumption;
use rustls_platform_verifier::BuilderVerifierExt;

/// Which certificates are trusted.
#[derive(Clone, Debug)]
pub(crate) enum TrustRoots {
    /// The Windows certificate store (production).
    System,
    /// Only these roots (tests).
    #[cfg(test)]
    Only(Arc<rustls::RootCertStore>),
}

/// A client configuration: TLS 1.2 and 1.3, ALPN `http/1.1`, no session resumption (so nothing learned on one
/// connection is reused on another, for example across a line switch).
pub(crate) fn client_config(roots: &TrustRoots) -> Result<Arc<ClientConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder =
        ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions()?;
    let mut config = match roots {
        TrustRoots::System => builder.with_platform_verifier()?.with_no_client_auth(),
        #[cfg(test)]
        TrustRoots::Only(store) => builder
            .with_root_certificates(Arc::clone(store))
            .with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}
