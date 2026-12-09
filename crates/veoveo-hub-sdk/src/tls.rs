//! The TLS profile of every Veoveo program, from the architecture's
//! [cryptography profile](https://github.com/VeoveoAI/veoveo-docs/blob/main/ARCHITECTURE.md#cryptography):
//! TLS 1.3 only, with `TLS_AES_256_GCM_SHA384`, and ML-KEM-1024 key establishment,
//! falling back to the RFC 10024 hybrid `X25519MLKEM768` and then P-384 for a peer that
//! lacks it.
//!
//! A program calls [`install`] first in `main`, before any client or server is built.
//! reqwest, tonic and kube then build their configurations from it. Libraries that build
//! their own provider, such as sqlx, do not follow it.

use std::{fmt, sync::Arc};

use rustls::crypto::{CryptoProvider, aws_lc_rs};

/// The key-establishment groups offered and accepted, in preference order.
pub fn key_exchange_groups() -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    vec![
        aws_lc_rs::kx_group::MLKEM1024,
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::SECP384R1,
    ]
}

/// The profile as a rustls provider: AWS-LC with the one TLS 1.3 suite and the
/// profile's groups. It has no TLS 1.2 suite, so no configuration built from it
/// negotiates TLS 1.2.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: key_exchange_groups(),
        ..aws_lc_rs::default_provider()
    }
}

/// Install [`provider`] as the process default. Installing it again is a no-op. Fails
/// when another provider is already installed, since it cannot be replaced.
pub fn install() -> Result<(), TlsProfileError> {
    if let Some(installed) = CryptoProvider::get_default() {
        return is_profile(installed)
            .then_some(())
            .ok_or(TlsProfileError::OtherProviderInstalled);
    }
    match provider().install_default() {
        Ok(()) => Ok(()),
        // Another thread installed one first.
        Err(_) => CryptoProvider::get_default()
            .filter(|installed| is_profile(installed))
            .map(|_| ())
            .ok_or(TlsProfileError::OtherProviderInstalled),
    }
}

/// Whether `candidate` offers exactly the profile's suites and groups.
fn is_profile(candidate: &Arc<CryptoProvider>) -> bool {
    let profile = provider();
    candidate
        .cipher_suites
        .iter()
        .map(|suite| suite.suite())
        .eq(profile.cipher_suites.iter().map(|suite| suite.suite()))
        && candidate
            .kx_groups
            .iter()
            .map(|group| group.name())
            .eq(profile.kx_groups.iter().map(|group| group.name()))
}

/// [`install`] found a different process-wide TLS provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsProfileError {
    OtherProviderInstalled,
}

impl fmt::Display for TlsProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OtherProviderInstalled => f.write_str(
                "another TLS provider is already installed; install the Veoveo TLS profile first in main",
            ),
        }
    }
}

impl std::error::Error for TlsProfileError {}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::{
        CipherSuite, ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore,
        ServerConfig, ServerConnection,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    };

    use super::*;

    #[test]
    fn the_profile_is_one_suite_and_three_groups_in_order() {
        let profile = provider();
        assert_eq!(
            profile
                .cipher_suites
                .iter()
                .map(|suite| suite.suite())
                .collect::<Vec<_>>(),
            [CipherSuite::TLS13_AES_256_GCM_SHA384]
        );
        assert_eq!(
            profile
                .kx_groups
                .iter()
                .map(|group| group.name())
                .collect::<Vec<_>>(),
            [
                NamedGroup::MLKEM1024,
                NamedGroup::X25519MLKEM768,
                NamedGroup::secp384r1
            ]
        );
    }

    #[test]
    fn installing_twice_keeps_the_profile() {
        install().unwrap();
        install().unwrap();
        assert!(is_profile(CryptoProvider::get_default().unwrap()));
    }

    /// A P-384 server certificate for `localhost` and the client trust root that names it.
    fn server_identity() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (
            certificate.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }

    /// Drive a handshake in memory. `Ok` carries the negotiated version and group.
    fn handshake(
        client: CryptoProvider,
        server: CryptoProvider,
    ) -> Result<(ProtocolVersion, NamedGroup), rustls::Error> {
        let (certificate, key) = server_identity();
        let server = ServerConfig::builder_with_provider(Arc::new(server))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)?;
        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        let client = ClientConfig::builder_with_provider(Arc::new(client))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client =
            ClientConnection::new(Arc::new(client), ServerName::try_from("localhost").unwrap())?;
        let mut server = ServerConnection::new(Arc::new(server))?;
        while client.is_handshaking() || server.is_handshaking() {
            let mut buffer = Vec::new();
            client.write_tls(&mut buffer).unwrap();
            server.read_tls(&mut buffer.as_slice()).unwrap();
            server.process_new_packets()?;
            let mut buffer = Vec::new();
            server.write_tls(&mut buffer).unwrap();
            client.read_tls(&mut buffer.as_slice()).unwrap();
            client.process_new_packets()?;
        }
        Ok((
            client.protocol_version().unwrap(),
            client.negotiated_key_exchange_group().unwrap().name(),
        ))
    }

    #[test]
    fn two_ends_of_the_profile_negotiate_ml_kem_1024_on_tls_1_3() {
        assert_eq!(
            handshake(provider(), provider()).unwrap(),
            (ProtocolVersion::TLSv1_3, NamedGroup::MLKEM1024)
        );
    }

    #[test]
    fn a_peer_with_only_the_rfc_10024_hybrid_gets_it() {
        let hybrid_only = CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
            ..aws_lc_rs::default_provider()
        };
        assert_eq!(
            handshake(hybrid_only, provider()).unwrap().1,
            NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn classical_x25519_and_p256_are_refused() {
        let classical = CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1],
            ..aws_lc_rs::default_provider()
        };
        assert!(handshake(classical.clone(), provider()).is_err());
        assert!(handshake(provider(), classical).is_err());
    }

    #[test]
    fn tls_1_2_is_refused() {
        let tls12_only = CryptoProvider {
            cipher_suites: vec![aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384],
            ..aws_lc_rs::default_provider()
        };
        assert!(handshake(tls12_only, provider()).is_err());
    }
}
