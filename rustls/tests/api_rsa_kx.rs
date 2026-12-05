//! The static RSA key exchange: no `ServerKeyExchange`, the premaster secret encrypted to the
//! server certificate.
//!
//! The "encryption" here is a byte reversal, so that the tests need no RSA arithmetic: they
//! check the handshake, the secrets and the fallback to a random premaster secret.

#![allow(clippy::duplicate_mod)]

mod common;
use common::*;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::rsa_kx::RsaEncrypter;
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::version::TLS12;
use rustls::{
    CipherSuite, CipherSuiteCommon, ClientConfig, Error, ServerConfig, SignatureAlgorithm,
    SignatureScheme, SupportedCipherSuite, Tls12CipherSuite,
};

use super::*;

#[derive(Debug)]
struct Reverse;

impl RsaEncrypter for Reverse {
    fn encrypt(&self, _: &CertificateDer<'_>, premaster: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(premaster
            .iter()
            .rev()
            .copied()
            .collect())
    }
}

#[derive(Debug)]
struct Key {
    inner: Arc<dyn SigningKey>,
    can: bool,
}

impl SigningKey for Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        self.inner.choose_scheme(offered)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.inner.algorithm()
    }

    fn rsa_decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(ciphertext
            .iter()
            .rev()
            .copied()
            .collect())
    }

    fn can_rsa_decrypt(&self) -> bool {
        self.can
    }
}

#[derive(Debug)]
struct One(Arc<CertifiedKey>);

impl rustls::server::ResolvesServerCert for One {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn suite() -> SupportedCipherSuite {
    let SupportedCipherSuite::Tls12(base) =
        provider::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    else {
        unreachable!()
    };
    let suite: &'static Tls12CipherSuite = Box::leak(Box::new(Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
            ..base.common
        },
        ..*base
    }));
    SupportedCipherSuite::Tls12(suite)
}

fn provider_with_rsa() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![suite()],
        ..provider::default_provider()
    }
}

fn configs(client_encrypts: bool, server_decrypts: bool) -> (ClientConfig, ServerConfig) {
    let provider = provider_with_rsa();
    let mut client = finish_client_config(
        KeyType::Rsa2048,
        ClientConfig::builder_with_provider(provider.clone().into())
            .with_protocol_versions(&[&TLS12])
            .unwrap(),
    );
    if client_encrypts {
        client.rsa_encrypter = Some(Arc::new(Reverse));
    }

    let inner = provider
        .key_provider
        .load_private_key(KeyType::Rsa2048.get_key())
        .unwrap();
    let certified = CertifiedKey::new(
        KeyType::Rsa2048.get_chain(),
        Arc::new(Key {
            inner,
            can: server_decrypts,
        }),
    );
    let server = ServerConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(One(Arc::new(certified))));
    (client, server)
}

#[test]
fn a_static_rsa_handshake_carries_data() {
    let (client, server) = configs(true, true);
    let (mut c, mut s) = make_pair_for_configs(client, server);
    do_handshake(&mut c, &mut s);

    assert_eq!(
        c.negotiated_cipher_suite()
            .unwrap()
            .suite(),
        CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256
    );
    assert!(
        c.negotiated_key_exchange_group()
            .is_none()
    );

    use std::io::{Read, Write};
    c.writer().write_all(b"hello").unwrap();
    transfer(&mut c, &mut s);
    s.process_new_packets().unwrap();
    let mut buf = [0u8; 5];
    s.reader().read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"hello");
}

#[test]
fn a_client_without_an_encrypter_does_not_offer_the_suite() {
    let (client, server) = configs(false, true);
    let (mut c, mut s) = make_pair_for_configs(client, server);

    assert!(do_handshake_until_error(&mut c, &mut s).is_err());
}

#[test]
fn a_key_that_cannot_decrypt_leaves_the_suite_out() {
    let (client, server) = configs(true, false);
    let (mut c, mut s) = make_pair_for_configs(client, server);

    assert!(do_handshake_until_error(&mut c, &mut s).is_err());
}

#[derive(Debug)]
struct Garbage;

impl RsaEncrypter for Garbage {
    fn encrypt(&self, _: &CertificateDer<'_>, premaster: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(vec![0; premaster.len()])
    }
}

#[test]
fn a_bad_premaster_secret_shows_only_at_the_finished_message() {
    let (mut client, server) = configs(true, true);
    client.rsa_encrypter = Some(Arc::new(Garbage));
    let (mut c, mut s) = make_pair_for_configs(client, server);

    // The server went on with a random premaster secret, so the keys differ.
    let err = do_handshake_until_error(&mut c, &mut s).unwrap_err();
    assert!(
        matches!(err, ErrorFromPeer::Server(_) | ErrorFromPeer::Client(_)),
        "{err:?}"
    );
}
