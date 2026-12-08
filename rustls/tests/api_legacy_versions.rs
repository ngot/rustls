//! TLS1.0 and TLS1.1 (RFC 2246, RFC 4346): version negotiation, the MD5 and SHA-1 PRF and
//! handshake hash, the scheme-less signatures, and the record version.
//!
//! The suite is a stand-in with the id of a SHA-1 CBC suite on a GCM cipher, and the "signature"
//! is the signed content reversed, so that no RSA or CBC code is needed: the tests check the
//! protocol, and the interop with OpenSSL is checked where the real CBC suites are.

#![allow(clippy::duplicate_mod)]

mod common;
use common::*;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::version::{TLS10, TLS11, TLS12};
use rustls::{
    CipherSuite, CipherSuiteCommon, ClientConfig, DigitallySignedStruct, Error, ProtocolVersion,
    ServerConfig, SignatureAlgorithm, SignatureScheme, SupportedCipherSuite, Tls12CipherSuite,
};

use super::*;

fn reversed(message: &[u8]) -> Vec<u8> {
    message.iter().rev().copied().collect()
}

#[derive(Debug)]
struct Reverse;

impl Signer for Reverse {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(reversed(message))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::Unknown(0)
    }
}

#[derive(Debug)]
struct Key(Arc<dyn SigningKey>);

impl SigningKey for Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        self.0.choose_scheme(offered)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }

    fn legacy_signer(&self) -> Option<Box<dyn Signer>> {
        Some(Box::new(Reverse))
    }
}

#[derive(Debug)]
struct One(Arc<CertifiedKey>);

impl rustls::server::ResolvesServerCert for One {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Trusts the chain, and checks a scheme-less signature as the reversal of the content.
#[derive(Debug)]
struct Verifier(Arc<dyn ServerCertVerifier>);

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if dss.is_legacy() {
            return match dss.signature() == reversed(message) {
                true => Ok(HandshakeSignatureValid::assertion()),
                false => Err(Error::General("bad legacy signature".into())),
            };
        }
        self.0
            .verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0
            .verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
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
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
            ..base.common
        },
        ..*base
    }));
    SupportedCipherSuite::Tls12(suite)
}

fn configs(
    client_versions: &[&'static rustls::SupportedProtocolVersion],
    server_versions: &[&'static rustls::SupportedProtocolVersion],
) -> (ClientConfig, ServerConfig) {
    let provider = CryptoProvider {
        cipher_suites: vec![suite()],
        ..provider::default_provider()
    };
    let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(
        get_client_root_store(KeyType::Rsa2048),
        provider.clone().into(),
    )
    .build()
    .unwrap();
    let client = ClientConfig::builder_with_provider(provider.clone().into())
        .with_protocol_versions(client_versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Verifier(webpki)))
        .with_no_client_auth();

    let inner = provider
        .key_provider
        .load_private_key(KeyType::Rsa2048.get_key())
        .unwrap();
    let certified = CertifiedKey::new(KeyType::Rsa2048.get_chain(), Arc::new(Key(inner)));
    let server = ServerConfig::builder_with_provider(provider.into())
        .with_protocol_versions(server_versions)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(One(Arc::new(certified))));
    (client, server)
}

fn negotiate(
    client: &[&'static rustls::SupportedProtocolVersion],
    server: &[&'static rustls::SupportedProtocolVersion],
) -> Option<ProtocolVersion> {
    let (client, server) = configs(client, server);
    let (mut c, mut s) = make_pair_for_configs(client, server);
    if let Err(e) = do_handshake_until_error(&mut c, &mut s) {
        eprintln!("handshake: {e:?}");
        return None;
    }

    use std::io::{Read, Write};
    c.writer().write_all(b"hello").unwrap();
    transfer(&mut c, &mut s);
    s.process_new_packets().unwrap();
    let mut buf = [0u8; 5];
    s.reader().read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"hello");
    assert_eq!(c.protocol_version(), s.protocol_version());
    c.protocol_version()
}

#[test]
fn tls10_is_negotiated_when_it_is_all_the_client_has() {
    assert_eq!(
        negotiate(&[&TLS10], &[&TLS12, &TLS11, &TLS10]),
        Some(ProtocolVersion::TLSv1_0)
    );
}

#[test]
fn tls11_is_negotiated_when_it_is_all_the_client_has() {
    assert_eq!(
        negotiate(&[&TLS11], &[&TLS12, &TLS11, &TLS10]),
        Some(ProtocolVersion::TLSv1_1)
    );
}

#[test]
fn the_highest_common_version_wins() {
    assert_eq!(
        negotiate(&[&TLS12, &TLS11, &TLS10], &[&TLS11, &TLS10]),
        Some(ProtocolVersion::TLSv1_1)
    );
    assert_eq!(
        negotiate(&[&TLS12, &TLS11, &TLS10], &[&TLS12, &TLS11, &TLS10]),
        Some(ProtocolVersion::TLSv1_2)
    );
    assert_eq!(
        negotiate(&[&TLS11, &TLS10], &[&TLS10]),
        Some(ProtocolVersion::TLSv1_0)
    );
}

#[test]
fn a_server_without_the_legacy_versions_refuses_them() {
    assert_eq!(negotiate(&[&TLS10], &[&TLS12]), None);
    assert_eq!(negotiate(&[&TLS11, &TLS10], &[&TLS12]), None);
}

#[test]
fn a_client_without_the_legacy_versions_refuses_them() {
    assert_eq!(negotiate(&[&TLS12], &[&TLS11, &TLS10]), None);
}

#[test]
fn a_record_with_another_version_is_refused() {
    use std::io::Write;

    let (client, server) = configs(&[&TLS11], &[&TLS12, &TLS11, &TLS10]);
    let (mut c, mut s) = make_pair_for_configs(client, server);
    do_handshake(&mut c, &mut s);
    assert_eq!(s.protocol_version(), Some(ProtocolVersion::TLSv1_1));

    c.writer().write_all(b"hello").unwrap();
    let mut record = Vec::new();
    c.write_tls(&mut record).unwrap();
    // The record header is type, version, length: the negotiated version is 3.2.
    assert_eq!(&record[1..3], &[3, 2]);
    record[2] = 3;

    s.read_tls(&mut &record[..]).unwrap();
    assert!(s.process_new_packets().is_err());
}

/// The ClientHello that answers a HelloRequest travels in the negotiated version's record version.
#[test]
fn a_renegotiation_hello_uses_the_negotiated_record_version() {
    for (version, record) in [(&TLS11, [3, 2]), (&TLS10, [3, 1])] {
        let (mut client, mut server) = configs(&[version], &[&TLS12, &TLS11, &TLS10]);
        client.allow_renegotiation = true;
        server.allow_renegotiation = true;
        let (mut c, mut s) = make_pair_for_configs(client, server);
        do_handshake(&mut c, &mut s);

        s.request_renegotiation(None).unwrap();
        transfer(&mut s, &mut c);
        c.process_new_packets().unwrap();

        let mut hello = Vec::new();
        c.write_tls(&mut hello).unwrap();
        assert_eq!(hello[0], 22);
        assert_eq!(hello[1..3], record);

        s.read_tls(&mut &hello[..]).unwrap();
        s.process_new_packets().unwrap();
        for _ in 0..4 {
            transfer(&mut s, &mut c);
            c.process_new_packets().unwrap();
            transfer(&mut c, &mut s);
            s.process_new_packets().unwrap();
        }
        assert_eq!(c.handshake_count(), 2);
    }
}
