//! A suite whose `KeyBlockShape` has a MAC key gets it ahead of the encryption key.
//!
//! The toy cipher here is not secure: it checks only that both peers derive the same
//! `mac_key_len + enc_key_len` bytes from the key block and hand them over in that order.

#![allow(clippy::duplicate_mod)]

mod common;
use common::*;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls12AeadAlgorithm, UnsupportedOperationError,
};
use rustls::crypto::{CipherSuiteCommon, CryptoProvider};
use rustls::version::TLS12;
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, Error, SupportedCipherSuite, Tls12CipherSuite,
};

use super::*;

const MAC_LEN: usize = 20;
const ENC_LEN: usize = 16;
const TAG_LEN: usize = 4;

struct Toy;

struct ToyKey(Vec<u8>);

impl ToyKey {
    fn new(key: AeadKey) -> Self {
        assert_eq!(key.as_ref().len(), MAC_LEN + ENC_LEN);
        Self(key.as_ref().to_vec())
    }

    fn tag(&self, seq: u64, body: &[u8]) -> [u8; TAG_LEN] {
        let mut tag = [0u8; TAG_LEN];
        for (i, b) in self.0[..MAC_LEN]
            .iter()
            .chain(&seq.to_be_bytes())
            .chain(body)
            .enumerate()
        {
            tag[i % TAG_LEN] = tag[i % TAG_LEN].wrapping_add(*b);
        }
        tag
    }

    fn xor(&self, body: &mut [u8]) {
        for (i, b) in body.iter_mut().enumerate() {
            *b ^= self.0[MAC_LEN + i % ENC_LEN];
        }
    }
}

impl MessageEncrypter for ToyKey {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let mut payload =
            PrefixedPayload::with_capacity(self.encrypted_payload_len(msg.payload.len()));
        payload.extend_from_chunks(&msg.payload);
        let tag = self.tag(seq, payload.as_ref());
        payload.extend_from_slice(&tag);
        self.xor(payload.as_mut());
        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + TAG_LEN
    }
}

impl MessageDecrypter for ToyKey {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        if payload.len() < TAG_LEN {
            return Err(Error::DecryptError);
        }
        self.xor(payload);
        let cut = payload.len() - TAG_LEN;
        if self.tag(seq, &payload[..cut]) != payload[cut..] {
            return Err(Error::DecryptError);
        }
        payload.truncate(cut);
        Ok(msg.into_plain_message())
    }
}

impl Tls12AeadAlgorithm for Toy {
    fn encrypter(&self, key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn MessageEncrypter> {
        assert!(iv.is_empty() && extra.is_empty());
        Box::new(ToyKey::new(key))
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        assert!(iv.is_empty());
        Box::new(ToyKey::new(key))
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            mac_key_len: MAC_LEN,
            enc_key_len: ENC_LEN,
            fixed_iv_len: 0,
            explicit_nonce_len: 0,
        }
    }

    fn extract_keys(
        &self,
        _key: AeadKey,
        _iv: &[u8],
        _explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

fn toy_provider() -> CryptoProvider {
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
        aead_alg: &Toy,
        ..*base
    }));
    CryptoProvider {
        cipher_suites: vec![SupportedCipherSuite::Tls12(suite)],
        ..provider::default_provider()
    }
}

#[test]
fn a_mac_key_precedes_the_encryption_key() {
    let provider = toy_provider();
    let client = finish_client_config(
        KeyType::Rsa2048,
        rustls::ClientConfig::builder_with_provider(provider.clone().into())
            .with_protocol_versions(&[&TLS12])
            .unwrap(),
    );
    let server = finish_server_config(
        KeyType::Rsa2048,
        rustls::ServerConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&TLS12])
            .unwrap(),
    );
    let (mut c, mut s) = make_pair_for_configs(client, server);
    do_handshake(&mut c, &mut s);
    assert_eq!(
        c.negotiated_cipher_suite()
            .unwrap()
            .suite(),
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    );
    use std::io::{Read, Write};
    c.writer().write_all(b"hello").unwrap();
    transfer(&mut c, &mut s);
    s.process_new_packets().unwrap();
    let mut buf = [0u8; 5];
    s.reader().read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"hello");
}
