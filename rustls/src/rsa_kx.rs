//! The static RSA key exchange (RFC 5246 section 7.4.7.1): the client encrypts the premaster
//! secret to the RSA key in the server certificate, and the server decrypts it.
//!
//! The server side is [`SigningKey::rsa_decrypt`](crate::sign::SigningKey::rsa_decrypt).
//! The client side is [`RsaEncrypter`], set as `ClientConfig::rsa_encrypter`; a client without
//! one does not offer the static RSA suites.

use alloc::vec::Vec;
use core::fmt::Debug;

use pki_types::CertificateDer;

use crate::error::Error;

/// Encrypts a premaster secret to the RSA public key of a certificate.
pub trait RsaEncrypter: Debug + Send + Sync {
    /// Encrypt `premaster` with `PKCS#1 v1.5` to the RSA key of `end_entity`.
    fn encrypt(&self, end_entity: &CertificateDer<'_>, premaster: &[u8]) -> Result<Vec<u8>, Error>;
}
