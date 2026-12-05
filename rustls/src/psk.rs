//! Externally provisioned pre-shared keys (RFC 8446 section 4.2.11, "external PSK").
//!
//! A PSK is a secret both peers already hold, named by an identity.
//! Offering one replaces the certificate exchange: a client offers `(identity, secret)` in its
//! `pre_shared_key` extension, and a server that knows the identity answers without a certificate.
//! The binder uses the label `ext binder`, and the PSK is tied to SHA-256 (RFC 8446 section 4.2.11:
//! "if no hash is stated, SHA-256 is used"), so only a cipher suite whose hash is SHA-256 can use it.

use alloc::vec::Vec;
use core::fmt::Debug;

use pki_types::ServerName;

use crate::error::Error;

/// A PSK a client offers: the identity it sends and the secret it shares with the server.
#[derive(Clone)]
pub struct ExternalPsk {
    /// The identity the server looks the secret up by.
    pub identity: Vec<u8>,
    /// The shared secret.
    pub secret: Vec<u8>,
}

impl Debug for ExternalPsk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExternalPsk")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

/// How a client chooses the PSK it offers.
pub trait ProvidesClientPsk: Debug + Send + Sync {
    /// The PSK to offer to `server_name`, `Ok(None)` to offer none, or an error that fails the
    /// handshake.
    fn psk(&self, server_name: &ServerName<'_>) -> Result<Option<ExternalPsk>, Error>;

    /// The PSK to use in a TLS 1.2 handshake, once the server has sent its identity `hint`
    /// (RFC 4279 section 2; empty when it sent none).
    ///
    /// Defaults to [`ProvidesClientPsk::psk`].
    fn psk_for_hint(
        &self,
        server_name: &ServerName<'_>,
        hint: &[u8],
    ) -> Result<Option<ExternalPsk>, Error> {
        let _ = hint;
        self.psk(server_name)
    }
}

/// How a server finds the secret of a PSK identity a client offers.
pub trait ResolvesServerPsk: Debug + Send + Sync {
    /// The secret of `identity`, `Ok(None)` for an identity it does not know (the handshake then
    /// continues without that PSK), or an error that fails the handshake.
    fn resolve(&self, identity: &[u8]) -> Result<Option<Vec<u8>>, Error>;
}
