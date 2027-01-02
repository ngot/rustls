use core::fmt::Debug;

use crate::enums::ContentType;

/// Receives the records of a connection after decryption and before encryption.
///
/// Only records protected by the connection's traffic keys are passed: the
/// bytes of records sent in the clear are already visible on the wire.
/// `payload` is the record's plaintext, without the TLS 1.3 inner content type
/// and padding, and `typ` is its (inner) content type.
pub trait RecordLog: Debug + Send + Sync {
    /// Whether [`record`](Self::record) is to be called. A record to be sent is
    /// copied for it, so a log that is switched off says so here.
    fn enabled(&self) -> bool {
        true
    }

    /// Called with `sent` true for a record this connection encrypts and false
    /// for one it has decrypted.
    fn record(&self, sent: bool, typ: ContentType, payload: &[u8]);
}
