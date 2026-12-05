//! The TLS 1.0 and 1.1 primitives (RFC 2246, RFC 4346): MD5 and SHA-1, HMAC over them, the
//! combined PRF and the MD5 + SHA-1 handshake hash.
//!
//! They are compiled in on their own, because no provider carries MD5 and the legacy versions
//! cannot work without it.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::crypto::hash::{self, Hash, HashAlgorithm};
use crate::crypto::tls12::Prf;
use crate::crypto::{ActiveKeyExchange, hmac};
use crate::error::Error;
use crate::version::TLS12;

/// A 64-byte block hash with a 16 or 20 byte output.
trait Block: Clone + Send + Sync + 'static {
    const OUT: usize;
    fn new() -> Self;
    fn compress(&mut self, block: &[u8; 64]);
    fn digest(&self, tail: &[u8], total: u64) -> Vec<u8>;
}

#[derive(Clone)]
struct Md5([u32; 4]);

impl Block for Md5 {
    const OUT: usize = 16;

    fn new() -> Self {
        Self([0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476])
    }

    fn compress(&mut self, block: &[u8; 64]) {
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        let mut m = [0u32; 16];
        for (word, chunk) in m.iter_mut().zip(block.chunks_exact(4)) {
            *word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        let [mut a, mut b, mut c, mut d] = self.0;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            // K[i] = floor(2^32 * abs(sin(i + 1))), spelt out to stay no_std.
            let k = K[i];
            let sum = a
                .wrapping_add(f)
                .wrapping_add(k)
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(S[i]));
        }
        for (state, add) in self.0.iter_mut().zip([a, b, c, d]) {
            *state = state.wrapping_add(add);
        }
    }

    fn digest(&self, tail: &[u8], total: u64) -> Vec<u8> {
        let mut state = self.clone();
        pad(&mut state, tail, total, false);
        state
            .0
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect()
    }
}

const K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

#[derive(Clone)]
struct Sha1([u32; 5]);

impl Block for Sha1 {
    const OUT: usize = 20;

    fn new() -> Self {
        Self([
            0x6745_2301,
            0xefcd_ab89,
            0x98ba_dcfe,
            0x1032_5476,
            0xc3d2_e1f0,
        ])
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for (word, chunk) in w.iter_mut().zip(block.chunks_exact(4)) {
            *word = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.0;
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5a82_7999),
                1 => (b ^ c ^ d, 0x6ed9_eba1),
                2 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (state, add) in self.0.iter_mut().zip([a, b, c, d, e]) {
            *state = state.wrapping_add(add);
        }
    }

    fn digest(&self, tail: &[u8], total: u64) -> Vec<u8> {
        let mut state = self.clone();
        pad(&mut state, tail, total, true);
        state
            .0
            .iter()
            .flat_map(|w| w.to_be_bytes())
            .collect()
    }
}

/// Finish `state` over the unprocessed `tail`, `total` bytes in all.
fn pad<B: Block>(state: &mut B, tail: &[u8], total: u64, big_endian: bool) {
    let mut last = tail.to_vec();
    last.push(0x80);
    while last.len() % 64 != 56 {
        last.push(0);
    }
    let bits = total.wrapping_mul(8);
    last.extend_from_slice(&if big_endian {
        bits.to_be_bytes()
    } else {
        bits.to_le_bytes()
    });
    for block in last.chunks_exact(64) {
        state.compress(block.try_into().unwrap());
    }
}

/// An incremental hash over a `Block`.
#[derive(Clone)]
struct Incremental<B: Block> {
    state: B,
    tail: Vec<u8>,
    total: u64,
}

impl<B: Block> Incremental<B> {
    fn new() -> Self {
        Self {
            state: B::new(),
            tail: Vec::new(),
            total: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total += data.len() as u64;
        if !self.tail.is_empty() {
            let take = (64 - self.tail.len()).min(data.len());
            self.tail
                .extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.tail.len() < 64 {
                return;
            }
            let block: [u8; 64] = self.tail[..].try_into().unwrap();
            self.state.compress(&block);
            self.tail.clear();
        }
        let mut blocks = data.chunks_exact(64);
        for block in &mut blocks {
            self.state
                .compress(block.try_into().unwrap());
        }
        self.tail
            .extend_from_slice(blocks.remainder());
    }

    fn finish(&self) -> Vec<u8> {
        self.state
            .digest(&self.tail, self.total)
    }
}

fn one_shot<B: Block>(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Incremental::<B>::new();
    for part in parts {
        h.update(part);
    }
    h.finish()
}

fn hmac<B: Block>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..B::OUT].copy_from_slice(&one_shot::<B>(&[key]));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner_key: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
    let outer_key: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = Incremental::<B>::new();
    inner.update(&inner_key);
    for part in parts {
        inner.update(part);
    }
    one_shot::<B>(&[&outer_key, &inner.finish()])
}

/// `P_hash(secret, seed)` of RFC 2246 section 5, filling `out`.
fn p_hash<B: Block>(out: &mut [u8], secret: &[u8], seed: &[u8]) {
    let mut a = hmac::<B>(secret, &[seed]);
    for chunk in out.chunks_mut(B::OUT) {
        let term = hmac::<B>(secret, &[&a, seed]);
        chunk.copy_from_slice(&term[..chunk.len()]);
        a = hmac::<B>(secret, &[&a]);
    }
}

/// The TLS 1.0 and 1.1 PRF (RFC 2246 section 5): `P_MD5(S1, ..) xor P_SHA1(S2, ..)`.
pub(crate) fn prf10(out: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8]) {
    let half = secret.len().div_ceil(2);
    let (s1, s2) = (&secret[..half], &secret[secret.len() - half..]);
    let mut full = Vec::with_capacity(label.len() + seed.len());
    full.extend_from_slice(label);
    full.extend_from_slice(seed);

    let mut sha = alloc::vec![0u8; out.len()];
    p_hash::<Md5>(out, s1, &full);
    p_hash::<Sha1>(&mut sha, s2, &full);
    for (o, s) in out.iter_mut().zip(sha) {
        *o ^= s;
    }
}

/// `MD5(parts) || SHA1(parts)`: what the legacy versions sign and hash.
pub fn md5_sha1(parts: &[&[u8]]) -> [u8; 36] {
    let mut out = [0u8; 36];
    out[..16].copy_from_slice(&one_shot::<Md5>(parts));
    out[16..].copy_from_slice(&one_shot::<Sha1>(parts));
    out
}

/// SHA-1, for the ECDSA and DSA signatures of the legacy versions.
pub fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    one_shot::<Sha1>(parts)
        .try_into()
        .unwrap()
}

/// The TLS 1.0 and 1.1 PRF as a [`Prf`], whatever suite hash is in use.
pub(crate) struct Prf10;

impl Prf for Prf10 {
    fn for_key_exchange(
        &self,
        output: &mut [u8; 48],
        kx: Box<dyn ActiveKeyExchange>,
        peer_pub_key: &[u8],
        label: &[u8],
        seed: &[u8],
    ) -> Result<(), Error> {
        let secret = kx.complete_for_tls_version(peer_pub_key, &TLS12)?;
        prf10(output, secret.secret_bytes(), label, seed);
        Ok(())
    }

    fn for_secret(&self, output: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8]) {
        prf10(output, secret, label, seed);
    }
}

pub(crate) static PRF10: Prf10 = Prf10;

/// The handshake hash of the legacy versions: MD5 and SHA-1 of the transcript, concatenated.
pub(crate) struct Md5Sha1;

pub(crate) static MD5_SHA1: Md5Sha1 = Md5Sha1;

impl Hash for Md5Sha1 {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(Ctx {
            md5: Incremental::new(),
            sha1: Incremental::new(),
        })
    }

    fn hash(&self, data: &[u8]) -> hash::Output {
        hash::Output::new(&md5_sha1(&[data]))
    }

    fn output_len(&self) -> usize {
        36
    }

    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::MD5
    }
}

struct Ctx {
    md5: Incremental<Md5>,
    sha1: Incremental<Sha1>,
}

impl hash::Context for Ctx {
    fn fork_finish(&self) -> hash::Output {
        let mut out = self.md5.finish();
        out.extend_from_slice(&self.sha1.finish());
        hash::Output::new(&out)
    }

    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(Ctx {
            md5: self.md5.clone(),
            sha1: self.sha1.clone(),
        })
    }

    fn finish(self: Box<Self>) -> hash::Output {
        self.fork_finish()
    }

    fn update(&mut self, data: &[u8]) {
        self.md5.update(data);
        self.sha1.update(data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> alloc::string::String {
        use alloc::format;
        bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn digests() {
        assert_eq!(
            hex(&one_shot::<Md5>(&[b"abc"])),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            hex(&one_shot::<Sha1>(&[b"abc"])),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        // Across several blocks and split updates.
        let long = [b'a'; 1000];
        let mut h = Incremental::<Sha1>::new();
        h.update(&long[..13]);
        h.update(&long[13..]);
        assert_eq!(h.finish(), one_shot::<Sha1>(&[&long]));
        assert_eq!(
            hex(&one_shot::<Md5>(&[&[b'a'; 1000][..]])),
            "cabe45dcc9ae5b66ba86600cca6b8ba8"
        );
    }

    #[test]
    fn hmacs() {
        // RFC 2202 test cases 2.
        assert_eq!(
            hex(&hmac::<Md5>(b"Jefe", &[b"what do ya want for nothing?"])),
            "750c783e6ab0b503eaa86e310a5db738"
        );
        assert_eq!(
            hex(&hmac::<Sha1>(b"Jefe", &[b"what do ya want for nothing?"])),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    #[test]
    fn prf_matches_the_rfc_construction() {
        // Computed with the RFC 2246 section 5 definition over Python's hmac, odd secret length.
        let secret: Vec<u8> = (1..48).collect();
        let seed: Vec<u8> = (0..64).collect();
        let mut out = [0u8; 104];
        prf10(&mut out, &secret, b"key expansion", &seed);
        assert_eq!(
            hex(&out),
            "a24011ff663febe22d76e5b6b685a1de32b9eef90323a296137742489b58ee375942bd15064d3ee714ade71e7fc386de550cc3bbdf7bce06d996b72264622c7bd311bdd1dc2c95214b7ad6ef871ae7aad14c4259caddaf531853287b57fd958396fb9bbde4e62c06"
        );
    }
}
