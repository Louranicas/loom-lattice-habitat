//! A small, dependency-free SHA-256 implementation (FIPS 180-4).
//!
//! The spike deliberately avoids adding a new crates.io dependency for this
//! (`sha2` is not present in the offline registry cache used at genesis, and
//! the LL-GENESIS BUILD LAW forbids network fetches) — this module is a
//! hand-written, safe (`#![forbid(unsafe_code)]`), pure-Rust reference
//! implementation used only to hash-chain the throwaway spike receipts. It is
//! NOT the canonical hashing primitive: `ll-core` (T0.3/T0.9) is free to
//! depend on the real `sha2` crate once it is vendored/available.

/// Initial hash values (first 32 bits of the fractional parts of the square
/// roots of the first 8 primes), per FIPS 180-4 §5.3.3.
const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Round constants (first 32 bits of the fractional parts of the cube roots
/// of the first 64 primes), per FIPS 180-4 §4.2.2.
const K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

/// Pads a message per FIPS 180-4 §5.1.1 (append `0x80`, zero-pad to
/// `56 mod 64`, append the 64-bit big-endian bit length).
fn padded_message(data: &[u8]) -> Vec<u8> {
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    msg
}

/// Expands one 64-byte block into the 64-word message schedule (FIPS 180-4
/// §6.2.2 step 1).
fn message_schedule(block: &[u8]) -> [u32; 64] {
    let mut w = [0u32; 64];
    for (i, word) in w.iter_mut().enumerate().take(16) {
        let base = i * 4;
        *word = u32::from_be_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    w
}

/// Compresses one 64-byte block into the running hash state (FIPS 180-4
/// §6.2.2 steps 2-4).
fn compress(state: &mut [u32; 8], block: &[u8]) {
    let w = message_schedule(block);
    let mut v = *state;
    for i in 0..64 {
        let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
        let ch = (v[4] & v[5]) ^ ((!v[4]) & v[6]);
        let temp1 = v[7]
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
        let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
        let temp2 = s0.wrapping_add(maj);
        v[7] = v[6];
        v[6] = v[5];
        v[5] = v[4];
        v[4] = v[3].wrapping_add(temp1);
        v[3] = v[2];
        v[2] = v[1];
        v[1] = v[0];
        v[0] = temp1.wrapping_add(temp2);
    }
    for (h, delta) in state.iter_mut().zip(v.iter()) {
        *h = h.wrapping_add(*delta);
    }
}

/// Computes the raw 32-byte SHA-256 digest of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let msg = padded_message(data);
    let mut state = H0;
    for block in msg.chunks(64) {
        compress(&mut state, block);
    }
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        let base = i * 4;
        out[base..base + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes the lower-case hex-encoded SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = sha256(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{sha256, sha256_hex};

    #[test]
    fn empty_message_matches_known_vector() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn abc_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn two_block_message_matches_known_vector() {
        // FIPS 180-4 example: 448-bit message spans exactly into a second block.
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn digest_is_32_bytes() {
        assert_eq!(sha256(b"loomlattice").len(), 32);
    }

    #[test]
    fn hex_is_64_lowercase_hex_chars() {
        let hex = sha256_hex(b"loomlattice");
        assert_eq!(hex.len(), 64);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn is_deterministic() {
        assert_eq!(sha256_hex(b"determinism"), sha256_hex(b"determinism"));
    }

    #[test]
    fn different_inputs_differ() {
        assert_ne!(sha256_hex(b"input-a"), sha256_hex(b"input-b"));
    }

    #[test]
    fn single_bit_flip_changes_digest_entirely() {
        let a = sha256_hex(b"capability-a-mouse");
        let b = sha256_hex(b"Capability-a-mouse");
        assert_ne!(a, b);
        // avalanche sanity: at least half the hex nibbles should differ for
        // a well-mixed hash on a near-identical input.
        let differing = a.chars().zip(b.chars()).filter(|(x, y)| x != y).count();
        assert!(differing > 16, "expected strong avalanche, got {differing} differing nibbles");
    }

    #[test]
    fn long_message_spanning_many_blocks() {
        let data = vec![0x5au8; 1000];
        let hex = sha256_hex(&data);
        assert_eq!(hex.len(), 64);
        // stable across re-computation
        assert_eq!(hex, sha256_hex(&data));
    }

    #[test]
    fn exact_block_boundary_message() {
        // 55 bytes: padding fits in the SAME block (55 + 1 + 8 = 64).
        let data = vec![b'x'; 55];
        assert_eq!(sha256_hex(&data).len(), 64);
    }

    #[test]
    fn just_over_block_boundary_message() {
        // 56 bytes forces the padding into a second block.
        let data = vec![b'x'; 56];
        assert_eq!(sha256_hex(&data).len(), 64);
    }
}
