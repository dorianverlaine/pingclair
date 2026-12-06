// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧮 Off-hot-path elliptic-curve field and curve-membership checks for NIST P-256 and P-384.
//!
//! Runs only when parsing PEM or JWKS verification keys so malformed or off-curve
//! public keys from a broken IdP endpoint fail closed before replacing cached snapshots.

// 🔐 NIST P-256 and P-384 primes and `b` coefficients in little-endian 64-bit limbs.
pub(super) const P256_P: [u64; 6] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
    0,
    0,
];
pub(super) const P256_B: [u64; 6] = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
    0,
    0,
];
pub(super) const P384_P: [u64; 6] = [
    0x0000_0000_ffff_ffff,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];
pub(super) const P384_B: [u64; 6] = [
    0x2a85_c8ed_d3ec_2aef,
    0xc656_398d_8a2e_d19d,
    0x0314_088f_5013_875a,
    0x181d_9c6e_fe81_4112,
    0x988e_056b_e3f8_2d19,
    0xb331_2fa7_e23e_e7e4,
];

/// 🧮 Verifies `(x, y) in F_p^2` satisfies `y^2 == x^3 - 3x + b (mod p)` off the request path.
pub(super) fn is_on_short_weierstrass_curve(
    x_be: &[u8],
    y_be: &[u8],
    p: &[u64; 6],
    b: &[u64; 6],
    words: usize,
) -> bool {
    let x = words_from_be(x_be);
    let y = words_from_be(y_be);
    if ge_words(&x, p) || ge_words(&y, p) {
        return false;
    }
    let two_x = add_mod(&x, &x, p);
    let three_x = add_mod(&two_x, &x, p);
    let x2 = mul_mod(&x, &x, p, words);
    let x3 = mul_mod(&x2, &x, p, words);
    let rhs = add_mod(&sub_mod(&x3, &three_x, p), b, p);
    let lhs = mul_mod(&y, &y, p, words);
    lhs == rhs
}

fn words_from_be(bytes: &[u8]) -> [u64; 6] {
    let mut words = [0u64; 6];
    for (idx, chunk) in bytes.rchunks_exact(8).enumerate() {
        words[idx] = u64::from_be_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
    }
    words
}

fn ge_words(a: &[u64; 6], b: &[u64; 6]) -> bool {
    for idx in (0..6).rev() {
        if a[idx] != b[idx] {
            return a[idx] > b[idx];
        }
    }
    true
}

fn add_raw(a: &[u64; 6], b: &[u64; 6]) -> ([u64; 6], bool) {
    let mut out = [0u64; 6];
    let mut carry = 0u128;
    for idx in 0..6 {
        let sum = u128::from(a[idx]) + u128::from(b[idx]) + carry;
        out[idx] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry != 0)
}

fn sub_raw(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    let mut out = [0u64; 6];
    let mut borrow = 0u64;
    for idx in 0..6 {
        let (d1, b1) = a[idx].overflowing_sub(b[idx]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[idx] = d2;
        borrow = u64::from(b1 || b2);
    }
    out
}

fn add_mod(a: &[u64; 6], b: &[u64; 6], p: &[u64; 6]) -> [u64; 6] {
    let (sum, carry) = add_raw(a, b);
    if carry || ge_words(&sum, p) {
        sub_raw(&sum, p)
    } else {
        sum
    }
}

fn sub_mod(a: &[u64; 6], b: &[u64; 6], p: &[u64; 6]) -> [u64; 6] {
    if ge_words(a, b) {
        sub_raw(a, b)
    } else {
        let diff = sub_raw(a, b);
        add_raw(&diff, p).0
    }
}

fn mul_mod(a: &[u64; 6], b: &[u64; 6], p: &[u64; 6], words: usize) -> [u64; 6] {
    let mut acc = [0u64; 6];
    for word_idx in (0..words).rev() {
        for bit_idx in (0..64).rev() {
            acc = add_mod(&acc, &acc, p);
            if (b[word_idx] >> bit_idx) & 1 == 1 {
                acc = add_mod(&acc, a, p);
            }
        }
    }
    acc
}
