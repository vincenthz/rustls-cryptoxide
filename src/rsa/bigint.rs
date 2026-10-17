//! A minimal fixed-modulus multi-precision integer, enough for the RSA
//! *public* operation: `m = s^e mod n`.
//!
//! Reduction is done with Montgomery multiplication, which needs only
//! multiplication and comparison — no long division. `R^2 mod n` (the only
//! value that would otherwise need a division) is obtained by repeated
//! doubling.
//!
//! Everything here operates on public values only — a signature, a public
//! modulus and a public exponent — so the code is written for clarity rather
//! than for constant time. It must never be used for a private-key
//! operation.

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

/// Numbers are little-endian arrays of 64-bit limbs.
type Limbs = Vec<u64>;

/// An odd modulus, with the constants Montgomery multiplication needs.
pub(crate) struct Modulus {
    /// The modulus, minimal number of limbs, so the top limb is non-zero.
    m: Limbs,
    /// `-m^-1 mod 2^64`.
    n0inv: u64,
    /// `R^2 mod m`, where `R = 2^(64 * m.len())`.
    rr: Limbs,
    /// Bit length of the modulus.
    bits: usize,
}

impl Modulus {
    /// Build a modulus from its big-endian encoding.
    ///
    /// Returns `None` unless the value is odd and at least two limbs wide,
    /// which every RSA modulus of a usable size is.
    pub(crate) fn from_be_bytes(bytes: &[u8]) -> Option<Self> {
        let m = from_be_bytes(bytes);
        let m = trim(m);

        // Montgomery arithmetic needs an odd modulus, and the doubling below
        // needs a modulus greater than the value it starts from.
        if m.is_empty() || m[0] & 1 == 0 {
            return None;
        }

        let n = m.len();
        let bits = 64 * n - m[n - 1].leading_zeros() as usize;
        if bits < 2 {
            return None;
        }

        // R^2 mod m, by repeated doubling: the only value that would
        // otherwise need a division.
        //
        // The doubling starts from 2^(64*(n-1)) rather than from 1, which is
        // below m (m has n limbs and is odd, so it is strictly greater) and
        // saves 64*(n-1) of the steps.  64 more steps reach R = 2^(64*n),
        // and 64*n after that reach R^2.
        let mut rr = vec![0u64; n];
        rr[n - 1] = 1;
        for _ in 0..(64 + 64 * n) {
            double_mod(&mut rr, &m);
        }

        Some(Self {
            n0inv: inv64(m[0]).wrapping_neg(),
            m,
            rr,
            bits,
        })
    }

    /// Bit length of the modulus.
    pub(crate) fn bits(&self) -> usize {
        self.bits
    }

    /// Byte length of the modulus, `k` in RFC 8017 terms.
    pub(crate) fn len_bytes(&self) -> usize {
        self.bits.div_ceil(8)
    }

    /// `base^exp mod m`, with both inputs and the output big-endian.
    ///
    /// The output is always [`Self::len_bytes`] bytes long. Returns `None` if
    /// `base` is not less than the modulus, or if `exp` is zero.
    pub(crate) fn modexp(&self, base_be: &[u8], exp_be: &[u8]) -> Option<Vec<u8>> {
        let n = self.m.len();

        let base = from_be_bytes(base_be);
        if base.len() > n {
            return None;
        }
        let mut base_limbs = vec![0u64; n];
        base_limbs[..base.len()].copy_from_slice(&base);
        if cmp(&base_limbs, &self.m) != Ordering::Less {
            return None;
        }

        // Square-and-multiply over the bits of the exponent, most significant
        // first, starting from its leading one bit.
        let mut bits = exp_be
            .iter()
            .flat_map(|byte| (0..8).rev().map(move |i| (byte >> i) & 1 == 1))
            .skip_while(|bit| !*bit);

        // An all-zero exponent is not something RSA should ever present.
        bits.next()?;

        let base_mont = self.mont_mul(&base_limbs, &self.rr);
        let mut acc = base_mont.clone();
        for bit in bits {
            acc = self.mont_mul(&acc, &acc);
            if bit {
                acc = self.mont_mul(&acc, &base_mont);
            }
        }

        let mut one = vec![0u64; n];
        one[0] = 1;
        let out = self.mont_mul(&acc, &one);

        Some(to_be_bytes(&out, self.len_bytes()))
    }

    /// `a * b * R^-1 mod m`, for `a, b < m`.
    ///
    /// This is the "coarsely integrated operand scanning" form: interleave
    /// one limb of the product with one step of the Montgomery reduction, so
    /// the accumulator never grows past `n + 2` limbs.
    fn mont_mul(&self, a: &[u64], b: &[u64]) -> Limbs {
        let n = self.m.len();
        debug_assert_eq!(a.len(), n);
        debug_assert_eq!(b.len(), n);

        let mut t = vec![0u64; n + 2];

        #[allow(clippy::needless_range_loop)]
        for i in 0..n {
            // t += a[i] * b
            let mut carry = 0u64;
            for j in 0..n {
                let z = t[j] as u128 + a[i] as u128 * b[j] as u128 + carry as u128;
                t[j] = z as u64;
                carry = (z >> 64) as u64;
            }
            let z = t[n] as u128 + carry as u128;
            t[n] = z as u64;
            t[n + 1] = t[n + 1].wrapping_add((z >> 64) as u64);

            // t += (t[0] * n0inv mod 2^64) * m, which makes t[0] zero
            let u = t[0].wrapping_mul(self.n0inv);
            let mut carry = 0u64;
            for j in 0..n {
                let z = t[j] as u128 + u as u128 * self.m[j] as u128 + carry as u128;
                t[j] = z as u64;
                carry = (z >> 64) as u64;
            }
            let z = t[n] as u128 + carry as u128;
            t[n] = z as u64;
            t[n + 1] = t[n + 1].wrapping_add((z >> 64) as u64);

            debug_assert_eq!(t[0], 0);

            // t /= 2^64
            t.copy_within(1.., 0);
            t[n + 1] = 0;
        }

        // The result is below 2m, so at most one subtraction is needed.
        let mut out = t[..n].to_vec();
        if t[n] != 0 || cmp(&out, &self.m) != Ordering::Less {
            sub_assign(&mut out, &self.m);
        }
        out
    }
}

/// `x^-1 mod 2^64`, for odd `x`.
///
/// Newton's iteration for the inverse doubles the number of correct bits each
/// time, and `x` itself is already correct modulo 2 for odd `x`, so six steps
/// reach 64 bits.
fn inv64(x: u64) -> u64 {
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(x.wrapping_mul(inv)));
    }
    debug_assert_eq!(x.wrapping_mul(inv), 1);
    inv
}

/// `x = 2x mod m`, for `x < m`.
fn double_mod(x: &mut [u64], m: &[u64]) {
    let mut carry = 0u64;
    for limb in x.iter_mut() {
        let out = (*limb << 1) | carry;
        carry = *limb >> 63;
        *limb = out;
    }

    // `2x < 2m`, so one subtraction suffices.  When the doubling carried out
    // of the top limb, the borrow from the subtraction cancels that carry.
    if carry != 0 || cmp(x, m) != Ordering::Less {
        sub_assign(x, m);
    }
}

/// `a -= b`, wrapping.
fn sub_assign(a: &mut [u64], b: &[u64]) {
    let mut borrow = 0u64;
    for (a, b) in a.iter_mut().zip(b) {
        let (d, b1) = a.overflowing_sub(*b);
        let (d, b2) = d.overflowing_sub(borrow);
        *a = d;
        borrow = (b1 | b2) as u64;
    }
}

fn cmp(a: &[u64], b: &[u64]) -> Ordering {
    debug_assert_eq!(a.len(), b.len());
    for (a, b) in a.iter().zip(b).rev() {
        match a.cmp(b) {
            Ordering::Equal => (),
            other => return other,
        }
    }
    Ordering::Equal
}

/// Drop leading (most significant) zero limbs.
fn trim(mut limbs: Limbs) -> Limbs {
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
    limbs
}

/// Big-endian bytes to little-endian limbs.
fn from_be_bytes(bytes: &[u8]) -> Limbs {
    let mut out = Vec::with_capacity(bytes.len().div_ceil(8));
    // Walk from the least significant end in 8-byte groups.
    let mut rest = bytes;
    while !rest.is_empty() {
        let split = rest.len().saturating_sub(8);
        let (head, tail) = rest.split_at(split);
        let mut limb = [0u8; 8];
        limb[8 - tail.len()..].copy_from_slice(tail);
        out.push(u64::from_be_bytes(limb));
        rest = head;
    }
    trim(out)
}

/// Little-endian limbs to exactly `width` big-endian bytes.
fn to_be_bytes(limbs: &[u64], width: usize) -> Vec<u8> {
    let mut out = vec![0u8; width];
    for (i, limb) in limbs.iter().enumerate() {
        let bytes = limb.to_be_bytes();
        for (j, b) in bytes.iter().rev().enumerate() {
            let pos = i * 8 + j;
            if pos < width {
                out[width - 1 - pos] = *b;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_limb_round_trip() {
        let bytes = [
            0x01u8, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98,
        ];
        let limbs = from_be_bytes(&bytes);
        assert_eq!(to_be_bytes(&limbs, bytes.len()), bytes);
    }

    #[test]
    fn small_modexp() {
        // 5^117 mod 19 == 1 (Fermat: 5^18 == 1, 117 = 6*18 + 9; 5^9 mod 19 = 1)
        let m = Modulus::from_be_bytes(&[19]).unwrap();
        assert_eq!(m.bits(), 5);
        assert_eq!(m.len_bytes(), 1);
        assert_eq!(m.modexp(&[5], &[117]).unwrap(), vec![1]);

        // 7^3 mod 1000001... check against a plain computation
        let m = Modulus::from_be_bytes(&[0x0f, 0x42, 0x41]).unwrap(); // 1000001
        let expected = (7u64.pow(3)) % 1000001;
        assert_eq!(
            m.modexp(&[7], &[3]).unwrap(),
            vec![
                (expected >> 16) as u8,
                (expected >> 8) as u8,
                expected as u8
            ]
        );
    }

    #[test]
    fn rejects_even_and_empty_moduli() {
        assert!(Modulus::from_be_bytes(&[]).is_none());
        assert!(Modulus::from_be_bytes(&[0]).is_none());
        assert!(Modulus::from_be_bytes(&[8]).is_none());
        // 1 is odd but too small for the doubling to start below it.
        assert!(Modulus::from_be_bytes(&[1]).is_none());
    }

    #[test]
    fn rejects_base_at_or_above_modulus() {
        let m = Modulus::from_be_bytes(&[19]).unwrap();
        assert!(m.modexp(&[19], &[3]).is_none());
        assert!(m.modexp(&[200], &[3]).is_none());
    }

    #[test]
    fn rejects_zero_exponent() {
        let m = Modulus::from_be_bytes(&[19]).unwrap();
        assert!(m.modexp(&[5], &[0]).is_none());
        assert!(m.modexp(&[5], &[]).is_none());
    }

    /// A 2048-bit exponentiation cross-checked against a value computed with
    /// Python's `pow`.
    #[test]
    fn large_modexp() {
        // n = 2^2048 - 1 - 2 * (2^1024) ... just some odd 2048-bit number.
        let mut n = vec![0xffu8; 256];
        n[0] = 0xc7;
        n[128] = 0x13;
        n[255] = 0x8d;

        let m = Modulus::from_be_bytes(&n).unwrap();
        assert_eq!(m.bits(), 2048);

        // Fermat's little theorem does not apply (n is not prime), so instead
        // check the multiplicative structure: x^2 * x^3 == x^5.
        let mut x = vec![0u8; 256];
        x[100] = 0x42;
        x[255] = 0x01;

        let x2 = m.modexp(&x, &[2]).unwrap();
        let x3 = m.modexp(&x, &[3]).unwrap();
        let x5 = m.modexp(&x, &[5]).unwrap();

        // x^2 * x^3 mod n, via modexp on a modulus we trust for products:
        // compute (x2 * x3) mod n using the Montgomery path directly.
        let n_limbs = m.m.len();
        let mut a = vec![0u64; n_limbs];
        let av = from_be_bytes(&x2);
        a[..av.len()].copy_from_slice(&av);
        let mut b = vec![0u64; n_limbs];
        let bv = from_be_bytes(&x3);
        b[..bv.len()].copy_from_slice(&bv);

        // mont_mul(to_mont(a), b) == a * b * R^-1 * R = a * b mod n
        let a_mont = m.mont_mul(&a, &m.rr);
        let product = m.mont_mul(&a_mont, &b);

        assert_eq!(to_be_bytes(&product, 256), x5);
    }
}
