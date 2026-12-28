//! CBigNum wire conversions (src/bignum.h). BigInt arithmetic here is
//! variable-time, for public script numbers and targets only.
pub use num_bigint::{BigInt, BigUint, Sign};

/// Little-endian signed magnitude (OpenSSL MPI without length, reversed).
pub fn from_vch(bytes: &[u8]) -> BigInt {
    let mut data = bytes.to_vec();
    let sign = match data.last_mut() {
        Some(x) if *x & 128 != 0 => {
            *x &= 127;
            Sign::Minus
        }
        _ => Sign::Plus,
    };
    BigInt::from_bytes_le(sign, &data)
}

pub fn to_vch(n: &BigInt) -> Vec<u8> {
    if n.sign() == Sign::NoSign {
        return vec![];
    }
    let (sign, mut out) = n.to_bytes_le();
    let bit = if sign == Sign::Minus { 128 } else { 0 };
    if out.last().unwrap() & 128 != 0 {
        out.push(bit);
    } else {
        *out.last_mut().unwrap() |= bit;
    }
    out
}

pub fn from_compact(bits: u32) -> BigInt {
    let n = (bits >> 24) as usize;
    let mut bytes = vec![0; n];
    for (slot, byte) in bytes.iter_mut().rev().zip(&bits.to_be_bytes()[1..]) {
        *slot = *byte;
    }
    from_vch(&bytes)
}

/// Compact's exponent is limited to one byte. Don't silently wrap it.
pub fn to_compact(n: &BigInt) -> Option<u32> {
    let bytes = to_vch(n);
    let mut out = [u8::try_from(bytes.len()).ok()?, 0, 0, 0];
    for (slot, byte) in out[1..].iter_mut().zip(bytes.iter().rev()) {
        *slot = *byte;
    }
    Some(u32::from_be_bytes(out))
}

pub fn int32(n: &BigInt) -> i32 {
    i32::try_from(n).unwrap_or_else(|_| {
        if n.sign() == Sign::Minus {
            i32::MIN
        } else {
            i32::MAX
        }
    })
}

/// CBigNum::getuint160/256 truncates the absolute value, ignoring the sign.
pub fn magnitude_le<const N: usize>(n: &BigInt) -> [u8; N] {
    let mut out = [0; N];
    let bytes = n.magnitude().to_bytes_le();
    let len = N.min(bytes.len());
    out[..len].copy_from_slice(&bytes[..len]);
    out
}

/// BN_nnmod differs from Rust's % for negative dividends.
pub fn modulo(a: &BigInt, m: &BigInt) -> Option<BigInt> {
    if m.sign() == Sign::NoSign {
        return None;
    }
    let r = a % m;
    Some(if r.sign() == Sign::Minus {
        r + BigInt::from(m.magnitude().clone())
    } else {
        r
    })
}

/// Mirrors src/miner/diff.h and CheckProofOfWork. Check before narrowing.
pub fn pow_target(bits: u32) -> Option<BigUint> {
    let target = from_compact(bits);
    (target.sign() == Sign::Plus && target.bits() <= 236).then(|| target.into_parts().1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_magnitude() {
        for (n, b) in [
            (0, vec![]),
            (1, vec![1]),
            (-1, vec![129]),
            (127, vec![127]),
            (128, vec![128, 0]),
            (-128, vec![128, 128]),
            (-255, vec![255, 128]),
            (256, vec![0, 1]),
        ] {
            assert_eq!(from_vch(&b), BigInt::from(n));
            assert_eq!(to_vch(&n.into()), b);
        }
        assert_eq!(from_vch(&[0x80]), 0.into());
        assert_eq!(int32(&BigInt::from(i64::MIN)), i32::MIN);
        assert_eq!(int32(&BigInt::from(u64::MAX)), i32::MAX);
        assert_eq!(modulo(&(-7).into(), &3.into()), Some(2.into()));
        assert_eq!(modulo(&1.into(), &0.into()), None);
        assert_eq!(magnitude_le::<2>(&(-65537).into()), [1, 0]);
    }
    #[test]
    fn compact_boundaries() {
        assert_eq!(from_compact(0x01810000), (-1).into());
        assert_eq!(from_compact(0x020080ff), 128.into());
        assert_eq!(from_compact(0x00810000), 0.into());
        for bits in [
            0, 0x01010000, 0x01810000, 0x02008000, 0x1d00ffff, 0x1e0fffff, 0xff123456,
        ] {
            assert_eq!(to_compact(&from_compact(bits)), Some(bits));
        }
        assert_eq!(to_compact(&(BigInt::from(1) << 2040usize)), None);
        for bits in [0, 0x1e8fffff, 0x1e100000, 0x2300ffff] {
            assert!(pow_target(bits).is_none());
        }
        assert!(pow_target(0x1e0fffff).is_some());
    }
}
