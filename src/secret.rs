// SPDX-License-Identifier: CC0-1.0

//! Helpers for secret values.

/// Compares two byte arrays in constant time to help prevent side channel attacks.
pub(crate) fn compare_array_eq_const<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    let accum = a.iter().zip(b.iter()).fold(0, |accum, (a, b)| accum | a ^ b);
    unsafe { core::ptr::read_volatile(&accum) == 0 }
}

macro_rules! impl_constant_secret_debug {
    ($thing:ident) => {
        impl core::fmt::Debug for $thing {
            fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                write!(f, "{}(<redacted>)", stringify!($thing))
            }
        }
    };
}
