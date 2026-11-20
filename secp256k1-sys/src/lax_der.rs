// SPDX-License-Identifier: MIT
// Copyright (c) 2015 Pieter Wuille
// Adapted from libsecp256k1's contrib/lax_der_parsing.c. See depend/secp256k1/COPYING.

use core::{mem, slice};

use crate::types::{c_int, c_uchar, size_t};
use crate::{secp256k1_ecdsa_signature_parse_compact, Context, Signature};

/// Parses an ECDSA signature using the lax DER rules for historical Bitcoin signatures.
///
/// Returns 1 if the encoding can be parsed and 0 on a structural error. The output
/// is always initialized. A structural error or an out-of-range scalar produces
/// an invalid signature with both scalars set to zero.
///
/// # Safety
///
/// `cx` must point to a valid secp256k1 context and `sig` must be valid for writes.
/// If `in_len` is nonzero, `input` must be valid for reads of `in_len` initialized
/// bytes in a single allocation. The input must remain unchanged while it is
/// being read, and `in_len` must be at most `isize::MAX`.
#[cfg_attr(
    not(rust_secp_no_symbol_renaming),
    export_name = "rustsecp256k1_v0_14_ecdsa_signature_parse_der_lax"
)]
pub unsafe extern "C" fn ecdsa_signature_parse_der_lax(
    cx: *const Context,
    sig: *mut Signature,
    input: *const c_uchar,
    in_len: size_t,
) -> c_int {
    let mut compact = [0; 64];
    // Hack to initialize sig with a correctly-parsed but invalid signature.
    secp256k1_ecdsa_signature_parse_compact(cx, sig, compact.as_ptr());

    if in_len == 0 {
        return 0;
    }
    let input = slice::from_raw_parts(input, in_len);
    let Some((r, s)) = parse_sequence(input) else {
        return 0;
    };

    // Treat values as unsigned integers and drop their leading zero padding.
    let r = trim_leading_zeros(r);
    let s = trim_leading_zeros(s);
    if r.len() <= 32 && s.len() <= 32 {
        compact[32 - r.len()..32].copy_from_slice(r);
        compact[64 - s.len()..].copy_from_slice(s);
        if secp256k1_ecdsa_signature_parse_compact(cx, sig, compact.as_ptr()) == 0 {
            // A scalar at or above the curve order also yields an invalid signature.
            secp256k1_ecdsa_signature_parse_compact(cx, sig, [0; 64].as_ptr());
        }
    }
    1
}

fn parse_sequence(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let input = input.strip_prefix(&[0x30])?;
    let (&len, input) = input.split_first()?;
    // Skip the sequence length bytes and ignore the declared length.
    let input = if len < 0x80 { input } else { input.get(usize::from(len & 0x7f)..)? };
    let (r, input) = parse_integer(input)?;
    // Ignore any bytes after S.
    let (s, _) = parse_integer(input)?;
    Some((r, s))
}

fn parse_integer(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let input = input.strip_prefix(&[0x02])?;
    let (&len, input) = input.split_first()?;
    let (len, input) = if len < 0x80 {
        (usize::from(len), input)
    } else {
        let len_bytes = usize::from(len & 0x7f);
        let length = trim_leading_zeros(input.get(..len_bytes)?);
        // The original parser rejects length fields with this many significant bytes.
        if length.len() >= mem::size_of::<size_t>() {
            return None;
        }
        let len = length.iter().fold(0, |len, &byte| (len << 8) | usize::from(byte));
        (len, &input[len_bytes..])
    };
    let value = input.get(..len)?;
    Some((value, &input[len..]))
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|&byte| byte != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secp256k1_context_static;

    fn parse(input: &[u8]) -> (c_int, [u8; 64]) {
        let mut sig = unsafe { Signature::from_array_unchecked([1; 64]) };
        let ret = unsafe {
            ecdsa_signature_parse_der_lax(
                secp256k1_context_static,
                &mut sig,
                input.as_ptr(),
                input.len(),
            )
        };
        (ret, sig.serialize())
    }

    #[test]
    fn allows_noncanonical_encodings() {
        let mut expected = [0; 64];
        expected[31] = 0x80;
        expected[63] = 1;
        // Ignored sequence length, padded integer length and value, and trailing data.
        let input = [0x30, 0x82, 0xff, 0xff, 0x02, 0x82, 0, 2, 0, 0x80, 0x02, 1, 1, 0xff];
        assert_eq!(parse(&input), (1, expected));

        expected[63] = 0;
        // Indefinite sequence length, unsigned high-bit value, and empty integer.
        assert_eq!(parse(&[0x30, 0x80, 0x02, 1, 0x80, 0x02, 0x80]), (1, expected));
    }

    #[test]
    fn rejects_truncated_lengths_and_values() {
        assert_eq!(parse(&[]), (0, [0; 64]));
        assert_eq!(parse(&[0x30, 0x82, 0]), (0, [0; 64]));
        assert_eq!(parse(&[0x30, 0, 0x02, 0x82, 1]), (0, [0; 64]));
        assert_eq!(parse(&[0x30, 0, 0x02, 0, 0x02, 2, 1]), (0, [0; 64]));
    }

    #[test]
    fn zeroes_signature_when_either_scalar_overflows() {
        let mut input = [0xff; 40];
        input[..7].copy_from_slice(&[0x30, 0, 0x02, 1, 1, 0x02, 33]);
        assert_eq!(parse(&input), (1, [0; 64]));

        // A 32-byte value can still exceed the curve order.
        input[6] = 32;
        assert_eq!(parse(&input[..39]), (1, [0; 64]));
    }

    #[test]
    fn rejects_overly_long_length_fields() {
        // 8 significant bytes in a long-form length field is rejected on every target.
        let mut input = [0; 12];
        input[..].copy_from_slice(&[0x30, 0, 0x02, 0x88, 1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(parse(&input), (0, [0; 64]));
    }
}
