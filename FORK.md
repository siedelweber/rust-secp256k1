# Fork record

This `patch-ddac26e8` branch is a linear series above upstream `ddac26e8f3073ddd0946a7968930ca6638e3944d`.

## Carried series

- `a02d2acedc25fb7e9d420558b3a5a8053b86165c` clears the RFC6979 HMAC states and the Schnorr signing accumulator, carried unchanged with their authorship from upstream proposals in `secp256k1-sys/depend/upstream-pr1967-hmac-states.patch` and `secp256k1-sys/depend/upstream-pr1966-1-schnorr-accumulator.patch`, and derives the Schnorr signature in a private candidate copied out once, so no secret-derived byte of a failing signature reaches the caller's buffer; for distinct buffers the output is unchanged, and `secp256k1-sys/depend/schnorr-candidate-publication.patch` carries that change.
- `baefaa0fbc7799e6d9995da2e55da3ef5bd71c4b` clears the 4x64 scalar product, carried unchanged with its authorship from an upstream proposal in `secp256k1-sys/depend/upstream-pr1966-2-scalar-mul-temporary.patch`, and the signed62 states of the constant-time inversions in this fork's own `secp256k1-sys/depend/arithmetic-remainder.patch`, each after its last use, because secret operands left them on the stack; these clears are in the 64-bit backends only.
- `3e1e08e6333702909b6eec9eba769ccec81a1df3` completes the object-by-object account in `secp256k1-sys/depend/native-return-ledger.md` without changing C.
- `1f65eedeef75674092cdde7e54afdbe56b0644b0` makes secret-carrier `Debug` constant and removes `DisplaySecret` and `display_secret`, so ordinary formatting does not distinguish secrets or export their bytes.
- `38ab6854193acbcc9c77ea93f30712408ffd5fe1` removes implicit `Copy` from secret keys, keypairs and shared secrets and `Hash` from secret keys and shared secrets, erases owned values when dropped and the seed, parser, constructor, serializer and export arrays after their last use, and adds borrowed `SecretKey::add_secret_tweak`, so a by-value operation leaves no live duplicate; `src/key/secret.rs` and `src/key/mod.rs` also erase their returned hex-decode arrays.
- `f690d4a2945dc6950bbf08429c272a6b2249c618` adds explicit-context keypair creation and fallible 32-byte-message Schnorr signing, so callers can supply a context and auxiliary bytes without a secret-derived context reseed or a signature on native failure; its capacity test checks the signing query independently of the all-flags creation size.

## Bundled source and notices

`secp256k1-sys/depend/secp256k1-HEAD-revision.txt` records the bundled C base `6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d`. Upstream parses lax DER in Rust (`secp256k1-sys/src/lax_der.rs`) and no longer compiles the bundled `secp256k1-sys/depend/secp256k1/contrib/lax_der_parsing.c`, so its re-vendor at the same C revision drops the special prefix rule for `ecdsa_signature_parse_der_lax`, which stays unprefixed in `secp256k1-sys/depend/secp256k1/contrib/lax_der_parsing.c`, `secp256k1-sys/depend/secp256k1/contrib/lax_der_parsing.h` and `secp256k1-sys/depend/secp256k1/src/tests.c`. `secp256k1-sys/vendor-libsecp.sh` applies the carried patches before generic symbol prefixing, and the native ledger names their scope and drop-out points.

The root `LICENSE` and every Cargo manifest that declares a licence state CC0-1.0; `secp256k1-sys/depend/secp256k1/COPYING` retains the bundled C's MIT permission and notice, source-local notices stay in the bundled tree, and the three upstream patch files keep their authors' headers.

## Limits

The native clears cover named addressable objects on ordinary returns in builds without `VERIFY`, as `secp256k1-sys/depend/native-return-ledger.md` lists them; they do not reach register copies, by-value parameters, process snapshots, an unwound stack or a path ended by a terminating callback, and the ledger names the objects deliberately left uncleared.

The Rust erasures overwrite an owned value's final location when it is dropped and named local arrays after their last use on ordinary exits; they do not reach copies left by moves or other compiler-created copies, arrays on an unwinding path, or temporaries inside the hex decoder.

The explicit-context operations do not randomize the supplied context, and the older convenience operations remain available; the returned secret-byte exports and feature-gated serialization remain explicit caller choices.
