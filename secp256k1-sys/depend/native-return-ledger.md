# Native ordinary-return ledger

This ledger records, for the bundled libsecp256k1 source named in `secp256k1-HEAD-revision.txt` and the patch files listed below, where each secret-bearing object on the covered paths is cleared at its owner's end of use. The covered paths are the signing, key-pair and tweak operations `schnorrsig_sign32`, `ecdsa_sign`, `keypair_create`, `keypair_xonly_tweak_add` and `context_randomize`, with the hash and nonce functions they reach. An ordinary return is one not ended by a terminating callback. `memclear_explicit` marks storage undefined under VERIFY; no listed path reads a cleared object. The boundary covers addressable arrays, hash states, and addressable scalar, field, group and signed62 objects. It does not claim erasure of register copies, by-value parameters, process snapshots or an unwound stack.

## Carried patch files and when each drops out

`vendor-libsecp.sh` applies these files in the order below, after the five patches that remove components WASM cannot build and before the symbol prefix is added, so each file is written in upstream's unprefixed names.

| File | Change | Origin | Drops out |
| --- | --- | --- | --- |
| `upstream-pr1967-hmac-states.patch` | Clears the RFC6979 HMAC states and the long-key SHA256 state | bitcoin-core/secp256k1#1967, commit `13726d4dfaf3f54ed4f4c8ce66110700df10e648`, unchanged | When the vendored release contains that commit |
| `upstream-pr1966-1-schnorr-accumulator.patch` | Clears the Schnorr signing accumulator `e` | bitcoin-core/secp256k1#1966, commit `c348001dc7f60ff3a4ae446cc116887d8a4cae9b`, unchanged | When the vendored release contains that commit. `schnorr-candidate-publication.patch` carries its two added lines as context, so that patch is re-cut if upstream lands the change in another form |
| `schnorr-candidate-publication.patch` | Derives the Schnorr signature into a private candidate and publishes it without a branch on the result; adds a refusal test | This repository | No upstream counterpart |

The script applies each file with `--forward --fuzz=0`, so a file whose context no longer matches, or whose change the release already contains, stops the script instead of applying silently. To drop an upstream file, delete it and its `patch` line in `vendor-libsecp.sh` in the change that vendors the release containing its commit, then re-run the script. A file that no longer applies at a new release is re-cut against that release's text, and its clear points are re-checked against this ledger.

Upstream bitcoin-core/secp256k1#1919 (open; head `971bc499b576ffe9691727e39da55482438de684`) changes `int ret = 1;` to `int ret;` in `schnorrsig_sign_internal`. That line is trailing context of the first hunk of `schnorr-candidate-publication.patch`, which therefore stops at a release containing #1919; the re-cut changes that context line to `int ret;`. Its other changes there, an early return on an invalid keypair and `ret =` for the nonce result, touch no carried hunk. The early return needs nothing from these files: a failed keypair load leaves `sk` at one, the return precedes the candidate and every secret, and like the argument checks it leaves `sig64` unwritten.

Constant time is re-checked with upstream's `ctime_tests` under Valgrind Memcheck, built from libsecp256k1's own source at the recorded revision with the carried files applied. The vendored tree cannot build that test, because the WASM patches remove `secp256k1_context_destroy`, which it calls.

## Signing and hash states

| Function and object | Class; initializedness | Ordinary return and owner's last use / clear |
| --- | --- | --- |
| `schnorrsig_sign_internal`: `sk`, `k`, `seckey`, `nonce32` | Secret; scalars loaded before use, `nonce32` initialized at declaration, bytes written before use | One normal return after an invalid keypair whose argument callback returns, nonce refusal, zero nonce or success; existing scalar clears and `memclear_explicit` calls after publication. Invalid-argument macros return before these objects contain derived secret material. |
| `schnorrsig_sign_internal`: `e` | Secret on failure because it can contain `1 + c·sk`; assigned by challenge before multiplication | Same normal return; unconditional `scalar_clear(&e)` after candidate publication, carried by #1966 `c348001d`. |
| `schnorrsig_sign_internal`: `candidate[64]` | Private derived signature; both halves written before conditional zeroing | Same normal return; `memczero(candidate, 64, !ret)`, unconditional copy to output, then new `memclear_explicit(candidate)`. The source has no branch on secret-tainted `ret`. |
| `schnorrsig_sign_internal`: `pk`, `r`, `pk_buf` | Public key and nonce point; initialized before read | Same return; no clear. The existing declassification of `r` is unchanged. |
| `schnorrsig_sign_internal`: `sig64` | Output; caller-provided, initially unspecified | Same return; 64 candidate bytes copied unconditionally, already zeroed when `ret` is false. No candidate bytes reach it before that point. |
| `nonce_function_bip340_impl`: `sha`, `masked_key` | Secret after absorbing/mixing key; uninitialized before their first initialization | `algo == NULL`: neither initialized, no clear needed. Success: existing `sha256_clear(&sha)` and `memclear_explicit(masked_key)` after finalize. `nonce32` is caller-owned and cleared in signer after use. |
| `schnorrsig_challenge`: `sha`, `buf` | Public challenge from nonce point, public key and message; initialized before use | One return; no secret clear. `e` is caller-owned and cleared in the signer after use. |
| `sha256_initialize_tagged`: `buf` | Public fixed-tag digest; initialized by finalize | One return; no secret clear. The caller owns and later clears any secret-bearing resulting hash state. |
| `sha256_finalize`: `pad`, `sizedesc`, `out32` | Public padding/length and caller output; initialized before use | One return; `s[]` is zeroed in the finalizer, but the state is deliberately not consumed. Its owner clears it after its last observation. |
| `hmac_sha256_initialize`: `rkey` | Secret key material; filled on either key-length branch before use | One return; existing `memclear_explicit(rkey)` at the end. |
| `hmac_sha256_initialize`: nested `sha256` | Secret only in the long-key branch; initialized there | One return; `sha256_clear(&sha256)` immediately after its finalize, carried by #1967 `13726d4d`. Production callers pass 32-byte keys; tests exercise the long-key branch. |
| `hmac_sha256_initialize`: `hash->inner`, `hash->outer` | Secret-bearing caller-owned HMAC state; initialized before use | No local clear: the owner clears the whole HMAC after its final finalize, as listed below. |
| `hmac_sha256_finalize`: `temp` | Secret inner digest; initialized by inner finalize | One return; existing `memclear_explicit(temp)` after writing the outer state. The outer and inner state buffers remain live until the owner's clear. |
| `rfc6979_hmac_sha256_initialize`: nested `hmac` | Secret; reinitialized for each RFC step | One return; `hmac_sha256_clear(&hmac)` after the last finalize into `rng->v`, carried by #1967 `13726d4d`. This clears both nested SHA buffers. |
| `rfc6979_hmac_sha256_generate`: retry-block `hmac` | Secret; initialized only when retry is set | Block exit then normal return; `hmac_sha256_clear(&hmac)` after its last finalize inside the block, carried by #1967 `13726d4d`. |
| `rfc6979_hmac_sha256_generate`: loop `hmac` | Secret; initialized each loop iteration | Each iteration end and then normal return; `hmac_sha256_clear(&hmac)` after its finalize into `rng->v`, before output copy, carried by #1967 `13726d4d`. |
| `rfc6979_hmac_sha256_generate`: `now` | Public output length; initialized each iteration | No clear. `out` is caller-owned nonce material, cleared by its caller. |
| `rfc6979_hmac_sha256_initialize` and `generate`: `rng->v`, `rng->k` | Secret caller-owned RFC state; initialized in initialize | Existing caller-end `rfc6979_hmac_sha256_clear` in ECDSA nonce and generator blinding after last use; non-destructive finalize remains unchanged. |

## Other hash owners and the ElligatorSwift observation

| Owner | Class and last use / clear |
| --- | --- |
| ECDSA default nonce in `secp256k1.c` | Secret `keydata` and RFC `rng`; existing `memclear_explicit(keydata)` and `rfc6979_hmac_sha256_clear(&rng)` after nonce generation. |
| Generator blinding in `ecmult_gen_impl.h` | Secret `keydata`, nonce, RFC state and field/scalar work; existing clears after last use. |
| `tagged_sha256` in `secp256k1.c` | Caller-owned SHA state; existing `sha256_clear` after finalize. |
| ElligatorSwift create | Its hasher absorbs secret key bytes. Existing `sha256_clear` after the create operation's final use clears the owner. |
| ElligatorSwift PRNG copy `hash = *hasher` | The copied midstate is zeroed by finalize. Create's input offset is 0 or 32; the counter, padding and length overwrite the whole copied buffer. The VERIFY observation that this is exactly one compression remains after finalize. The copy then holds no key material; it contains the counter, padding, length and optional caller aux randomness, so no additional clear is needed. The secret-bearing create hasher is cleared at its caller end. |
| ElligatorSwift XDH hash states | Existing caller-end clears after the XDH hash functions' final uses. |

The SHA transform's individual word locals are register-class and outside this memory-object claim. Finalizers stay non-destructive so the ElligatorSwift observation and other existing callers retain their behavior. The generator comb's already cleared locals and public-only objects are recorded as existing coverage, not given duplicate clears.
