# Native ordinary-return ledger

This ledger records, for the bundled libsecp256k1 source named in `secp256k1-HEAD-revision.txt` and the patch files listed below, where each secret-bearing object on the covered paths is cleared at its owner's end of use. The covered paths are the signing, key and tweak operations `schnorrsig_sign32`, `ecdsa_sign`, `ec_seckey_verify`, `ec_pubkey_create`, `keypair_create`, `keypair_xonly_tweak_add` and `context_randomize`, with the hash, nonce and arithmetic functions they reach. An ordinary return is one not ended by a terminating callback. `memclear_explicit` marks storage undefined under VERIFY; no listed path reads a cleared object. The boundary covers addressable arrays, hash states, and addressable scalar, field, group and signed62 objects. It does not claim erasure of register copies, by-value parameters, process snapshots or an unwound stack. The claim is for builds without `VERIFY`, which is how this crate's build script compiles the C: `VERIFY` adds test-only checks that keep their own uncleared copies of secret-dependent values, such as `am` and `bm` in `modinv64_mul_cmp_62`, which exists only under `VERIFY`.

## Carried patch files and when each drops out

`vendor-libsecp.sh` applies these files in the order below, after the five patches that remove components WASM cannot build and before the symbol prefix is added, so each file is written in upstream's unprefixed names. Each upstream file begins with a `From <sha>` line naming its commit, so a reader can check it against that commit in the named bitcoin-core/secp256k1 pull request, for example by fetching `refs/pull/<number>/head` and comparing with `git format-patch -1 <sha>`; with default diff settings the two differ at most in the `index` lines' abbreviation length and the trailing version line.

| File | Change | Origin | Drops out |
| --- | --- | --- | --- |
| `upstream-pr1967-hmac-states.patch` | Clears the RFC6979 HMAC states and the long-key SHA256 state | bitcoin-core/secp256k1#1967, commit `13726d4dfaf3f54ed4f4c8ce66110700df10e648`, unchanged | When the vendored release contains that commit |
| `upstream-pr1966-1-schnorr-accumulator.patch` | Clears the Schnorr signing accumulator `e` | bitcoin-core/secp256k1#1966, commit `c348001dc7f60ff3a4ae446cc116887d8a4cae9b`, unchanged | When the vendored release contains that commit. `schnorr-candidate-publication.patch` carries its two added lines as context, so that patch is re-cut if upstream lands the change in another form |
| `upstream-pr1966-2-scalar-mul-temporary.patch` | Clears the 4x64 product array `l` | bitcoin-core/secp256k1#1966, commit `87ddfa0fd2a487eec393e97effbecc066ff8e683`, unchanged | When the vendored release contains that commit |
| `schnorr-candidate-publication.patch` | Derives the Schnorr signature into a private candidate and publishes it without a branch on the result; adds a refusal test | This repository | No upstream counterpart |
| `arithmetic-remainder.patch` | Clears the signed62 states of the constant-time inversions | This repository | Upstream #1993 weighs clearing arithmetic intermediates against scrubbing the stack after each call; if upstream settles on another mechanism, these clears are weighed against it. No other file depends on this one |

The script applies each file with `--forward --fuzz=0`, so a file whose context no longer matches, or whose change the release already contains, stops the script instead of applying silently. To drop an upstream file, delete it and its `patch` line in `vendor-libsecp.sh` in the change that vendors the release containing its commit, then re-run the script. A file that no longer applies at a new release is re-cut against that release's text, and its clear points are re-checked against this ledger.

Upstream bitcoin-core/secp256k1#1919 (open; head `971bc499b576ffe9691727e39da55482438de684`) changes `int ret = 1;` to `int ret;` in `schnorrsig_sign_internal`. That line is trailing context of the first hunk of `schnorr-candidate-publication.patch`, which therefore stops at a release containing #1919; the re-cut changes that context line to `int ret;`. Its other changes there, an early return on an invalid keypair and `ret =` for the nonce result, touch no carried hunk. The early return needs nothing from these files: a failed keypair load leaves `sk` at one, the return precedes the candidate and every secret, and like the argument checks it leaves `sig64` unwritten.

Constant time is re-checked with upstream's `ctime_tests` under Valgrind Memcheck, built from libsecp256k1's own source at the recorded revision with the carried files applied. The vendored tree cannot build that test, because the WASM patches remove `secp256k1_context_destroy`, which it calls. Built that way with the five files above, the ECDH, recovery, extrakeys, Schnorr and ElligatorSwift modules, and GCC 16.2.1 and clang 23.1.6 at `-O2` on x86-64, the test reported no Memcheck error on 2026-12-06: in those builds no branch or memory address in the tested operations depended on secret data. The crate compiles the C at the cargo profile's optimization level, which that check did not cover.

## Signing and hash states

| Function and object | Class; initializedness | Ordinary return and owner's last use / clear |
| --- | --- | --- |
| `schnorrsig_sign_internal`: `sk`, `k`, `seckey`, `nonce32` | Secret; scalars loaded before use, `nonce32` initialized at declaration, bytes written before use | One normal return after an invalid keypair whose argument callback returns, nonce refusal, zero nonce or success; existing scalar clears and `memclear_explicit` calls after publication. Invalid-argument macros return before these objects contain derived secret material. |
| `schnorrsig_sign_internal`: `e` | Secret on failure because it can contain `1 + c·sk`; assigned by challenge before multiplication | Same normal return; unconditional `scalar_clear(&e)` after candidate publication, carried by #1966 `c348001d`. |
| `schnorrsig_sign_internal`: `candidate[64]` | Private derived signature; both halves written before conditional zeroing | Same normal return; `memczero(candidate, 64, !ret)`, unconditional copy to output, then new `memclear_explicit(candidate)`. The source has no branch on secret-tainted `ret`; see the constant-time check above for the compiled builds. |
| `schnorrsig_sign_internal`: `pk`, `r`, `pk_buf` | Public key and nonce point; initialized before read | Same return; no clear. The existing declassification of `r` is unchanged. |
| `schnorrsig_sign_internal`: `sig64` | Output; caller-provided, initially unspecified | Same return; 64 candidate bytes copied unconditionally, already zeroed when `ret` is false. No candidate bytes reach it before that point. When `schnorrsig_sign32` gets `sig64` and the message in distinct buffers, the output equals unpatched libsecp256k1's: the signature on success and 64 zero bytes on failure. If they overlap, which the API does not specify, the challenge now hashes the original message, where unpatched code hashed any message bytes in `sig64[0..32]` after overwriting them with `r`. |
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
| ElligatorSwift PRNG copy `hash = *hasher` | Finalize zeroes the copy's state words `s[]`, and the counter, padding and length overwrite its buffer from the write offset to the end of the block. Create leaves that offset at 0, or at 32 when the caller supplies auxiliary randomness, so the buffer keeps no byte of the secret key and keeps only that optional randomness. Auxiliary randomness is left in place because it is not a secret value: it selects among a public key's encodings and reveals nothing of the secret key, so no clear is owed. The evidence is the VERIFY observation of the finalized copy, which checks that writing the counter and finalizing took exactly one compression, so the counter, padding and length all fall in the copy's current block. The secret-bearing create hasher is cleared at its caller end. |
| ElligatorSwift XDH hash states | Existing caller-end clears after the XDH hash functions' final uses. |

The SHA transform's individual word locals are register-class and outside this memory-object claim. Finalizers stay non-destructive so the ElligatorSwift observation and other existing callers retain their behavior. The generator multiplication's addressable locals are listed one by one in the next section; they keep upstream's clears, and none is cleared twice.

## Key loading and the generator multiplication

| Function and object | Class; initializedness | Ordinary return and owner's last use / clear |
| --- | --- | --- |
| `ec_seckey_verify`: `sec` | Secret key scalar; set from the input before use | One return; existing `scalar_clear(&sec)` right after the validity check that is its only use. |
| `ec_pubkey_create`: `seckey_scalar` | Secret key scalar, or one when the input is invalid; set by `ec_pubkey_create_helper` | One normal return; existing `scalar_clear(&seckey_scalar)` after the public key is saved and masked. The argument checks return before it is set. |
| `ec_pubkey_create`: `p` | Public key point; set by the helper | Same return; no clear. |
| `ec_pubkey_create_helper` | Holds no local; writes its caller's scalar and point | Its callers among the modules this crate's build enables clear the scalar: `ec_pubkey_create` as above, `keypair_create` as `sk`, and ElligatorSwift create as `seckey_scalar`. |
| `ecmult_gen_gej`: `d` | Secret: the input scalar plus the blinding offset; computed before use | One return; existing `scalar_clear(&d)` immediately after its bits are copied into `recoded`. |
| `ecmult_gen_gej`: `recoded` | Secret bits of `d`; zero-initialized, then filled from `d` | One return; existing `memclear_explicit(&recoded)` after the comb loop, its last reader. |
| `ecmult_gen_gej`: `adds` | Table entry selected by secret bits through a constant-time scan; zeroed before the loop | One return; existing `memclear_explicit(&adds)` after the loop. |
| `ecmult_gen_gej`: `add` | The selected entry, conditionally negated; loaded from `adds` in each step | One return; existing `ge_clear(&add)` after the loop and the final offset addition. |
| `ecmult_gen_gej`: `neg` | Negated `y` of the selected entry; computed in each step | One return; existing `fe_clear(&neg)` after the loop. |
| `ecmult_gen_ge`: `rj` | Secret-dependent Jacobian result; written by `ecmult_gen_gej` | One return; existing `gej_clear(&rj)` after conversion to the affine output. |

## Constant-time arithmetic

The objects below are general-purpose arithmetic storage that holds secret-derived values when reached from the covered paths: `scalar_mul` from `schnorrsig_sign32` (`e·sk`) and from `ecdsa_sign` (`r·seckey` and its product with the inverted nonce); `scalar_inverse` from `ecdsa_sign` (the nonce); and `fe_impl_inv` from `ec_pubkey_create`, `keypair_create`, signing and `context_randomize`, whose generator multiplication ends in `ge_set_gej`, inverting a `z` coordinate that depends on the secret scalar. `keypair_xonly_tweak_add` reaches `fe_impl_inv` only with the public tweaked key. The clears are in the 64-bit backends (`field_5x52`, `scalar_4x64`, `modinv64`), which `src/util.h` selects where 128-bit multiplication is available; the 32-bit backends (`field_10x26`, `scalar_8x32`, `modinv32`) receive no clear.

| Function and object | Class; initializedness | Ordinary return and owner's last use / clear |
| --- | --- | --- |
| `fe_impl_inv`: signed62 `s` | Secret when reached from generator group arithmetic; filled before inversion | One return after output transfer; new clear of `s`. Input is borrowed, output caller-owned. |
| `scalar_mul`: product `l[8]` | Secret for Schnorr `e·sk` and ECDSA `r·seckey`; filled by `scalar_mul_512` before reduction | One return; `memclear_explicit(l)` immediately after reduction, before the output VERIFY, which reads only `r`; carried by #1966 `87ddfa0f`. Inputs borrowed, result caller-owned. |
| `scalar_inverse`: signed62 `s` | Secret for ECDSA nonce inversion; filled by conversion before modinv | One return after output VERIFY and zero-result check; new `memclear_explicit(&s)`. Input borrowed, result caller-owned. |
| `modinv64`: `d`, `e`, `f`, `g` | Secret-dependent signed62 states; initialized at declaration | One return after normalized `d` is copied into caller's `x`; new clears of all four. `modinfo` is public constant; `x` remains caller-owned. |
| `modinv64`: transition `t` | Secret-dependent addressable transition matrix; initialized by divsteps each loop | Each of ten loop iterations has one ordinary fall-through; new clear after the final update and VERIFY use, before the next iteration or function return. |

The values below are also secret-derived on the covered paths but get no clear, and no memory-object clear is claimed for them. Where a row says so, the x86-64 object that clang 23.1.6 built from this source at `-O2` kept them in registers, and clearing them made the compiler create stack storage solely to erase it. Other compilers or targets may spill them.

| Function and object | Class; initializedness | Last use and owner |
| --- | --- | --- |
| `fe_impl_inv`: `tmp` | Secret from generator group arithmetic; initialized by copying `x` | Used to form signed62 `s`; in registers in that object. Borrowed `x` and output `r` remain caller-owned. |
| `modinv64_update_de_62`: `cd`, `ce` | Secret-dependent int128 accumulators; initialized before read | Last limbs stored into caller-owned `d` and `e`. That object inspection did not examine them, so their residency in that object is not established. Borrowed transition `t` remains caller-owned. |
| `modinv64_update_fg_62`: `cf`, `cg` | Secret-dependent int128 accumulators; initialized before read | Last limbs stored into caller-owned `f` and `g`; in registers in that object. Borrowed transition `t` remains caller-owned. |
| `ge_set_gej`: `z2`, `z3` | Secret-dependent field values from `ecmult_gen_ge`; assigned before read | Last coordinate conversion; in registers in that object. `r` is output and `a` caller-owned in/out. |
| `gej_double`: `l`, `s`, `t` | Secret-dependent field values from `ecmult_gen`; assigned before read | Last coordinate calculation; in registers in that object. `r` is output, `a` borrowed and may alias `r`. |
| `gej_add_ge`: `zz`, `u1`, `u2`, `s1`, `s2`, `t`, `tt`, `m`, `n`, `q`, `rr`, `m_alt`, `rr_alt` | Secret-dependent field values from `ecmult_gen`; assigned before read | Last coordinate calculation; in registers in that object. `r` is output and `a` borrowed and may alias it. `b` is borrowed: in `ecmult_gen` it is the table entry selected by secret bits, which its owner clears after the loop. |
| `gej_add_ge`: `degenerate` | Coordinate-derived scalar control value; initialized before use | Constant-time cmov use; register-class, no memory-object clear. |
| `gej_rescale`: `zz` | Secret-dependent field value from generator blinding's secret `proj_blind`; assigned before read | Last rescaling calculation; in registers in that object. `r` is caller-owned in/out, `s` borrowed. |

`_var` functions receive public operands by the library's convention and get no clear. `fe_equal` and `scalar_mul_shift_var` have no secret operand on the covered paths. The public signature serializer buffers in `ecdsa_impl.h`, the public point `pk` in extrakeys, the public message buffers, and the public ECDSA result `r`/`s` in `secp256k1.c` get no new clear. ECDSA's secret `n` and its nonce point `r`, extrakeys' `sk`, secret tweak scalars, the ECDSA nonce and RNG, and generator blinding already have owner-end clears. Context destroy already clears the secret generator blinding; its hash context and callbacks hold no secret. No context or other public-object clear is added.
