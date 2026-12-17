# Test vectors for draft-durga-pquip-pqc-agentic-delegation

This folder holds hybrid Ed25519 + ML-DSA-65 test vectors for
[draft-durga-pquip-pqc-agentic-delegation](https://datatracker.ietf.org/doc/draft-durga-pquip-pqc-agentic-delegation/).
They were prepared for the cross-verification proposed by the draft's author on 2026-11-19.

Author: John Edward Romo Sanchez (FractalAI / KPITAPP): independent review and test vectors.
License: Apache-2.0 (see `LICENSE`).

**Status (2026-11-28):** -02 is published (26 Nov 2026). Its Appendix A is the 12 cases of
`vectors.json` below, cited by SHA-256 `977912058c05b6be…`. That file is frozen.

**New: conformance suite v2.** [`CONFORMANCE.md`](CONFORMANCE.md) turns Sections 4.1–4.4 and 5 of
-02 into one ordered verification procedure. `vectors-v2.json` adds 53 cases: duplicate and legacy
members, integer ranges, canonical base64url, hedged ML-DSA-65, non-canonical input, verification
order, SessionGrant chains, call binding and receipt_ref. `conformance-run.mjs` runs both files
against any implementation, so they can go into its CI. See [v2 below](#v2-conformance-suite).

## What the vectors encode

| Rule | Value used |
|---|---|
| Pre-image | `"PQ-AGENTIC-DELEGATION-V1" \|\| 0x00 \|\| UTF8(JCS(envelope without "signatures"))`, with no SHAKE256 pre-hash |
| JCS | RFC 8785. The vectors use only ASCII member names, strings and safe integers |
| Signatures | `signatures = { "ed25519", "ml_dsa_65" }`, both over the identical pre-image, unpadded base64url (RFC 4648 §5); both mandatory |
| Ed25519 | RFC 8032 pure Ed25519 |
| ML-DSA-65 | FIPS 204 pure ML-DSA-65, **empty ctx**, deterministic variant (rnd = 0^32) so every byte reproduces |
| kid | `"shake256:" \|\| base64url(SHAKE256(Ed25519_pk_32 \|\| ML_DSA_65_pk_1952, 32 bytes))` (Ed25519 first) |
| Clock | `exp > iat` (integers); VALID iff `verification_time` ∈ [`iat − 60`, `exp + 60`] |
| Envelope | Section 4 example, with `timestamp_ms` replaced by `iat` / `exp` |

Keys are derived from fixed seeds: Ed25519 private key `00 01 … 1f`, ML-DSA-65 keygen seed ξ `20 21 … 3f`.
The unrelated key uses `40…5f` and `60…7f`.

> **TEST KEYS ONLY. Never use these seeds, or any key derived from them, in production.** They are
> public by design, so that anyone can reproduce every byte of the vectors.

## Cases

| id | expected | what it checks |
|---|---|---|
| pos-01 | VALID | two-hop envelope, both signatures valid |
| pos-02 | VALID | verified at exactly `exp + 60` (skew boundary) |
| neg-01 | MALFORMED | `ml_dsa_65` stripped: downgrade is rejected by structure alone |
| neg-02 | MALFORMED | `ed25519` stripped |
| neg-03 | SIGNATURE_INVALID | `effective_scope` changed after signing |
| neg-04 | SIGNATURE_INVALID | ML-DSA-65 made with an unrelated key; the hybrid fails if either fails |
| neg-05 | KID_MISMATCH | kid derived with the ML-DSA-65 pk first |
| neg-06 | EXPIRED | verified at `exp + 61` |
| neg-08 | MALFORMED | padded base64 (`==`) |
| neg-09 | MALFORMED | `exp == iat` |
| neg-10 | SIGNATURE_INVALID | `suite_id` rewritten to a classical name (it is inside the pre-image) |
| neg-11 | SIGNATURE_INVALID | ML-DSA-65 signed with ctx = the domain string instead of the empty ctx |

Each case carries `jcs_without_signatures`, `preimage_hex`, `preimage_sha256` and
`envelope_jcs_sha256` (the §5 item 4 digest), so a mismatch can be located byte by byte.

## How it was checked

Three independent implementations:

1. `generate.mjs` builds the vectors with `@noble/post-quantum` 0.6.1 and `@noble/curves`, the
   same library versions that FractalAI's x402 response-receipt signer uses. That signer runs at
   small scale; the related x402 change (x402-foundation/x402#3783) is an open proposal, not a merged
   standard. Two runs give byte-identical output.
2. `verify-rust/` uses `fips204` 0.4.6 (the crate the FractalAI node uses) and
   `ed25519-dalek` 2.2.0, and shares no code with the generator. It rebuilds JCS and the pre-image
   from each envelope and evaluates every case against `expected`. It also regenerates both keys
   from the seeds and re-signs pos-01 deterministically. **Both signatures come out byte-identical to
   the noble ones.**
3. `verify.py` uses the Python standard library only. It rebuilds the intermediates and the kid
   and checks the structural rules.

Sabotage check: each of these makes both verifiers fail, as it should: one changed character in a
signature, one changed byte in an intermediate, or one wrong `expected`.

```bash
npm install && node generate.mjs                          # writes vectors.json (Node 18+)
(cd verify-rust && cargo run --release -- ../vectors.json)
python3 verify.py vectors.json
node conformance-run.mjs --vectors vectors.json -- node verify-openssl/verify.mjs
```

Expected result: `generate.mjs` reproduces `vectors.json` byte for byte (sha256 `977912058c05b6be…`), and
both verifiers end with `ALL PASS`.

`verify-openssl/` is one more independent implementation, added later. It uses Node's built-in
`crypto` (OpenSSL) and was written from the -02 text and CONFORMANCE.md. It matches all 12
cases of `vectors.json`. It reads each case's input only, not the intermediates, so the sabotage
check above does not cover it; its own is in `verify-openssl/README.md`.

## Open questions raised on -01: all six are resolved in -02

1. FIPS 204 ctx: empty; the domain string lives in the pre-image (§5 rule 2).
2. Hedged or deterministic ML-DSA-65: both, and verifiers MUST accept both (§5 rule 2).
3. kid encoding: base64url (§5 rule 3).
4. Grant_i schema and H_i: §4.3.
5. Distinct error codes: §5 rule 6.
6. Clock window on both sides: §5 rule 5.

## v2 conformance suite

| file | what it is |
|---|---|
| `CONFORMANCE.md` | Case format, the ordered verification procedure, and open questions for -03 |
| `vectors-v2.json` | 53 cases (46 normative, 7 marked `proposed` where -02 leaves the answer open) |
| `generate-v2.mjs` | Generator (@noble, same versions as v1). Two runs give byte-identical output |
| `conformance-rust/` | Independent reference verifier in Rust (fips204 0.4.6, ed25519-dalek 2.2.0, own JSON parser and JCS). It was written from the draft text and CONFORMANCE.md only, without reading the generator or the vectors |
| `conformance-run.mjs` | Runner (Node 18+, no dependencies) for any implementation that reads one case `input` on stdin and prints `{"verdict","code"}` |
| `verify-openssl/` | Independent verifier on Node's built-in `crypto` (OpenSSL), with its own JSON parser and JCS, written from the -02 text and CONFORMANCE.md |
| `draft-03-section-conformance.txt` | Proposed "Conformance and Test Vectors" section and editorial corrections for -03 |

```bash
npm install && node generate-v2.mjs                         # reproduces vectors-v2.json byte for byte
(cd conformance-rust && cargo build --release)
node conformance-run.mjs -- conformance-rust/target/release/pq-agentic-verify
node conformance-run.mjs --vectors vectors.json --vectors vectors-v2.json -- node verify-openssl/verify.mjs
```

Result: **65/65 cases match** (12 from vectors.json plus 53 from vectors-v2.json) between the
JavaScript generator and the Rust verifier, which share no code. Sabotage check: one wrong
expected verdict, one changed signature character and one changed grant byte each produce a
mismatch. To run only the cases whose verdict follows from the -02 text, add `--normative-only`.

`verify-openssl/verify.mjs` matches the same 65/65 cases, and 58/58 with `--normative-only`.
Sabotage check on temporary copies: one changed signature character, one changed grant byte, and
one wrong `expected` each produce a mismatch.

### Corrections to -02 found while building the suite

- The Python checker here uses the standard library only and does not verify signatures.
  Signatures are verified by two implementations, not three (Appendix A, Section 8).
- A.1: the ML-DSA-65 "last 48 chars" shows 47; the leading `p` is missing.
- Table 1: pos-01 serializes to **5,181** bytes, not 5,204. With 0 digests it is 5,072 (not 5,092)
  and with 9 digests 5,566 (not 5,652).
- §4.4: the digest cannot be checked "before parsing" over `JCS(envelope)`. CONFORMANCE.md step 0
  proposes text.
