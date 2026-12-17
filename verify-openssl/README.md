# verify-openssl

Independent verifier for
[draft-durga-pquip-pqc-agentic-delegation-02](https://datatracker.ietf.org/doc/draft-durga-pquip-pqc-agentic-delegation/).
It follows the ordered procedure in [`CONFORMANCE.md`](../CONFORMANCE.md) (Sections 4.1–4.4 and 5).
It reads one case `input` as JSON on stdin and prints `{"verdict","code"}`.

Hashing and both signatures go through Node's built-in `crypto` only. There are no package
dependencies. JSON parsing (duplicate member names included) and JCS are local to this directory.
It was written from the -02 text and CONFORMANCE.md.

## Run

From the repository root, name both vector files. With no `--vectors`, the runner builds paths
from `URL.pathname`. On Windows that open fails with ENOENT (the path seen here was
`C:\C:\…\vectors.json`) and the process exits 1.

```bash
node conformance-run.mjs --vectors vectors.json --vectors vectors-v2.json -- node verify-openssl/verify.mjs
node conformance-run.mjs --normative-only --vectors vectors.json --vectors vectors-v2.json -- node verify-openssl/verify.mjs
```

Versions below are `process.version` and `process.versions.openssl`. The checks were run on
Node **v24.22.3**, OpenSSL **3.5.9**.

## Results

- Both files: **65/65** cases match (12 from `vectors.json`, 53 from `vectors-v2.json`), exit code 0.
- `--normative-only`: **58/58** cases match, exit code 0.

Sabotage check, each on a temporary copy of `vectors-v2.json`, not on the repository files.
Run on Node v24.22.3. Each run exited 1:

- One character of the Ed25519 signature in `p-02` (`I` changed to `J`): expected `VALID` 0, got `SIGNATURE_INVALID` -32098.
- One byte of the first SessionGrant in `g-pos-01` (the first character of `grant_id`, `u` changed to `a`): expected `VALID` 0, got `POLICY_OR_GRANT_INVALID` -32096.
- `p-02`'s `expected` rewritten to `EXPIRED` -32099, input left valid: got `VALID` 0.

## Where it is stricter than the procedure

- For a `receipt_ref` case, step 0.1 of CONFORMANCE.md parses `header_text` with the step 1.1
  rules. This checker also applies the profile limits (integers in the safe range, ASCII member
  names) to that header and answers `MALFORMED` -32091 when they fail.
- Its parser rejects a lone surrogate escape in any JSON text it reads, the header included, as
  `MALFORMED` -32091. RFC 8259 allows such an escape; JCS (RFC 8785) cannot serialize it.
  CONFORMANCE.md open question 18 leaves this open.
- It reads the token `-0` as outside the integer profile of step 1.5 (`MALFORMED` -32091).
- Its parser keeps a negative integer only as an out-of-profile value, in every input it reads. A
  negative `verification_time_unix`, which the procedure only requires to be an integer, therefore
  does not count as a time inside the window.
- A number token that overflows the double range (such as `1e400`) fails parsing, anywhere, the call
  arguments included, because JCS cannot serialize it (`MALFORMED` -32091).

## Not covered by the suite

These inputs are not in `vectors.json` or `vectors-v2.json`. On Node v24.22.3, each was made from
the valid `p-01` input by editing `envelope_text`:

- A member name repeated through an escape (`"exp"` beside `exp`), at either end of the
  envelope: `MALFORMED` -32091.
- An extra member inside `signatures` (`"slh_dsa"`): accepted, `VALID` 0. -02 does not say whether
  extra members are allowed. CONFORMANCE.md open question 10 notes that an unsigned extra member
  leaves the signatures valid but changes the digest computed over that object (H_i for a grant,
  the receipt_ref digest for an envelope), and suggests that
  `signatures` have exactly `ed25519` and `ml_dsa_65`; that suggestion is not implemented here.
- A lone surrogate escape (`"\ud800"`) in an added member: `MALFORMED` -32091, because JCS (RFC 8785)
  cannot serialize it. A surrogate pair (`"\ud83d\ude00"`) parses, and that case fails only because the
  added member changes the signed pre-image (`SIGNATURE_INVALID` -32098).
