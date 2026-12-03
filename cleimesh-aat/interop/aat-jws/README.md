# AAT JWS vector interop

Running the AAT JWS test vectors of
`draft-niyikiza-oauth-attenuating-agent-tokens-02` against this crate's
Section 8 verifier.

- Suite: tenuo-ai/tenuo `tests/vectors/aat-jws-vectors.json`
- Pinned SHA-256: `b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b` (229 vectors)
- `results.json`: this implementation's verdict for each vector, in suite
  order, each DENY with the Section 8 step where the verifier stopped.

## Reproduce

```sh
curl -sLo /tmp/aat-jws-vectors.json \
  https://raw.githubusercontent.com/tenuo-ai/tenuo/main/tests/vectors/aat-jws-vectors.json
# The test runs from the crate directory, so AAT_RESULTS is relative to cleimesh-aat/.
AAT_VECTORS=/tmp/aat-jws-vectors.json \
AAT_RESULTS=interop/aat-jws/results.json \
  cargo test -p cleimesh-aat --test vectors_02
```

Then compare against the suite with the tenuo harness, from a tenuo checkout:

```sh
python3 ietf/vectors/compare_results.py --steps /path/to/cleimesh-aat/interop/aat-jws/results.json
```

Current result:

```
agree 229, differ 0, skipped 0, missing 0
steps: 148 of 175 agreed denials at the expected step
```

The 27 denials that stop at a different step are reorderings Section 8
permits, not disagreements: this verifier refuses a structural fault (a
malformed header or signature, a duplicate member, a value of the wrong JSON
type) before reaching the semantic check a vector was written for. For
example it rejects a duplicate member in the signed claims while scanning
`jti` (step 2c), where the suite expects it at claims parsing (3b).
