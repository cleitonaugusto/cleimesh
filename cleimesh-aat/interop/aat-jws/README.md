# AAT JWS vector interop

Running the AAT JWS test vectors of
`draft-niyikiza-oauth-attenuating-agent-tokens-02` against this crate's
Section 8 verifier.

- Suite: tenuo-ai/tenuo `tests/vectors/aat-jws-vectors.json`
- Pinned SHA-256: `b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b` (229 vectors)
- `results.json`: this implementation's verdict for each vector, in suite order.

## Reproduce

```sh
curl -sLo /tmp/aat-jws-vectors.json \
  https://raw.githubusercontent.com/tenuo-ai/tenuo/main/tests/vectors/aat-jws-vectors.json
AAT_VECTORS=/tmp/aat-jws-vectors.json \
AAT_RESULTS=cleimesh-aat/interop/aat-jws/results.json \
  cargo test -p cleimesh-aat --test vectors_02 -- --nocapture
```

Then compare against the suite with the tenuo harness:

```sh
python3 ietf/vectors/compare_results.py cleimesh-aat/interop/aat-jws/results.json
```

Current result: `agree 229, differ 0, skipped 0, missing 0`.

Verdicts only for now. The per-vector Section 8 `step` (so the run also reports
"same step") is a follow-up.
