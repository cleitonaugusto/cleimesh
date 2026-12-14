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
steps: 175 of 175 agreed denials at the expected step
```

Every denial stops at the step the suite expects. Headers are checked on
their own (3a, 4a, 7a) before the signature; when signed claims do not
decode, the failure is attributed to the first Section 8 check it fails
(for example 3c for a `del_depth` of `false`, 3i for a `del_max_depth`
written `3.0`, 4b4 for a child `del_depth` written `1.0`); and the
`attenuating_agent_token` entry's structure (3m, 4n) is told apart from
its constraints (3n, 4o).
