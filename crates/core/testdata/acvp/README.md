# NIST ACVP vectors for ML-KEM-768

Known-answer vectors for `crates/core/src/crypto/kem_tests.rs`, extracted from
the NIST ACVP-Server repository:

- Repository: https://github.com/usnistgov/ACVP-Server
- Tag `v1.1.0.44`, commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`
- Sources (each `prompt.json`, `internalProjection.json`, `expectedResults.json`):
  - `gen-val/json-files/ML-KEM-keyGen-FIPS203/`
  - `gen-val/json-files/ML-KEM-encapDecap-FIPS203/`

Fetched from
`https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/<dir>/<file>`.
SHA-256 of the upstream files:

| File | SHA-256 |
| --- | --- |
| `ML-KEM-keyGen-FIPS203/prompt.json` | `41fba17a98bd1f1964b0aadc5ea0c719a25c2a147a953a8671e55a5008363fec` |
| `ML-KEM-keyGen-FIPS203/internalProjection.json` | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `ML-KEM-keyGen-FIPS203/expectedResults.json` | `f88e02c023e01202529f4701fcfd81426ba6a074c0d2a64df044fbadf01e170f` |
| `ML-KEM-encapDecap-FIPS203/prompt.json` | `ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d` |
| `ML-KEM-encapDecap-FIPS203/internalProjection.json` | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |
| `ML-KEM-encapDecap-FIPS203/expectedResults.json` | `47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122` |

## Extraction

Every `ML-KEM-768` test group is kept, with every test case (nothing is
sampled); the ML-KEM-512 and ML-KEM-1024 groups are dropped. Test cases are
taken from `internalProjection.json`, after checking that each field also
present in `prompt.json` (what a lab is given) and `expectedResults.json`
(what it is graded against) has the same value. Only the fields the tests use
are kept:

| File | `function` | Cases | Fields |
| --- | --- | --- | --- |
| `mlkem768_keygen.json` | `keyGen` (AFT) | 25 | `d`, `z`, `ek`, `dk` |
| `mlkem768_encapdecap.json` | `encapsulation` (AFT) | 25 | `ek`, `dk`, `m`, `c`, `k` |
| | `decapsulation` (VAL) | 10 | `dk`, `c`, `k`, `testPassed`, `reason` |
| | `decapsulationKeyCheck` (VAL) | 10 | `dk`, `testPassed`, `reason` |
| | `encapsulationKeyCheck` (VAL) | 10 | `ek`, `testPassed`, `reason` |

In the `decapsulation` group, `testPassed: false` marks a modified ciphertext:
`k` is then the implicit-rejection secret `J(z || c)`. In
`encapsulationKeyCheck`, the failing keys have a coefficient `>= q = 3329`
(upstream reason "noisy linear system values too large"); in
`decapsulationKeyCheck`, they have a modified `H(ek)`.
