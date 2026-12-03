# Testing of the FrodoKEM additions

This file records how the code this fork adds was tested: `kem/frodo` (salted FrodoKEM-640/976/1344-SHAKE,
eFrodoKEM-976/1344-SHAKE) and the FrodoKEM hybrids in `kem/hybrid`. The code has **not** been independently
audited. Section 1 can be reproduced from this repository. Section 2 was run locally; its harness is not
published, so treat it as the maintainer's report.

## 1. Reproducible from this repository

| Check | Command |
|---|---|
| Known-answer tests: SHA-256 of the regenerated NIST-style `.rsp` files equals that of the reference files in [PQCrypto-LWEKE](https://github.com/microsoft/PQCrypto-LWEKE) e1edeb3af1 (`FrodoKEM/KAT`, `eFrodoKEM/KAT`) | `go test -run KAT ./kem/frodo/` |
| Vectors from oqs-provider bad5f86 on liboqs 43f2367 (`testdata/oqsprovider`): ciphertexts encapsulated by oqs-provider to keys derived here, for x448_frodo976shake, frodo640shake (salted) and efrodo640shake | `go test -run OQSProvider ./kem/frodo/` |
| Unit tests: sizes, round trips, implicit rejection on every coefficient lane, malformed keys and ciphertexts, hybrid layout | `go test ./kem/...` |
| Race detector, pure Go, 32-bit | `go test -race ./kem/frodo/... ./kem/hybrid/...`, `go test -tags purego ./kem/frodo/...`, `GOARCH=386 go test ./kem/frodo/...` |
| Generated code matches the template | `go generate ./kem/frodo/ && git status` (clean) |
| Static analysis | `go vet ./kem/...`, `golangci-lint run ./kem/...` (v2.12.2, upstream config: 0 issues) |
| Fuzz targets: FuzzDecapsulate, FuzzRoundTrip, FuzzUnmarshalPublicKey, FuzzUnmarshalPrivateKey | `go test -run XXX -fuzz FuzzDecapsulate -frodo.scheme=FrodoKEM-976-SHAKE ./kem/frodo/` |
| Benchmarks | `go test -run XXX -bench . ./kem/frodo/` |

## 2. Run locally, not reproducible from this repository (December 2026, Go 1.26, amd64)

- **Interoperability**, in both directions (each side generates keys, the other encapsulates, both decapsulate,
  tampered ciphertexts give the same implicit-rejection secret), for all five FrodoKEM variants:
  - RustCrypto `frodo-kem` and the Microsoft C reference (PQCrypto-LWEKE e1edeb3): 45 rounds, including
    X25519/X448 hybrids with OpenSSL 3 X448;
  - liboqs 43f2367: 24 rounds, plus FrodoKEM-640-SHAKE here against liboqs eFrodoKEM-640-SHAKE;
  - oqs-provider bad5f86 through the OpenSSL EVP calls TLS 1.3 uses for key shares
    (`EVP_PKEY_get1_encoded_public_key`, `EVP_PKEY_set1_encoded_public_key`, `EVP_PKEY_encapsulate`,
    `EVP_PKEY_decapsulate`): 42 rounds over six FrodoKEM groups and x448_frodo976shake.
- **TLS 1.3 handshake** between `openssl s_server` and `s_client` with oqs-provider on group x448_frodo976shake
  (codepoint 0xFE2E): completes, with key shares of 15688 and 15848 bytes, the sizes of this library's
  X448-FrodoKEM-976-SHAKE public key and ciphertext. A handshake with this library as a TLS peer was not run
  (Go's crypto/tls cannot take custom groups).
- **Fuzzing**: every target for 10 minutes per scheme (24 runs; about 11 to 15 million executions for the
  unmarshal targets and 17 to 81 thousand for decapsulation and round trip). Differential fuzzing against liboqs
  (cgo) for 20 minutes, about 225 thousand executions: mutated and random ciphertexts, keys and seeds gave
  identical outputs, and nothing panicked. No crashes found.
- **Constant time**: review of the secret-dependent code and of the amd64 assembly (no secret-dependent branches
  or memory indices found), and a dudect-style Welch t-test on Decapsulate, measured with `time.Now`:

  | Comparison | Samples | t range |
  |---|---|---|
  | FrodoKEM-640-SHAKE-Salted, valid vs tampered ciphertext | 150k | -0.05 to 1.59 |
  | FrodoKEM-640-SHAKE-Salted, two different keys | 150k | 0.43 to 1.38 |
  | FrodoKEM-1344-SHAKE, valid vs tampered | 40k | 0.34 to 1.59 |
  | eFrodoKEM-976-SHAKE, valid vs tampered | 60k | -0.86 to 0.89 |

  All are below the usual 4.5 threshold. This rules out a large leak, not a small one.
- **Specification review** of every step against draft-longa-cfrg-frodokem-03 (parameters, Gen, KeyGen, Encaps,
  Decaps, key and ciphertext layouts). This is not a substitute for an independent audit.
