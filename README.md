# r5e-verify-rs

Clean-room offline Rust and zero-import WebAssembly verifier for Provenance v2 export bundles (`r5e.provenance-export/v2`) implementing ratified **Amendment A12 (`r5e.suite/cnsa2-v1`)**:

- **Default cryptographic suite (`r5e.suite/cnsa2-v1`)**: FIPS 204 **ML-DSA-87** (pure Rust, `no_std`, `unsafe_code = "forbid"` via RustCrypto `ml-dsa 0.1.2`), **SHA-384** content references / key IDs / RFC 9162 Merkle trees, and **ES384** strictly scoped as a root-only hardware-token stopgap under PQ-dominant thresholds (`1 <= threshold <= 16`, `count(es384 roots) < threshold`). Note: upstream `ml-dsa 0.1.2` has not yet undergone an independent third-party security audit; its verification behavior in `r5e-verify-rs` is cross-verified against the independent pure-Python FIPS 204 engine in `r5e-verify-py`, Erlang/OTP 29 (`OpenSSL`), 30 verbatim upstream NIST ACVP `ML-DSA-87` `sigVer` vectors (`tgId=5` external pure and `tgId=11` internal `externalMu`), and 42 verbatim upstream C2SP Wycheproof `ML-DSA-87` `verify` vectors.
- **Fail-closed suite binding**: `ChainStarted.body.suite` is required (`"r5e.suite/cnsa2-v1"`); absent or unknown suite revisions fail closed with zero silent fallback to legacy suites.
- **R1 uniform quorum & authenticated root-set revisions**: parentless `Endorsement`, direct root-signed `Revocation`, and quorum `RootsChanged` require `>= threshold` distinct roots of an authenticated revision over the same DSSEv1 PAE with zero stray co-signers.
- **Cross-suite citations**: `Checkpoint.body.crossSuiteCitations` are surfaced explicitly as `incomplete` (`cross_suite_membership_unchecked`) when verified without the foreign suite's tree.

Written strictly from the Provenance v2 specification, wire JSON schemas, and conformance vectors without reading or consulting the Elixir reference implementation. The core verification library (`r5e_verify_rs::provenance_v2`) embeds the five wire JSON schemas and twenty-eight A12 base definitions (`vendor/provenance-v2/`) and makes no OS, filesystem, network, policy-engine, or wall-clock calls.

## CLI Usage

```sh
recurse_verify [provenance] PATH_TO_BUNDLE.json \
  [--suite-profile cnsa2-v1 | legacy-v2-sha256] \
  [--profile r5e-api] \
  [--trusted-profile 'bytes:sha384:...'] \
  [--trusted-chain 'evidence:sha384:...' | --chain 'evidence:sha384:...'] \
  [--trusted-root 'key:ml-dsa-87:sha384:...' | --root 'key:ml-dsa-87:sha384:...'] \
  [--min-start-seq N] \
  [--trusted-publisher 'key:...[=domain,...]' | --publisher 'key:...[=domain,...]'] \
  [--r5e-endorser 'key:...'] \
  [--definitions-dir DIR] \
  [--installed-definition FILE.json] \
  [--report FILE] \
  [--allow-incomplete]
```

Default suite profile is `cnsa2-v1` (`r5e.suite/cnsa2-v1`) and default trust is empty: no root, chain, capture profile, definition publisher, or R5E endorser is trusted unless explicitly supplied by the reader. Under `cnsa2-v1`, `--trusted-root` / `--root` requires `--trusted-chain` / `--chain` (narrowing the authenticated chain's active root set without weakening its quorum); standalone `--trusted-root` or `--establish-authority` without `--trusted-chain` is rejected with exit code `2`. All 28 `core.r5e.io/*` and `provenance.r5e.io/*` definitions are frozen and pinned per suite (no bundle blob, installed definition, or `--trusted-publisher` may redefine them), with code-level signer bindings enforced as defense-in-depth. Non-base extension kinds require either a reader-installed definition pin (`--definitions-dir` / `--installed-definition`) or a verified `DefinitionPublished` from a `--trusted-publisher` scoped to that namespace; unauthenticated extension definitions still have their signatures verified while authority fails/reports `unauthenticated_definition`. When non-base extension records are present, the report includes a deterministic top-level `definitions` array listing each `(kind, schemaRef)` revision and whether R5E endorsed it (`r5eEndorsed` / `r5eEndorsementRef`, backed strictly by verified `--r5e-endorser` evidence separately from customer `--trusted-publisher` trust). Historical pre-A12 SHA-256/Ed25519/ES256 bundles require explicit opt-in via `--suite-profile legacy-v2-sha256` or `--profile r5e-api`. Passing `--profile r5e-api` opts in to `legacy-v2-sha256` plus the founding `r5e-api` Block 0 chain (`--chain evidence:sha256:7c45caf3de9a3014b662d67c44705b6fdb180c06492abbb9e4a216828ef686c5`, unless `--root` is explicitly passed) and publisher pin (`--publisher key:es256:sha256:2685eeac8d06dd75811f6b14fb45bde55c657957e3adface2ff8b0379c31cc33=r5e.io`).

The verifier prints the `r5e.provenance-verify-report/v2` report as canonical JSON and exits:
- `0` when established (`failed == 0 && incomplete == 0`, or `failed == 0` with `--allow-incomplete`),
- `1` when any check failed (`failed > 0`),
- `2` when arguments or input cannot be read, or
- `3` when sound but incomplete (`failed == 0 && incomplete > 0` without `--allow-incomplete`).

## Build and Test

Requires Rust 1.92 or later. With [`r5e-spec`](../r5e-spec) checked out beside this repository (or `R5E_PROVENANCE_VECTORS_DIR` pointing to `r5e-spec/cases`):

```sh
cargo test --locked
cargo build --locked --release
```

### Zero-Import WebAssembly Build (`scripts/build-wasm.sh`)

To compile the path-clean zero-import WebAssembly module (`target/wasm32-unknown-unknown/release/r5e_verify_rs.wasm`), run [`./scripts/build-wasm.sh`](scripts/build-wasm.sh):

```sh
RUSTFLAGS="--remap-path-prefix=$PWD=. --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/workspace/.cargo --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/workspace/.rustup --remap-path-prefix=$HOME=/workspace" \
  cargo build --target wasm32-unknown-unknown --release --offline --locked --lib
```

## Founding `r5e-api` Block 0 Verification

[`genesis/r5e-api/`](genesis/r5e-api/) carries the public founding artifacts for `r5e-api` (`block-0-r5e-api.json`, `publications.json`, `r5e-root.pub.pem`, and `r5e-publisher.pub.pem`):

```sh
./target/release/recurse_verify genesis/r5e-api/block-0-r5e-api.json --profile r5e-api | shasum -a 256
# c379ee8e555219daad6e2e0c3c7cf2ab0009a2823ea6f75eb914aaef3365d9ed  -
```

Verified by three independent implementations (the Elixir reference implementation, clean-room Python `r5e-verify-py`, and clean-room Rust `r5e-verify-rs` — the latter two written from the specification and conformance vectors without reading the reference implementation), exercised across six execution surfaces (Elixir in-process, Gateway HTTP `/v1/evidence/verify`, an independent second-operator clean-tree run of the reference verifier, Python CLI, Rust native CLI, and zero-import WebAssembly), all producing byte-identical canonical report `c379ee8e555219daad6e2e0c3c7cf2ab0009a2823ea6f75eb914aaef3365d9ed` (`122 ok / 0 failed / 0 incomplete`).

## Contributing & License

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Licensed under Apache License 2.0 — see [`LICENSE`](LICENSE). Dependencies retain their own licenses.
