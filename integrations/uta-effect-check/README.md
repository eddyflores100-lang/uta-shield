# UTA Effect Check (Rust) — AliceLabs LLC

**Experimental local conformance probe**, not a production firewall, certification, or exactly-once guarantee.

It exercises the actual UTA Shield HTTP proxy with Rust-generated HMAC credentials and compares independently observed synthetic upstream calls and effects, instead of trusting HTTP status alone. A separate local fixture signs fresh observer snapshots with Ed25519; the Rust verifier pins the key received from the trusted local fixture startup, checks the signature, domain, challenge and epoch, then verifies monotonic effect/call deltas.

## Run locally

In this UTA Shield branch, from the repository root: `cd integrations/uta-effect-check` and run `cargo run --locked -- ../..`. The commands below are for an extracted standalone candidate.

Requirements: Rust stable (tested with 1.101.0), Cargo and Node.js. Use only a trusted local UTA Shield checkout; the harness imports and executes its source with Node. No production credentials, tools or traffic.

```sh
git clone https://github.com/eddyflores100-lang/uta-shield.git ../uta-shield
git -C ../uta-shield checkout e31cbd81bc62fa1e4439eb4d0f581752fdbd771d
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo run --locked -- ../uta-shield
```

All listeners bind to ephemeral loopback ports. The disposable synthetic counter, ledger and signing key are reset or discarded; no real business operations occur.

## Measurements

| Scenario | HTTP | Additional effects | Additional upstream calls |
|---|---:|---:|---:|
| Bare first request | 200 | 1 | 1 |
| Bare exact replay | 200 | 1 | 1 |
| Changed bytes, original HMAC | 401 | 0 | 0 |
| Revoked ACL, still-valid HMAC | 403 | 0 | 0 |
| Guarded first request | 200 | 1 | 1 |
| Guarded exact replay | 200 | 0 | 1 |
| Guarded changed bytes, original HMAC | 401 | 0 | 0 |
| Guarded same operation ID, newly signed different payload | 409 | 0 | 1 |
| Guarded new operation ID | 200 | 1 | 1 |
| Guarded revoked ACL, still-valid HMAC | 403 | 0 | 0 |

The baseline replay is a measured limitation of authorization without idempotency, not a passing exactly-once assertion. The guarded ledger is in the **synthetic upstream fixture**, not the deployed UTA Shield. It scopes operation IDs by agent/tool and rejects mismatched content. This demonstration is sequential and in-memory: production needs durable atomic storage, recovery and explicit concurrency semantics. Revocation is an ACL change in the local proxy, not remote token revocation.

The signed observations authenticate the local fixture's claims; they do not prove that an untrusted observer measured a truthful state, or establish public attestation, trusted timestamps, or non-repudiation. The fixture's public key comes from the locally trusted child process, not from an independently registered key directory. Only the stated synthetic counter and calls are observed; arbitrary side effects are not inferred.

## Evidence

Three repetitions of 12 Rust unit checks and 10 integration observations (66 total checks/observations; repeated scenarios, not 66 distinct). All matched the specified expectations. Rustfmt, Clippy with warnings denied, and release build passed on Linux. No Windows/macOS or production deployment claims. The eight UTA Shield source files were matched against the pinned commit via Git blob IDs. The original source is not redistributed here; its own source-available license remains unchanged.

## Positioning

Complement rather than duplicate MCP-Attest, MCP-Hook-Conformance and MCP-Probe: focus on the UTA Shield HMAC and ACL contract, observer-bound effects, and explicit separation of authorization from idempotency. No assertion of market uniqueness.

Copyright 2026 AliceLabs LLC. Draft pending publication/license authorization. No public license grant is implied.
