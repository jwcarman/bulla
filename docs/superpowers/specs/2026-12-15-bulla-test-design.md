# bulla-test: a test kit for code that uses Bulla (design)

Approved 2026-12-15. Builds on API revision 8 (`kinds-api`).

## Intent

`Bulla.forTests()` must not ship in core 0.3.0. Its job moves to `bulla-test`, a test-scoped
module that also makes the harder things testable: `writtenBy` kinds and `endorse` (which need a
signer), refresh sweeps (which need stale values) and stale-read reporting (which needs a
listener to look at).

## Goals, non-goals

- Goals: zero-config setup; a signing kit; stale values for sweeps; a recording `StaleListener`.
  One obvious way per task, easy for coding agents.
- Non-goals (later): multi-service writer/reader setups, tampering helpers, AssertJ assertions,
  Spring Boot test support, stale values of other reasons (cipher, previous context), raw kinds.
- Anti-goal: anything that could make a production `Bulla` weaker. The module is test scope
  only and depends on nothing but `bulla-core`.

## Approaches

1. **A kit object that owns the keys** (picked). `TestBulla` holds the key material and builds the
   `Bulla`, so it can also seal under a retired key: stale values are one call.
2. Static factories returning `Bulla`: a drop-in for `forTests()`, but a test library cannot reach
   a built `Bulla`'s key, so stale values would need a mutable `rotate()` or a hidden map.
3. Rotate in place (`test.rotate()`, then a new `bulla()`): code already wired with the first
   `Bulla` never sees the rotation.

## Design

Module `bulla-test`, package `org.jwcarman.bulla.test`, artifact in the BOM and the reactor.

```java
TestBulla test = TestBulla.create();                       // random local key, deployment "test"
TestBulla test = TestBulla.signingAs("acme.api-svc");      // plus an in-memory ML-DSA-65 signer
Bulla bulla = test.bulla();                                // the same instance on every call

Envelope old = test.sealStale(KIND, ref, value);           // sealed under a retired key
bulla.opener(KIND).open(ref, old).staleness();             // Stale(DECRYPT_ONLY_KEY, SLOT_SET)

RecordingStaleListener stale = test.staleListener();       // wired into bulla()
stale.staleReads(); stale.refreshLeftovers(); stale.clear();
```

- Each kit has a current and a retired random local key. `bulla()` seals with the current key and
  holds the retired one `DECRYPT_ONLY`. A hidden second `Bulla`, with the retired key active and
  the same signer, seals the stale values, so a real refresh sweep reports and fixes them.
- `signingAs(identity)`: one identity with an ML-DSA-65 key made with the JDK alone, configured as
  a signer and as `sealSigner`. `writtenBy(identity)` kinds, kinds naming no writer and `endorse`
  work; a kind written by anyone else fails at sealer creation, as in production.
- `RecordingStaleListener` is public and usable alone with `Bulla.builder().staleListener(...)`.
  Thread-safe; its lists are snapshots.
- No WARNING log: the module never reaches production code.
- `sealStale` takes a `Kind`, which includes a `ByteKind` held as one.

## Core and docs

Remove `Bulla.forTests()`, its WARNING and `ForTestsTest`. New `docs/testing.md`; update
`getting-started.md` §5, `operations.md`, `llms.txt`, `skills/bulla/SKILL.md`, the CHANGELOG,
`migrating-from-0.2.md`; tick the backlog item.

## Left to the builder

Key names and kids, the summary's look, the exact Javadoc.
