# bulla-test Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship `bulla-test` (zero-config kit, signing kit, stale values, recording listener) and
remove `Bulla.forTests()` from core.

**Architecture:** `TestBulla` owns two random local keys (current, retired) and an optional
ML-DSA-65 signer, and builds two `Bulla`s from them: the public one, which seals with the current
key and holds the retired one `DECRYPT_ONLY`, and a hidden one with the retired key active, which
seals stale values. `RecordingStaleListener` is wired into the public one.

**Tech Stack:** Java 25, Maven, JUnit 5, AssertJ; JDK `KeyPairGenerator("ML-DSA-65")`.

**Spec:** `docs/superpowers/specs/2026-12-15-bulla-test-design.md`

## Global Constraints

- Package `org.jwcarman.bulla.test`; artifact `bulla-test`; depends only on `bulla-core`.
- No suppressed warnings, no star imports, no fully-qualified type names in code.
- Tests: `@DisplayNameGeneration(ReplaceUnderscores)`, `@Nested`, snake_case names.
- License header on every new file (`./mvnw -Plicense validate`).
- Deployment name `test`. Key names `current`, `retired`; kids random per kit (`test-<uuid>`).

## Review Focus

1. Two kits never open each other's envelopes (each kit has its own random keys).
2. `sealStale` with a `writtenBy` kind on a signing kit: the stale value is signed by the same
   identity and opens with `Provenance.Signed`.
3. A refresh of a stale value yields `Replaced` whose replacement opens `Current`.
4. `RecordingStaleListener` snapshots don't change after later reads; `clear()` empties both lists.
5. `sealStale` on a kit called with a `writtenBy` kind naming another identity throws
   `ConfigurationException`, as the public sealer would.

---

### Task 1: Module and `RecordingStaleListener`

**Files:**
- Create: `bulla-test/pom.xml` (pattern of `bulla-bouncycastle/pom.xml`; `module.name`
  `org.jwcarman.bulla.test`; deps `bulla-core`, test junit/assertj)
- Modify: `pom.xml` (module after `bulla-bouncycastle`), `bulla-bom/pom.xml`
- Create: `bulla-test/src/main/java/org/jwcarman/bulla/test/RecordingStaleListener.java`,
  `package-info.java`
- Test: `bulla-test/src/test/java/org/jwcarman/bulla/test/RecordingStaleListenerTest.java`

**Produces:** `public final class RecordingStaleListener implements StaleListener` with
`List<StaleRead> staleReads()`, `List<RefreshLeftover> refreshLeftovers()`, `void clear()`.
Backed by `CopyOnWriteArrayList`; accessors return `List.copyOf`.

- [ ] Tests: `records_stale_reads_in_order`, `records_refresh_leftovers`,
  `returns_snapshots`, `clear_forgets_everything`, `starts_empty`.
- [ ] Run `./mvnw -B -pl bulla-test -am test` → FAIL; implement; → PASS; commit.

### Task 2: `TestBulla.create()` and `bulla()`

**Files:** Create `TestBulla.java`; Test `TestBullaTest.java`.

**Produces:** `public final class TestBulla` with `static TestBulla create()`,
`Bulla bulla()`, `RecordingStaleListener staleListener()`.

- [ ] Tests (nested `Create`): `seals_and_opens_with_no_configuration`,
  `bulla_returns_the_same_instance`, `reports_the_test_deployment`,
  `each_kit_has_its_own_keys` (other kit's opener → `RefusedException`),
  `opens_unsigned`.
- [ ] Implement: 32 random bytes per key (wipe after base64), keys `current` ACTIVE and
  `retired` `withState(DECRYPT_ONLY)`, `sealKeys("current")`, `staleListener(recorder)`.
- [ ] Run → PASS; commit.

### Task 3: `sealStale`

**Produces:** `<R, V> Envelope sealStale(Kind<R, V> kind, R ref, V value)`.

- [ ] Tests (nested `Seal_stale`): `opens_stale_with_a_decrypt_only_key` (reasons contain
  `DECRYPT_ONLY_KEY`), `reports_the_stale_read_to_the_listener`,
  `a_refresh_replaces_it_with_a_current_value`, `byte_kinds_work`.
- [ ] Implement: hidden `Bulla` built with `retired` ACTIVE only (same secret), same signer, no
  listener (`StaleListener.ignore()`); `sealStale` = `hidden.sealer(kind).seal(ref, value)`.
- [ ] Run → PASS; commit.

### Task 4: `TestBulla.signingAs(identity)`

**Produces:** `static TestBulla signingAs(String identity)`.

- [ ] Tests (nested `Signing_as`): `writes_written_by_kinds_signed`
  (`Provenance.Signed` with identity), `signs_kinds_naming_no_writer`,
  `refuses_kinds_written_by_someone_else`, `endorses`, `seals_stale_values_signed`,
  `refuses_a_null_identity`.
- [ ] Implement: `KeyPairGenerator.getInstance("ML-DSA-65")`; raw public key = X.509 encoding
  minus its 22-byte prefix; seed = last 32 bytes of the PKCS#8 encoding (as
  `ConfigFixtures`); `IdentityKey.signing(<identity>-test-sid, "ML-DSA-65", pub, seed)`;
  `signer(...)` and `sealSigner(identity)` on both `Bulla`s. Wipe the seed copy.
- [ ] Run → PASS; commit.

### Task 5: Remove `Bulla.forTests()` from core

- [ ] Delete `forTests()`, `TEST_KEY_BYTES`, now-unused imports, `ForTestsTest.java`.
- [ ] Grep the repo (`examples/`, other modules) for `forTests` and move users to `bulla-test`.
- [ ] `./mvnw -B verify` → PASS; commit.

### Task 6: Docs

- [ ] New `docs/testing.md` (in `mkdocs.yml` nav); rewrite `getting-started.md` §5 to point at
  it; fix `operations.md`, `README.md`, `llms.txt`, `skills/bulla/SKILL.md`, `CHANGELOG.md`
  (Unreleased: added `bulla-test`, removed `forTests`), `docs/migrating-from-0.2.md`; tick
  `docs/BACKLOG.md`.
- [ ] `mkdocs build --strict`, `./mvnw -B -Plicense validate`, `./mvnw -B verify` → PASS; commit;
  push; open PR against `kinds-api`.
