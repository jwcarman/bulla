# Bulla backlog

Open follow-ups collected from the v1 review rounds, the 0.2.0 design and later decisions,
each checked against the code on 2026-12-13. This is a working list for maintainers, not part
of the documentation site.

How to use it: tick an item when it is done, then delete it in the same or a later commit.
Add new deferred findings here rather than in a scratch ledger. `file:line` references were
correct when written; search for the name if the code has moved.

## Before 0.1.0

Release blockers, and anything that is costly to change once 0.1.0 is out.

- [x] Watch the first run of the release workflow: 0.1.0 published 2026-12-13. Central has all 7 artifacts and no example module; the GitHub release has 27 files (jars, `.asc` signatures, provenance), and `gh attestation verify` passes.

## Open decisions

- [x] Approve cutting 0.1.0 (2026-12-13).
- [x] AWS multi-Region live test: passed 2026-12-13 against a real us-east-2 primary and us-west-2 replica (3 tests, 0 skipped). Keys scheduled for deletion.
- [ ] Schedule deletion of the test KMS key `mrk-20ed727b…` in us-east-2. Task 25 live run
- [x] `-Xlint:all,-processing` stays for the autoconfigure main compile: the Spring Boot annotation processors are worth it (2026-12-13).
- [x] SPI defaults approved (2026-12-13): `canOpen` true and `checkAvailable` no-op stay; `describe` defaults to empty (Task 30).
- [ ] Scorecard process alerts CodeReview, Maintained and BranchProtection are still open. Task 23 ledger
- [x] Docker (Testcontainers) stays required for builds (2026-12-13).
- [ ] Roadmap: a per-family provider-override hook, plus HKDF and RNG seams. Planned for 0.2.0 but not in it: the approved 0.2.0 design lists provider overrides as out of scope. BC-FIPS spike
- [ ] Roadmap: `bulla-bouncycastle-fips` in 0.3.0, once BC-FIPS ships certified PQC. BC-FIPS spike
- [x] Roadmap: a PKCS#11 HSM backend: `bulla-pkcs11` in 0.2.0.

## 0.2.0

From `docs/superpowers/specs/2026-12-13-bulla-0.2.0-algorithms-design.md` (approved).

- [x] CNSA 2.0 suites in core: `AES-256-GCM-SHA384`, `ML-KEM-1024-SHA384`, `LOCAL-HKDF-SHA384`, and the documented profile with `ML-DSA-87`. Design §4
- [x] `bulla-bouncycastle` module on BC's lightweight API (`bcprov-jdk18on` 1.87), with no `Security.addProvider` call. Design §1
- [x] SLH-DSA signatures, all 12 parameter sets, in `bulla-bouncycastle`, tested against NIST ACVP vectors; the deterministic ACVP sigGen cases double as the golden-output test for Bouncy Castle upgrades. Design §1
- Data ciphers AES-256-GCM-SIV-SHA256, XChaCha20-Poly1305-SHA256 and AEGIS-256-SHA256: **dropped from 0.2.0** (2026-12-13). Every envelope has a fresh DEK and counter nonces, so a nonce never repeats and they would add no security. The ids stay reserved; see "Later / someday".
- [x] X-Wing key wrapper on BC's X-Wing, `X-WING-DRAFT-11-SHA256`: bcprov 1.87 passes draft-connolly-cfrg-xwing-kem-11's test vectors (the latest revision; -06 to -11 share the same vectors). Design §2
- [x] HQC key wrappers (HQC-128/192/256) on BC's HQC, `HQC-<level>-20261012-SHA256`: bcprov 1.87 passes the HQC team's v5.1.0 KATs for the specification of 2026-10-12 (no FIPS 207 draft exists yet). Provisional. Added 2026-12-13
- [x] AWS KMS-held ML-KEM and ML-DSA keys. Design §3; also held keys in Cloud KMS (ML-KEM, X-Wing, ML-DSA, SLH-DSA-SHA2-128s) and OpenBao (ML-DSA).
- [x] Google Cloud KMS, Azure Key Vault and PKCS#11 modules, with `-SHA384` ids for every key service.
- [x] Python decoder interop for the new algorithms: `cryptography` 51 has no SLH-DSA, X-Wing or HQC, so the decoder skips the module's vectors and `tools/bulla-py/README.md` lists the gaps. Design, "Also required"
- [x] A backends docs page, `docs/bouncycastle.md`, saying when to choose each. Design, "Also required"
- [x] SHA-384 test vectors and Python decoder entries with the first SHA-384 slot and data suites. Hash-suite review M7

## 0.3.0

- [ ] `examples/agility`, the rotation and crypto-agility walk-through, ending with a KMS-to-KMS migration step. **Planned for 0.3.0.** Moved past 0.1.0 (2026-12-13) because the CLI example already demonstrates agility; four key-service backends (AWS KMS, Google Cloud KMS, Azure Key Vault, OpenBao) now exist to migrate between.
- [ ] A library CBOM. **Planned for 0.3.0.** Move the CycloneDX 1.6 CBOM generation out of `examples/cli` (`Cbom.java`, `InventoryCommands.java`) into the library, as a runtime inventory of a configured `Bulla`. CNSA 2.0 migration audits ask for exactly this inventory.
  - Contents: what is configured and in use: data ciphers, suite hashes, key-wrapping algorithms, signature schemes, and each key's custody (local, AWS, GCP, Azure, OpenBao, HSM). Optionally a summary of what stored envelopes use, as the CLI's `cbom` command does.
  - Plain Java: `Bulla.cbom()` provides the data. Core has no JSON dependency, so the design decides where the JSON writing lives (hand-written in core, or in autoconfigure).
  - Actuator: a `cbom` selector on the existing `bulla` endpoint (`/actuator/bulla/cbom`), not a new endpoint, mirroring Spring Boot's own `sbom` endpoint. It serves `Bulla.cbom()` as `application/vnd.cyclonedx+json`, CycloneDX 1.6.
  - Safe by default: exposed only under the normal actuator rules; never key material; key references (ARNs, Key Vault URLs, OpenBao paths) left out unless the user opts in.
  - Folds in the old CLI CBOM fix: list the slot wrap's AES-256-GCM as itself, not as the cipher id `AES-256-GCM-SHA256`, and stop calling HMAC-SHA256 part of every envelope once a SHA-384 suite exists. Hash-suite review M6

## Later / someday

- [ ] Extra data ciphers `AES-256-GCM-SIV-SHA256`, `XChaCha20-Poly1305-SHA256` and `AEGIS-256-SHA256` in `bulla-bouncycastle`, only when someone needs one: Bulla's fresh DEK and counter nonces already rule out nonce reuse. AEGIS also waits for Bouncy Castle or the JDK to ship it; checked 2026-12-13, neither bcprov 1.86 nor 1.87 nor bc-java `main` has an AEGIS engine. The module hint in `Algorithms` would then gain the cipher ids, in the `known()` path of `BullaBuilder`.
- [ ] Move `bulla-openbao` onto Spring Vault (`spring-vault-core`) instead of its in-tree client. The package `org.jwcarman.bulla.openbao.client` (`OpenBaoClient`, `Auth`, `Transit`) is the seam: it depends on nothing else in Bulla, so Spring Vault would replace it behind `OpenBaoClient` or become a second implementation of it. Neither OpenBao nor HashiCorp Vault ships an official Java SDK, and Spring Vault is the de facto client, with token, AppRole and Kubernetes auth plus session management. Keep the module name, the `OPENBAO-*` ids, the `bulla.openbao` settings with their `BAO_*` fallbacks and `OpenBaoKeyHolder`, so users see no change. Check Spring Vault's current OpenBao compatibility first, and keep the Testcontainers OpenBao test as the proof. The cost is a Spring Framework dependency (spring-core, spring-web) for plain-Java users. The docs should then say the module also works with HashiCorp Vault Transit. (Deferred 2026-12-14.)

- [ ] OpenBao-held ML-KEM keys, waiting on OpenBao Transit ML-KEM (RFC openbao/openbao#4174, merged 2026-10-03, not yet implemented). `OpenBaoKeyHolder.decapsulate` would then call Transit, as the AWS and Cloud KMS holders do.

Code:

- [ ] A rewrap can exceed the 512 KiB header cap after KWKs are issued; it is refused only at encode (`Engine.java:1036`, `HeaderCodec.java:64`). Task 14 review
- [ ] Large detached envelopes have no attest path; recontext, reencrypt and resign are attached-only too (`Bulla.java:543,585`, `operations.md:38`). Task 15 ledger
- [ ] The `canOpen` guard replaces a wrapper's `BullaConfigurationException` message with "validation failed" (`BullaBuilder.java:399-404`). Task 26a review
- [ ] The forbidden-signer message: the open-only refusal says a signer "must be configured" even when one is configured but forbidden (`BullaBuilder.java:425`). Task 26a review
- [ ] `Opened` imports internal `Policy` for its refusal text; revisit with a module-info (`Opened.java:21`). Task 26a review
- [ ] `Handoff` catches `RuntimeException` but not `Error` (`Handoff.java:38`). Task 13 review
- [ ] An unchecked exception from the source does not poison `FramingInputStream`; it fails closed (`FramingInputStream.java:176`). Recheck after 26f. Task 13 review
- [ ] `Containers.readExactly` spins if a stream keeps returning 0 (`Containers.java:147`). Task 5 review
- [ ] The "is unknown" error doesn't list add-on classes whose id could not be read (`BullaBuilder.java:62`). Task 12b fix round 2
- [ ] `FrameSealer.dataAAD` doesn't check the nonce-prefix and commit lengths (`FrameSealer.java:34`). Task 4 review
- [ ] `EK_LENGTH` is defined three times (`SlotCrypto.java:37`, `Engine.java:121`, `Slot.java:28`). Task 5 review
- [ ] `Header.bytesBeforeMac` Javadoc should say that it doesn't validate (`Header.java:47`). Task 5 review
- [ ] The LOCAL wrapper reads the salt twice on recover (`LocalHkdfKeyWrapper.java:92,113`). Task 8 review
- [ ] LOCAL wrapper Javadoc: the JDK KDF keeps a copy of the IKM that can't be wiped (`LocalHkdfKeyWrapper.java:36`). Task 8 review
- [ ] `ByteWriter.bytes16` and `bytes8` check the range twice (`ByteWriter.java:78,95`). Task 1 review
- [ ] `ByteReader` clones its whole input; a perf note (`ByteReader.java:28`). Task 1 review
- [ ] `MlKemKeyWrapper` wipes the public `kemct` for no reason (`MlKemKeyWrapper.java:173`). Task 9 review
- [ ] `DataKeys.zeroed()` is a test hook in main code (`DataKeys.java:126`). Task 3 review
- [ ] OpenBao Kubernetes login is tested only against a fake. Task 20 concerns
- [ ] OpenBao addresses with a path prefix (reverse proxy) are refused; support them? Task 20 concerns
- [ ] OpenBao: missing-key detection on decrypt depends on OpenBao's error text, and a rewording degrades it to the generic failure. Task 20 concerns

Tests:

- [ ] `ContextTest`: no two-entry byte layout, no `none().toString()`, and no 33 entries through varargs. Task 2 review
- [ ] `ByteReaderTest`: no `str16` invalid-UTF-8 or overlong-length case. Task 1 review
- [ ] `ByteWriterTest.toByteArray_returns_a_copy` mixes camelCase into the name (`ByteWriterTest.java:163`). Task 1 review
- [ ] `HeaderCodecTest`: corruption that still parses doesn't assert re-encode equals input (`:446,459`). Task 5 review
- [ ] `TextFormTest` has no `@Nested` grouping (`TextFormTest.java:28`). Task 5 review
- [ ] Stream-level refusal tests lack "empty final after frame 0" and "dropped full-length final" (`FramingStreamsTest.java:185`). Task 4 review
- [ ] `FramesTest` "largest array that fits" uses a magic number, not the exact boundary (`FramesTest.java:112`). Task 4 review
- [ ] The `seq` helper exists three times; `HeaderMacTest` has a redundant `hdrKey` alias and asserts the message once (`HeaderMacTest.java:49`). Task 7 review
- [ ] LOCAL wrapper "accepted" tests assert their setup, not the wrapper (`LocalHkdfKeyWrapperTest.java:138,187`). Task 8 review
- [ ] `MlKemKeyWrapperTest` hard-codes `expandedHeaderHex` (`MlKemKeyWrapperTest.java:83`). Task 9 review
- [ ] `SigInputTest` never varies `dataVersion` (`SigInputTest.java:63`). Task 10 review
- [ ] `ConstantTime` has no direct test. Task 3 review
- [ ] Java vector tests don't assert `fails-at`; only the Python decoder does. Task 17 review
- [ ] The Python decoder doesn't reproduce ML-DSA signing; `cryptography` has no deterministic mode. Task 22 concerns
- [ ] `SummaryCapture` is duplicated in the aws-kms and openbao tests, because core has no test-jar. Task 26d concerns

Examples, docs and build:

- [ ] The `ReadmeTest` inline-code regex skips commands that wrap across lines (`ReadmeTest.java:45`). Task 26b review
- [ ] `listens_on_the_loopback_address_only` claims more than it checks (`ProfilesTest.java:174`). Task 26b review
- [ ] Example `vault` profile: fail-fast doesn't catch a missing KV secret; add a startup check? (`application-vault.yml:31`). Task 26b concerns
- [ ] The Java snippets in `getting-started.md` were compiled once but are not test-run (`getting-started.md:148,165`). Task 23b; final fix I5
- [ ] The Spring Cloud AWS snippet targets Boot 4.0.x; revisit at 4.3.0 GA (`secrets.md:140`). Task 25 concerns
- [ ] The example pins `jackson-annotations` 2.23; drop the pin once Boot manages 2.23+ (`examples/spring-boot/pom.xml:50`). Task 25 concerns
- [ ] The Ryuk image pin in both `testcontainers.properties` files must be bumped by hand with Testcontainers. Task 25 concerns
- [ ] The example's dependency-analyze gate uses wildcard ignores, not an explicit list. Task 24 concerns
- [ ] Sonar: S3051 at `DemoKeys.java:101` and S1845 at `EnvelopeView.java:51` (examples/spring-boot). SonarCloud, 2026-12-13

## In progress

- [x] Task 26f follow-up, M1–M11: done (`8247d8c`, `d2343f1`).
- [x] Task 28: `examples/cli`: done (`b00a41d` and fix rounds).
