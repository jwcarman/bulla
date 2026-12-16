# Bulla backlog

Open follow-ups collected from the v1 review rounds, the 0.2.0 design and later decisions,
each checked against the code on 2026-12-13. This is a working list for maintainers, not part
of the documentation site.

How to use it: tick an item when it is done, then delete it in the same or a later commit.
Add new deferred findings here rather than in a scratch ledger. `file:line` references were
correct when written; search for the name if the code has moved.

## Open decisions

- [ ] Schedule deletion of the test KMS key `mrk-20ed727b…` in us-east-2. Task 25 live run
- [ ] Scorecard process alerts CodeReview, Maintained and BranchProtection are still open. Task 23 ledger
- [ ] Roadmap: a per-family provider-override hook, plus HKDF and RNG seams. Planned for 0.2.0 but not in it: the approved 0.2.0 design lists provider overrides as out of scope. BC-FIPS spike
- [ ] 0.4.0: `bulla-bouncycastle-fips`, FIPS 140-3 support on BC-FIPS, with the core seams it needs (provider routing for RNG, HKDF, HMAC, AES-GCM, ML-KEM, ML-DSA). Design under way, branch `claude/fips-6e24cf`. BC-FIPS spike
- [x] Move `Bulla.forTests()` out of core into a test SDK (`bulla-test`, test scope: zero-config Bulla, a signing test kit for `writtenBy` kinds and `endorse`, stale values for sweeps, a recording `StaleListener`). Must land before 0.3.0 is released, so `forTests()` never ships in core. Decided 2026-12-15
- [ ] A `module-info` exporting only `org.jwcarman.bulla`, `.refresh`, `.error`, `.config` and `.spi`, which would also hide `internal.ErrorAccess`. Before 1.0. Revision 8 final review

## Later / someday

- [ ] bulla-hibernate: searchable sealed fields through an opt-in blind index (`@Sealed(searchable = true)`: a second column with an HMAC of the normalized value under its own key, purpose and tenant in the input); sweeping Envers `_AUD` tables; `previously` for a sealed field's purpose or binding, so a rename doesn't need a migration; `byte[]` fields and custom `ValueCodec`s; audited entities with composite ids; stateless sessions and Jakarta Data; lazily loaded basic attributes under bytecode enhancement (unverified); EclipseLink.

- [ ] Extra data ciphers `AES-256-GCM-SIV-SHA256`, `XChaCha20-Poly1305-SHA256` and `AEGIS-256-SHA256` in `bulla-bouncycastle`, only when someone needs one: Bulla's fresh DEK and counter nonces already rule out nonce reuse. AEGIS also waits for Bouncy Castle or the JDK to ship it; checked 2026-12-13, neither bcprov 1.86 nor 1.87 nor bc-java `main` has an AEGIS engine. The module hint in `Algorithms` would then gain the cipher ids, in the `known()` path of `BullaBuilder`.
- [ ] Move `bulla-openbao` onto Spring Vault (`spring-vault-core`) instead of its in-tree client. The package `org.jwcarman.bulla.openbao.client` (`OpenBaoClient`, `Auth`, `Transit`) is the seam: it depends on nothing else in Bulla, so Spring Vault would replace it behind `OpenBaoClient` or become a second implementation of it. Neither OpenBao nor HashiCorp Vault ships an official Java SDK, and Spring Vault is the de facto client, with token, AppRole and Kubernetes auth plus session management. Keep the module name, the `OPENBAO-*` ids, the `bulla.openbao` settings with their `BAO_*` fallbacks and `OpenBaoKeyHolder`, so users see no change. Check Spring Vault's current OpenBao compatibility first, and keep the Testcontainers OpenBao test as the proof. The cost is a Spring Framework dependency (spring-core, spring-web) for plain-Java users. The docs should then say the module also works with HashiCorp Vault Transit. (Deferred 2026-12-14.)

- [ ] OpenBao-held ML-KEM keys, waiting on OpenBao Transit ML-KEM (RFC openbao/openbao#4174, merged 2026-10-03, not yet implemented). `OpenBaoKeyHolder.decapsulate` would then call Transit, as the AWS and Cloud KMS holders do.

Code:

- [ ] A rewrap can exceed the 512 KiB header cap after KWKs are issued; it is refused only at encode (`Engine.java:1036`, `HeaderCodec.java:64`). Task 14 review
- [x] A large value whose header is stored apart from its body had no way to be endorsed, moved to another context, re-encrypted or re-signed. Resolved in revision 8: the streamed `endorse` and `refreshBody` handle it. Task 15 ledger
- [x] The `canOpen` guard replaces a wrapper's `ConfigurationException` message with "validation failed" (`BullaBuilder.java:399-404`). Task 26a review. Fixed 2026-12-15: a wrapper's own `ConfigurationException` keeps its message.
- [x] The forbidden-signer message: the open-only refusal says a signer "must be configured" even when one is configured but forbidden (`BullaBuilder.java:425`). Task 26a review. Fixed 2026-12-15: it now says every configured verifier key is forbidden.
- [x] `examples/agility` `MigrationTest.every_record_opens_with_openbao_forbidden` fails intermittently: `POST /records` gets 404, which the app never returns, so something else answered (port clash with the test's own OpenBao container is the guess). Seen twice in revision 8 work. Fixed 2026-12-15: the test app binds 127.0.0.1, the address the client calls, so its random port can't coincide with one Docker forwards there.
- [ ] Split `Engine.java` (~1,850 lines); `BodyRewrite` can leak a key if its constructor throws (OOM only). Revision 8 Task 4
- [ ] `Containers.parseHeaderPrefix(in, true)` (the `requireEnd` branch) is reached only from tests; collapse it. Revision 8 final review
- [ ] A stored header given the raw rest of an envelope fails while parsing the body prefix, before any key: that refusal could name the fix cheaply. Revision 8 final review
- [ ] Tests: wipe of the plaintext when a `BodyReader` throws; raw-body `openBody` tamper outside `FuzzChecks`; a streamed `Replaced` with leftovers; the forged-signature test should assert empty output, not `doesNotContain`; a fresh-classloader test of the `ErrorAccess` hijack path; `ExceptionsTest` covers public constructors only; `warns_once_per_call` should assert exactly one. Revision 8 Tasks 1, 4, 5, 6, 9
- [ ] Small cleanups: `headerOf` unwraps a caller's own `UncheckedIOException`; stray discarded `.value()` calls in migrated tests; `Header.fromBytes` copies but `Body.fromBytes` does not (safe). Revision 8 Tasks 1, 2, 5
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
