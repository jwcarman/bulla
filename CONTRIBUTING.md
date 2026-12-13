# Contributing to Bulla

Thanks for your interest in contributing to Bulla! Pull requests, issues, and feedback are
welcome.

Bulla is a cryptography library whose stored format is permanent, so a few rules here are
stricter than in most projects. Please read [Format and security rules](#format-and-security-rules)
before changing anything under `bulla-core`.

## How to Contribute

### Reporting Bugs

Open an issue and include:
- a clear description of the problem;
- steps to reproduce it;
- expected and actual behavior;
- the Bulla version, Java version, and (if relevant) Spring Boot version.

Use synthetic data only. Never paste real keys, plaintext, context values, or envelopes
holding real data. **Security issues go to [SECURITY](SECURITY.md), not to issues.**

### Requesting Features

Check whether a request already exists. If not, open an issue describing the feature, why
it is useful, and a concrete use case.

### Submitting a Pull Request

1. **Fork** the repository and branch from `main`.
2. Make your changes, with tests.
3. Run the build and tests (see [Building](#building)):
   ```bash
   ./mvnw -Pci clean verify
   ```
4. Open a pull request and fill in the template, including the format and security
   checklist.

For anything larger than a small fix, open an issue first to discuss the approach.

## Building

You need JDK 25. The Maven wrapper brings its own Maven.

```bash
./mvnw clean verify          # compile, format check, unit and integration tests
./mvnw -Pci clean verify     # what CI runs: adds JaCoCo coverage, license headers,
                             # dependency analysis and enforcer rules
./mvnw spotless:apply        # fix formatting (google-java-format)
./mvnw license:format         # add missing license headers
```

The build compiles with `-Xlint:all -Werror`, so every compiler warning fails it. Coverage is
expected to stay at 100% of lines and branches in every module: after `-Pci`, each module's
report is at `<module>/target/site/jacoco/jacoco.xml`. Code that can't be reached is
restructured or removed, not left uncovered.

Fuzz targets (Jazzer) run in CI on a schedule; to run them locally:

```bash
./mvnw -B -pl bulla-core -Pfuzz test
```

### Test vectors

The vectors under `bulla-core/src/test/resources/vectors/` are generated, never edited by
hand. Every random input is derived from the vector's name and every key from a fixed seed,
so generation is deterministic:

```bash
./mvnw -pl bulla-core test -Dgroups=generate -DexcludedGroups=
```

**Byte identity:** regenerating must produce no diff (`git diff --exit-code
bulla-core/src/test/resources/vectors`) unless you deliberately changed the vector set. A
change to the bytes of an existing `open` vector is a format change, and is refused unless it
comes with a format version bump. See [Test Vectors](docs/format/vectors.md).

### The independent Python decoder

`tools/bulla-py` decodes every vector from the specification alone. Any change to the format
documentation, the specification or the vectors must keep it passing. CI runs:

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes --only-binary ':all:' -r tools/bulla-py/requirements-dev.txt
(cd tools/bulla-py && ../../.venv/bin/ruff check . && ../../.venv/bin/ruff format --check . && ../../.venv/bin/mypy .)
.venv/bin/python -m pytest tools/bulla-py
```

The decoder is written from the documents, not the Java sources: when it disagrees with Java,
fix the specification first.

### Live backend tests

The unit tests use in-memory fakes for AWS KMS and OpenBao. The build also runs end-to-end
tests against a real OpenBao in a container (Testcontainers): `OpenBaoLiveTest` in
`bulla-openbao`, and the example application's `openbao` and `vault` profiles. **The build
needs Docker**; without it those tests fail rather than skip, so CI can never pass without
running them. The AWS KMS live tests are opt-in, through environment variables.

AWS KMS ([details](docs/backends/aws-kms.md)), with credentials from the SDK's
[default credentials provider chain](https://docs.aws.amazon.com/sdk-for-java/latest/developer-guide/credentials-chain.html).
A profile using IAM Identity Center or `aws login` needs the matching SDK module on the class
path (`sso` and `ssooidc`, or `signin`); the module's tests already include `signin`:

| Variable | |
|---|---|
| `BULLA_AWS_LIVE` | `true` to enable the live tests |
| `BULLA_AWS_KEY_ARN` | a symmetric key ARN; use a multi-Region primary to also test equivalents |
| `BULLA_AWS_REPLICA_ARN` | optional: a replica of that key in another Region |

```bash
BULLA_AWS_LIVE=true BULLA_AWS_KEY_ARN=arn:aws:kms:... \
./mvnw -B -pl bulla-aws-kms -am test -Dtest=AwsKmsLiveTest -Dsurefire.failIfNoSpecifiedTests=false
```

OpenBao Transit ([details](docs/backends/openbao.md)): `OpenBaoLiveTest` starts its own
OpenBao container. To run it against a server of your own instead, set `BULLA_OPENBAO_ADDR`
(Bulla's own variables, so an ambient `BAO_ADDR` never redirects a build):

| Variable | |
|---|---|
| `BULLA_OPENBAO_ADDR` | the server, such as `http://127.0.0.1:8200`; unset, the test starts a container |
| `BULLA_OPENBAO_TOKEN` | a token allowed to use the Transit key (required with `BULLA_OPENBAO_ADDR`) |
| `BULLA_OPENBAO_KEY` | optional: the Transit key on the `transit` mount; default `bulla` |
| `BULLA_OPENBAO_ROLE_ID`, `BULLA_OPENBAO_SECRET_ID` | optional: an AppRole for the AppRole test |

```bash
./mvnw -B -pl bulla-openbao -am test -Dtest=OpenBaoLiveTest -Dsurefire.failIfNoSpecifiedTests=false
```

## Format and security rules

- **The byte format is permanent.** The format is frozen for `headerVersion` 1 /
  `dataVersion` 1. Never change how a released format version is written or read. Any
  change to layouts, labels, derivations, or limits needs a format version bump
  (`headerVersion` for the header and key layer, `dataVersion` for the data layer), and
  every older version must keep reading.
- **Format changes are called out.** A pull request that changes the format adds a
  CHANGELOG entry that says so and names the new format version, in its own section.
- **Test vectors are the contract.** Format changes come with new published test vectors;
  existing vectors never change.
- **Built-in ids are fixed.** The built-in data ciphers and signature schemes keep their ids
  forever. New algorithms come as add-ons through the `DataCipher`, `SignatureScheme` and
  `KeyWrapper` SPIs, each with its own id, and are never used until configuration allows
  them.
- **No secrets in output.** Key material, plaintext, and context values must never reach
  logs, `toString`, or exception messages.
- **One failure for every check.** Opening an envelope fails with the same generic
  exception whichever check failed. Don't add detail that tells an attacker which step
  rejected the input.
- **No hand-rolled primitives.** Use the JDK's implementations of AES-GCM,
  ChaCha20-Poly1305, HKDF, ML-KEM, and ML-DSA.

## GitHub Actions workflows

Every workflow under `.github/workflows/` follows the same rules (OpenSSF Scorecard checks
most of them):

- **License header** at the top, like every other source file.
- **Actions pinned by full commit SHA**, with the version in a comment:
  `uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1`. Resolve a tag
  with `git ls-remote https://github.com/<owner>/<repo> refs/tags/<tag> 'refs/tags/<tag>^{}'`
  (for an annotated tag, the `^{}` line is the commit). No exceptions.
- **Least privilege:** `permissions: contents: read` at the top level, and each job asks only
  for what it needs, with a comment saying why (`id-token: write` for OIDC,
  `attestations: write` to store a provenance attestation, `contents: write` to upload
  release assets).
- **No untrusted input in `run:` scripts:** pass values such as a release tag through `env:`.
- **Only the release secrets** `GPG_SIGNING_KEY`, `GPG_SIGNING_KEY_PASSWORD`,
  `CENTRAL_TOKEN_USERNAME` and `CENTRAL_TOKEN_PASSWORD`, in the publish workflow. SonarQube
  Cloud uses OIDC, with no token.
- **Lint** with [`actionlint`](https://github.com/rhysd/actionlint) before committing.

A release is cut by creating a GitHub release from `main` whose tag is the version, a plain
`MAJOR.MINOR.PATCH` such as `0.1.0` (any other tag is refused). The publish workflow sets
that version, deploys to Maven Central with the `release` profile, attests the jars' build
provenance, and attaches the signed jars and the provenance to the release.

Only `bulla-parent`, `bulla-bom` and the library modules are published; the examples never
are. The `excludeArtifacts` list in the root pom's `release` profile keeps them out of the
Central bundle, so a new example module must be added there (and to `examples/pom.xml`);
`ExamplesExcludedFromReleaseTest` in `examples/spring-boot` fails the build if it is not.
Before uploading, the publish workflow stages the bundle and runs
`.github/scripts/check-bundle.sh` on it, which allows only the published artifacts and names
any other entry; CI runs the same check on every push and pull request, at a throwaway
version. A new published module must be added to that script's `ALLOWED` list. To run the
check locally, in a scratch copy since `versions:set` rewrites every pom (a `SNAPSHOT` build
stages no bundle):

```bash
git worktree add ../bulla-bundle-check HEAD && cd ../bulla-bundle-check
./mvnw -B versions:set -DnewVersion=0.1.0 -DgenerateBackupPoms=false
./mvnw -B -P release deploy -DskipUpload=true -DskipTests -Dgpg.skip
.github/scripts/check-bundle.sh target/central-publishing/central-bundle.zip 0.1.0
```

## Code Style and Conventions

- **Java 25+.** Use modern Java judiciously; prefer clarity.
- **Formatting:** Google Java Format, enforced by Spotless.
- **License headers:** Apache 2.0 headers on all source files.
- **No `@SuppressWarnings`**, `//NOSONAR` or other suppression. Fix the underlying issue.
- **No star imports**, static ones included, and no fully-qualified type names in code.
- **Tests:** JUnit 5 and AssertJ, `snake_case` method names with
  `@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)`, and a `@Nested`
  class per behaviour. Test sources are ASCII apart from the license header.

### SonarQube Cloud rules contributors trip on

CI analyzes every pull request on SonarQube Cloud. These come up most often:

- **S5778:** an `assertThatThrownBy` or `assertThrows` lambda holds exactly one call that can
  throw. Build its arguments before the lambda.
- **S5976:** tests that differ only in their inputs become one `@ParameterizedTest`.
- **S1144:** no unused private methods, fields or constructors.
- **S3776:** keep cognitive complexity low; extract methods instead of nesting.
- **S5838:** use AssertJ's dedicated assertions, such as `hasToString(x)` rather than
  `assertThat(a.toString()).isEqualTo(x)`.
- **S6206 / S6218:** a class that could be a record is one, and a record with an array
  component overrides `equals`, `hashCode` and `toString` by content (never printing secrets).
- **S2119:** one shared `static final SecureRandom`, never a new one per call.
- **S7467:** unused catch or pattern variables are `_`.
- **S2093:** try-with-resources for anything closeable.

### Commit Messages

Follow conventional commit format:
- `feat: add GCP KMS key wrapper`
- `fix: refuse trailing bytes after the final frame`
- `docs: explain rewrap versus re-encrypt`
- `test: add tamper vectors for detached headers`
- `refactor: extract the header parser`

## Community Standards

By participating, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

## License

By contributing, you agree that your contributions will be licensed under the Apache
License 2.0.
