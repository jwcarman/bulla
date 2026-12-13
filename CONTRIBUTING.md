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
3. Run the build and tests:
   ```bash
   ./mvnw clean verify
   ```
4. Open a pull request and fill in the template, including the format and security
   checklist.

For anything larger than a small fix, open an issue first to discuss the approach.

## Format and security rules

- **The byte format is permanent.** Never change how a released format version is written
  or read. Any change to layouts, labels, derivations, or limits is a new format version,
  and every older version must keep reading.
- **Test vectors are the contract.** Format changes come with new published test vectors;
  existing vectors never change.
- **The data-cipher list is closed.** New ciphers are added by the maintainers with fixed
  ids and test vectors, not through an extension point.
- **No secrets in output.** Key material, plaintext, and context values must never reach
  logs, `toString`, or exception messages.
- **One failure for every check.** Opening an envelope fails with the same generic
  exception whichever check failed. Don't add detail that tells an attacker which step
  rejected the input.
- **No hand-rolled primitives.** Use the JDK's implementations of AES-GCM,
  ChaCha20-Poly1305, HKDF, ML-KEM, and ML-DSA.

## Code Style and Conventions

- **Java 25+.** Use modern Java judiciously; prefer clarity.
- **Formatting:** Google Java Format, enforced by Spotless.
- **License headers:** Apache 2.0 headers on all source files.
- **No `@SuppressWarnings`.** Fix the underlying issue.
- **No star imports.**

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
