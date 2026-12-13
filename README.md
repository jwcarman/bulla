# Bulla

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

**Envelope encryption you can change.** Bulla is a crypto-agility library for Java:
algorithms, keys, KEMs and key management services change by configuration, and changing
anything about keys never re-encrypts your data.

> [!WARNING]
> Bulla is in design. There is no release and no code yet, and nothing here is ready to
> protect real data. The design is in
> [docs/superpowers/specs/2026-12-12-bulla-design.md](docs/superpowers/specs/2026-12-12-bulla-design.md).

## Why

Cryptography around stored data changes over its lifetime: algorithms get deprecated or
broken (post-quantum migration is the current example), keys get rotated or compromised,
and organizations move between key management services. Bulla makes each of those a
configuration change:

- **Every envelope describes itself.** It records its data cipher, key-wrapping scheme,
  key and signer, so old and new data live side by side and inventory needs no keys.
- **Key changes are rewraps.** Moving to a new key, KEM or KMS rewrites only the small
  key layer. A multi-gigabyte value is never re-encrypted to change keys.
- **Policy, not code.** Configuration says what new data uses, what old data may still use
  (and is reported stale), and what is refused.
- **Safe by default.** A fresh data key per value, key commitment, framed streaming with
  truncation detection, context binding, optional writer signatures for post-quantum KEMs,
  and one generic error for every failed check.

## The name

A *bulla* is a Mesopotamian clay envelope from around 3500 BC: tokens sealed inside a
hollow clay ball, with marks on the outside saying what was inside. It is the oldest known
self-describing envelope.

## Planned modules

| Module | What it is |
|---|---|
| `bulla-core` | The envelope format, data ciphers (AES-256-GCM, ChaCha20-Poly1305), streaming, policy, local keys, ML-KEM, ML-DSA writer signatures. No dependencies beyond the JDK. |
| `bulla-aws-kms` | AWS KMS key wrapping. |
| `bulla-autoconfigure`, `bulla-spring-boot-starter` | Spring Boot support: backends switch on by being on the classpath. |
| `bulla-bom` | Version alignment. |

JPA support and further key management services (GCP, Azure, Vault) are planned as add-on
modules.

## Requirements

- Java 25+
- Spring Boot 4.x, only if you use the starter

## Contributing

See [CONTRIBUTING](CONTRIBUTING.md). Report security issues privately, as described in
[SECURITY](SECURITY.md).

## License

[Apache License 2.0](LICENSE)
