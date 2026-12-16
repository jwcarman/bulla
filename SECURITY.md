# Security Policy

Bulla exists to protect sensitive data, so security reports are its highest priority.

## Project status

Bulla is pre-1.0. **The design and the code have not been independently audited**; an
outside cryptographic review is planned before 1.0. Weigh that before protecting data that
matters. The byte format is frozen at 0.1.0 (`headerVersion` 1 / `dataVersion` 1, readable
forever); the Java API may change in 0.x minor releases until 1.0.

## Verifying a release

Every artifact on Maven Central, jars and poms alike, carries a GPG signature (`.asc`). The
GitHub release carries the jars (classes, sources and javadoc for each module;
`bulla-spring-boot-starter` has no code and ships a jar and pom only), their `.asc`
signatures, and a SLSA build provenance attestation, `bulla-<version>.intoto.jsonl`, that
records which workflow built them from which commit. Each module's CycloneDX SBOM,
`<module>-<version>-cyclonedx.json`, is published next to its jar on Maven Central and on the
GitHub release, with its `.asc` signature. Provenance covers the jars only; the poms
(including `bulla-bom` and `bulla-parent`) are signed on Maven Central only.

Check a jar's provenance with the [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify),
which looks the attestation up in GitHub's attestation store:

```bash
gh attestation verify bulla-core-0.3.0.jar --repo jwcarman/bulla
```

Check a jar's or pom's GPG signature (the output shows the signing key's fingerprint):

```bash
gpg --verify bulla-core-0.3.0.jar.asc bulla-core-0.3.0.jar
```

Releases are signed with the maintainer's release key:

```
F090 A944 4C52 EE3F 59CF  0410 B0A0 CD5A 0947 944B
```

`gpg --verify` must report a good signature from exactly this fingerprint. An earlier key,
`6268 5DD0 87F8 4A30 B6E7  7BF2 0DE1 9C9D 88B8 9E43`, was revoked on 2026-12-03 as superseded and
never signed a Bulla release.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| Latest release | Yes |
| Older releases | Critical fixes on a case-by-case basis |

Every released format version stays readable forever, so fixes for reading older envelopes
are always in scope.

## What counts as a vulnerability

Anything that could let someone read, forge, alter, or misattribute protected data, or
weaken a guarantee the documentation makes. For example:

- reading data without the right key, or with the wrong context;
- an envelope, frame, header, or signature that is accepted after being changed;
- a forbidden or unconfigured key or signer, or a cipher that is not allowed, being used;
- a way to learn *which* check failed when opening an envelope (an oracle);
- key material, plaintext, or context values reaching logs, `toString`, or exceptions;
- parser inputs that exhaust memory or CPU;
- flaws in the format specification itself, not only in the code.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests,
or discussions.**

Report privately via:
- **GitHub Security Advisories**: https://github.com/jwcarman/bulla/security/advisories/new (preferred)
- **Direct contact**: @jwcarman on GitHub

Please include:
- a description of the vulnerability and its impact;
- steps or a test case to reproduce it (synthetic data only: never real keys, plaintext,
  or envelopes holding real data);
- affected versions, if known;
- whether it is publicly known;
- any workaround or mitigation you are aware of.

## Our Response Process

1. **Acknowledgment** within **3 business days**.
2. **Investigation** and validation.
3. **Fix** for critical issues within **7–14 business days** where possible, including
   guidance on rewrapping or re-encrypting affected data if the fix requires it.
4. **Disclosure** on a timeline agreed with you.
5. **Credit** in the advisory, if you want it.

## Security Commitments

- Handle all reports confidentially.
- Keep you informed throughout.
- Publish advisories with CVSS scoring where appropriate.
- Never change a released format version in place; fixes that need format changes ship as
  a new format version, and the library keeps reading the old one.
