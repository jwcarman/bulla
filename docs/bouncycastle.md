# Bouncy Castle Algorithms

The `bulla-bouncycastle` module adds algorithms the JDK lacks, on Bouncy Castle's lightweight
API (`bcprov-jdk18on`). Nothing changes until a configured key or signer names one of its ids.

```xml
<dependency>
  <groupId>org.jwcarman.bulla</groupId>
  <artifactId>bulla-bouncycastle</artifactId>
</dependency>
```

Version it with `bulla-bom`. It needs `bcprov-jdk18on` 1.87 or later: on an older one, startup
refuses any key that uses X-Wing or HQC with `key wrapper <id> is unavailable: needs
bcprov-jdk18on 1.87 or later`. A BOM that manages Bouncy Castle can bring an older one in;
Spring Cloud 2026.0.0's brings 1.86. Pin it in your own `dependencyManagement`, which wins over an
imported BOM:

```xml
<dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk18on</artifactId>
      <version>1.87</version>
    </dependency>
  </dependencies>
</dependencyManagement>
```

It registers no JCE provider and never calls
`Security.addProvider`: the JVM's providers stay exactly as they were, and Bouncy Castle is used
only inside this module. Without it on the class path, a configuration that names one of its
ids refuses startup with `alg <id> needs the module bulla-bouncycastle`.

## Which one

| Choose | When | Cost |
|---|---|---|
| [SLH-DSA](concepts/signatures.md#slh-dsa) signatures | You want the most conservative post-quantum signature: it rests only on a hash function, not on lattices. | Signatures of 7.8 to 49.9 KB. The `-s` sets sign slowly, and Bulla's startup probe of one takes about 0.4 to 0.75 s. |
| X-Wing (`X-WING-DRAFT-11-SHA256`) | You want a hybrid key wrapper that stays safe if either ML-KEM or X25519 holds. | A 1120-byte slot field; provisional. |
| HQC (`HQC-128`, `-192` or `-256-20261012-SHA256`) | You want a code-based backup KEM, so a break of lattices alone does not expose your keys. | 4.4 to 14.4 KB slot fields; provisional. |

[ML-DSA](concepts/signatures.md) and [ML-KEM](backends/ml-kem.md) stay the usual choices. Field
sizes and settings for each algorithm are in the [backends table](backends/index.md) and the
[SLH-DSA reference](concepts/signatures.md#slh-dsa).

## X-Wing keys held in a key service

An X-Wing key may name its private key with `private-key-ref` in place of `private-key`, as an
[ML-KEM key](backends/ml-kem.md) does: only decapsulation happens in the key service, sealing
still needs only the `public-key`, and the slots are ordinary X-Wing slots. Setting both is
refused, and startup decapsulates once to check the held key against the public key. Today that
means a [Cloud KMS `KEM_XWING` key version](backends/gcp-kms.md#post-quantum-keys-in-cloud-kms),
with `bulla-gcp-kms`; AWS KMS has no X-Wing, and an AWS key ARN is refused at startup.

## SLH-DSA keys held in a key service

An SLH-DSA signer may name its private key with `private-key-ref` in place of `private-key`, as
an [ML-DSA signer](configuration.md) does: the signatures are ordinary SLH-DSA, so verifiers
configure only the `public-key`, and startup signs once to check the held key against it.
Today that means a
[Cloud KMS `PQ_SIGN_SLH_DSA_SHA2_128S` key version](backends/gcp-kms.md#slh-dsa) for
`SLH-DSA-SHA2-128s`, with `bulla-gcp-kms`; Cloud KMS has no other SLH-DSA parameter set.

## Provisional algorithms

X-Wing is still an Internet-Draft and HQC is not yet FIPS 207, so both are provisional, and
their ids pin the draft or the specification's date:

- the bytes of an id never change, so its envelopes always open;
- a new id is added at the final standard: an alias if the bytes match, otherwise move with
  [rewrap](operations.md#rewrap);
- the old id keeps opening for a transition period and is removed only with notice.

FIPS 207 is expected to change HQC's bytes, so plan a rewrap for it.

## Data ciphers

The module has no extra data ciphers (AES-GCM-SIV, XChaCha20-Poly1305, AEGIS). Bulla never
reuses a nonce under a key, because every envelope has a fresh data key and counter nonces, so
they would add no security.
