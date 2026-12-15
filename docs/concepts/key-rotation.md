# Key Rotation

Key rotation in Bulla is a **rewrap**: Bulla recovers the old key-wrapping key, unwraps the
data key, checks it, gets a fresh key-wrapping key from the target backend and wraps the
same data key again. Only the key layer changes. A multi-gigabyte value is never
re-encrypted to change keys, and with the [detached form](envelopes.md#forms) its body is
never even read.

That covers moving to:

- a new key in the same backend,
- a new key version,
- a different key-wrapping scheme (local → ML-KEM, for a post-quantum migration),
- a different key management service (local → AWS KMS → OpenBao Transit),
- a different set of slots (adding a disaster-recovery key, dropping a retired one).

Every rewrap, including a move between backends, is done by core. Backends never see the
data key, the context or plaintext.

## The lifecycle of a key

Keys move through states set in [configuration](../configuration.md):

| State | Seals new data | Opens old data | Reported stale |
|---|---|---|---|
| `active` (default) | If it is in `seal.keys` | Yes | No |
| `decrypt-only` | Never | Yes | Always |
| forbidden (in `forbid.keys`) | Never | Never | — |

Forbidding a key strands its data, so retire keys through `decrypt-only` first: rewrap
everything off the key, then forbid it.

```yaml
bulla:
  seal:
    keys: [ prod-aws ]          # the new key
  keys:
    prod-aws:
      alg: AWS-KMS-AES-256-GCM-SHA256
      kid: arn:aws:kms:us-east-2:111122223333:key/mrk-1234
    local-2025:
      alg: LOCAL-HKDF-SHA256
      kid: local-2025
      secret: ${BULLA_LOCAL_2025}
      state: decrypt-only       # opens, never seals; urgent-stale
```

## Stale data

When Bulla opens an envelope it reports whether the envelope is **stale**: protected
differently from what the policy says new data uses. An envelope is stale when:

- its cipher differs from the current cipher,
- the set of slots for keys configured here differs from `seal.keys`,
- any slot uses a `decrypt-only` or forbidden key, or
- an earlier key of one of this service's signer identities signed it: the identity now
  signs with another key (see [Signers](signatures.md#signers)). Values a verifier
  identity signed are never stale for their signer.

A changed `keyVersion` alone never makes data stale, and an unsigned envelope under a key
whose signatures are `optional` is not stale. The opened result says whether a rewrap or a
re-encrypt fixes it. Stale status always uses the values recovered and authenticated on
open, never header values, so editing a stored header cannot hide stale data.

The staleness report names one fix, the one for the most serious reason, but its reasons
may need more than one operation. A rewrap keeps the old signature, for example, so an
envelope stale for both its slots and its signer reports a rewrap and still needs a resign
afterwards. A reencrypt fixes every reason, but a signed envelope must be re-signed by the
identity that wrote it, so when that writer is not one of this service's signer identities
reencrypt refuses it rather than drop the signature. Open the result again to see what is
left.

The report is `Opened.staleness()`: `Current`, `Stale` with every reason (`CIPHER`,
`SLOT_SET`, `DECRYPT_ONLY_KEY`, `SIGNER`, `CONTEXT`) or `Unmeasured`.

```java
Opened<byte[]> opened = bulla.open(env, ctx);
if (opened.staleness() instanceof Staleness.Stale stale) {
  Set<Staleness.Reason> reasons = stale.reasons();
  if (reasons.contains(Staleness.Reason.CIPHER)) {
    store(bulla.reencrypt(env, ctx));
  } else if (reasons.contains(Staleness.Reason.SLOT_SET)
      || reasons.contains(Staleness.Reason.DECRYPT_ONLY_KEY)) {
    store(bulla.rewrap(env, ctx));
  } else if (reasons.contains(Staleness.Reason.SIGNER)) {
    store(bulla.resign(env, ctx));
  }
}
```

## When the data does get re-encrypted

Changing the **data cipher** changes the data layer, so it is a
[reencrypt](../operations.md#reencrypt): a new data key, new frames, new slots. Bulla
supports it the same way, through configuration, but it costs a full read and write of the
value.

## What Bulla doesn't do

Bulla doesn't create, rotate or delete keys in a KMS; that stays with your KMS tooling. It
has no read cache of unwrapped keys either: a cache would bypass KMS authorization,
revocation and audit. A bulk rewrap job is planned as an add-on module.
