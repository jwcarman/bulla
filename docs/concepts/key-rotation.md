# Key Rotation

Key rotation in Bulla is a **rewrap**: Bulla recovers the old key-wrapping key, unwraps the
data key, checks it, gets a fresh key-wrapping key from the target backend and wraps the
same data key again. Only the key layer changes. A multi-gigabyte value is never
re-encrypted to change keys, and with the [header stored apart](envelopes.md#header-and-body)
from its body, the body is never even read.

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

Forbidding a key strands its data, so retire keys through `decrypt-only` first: refresh
everything off the key, then forbid it.

```yaml
bulla:
  seal:
    keys:
      - prod-aws                # the new key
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

When Bulla opens a value it measures whether the value is **stale**: protected differently from
what the policy says new data uses. A value is stale when:

- its cipher differs from the current cipher (`CIPHER`),
- the set of slots for keys configured here differs from `seal.keys` (`SLOT_SET`),
- any slot uses a `decrypt-only` or forbidden key (`DECRYPT_ONLY_KEY`),
- an earlier key of one of this service's signer identities signed it (`SIGNER`): the identity
  now signs with another key (see [Signers](signatures.md#signers)). Values a verifier
  identity signed are never stale for their signer, or
- it authenticated only under a previous context of its kind (`CONTEXT`).

A changed `keyVersion` alone never makes data stale, and an unsigned envelope under a key
whose signatures are `optional` is not stale. Stale status always uses the values recovered and
authenticated on open, never header values, so editing a stored header cannot hide stale data.

Staleness is reported on every open, by default to a log line, or to Micrometer with the
starter; `open` returns it as `Current`, `Stale(reasons)` or `Unmeasured`. It says what
is wrong, not what to do. A [refresher](../guides/keeping-values-current.md) decides that, and
applies every fix this service can in one call:

```java
switch (refresher.refresh(ref, envelope)) {
  case RefreshOutcome.Current<Envelope>() -> { }
  case RefreshOutcome.Replaced<Envelope>(Envelope fresh, List<Remaining> left) ->
      store.replaceIfUnchanged(ref, envelope, fresh);
  case RefreshOutcome.Blocked<Envelope>(List<Remaining> left) -> { }   // reported for you
}
```

What a refresh leaves unfixed (the `left` lists) is reported to the stale listener for you:
logged by default, or counted in Micrometer with the starter. A key is retired when the sweep
reports nothing on it any more. A value from a writer the kind doesn't accept throws
`RejectedWriterException` and is left where it is, so if it sits on a `decrypt-only` key it
holds that key back from retirement until a person endorses it or deletes it.

## Rotating a signing key

A signer identity owns a list of keys: exactly one signs, and the others are earlier keys whose
values are re-signed. Rotating its signing key is a change to that list, in four steps:

1. **Trust the new key everywhere first.** Add its public key to the identity on every reader
   (under `verifiers`) and to the signer identity on every writer, without private material,
   and deploy. Writers still sign with the old key, so a rolling deploy never produces values
   some instances refuse.
2. **Switch the signing key.** On the writers, add the private material to the new key and
   remove it from the old one, and deploy. **Pause sweeps until every writer runs the new
   configuration:** an instance still signing with the old key would re-sign new values back.
3. **Sweep.** Values signed by the old key are stale with `SIGNER`; a refresh re-signs them with
   the new key, verifying with the old public key.
4. **Retire the old key.** When the sweep reports nothing stale with `SIGNER`, remove the old
   key from writers and readers, and **destroy its private key** in its key service or secret
   store: while its public key is in the lineage, a leak would let forgeries be swept onto the
   new key.

```yaml
# step 2, on the writers
bulla:
  signers:
    acme.api-svc:
      keys:
        - sid: api-svc-2027              # signs from now on
          alg: ML-DSA-65
          public-key: ${API_SVC_2027_PUBLIC_KEY}
          private-key: ${API_SVC_2027_PRIVATE_KEY}
        - sid: api-svc-2026              # earlier: its values are re-signed with api-svc-2027
          alg: ML-DSA-65
          public-key: ${API_SVC_2026_PUBLIC_KEY}
```

!!! warning "Behaviour change from 0.2"
    Rotating by pointing `seal.signer` at a new `bulla.signers` entry now creates a **new
    identity**: the old identity's values are never signer-stale and never re-signed, and kinds
    `writtenBy` the old name don't accept the new one. Add the key to the identity instead.

### After a compromise

Anyone holding a leaked key can forge values that verify. A sweep would re-sign them and
`endorse` would take responsibility for them, so neither may be used on that key's values.

- **A compromised earlier key:** remove it from every writer and reader in one change. Its
  values stop opening; signing is not interrupted.
- **A compromised signing key:** an identity can't run without one, so removal and replacement
  happen together, in two deploys:
    1. **Readers first,** in one change: remove the compromised key and add the new public key.
       Readers now refuse everything it signed, including values written until step 2 lands;
       that window is the price of not accepting forgeries, so keep it short.
    2. **Writers,** in one change: replace the compromised key with the new key, private
       material included.
- **Recovery** comes from a source you trust: re-sealing from the system of record, or restoring
  from a backup known to predate the compromise. Bulla cannot tell a genuine value from a forgery
  signed by the same key, so it offers no automatic recovery. Values you re-establish that way
  can be [endorsed](../operations.md#endorse), one by one, with a reason.

## When the data does get re-encrypted

Changing the **data cipher** changes the data layer, so refresh
[re-encrypts](../operations.md#re-encrypt): a new data key, new frames, new slots. Bulla
supports it the same way, through configuration, but it costs a full read and write of the
value.

## What Bulla doesn't do

Bulla doesn't create, rotate or delete keys in a KMS; that stays with your KMS tooling. It
has no read cache of unwrapped keys either: a cache would bypass KMS authorization,
revocation and audit. A bulk refresh job is planned as an add-on module.
