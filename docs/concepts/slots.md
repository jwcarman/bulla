# Slots and Multiple Keys

An envelope's key layer holds **1 to 8 slots**. Every slot wraps the *same* data key under a
different key, so any one of them opens the envelope.

Multiple slots are a well-worn pattern: LUKS key slots, CMS `RecipientInfos`, OpenPGP
recipients, JWE `recipients`, age stanzas and the AWS Encryption SDK's encrypted data keys
all do the same thing.

## What slots are for

- **Disaster recovery.** Seal every value to your production KMS key *and* to an ML-KEM
  public key whose private key is kept offline. If the KMS is lost, the offline key still
  opens everything.
- **Break-glass access.** A key held by a separate team, used only in an emergency.
- **Migration without a cut-over.** Add the new key's slot alongside the old one, roll
  readers onto the new key, then drop the old slot.
- **Several readers.** Services with access to different keys can each open the same data.

## Sealing keys

`bulla.seal.keys` lists the keys every new envelope gets a slot for (at least one, at most
8); the first is the primary. Adding a disaster-recovery key to *existing* data is just
adding it to `seal.keys` and refreshing, which [rewraps](../operations.md#rewrap): no re-encryption.

```yaml
bulla:
  seal:
    keys:
      - prod-aws
      - dr-kem
```

Writer-only keys (an ML-KEM key with only its public key configured here) can be sealing
keys: anyone with the public key can add a slot for it.

## Opening

On open, Bulla considers slots in header order and skips any whose (`alg`, `kid`) isn't
configured, is forbidden, or whose backend module isn't present. It tries the first
remaining slot; if that fails for any reason (an unavailable KMS, say), it tries the next.
At most 8 backend calls happen per open.

A slot that unwraps the data key only counts as success if the header MAC and key
commitment then verify. If they don't, the open fails outright rather than falling
through: a slot that unwraps but fails the MAC means a wrong context or an altered header.

## Slots for keys you don't hold

A slot for a key not configured on this service (say, a disaster-recovery key another team
holds) is parsed structurally, kept, and authenticated by the header MAC, but never used.
A rewrap **keeps** those foreign slots unchanged (after the fresh slots for `seal.keys`,
in their original order) unless refreshed with `RefreshOption.DROP_FOREIGN_SLOTS`, so a
disaster-recovery copy is never lost silently. A re-encrypt can't keep them, because the data key
changes, so a cipher change on a value that has them is left undone (`ForeignSlots`) unless
refreshed with `DROP_FOREIGN_SLOTS`. Foreign slots never make a value stale by themselves, so
`DROP_FOREIGN_SLOTS` alone leaves a current value `Unchanged`; combine it with
`RefreshOption.ALWAYS_REWRAP` to drop them from current values too.

## Why a slot can't be forged or moved

Each slot binds its own bytes and the envelope's data section through the slot's AEAD, so
it can't be edited or moved to another envelope. The header MAC covers the whole slot set
and its order. An attacker who adds a garbage slot can therefore only cause a failure, never
a success: they can't compute the MAC without the data key.
