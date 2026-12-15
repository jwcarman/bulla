# Concepts

Bulla is built around one idea: the cryptography around stored data **will** change, so
changing it should be a configuration change, and the cheap changes (anything about keys)
should never require re-encrypting the data. That property is called *crypto-agility*.

## Two layers

Every value is sealed in an **envelope** with two layers:

- **The data layer.** A fresh 32-byte data key (the *DEK*) is generated for exactly one
  value. The value is split into frames and encrypted under keys derived from the DEK.
- **The key layer.** The DEK is wrapped under a key-wrapping key (*KWK*) supplied by a
  key backend: a local master key, an ML-KEM key pair, a key service (AWS KMS, Google Cloud
  KMS, Azure Key Vault, OpenBao Transit) or an HSM through PKCS#11. The key
  layer holds 1 to 8 [slots](slots.md), each wrapping the same DEK under a different key.

Because only the key layer depends on your keys, moving to a new key, a new key version, a
post-quantum KEM or a different KMS rewrites a few hundred bytes of key layer and leaves the
data layer untouched. That is a [rewrap](key-rotation.md).

## What can change, and what it costs

| You change | A refresh does | Data re-encrypted? |
|---|---|---|
| Key, key version, key-wrapping scheme or KMS | Rewrap | No |
| Add or remove a reader (a slot) | Rewrap | No |
| The record a value belongs to (its [context](context.md)) | Context move | No |
| Signing key or signature algorithm (planned rotation) | Re-sign | No |
| Data cipher | Re-encrypt | Yes |

You don't choose among these: Bulla reports what is stale on every open, and one call,
[`refresh`](../guides/keeping-values-current.md), applies every fix this service can.

## The pieces

- [Envelopes](envelopes.md): what an envelope holds and why it describes itself.
- [Slots and Multiple Keys](slots.md): disaster recovery, break-glass and migration
  without a cut-over.
- [Context](context.md): binding a value to the record it belongs to.
- [Key Rotation](key-rotation.md): policy, stale data and rewraps.
- [Writer Signatures](signatures.md): proving which trusted writer sealed an envelope.

## Policy, not code

A [policy in configuration](../configuration.md) says what new data uses (the current
cipher, keys and signer), what old data may still use (and is flagged stale), and what is
refused. Only configured keys and signers are ever used: a header naming anything else is
refused before any backend call.
