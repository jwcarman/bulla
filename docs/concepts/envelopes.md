# Envelopes

An envelope is a single blob you can store anywhere: a database column, an object store, a
file. Like the clay bulla it's named for, it carries a description of its contents on the
outside and the contents sealed inside.

## What's on the outside

The header records, in the clear:

- the **data cipher** (`AES-256-GCM-SHA256`, `AES-256-GCM-SHA384` or `ChaCha20-Poly1305-SHA256`) and frame size,
- for each [slot](slots.md): the **key-wrapping scheme** (`alg`), the **key id** (`kid`)
  and an advisory **key version**,
- whether it is **signed**, and if so the **signature algorithm** and **signer id** (`sid`).

So old and new data live side by side, and you can inventory what protects what without
holding any keys.

Every header byte is authenticated: a header MAC, keyed from the data key, covers the whole
header and the caller's [context](context.md), and is checked as soon as the data key is
unwrapped. A header read *without* keys is a convenience view only: it is authenticated
when the envelope is opened, so anyone who can edit stored headers can mislead a key-less
scan. Decisions Bulla makes (stale status, the reported key and key version) always use the
values recovered and authenticated on open.

## What's inside

The value is split into fixed-size frames (64 KiB by default) and each frame is encrypted
with an AEAD under a key derived from the data key. The frame scheme is STREAM (Hoang,
Reyhanitabar, Rogaway, Vizár), the construction Tink's streaming AEAD uses: frame numbers
and a last-frame flag are part of each nonce, so reordering, dropping, duplicating or
truncating frames is detected. A *key commitment* binds the body to exactly one data key,
which defeats "invisible salamander" attacks on non-committing AEADs.

A signed envelope ends with its [writer signature](signatures.md), encrypted, right after the
final frame. It covers every frame, so the writer signs while it streams and a reader checks
it after the last frame.

## Forms

| Form | Use |
|---|---|
| Attached | Header and body in one blob. The common case. |
| Detached | Header and body stored separately: a small header in a database row, a large body in an object store. Changing keys rewrites only the header. |
| Text | `bulla1.` followed by unpadded base64url of either of the above, for text-only channels. |

[Bytes and Streams](../guides/bytes-and-streams.md#detached-envelopes) shows the detached and text-form calls. A
detached body must belong to its header: a body from another envelope, or with another
`dataVersion`, is refused.

Every binary form starts with the magic bytes `89 42 55 4C` (`0x89 'B' 'U' 'L'`). The
non-ASCII first byte, as in PNG, keeps an envelope from being mistaken for text and detects
channels that strip the eighth bit.

## Size

The header grows with the number of slots. Approximate key-layer size per slot:

| Backend | Per slot |
|---|---|
| Local | ~120 B |
| AWS KMS | ~300 B |
| ML-KEM-768 | ~1.2 KB |

Each 64 KiB frame adds a 16-byte tag. A signature adds its scheme's maximum length plus 18
bytes after the frames: 3,327 bytes for ML-DSA-65.

## The format is permanent

The byte format is versioned and frozen by published test vectors. Bulla never changes it
without a version bump, and never loses the ability to read an envelope a released version
wrote. The full grammar is in the [format specification](../format/spec.md).
