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
truncating frames is detected. A *key commitment* in the header names exactly one data key,
which defeats "invisible salamander" attacks on an envelope. A body stored apart from its header
has [one limit](../security.md#accepted-limits) here.

A signed envelope's [writer signature](signatures.md) is sealed at the end of the body, right
after the final frame, encrypted under the data key. It covers every frame, so the writer signs
while it streams and a reader checks it after the last frame. It is not a third part: without
the data key it is opaque bytes, and it always travels with the body it signs.

## Header and body

An envelope has two parts:

- the **header**: the key slots, the data section (cipher, frame size, key commitment, the
  signature's algorithm, signer id and length) and the header MAC;
- the **body**: the encrypted frames, followed by the sealed signature when the envelope is
  signed.

Most values are stored whole, as one `Envelope`. A large value can be stored in two places
instead: the small header in a database row, the body in an object store. Then changing keys
rewrites only the header, and a multi-gigabyte body is never read to do it.

| Type | What it is | Get one from |
|---|---|---|
| `Envelope` | header and body together; the common case | `seal`, `Envelope.fromBytes`, `Envelope.fromText`, `Envelope.of(header, body)` |
| `Header` | the header alone; readable without keys, but a claim until opened | `envelope.header()`, `Header.fromBytes`, `Header.fromText`, `Header.fromStream`, the streamed `seal`, `sealBody` |
| `Body` | the body alone; stored bytes, with no accessors | `envelope.body()`, `Body.fromBytes`, `Body.fromText` |

Each of the three has the same four methods: `bytes()`, `text()`, `fromBytes` and `fromText`.
The text form is `bulla1.` followed by unpadded base64url, for text columns, JSON and other
text-only channels. A stored header and a stored body each say which part they are, so
`Header.fromBytes` given a body (or `Body.fromBytes` given a header) refuses it with a message
saying so. A body must belong to its header: a body from another envelope, or with another
`dataVersion`, is refused when it is opened.

[Bytes and Streams](../guides/bytes-and-streams.md) shows the calls, including the streamed
forms that read and write a header and body that are stored apart.

Every binary form (an envelope, a header or a body) starts with the magic bytes `89 42 55 4C`
(`0x89 'B' 'U' 'L'`). The non-ASCII first byte, as in PNG, keeps an envelope from being mistaken for text and detects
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
