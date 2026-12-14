# Bulla: envelope encryption you can change — design

> **Bulla** (`org.jwcarman.bulla`), named for the Mesopotamian clay envelope (c. 3500 BC):
> tokens sealed inside a clay ball, marked on the outside with what was inside — the first
> self-describing envelope. The format's constants (magic, text prefix, labels, KMS context
> key) use the name; they are protocol constants and never change for a released version,
> even if the library were ever renamed.
> Date: 2026-12-12. Status: approved (r5; four Fable reviews applied; multi-slot with one header MAC; sign-then-encrypt signatures).

## 1. Intent

A crypto-agility "easy button" for James and the people who use his libraries.

Applications encrypt sensitive values (a health record, an access token, a scanned
document) and store them anywhere: a database column, an object store, a file. Over the
life of that data the cryptography around it will change. Algorithms get deprecated or
broken (post-quantum migration is the current example), keys get rotated or compromised,
organizations move between key management services. The library makes each of those a
**configuration change**, never a code change, and makes the cheap ones (anything about
keys) **never require re-encrypting the data**.

It grows out of the ideas in James's talk demo `callibrity/crypto-agility` ("Crypto you can
change"): two-layer envelope encryption, a key-wrapping seam, a data-cipher seam, algorithm
identity stored with the data, rewrap without touching the data. The library is **written
fresh** (that repo is Callibrity's, Apache 2.0) and is James's own project.

### Why a library

Doing this by hand is a minefield. Every one of these came up while designing it: binding
context so that it breaks rewrap; GCM nonce limits; AES-KW that can't carry associated
data; trusting a KMS ciphertext blob for metadata; a read cache that skips the context
check; truncated streams; non-key-committing AEADs ("invisible salamanders"); signatures
that break on every rewrap; re-signing that launders forgeries; patient ids leaking into
KMS audit logs. The library owns all of them so applications don't.

## 2. Goals, non-goals, anti-goals

**Goals**
- Seal and open values of any size (in-memory bytes and streams) with one call.
- Every envelope describes itself: data cipher, key-wrapping scheme, key, key version,
  signer. Readable without keys; everything that matters is authenticated.
- Changing the key-wrapping scheme, key, key version or KMS is a **rewrap**: only the key
  layer changes; the data is never re-encrypted.
- Changing the data cipher is a re-encrypt, supported the same way.
- A policy in configuration says what new data uses, what old data may still use (and is
  flagged stale), and what is refused. Only configured keys and signers are ever used.
- Three SPIs: `KeyWrapper` (stable), and `DataCipher` and `SignatureScheme` (provisional
  until 0.2.0). Backends are modules that activate by being on the classpath, via Spring Boot
  auto-configuration, or `ServiceLoader` without Spring.
- A dependency-free core (JDK 25 only).
- **Drop-in.** Add the starter, configure a key, inject `Bulla`. Every cryptographic choice
  has a safe default, and nothing unsafe can be configured (§11.1).
- **Industrial strength.** A published, versioned byte format with test vectors, an
  independent second decoder, fuzzing, and an outside cryptographic review before 1.0
  (§14).

**Non-goals (v1)**
- CBOM generation. Readable headers make inventory cheap; the library produces no reports.
- Searchable encryption (blind indexes may come later as an opt-in module).
- Parsing KMS ciphertext blobs.
- Creating, rotating or deleting keys in a KMS.
- General-purpose signing, TLS, password hashing, tokenization. (Envelopes carry an
  optional *writer signature*, §9.)
- A read cache of unwrapped keys (it would bypass KMS authorization, revocation and audit).
- JPA, GCP KMS, Azure Key Vault, a bulk rewrap job: add-on modules after the
  core settles (§12). They use only the public API and SPI.
- Hybrid KEMs (X-Wing): the id is reserved; not in v1 (§7.3).

**Anti-goals** (failure even if it works)
- A data cipher id that means two things, or an add-on cipher used without being allowed.
  Built-in ids are fixed forever; add-ons plug in through the `DataCipher` SPI (§6.6).
- Opening data under a forbidden or unconfigured key, scheme, cipher or signer.
- Making key-layer changes (new slots, new key-layer versions) force re-encryption of data.
- Changing the byte format without a version bump; ever losing the ability to read an
  envelope a released version wrote.
- Key material, plaintext or context values in `toString`, logs or exception messages.
- Error messages or exception types that reveal *which* authentication check failed.
  (Timing can still distinguish failures before and after a KMS round trip; accepted and
  documented.)
- Library automation that signs, attests or rewraps data it has not authenticated.

## 3. Concepts

- **DEK (data key):** 32 random bytes generated for exactly one value. Encrypts that value
  (via derived keys, §6.3) and nothing else.
- **KWK (key-wrapping key):** 32 bytes, fresh for every wrap (seal, rewrap, reencrypt),
  supplied by a `KeyWrapper` backend. Core derives the wrap key from it
  and wraps the DEK once.
- **Data layer:** the value, framed and encrypted under keys derived from the DEK.
- **Key layer:** 1 to 8 *slots*. Each slot wraps the same DEK under a different key, so any
  one of them opens the envelope (disaster recovery, break-glass, migration without a
  cut-over, several readers). A slot does one job: it holds a backend's protected KWK and
  the DEK wrapped under a key derived from that KWK. It binds only itself and the data
  section, so it can't be edited or moved to another envelope.
- **Header MAC:** one HMAC, keyed from the DEK, over every header byte *and* the caller's
  context, checked right after the DEK is unwrapped. It makes the whole header (versions,
  data section, the slot set and its order, the signature section) and the context one
  authenticated unit. This is how age and the AWS Encryption SDK protect their recipient
  lists. Each fact is bound in exactly one place.
- **Context:** caller-supplied `Map<String,String>` naming what the value belongs to
  (`table`, `id`, `patient`). Supplied on seal and on open. Bound by core. Never stored,
  never sent to a KMS in clear by default.
- **Policy:** current cipher, key and signer for new data; configured (accepted) keys,
  signers and ciphers for old data; forbidden ones.

## 4. Approaches considered

1. **Build on Google Tink.** Good AEAD, vetted streaming AEAD, `KmsEnvelopeAead`, keysets,
   KMS clients. Rejected as foundation: no rewrap (the KMS key is fixed by configuration),
   no readable per-value metadata, envelope and streaming are separate pieces, no policy or
   stale detection, protobuf and a format we don't control. Google also documents an
   envelope malleability issue with its KMS wrappers (not independently verified). Prior
   art for framing.
2. **AWS Encryption SDK.** Mature format, keyrings, multiple wrapped keys, framing, key
   commitment. Rejected: AWS-centric and heavy; vendor/KEM agility is not its goal. Prior
   art for commitment, framing and multi-slot.
3. **Extend codec-crypto.** Different purpose; AES-KW can't bind context. Rejected.
4. **A new dependency-free library (chosen).** JDK 25 has AES-GCM, ChaCha20-Poly1305,
   HKDF (`KDF`), ML-KEM (`KEM`), ML-DSA, SHA-2/3 (verified on JDK 25.0.5). We control the
   format, which is what must be permanent.

**Context binding** was redesigned after review. The first draft passed the caller context
to each backend (KMS encryption context, local AAD). Rejected because: AWS logs encryption
context in plaintext to CloudTrail and says it must not contain sensitive data (patient
ids would leak); asymmetric KMS keys and some vaults accept no context at all, so the SPI
contract was unimplementable; and binding differed per backend. Now **core binds the
context uniformly**, once, in a header MAC keyed from the DEK (§5, §6.4); backends see
nothing about it.

## 5. Security structure

```
backend (KeyWrapper)                          core
--------------------                          ----
protects/derives KWK  ──KWK──▶  wrapKey ‖ wrapNonce = HKDF-Hk(KWK, label(key1/wrap) ‖ Hk(slotId))
  (one per slot)                ek      = AES-256-GCM(wrapKey, wrapNonce, DEK, slotAAD)
                                hdrMac  = HMAC-H(HKDF-H(DEK, label(key1/header)),
                                                 whole header ‖ context)
                                encKey  = HKDF-H(DEK, label(data1/enc)    ‖ enc)
                                commit  = HKDF-H(DEK, label(data1/commit) ‖ enc)
                                frames  = STREAM(encKey, noncePrefix, dataAAD)
                                bodyHash = H(label(sig1/body) ‖ every frame as stored)
                                sig     = Sign(signer, sigInput)   (optional, §9; sigInput ends in bodyHash)
                                encSig  = AES-256-GCM(sigKey, sigNonce, sigPlain)  (sign-then-encrypt;
                                          the trailer after the final frame)
```

Invariants (enforced by the API, tested):
1. **One DEK per value.** No API seals with a supplied or reused DEK.
2. **Fresh KWK for every wrap.** Every operation that produces an `ek` (seal, rewrap,
   reencrypt) obtains a new KWK from the backend; a recovered KWK is never used to wrap
   again. As defence in depth against a backend that repeats a KWK (a bug, a cache, a test
   hook in production), the wrap key is derived from the KWK *and* `slotId`, which contains
   `commit` (a function of the DEK) and `noncePrefix`: a repeated KWK with a different DEK
   still gives a different wrap key and wrap nonce, so each one-time key encrypts exactly once
   under its own derived nonce, and the (key, nonce) pair is unique for each (KWK, slotId).
3. **Context is bound once, by core**, in the header MAC (and in the signature, if signed, which is stored encrypted, §9).
   It is in no slot and is never sent to a backend, not even as a hash, so nobody can test
   guesses of the context without the DEK. Changing the context therefore touches no slot.
4. **The body is bound to exactly one DEK** by `commit` (key commitment) and the frame tags.
   `commit` is checked in constant time before any frame is decrypted. The frame tags bind
   the body only against those without the DEK: a DEK holder can write any body. In a signed
   envelope the body is also bound to the writer: the signature covers `bodyHash`, a hash of
   every frame as stored (§9), so a DEK holder who changes any body byte makes it fail to
   open as signed.
5. **Every header byte is authenticated or provably irrelevant.** The **header MAC** covers
   every header byte from `dataVersion` to the end of the signature section, plus
   `headerVersion` and the context. It is verified right after the DEK is unwrapped,
   before `commit`, the signature or any frame is used. Each slot's AEAD additionally
   binds that slot's own bytes to the data section, so the slot used to open is checked
   before the DEK is trusted at all. The magic, form byte and container lengths are
   structural: checked exactly; attached/detached conversion is allowed by design. Only
   DEK holders (readers) can produce a valid header MAC; a signature, which covers the body
   as well (§9), is what stops a reader from re-bodying a signed envelope.
6. **Only configured keys and signers are used.** A slot for anything else is never tried,
   and an envelope with no usable slot, or (outside `attest`, §9) one signed by a
   signer that is not configured, is forbidden, or whose configured scheme is not the
   header's `sigAlg` or does not give the header's `encSigLength`, is refused before any
   backend call. (`attest` drops such a retired signer's signature unread, §9;
   a signer that passes the allowlist is verified there too.) The signature itself is verified only after the last frame (§6.4). Backends are always called with
   the *configured* key identifier, never the header's text (§8).
7. **Decisions use recovered values, never header values.** Stale status, `Opened`'s
   reported key and key version, and any automation use what was authenticated on open
   and what the backend reports it used. Header-only inventory (`Envelope.header`, which
   reads without keys) is a convenience view: it is authenticated only when the envelope
   is opened, so anyone who can edit stored headers can mislead a key-less scan.
8. **Key-layer changes never touch the data layer.** The data layer has its own version
   (`dataVersion`); only it appears in `dataAAD` and the data derivations. Header layout
   and key-layer changes bump `headerVersion` and never require re-encryption.
9. **Each layer's algorithm id names its whole suite, hash included.** A slot's `alg` names
   the key layer's suite: its KDF, and the hash Hk its wrapper declares for the slot's wrap
   derivation and `bindHash` (§6.4, §7). The data cipher id `enc` names the data layer's:
   the hash H its cipher declares for every derivation from the DEK, the header MAC and the
   body hash (§6.4, §6.6). Every id ends in its hash (`-SHA256`, `-SHA384`). What is fixed
   per format version is listed in §6.7, and no hash is on that list, so a stronger suite
   (say SHA-384, for CNSA 2.0) is a new slot id and a new cipher id, not a new format
   version, and the key layer moves to it by rewrap alone (invariant 8).

## 6. Byte format (normative)

Everything in this section is permanent, frozen by published test vectors.

**Primitives.** `u8`, `u16`, `u32` big-endian. `str8` / `str16` = `u8` / `u16` byte length +
UTF-8 bytes. `bytes8` / `bytes16` / `bytes32` = `u8` / `u16` / `u32` length + bytes. Every variable-length
value is length-prefixed everywhere (headers, AAD, HKDF info, signature input), with three
exceptions. `headerBytesBeforeMac` in the `hdrMac` input (§6.4) and the data section's bytes
in `slotId`, `dataAAD` and `sigInput` (§6.4, §9) go in unprefixed: each is a complete
instance of a self-delimiting grammar (the §6.2 header up to `hdrMac`, and the data
section), which decoders parse with exact consumption, so its own length prefixes fix where
it ends. A digest that ends an input goes in unprefixed: `Hk(slotId)` at the end of the wrap
`info` and `bodyHash` at the end of `sigInput` (§6.4, §9). Each is last, everything before
it is self-delimiting, and its length is |H| or |Hk|, fixed by an id earlier in the same
input or by the slot. So no two different values can produce the same input bytes.

**Strings.** UTF-8, encoded strictly: unpaired surrogates are refused (never replaced);
no Unicode normalization is applied (callers who want it normalize first). Identifiers
(`enc`, `alg`, field names, labels) are ASCII.

**Labels.** `label(x)` = `str8("bulla/" ‖ x)`, e.g. `label(data1/enc)` is the 15 bytes
`"bulla/data1/enc"` with a length prefix. Labels carry the version of the layer they belong
to (`data1`, `key1`, `sig1`), never the header layout version.

**Versions.**
- `headerVersion` (container and header layout, key-layer constructions): 1.
- `dataVersion` (frames, `encKey`/`commit` derivations, `dataAAD`): 1. Stored in the header.
- Readers support every version ever released. There is no extension area: any addition
  is a version bump of the layer it belongs to.

### 6.1 Containers

```
Attached envelope:  magic(4) | headerVersion u8 = 1 | form u8 = 0 | header bytes32 | body
Detached header:    magic(4) | headerVersion u8 = 1 | form u8 = 1 | header bytes32
Detached body:      magic(4) | dataVersion   u8 = 1 | form u8 = 2 | body
Text form:          "bulla1." ‖ base64url(no padding)(any of the above)
```

- `magic` = `0x89 'B' 'U' 'L'` (`89 42 55 4C`). The non-ASCII first byte (as in PNG)
  keeps an envelope from being mistaken for text and detects 7-bit-stripping channels.
- Unknown versions or forms → refused. The `bytes32` header length must be consumed
  exactly by the header grammar. Bytes after a detached header → refused.
- A detached body's `dataVersion` must equal the header's `dataVersion`; the header is
  authoritative, and a mismatch is refused.
- An attached body runs to the end of the input; envelopes are standalone blobs and cannot
  be concatenated or embedded without an outer length.
- In a signed envelope, attached or detached, the body is the frames followed by the
  trailer: `encSig`, exactly the header's `encSigLength` bytes (§9). Readers find the
  trailer by that length, so the frames are the body minus its last `encSigLength` bytes; a
  body shorter than that is refused. An unsigned body is the frames alone.
- Text form: `1` is the text-form version, independent of `headerVersion`. Decoding is
  strict: decode, re-encode, and refuse unless the result equals the input (rejects
  padding, whitespace, and non-zero trailing bits).

### 6.2 Header (`headerVersion` 1)

```
data section
  dataVersion    u8              = 1
  enc            str8            data cipher id (§6.6), e.g. "AES-256-GCM-SHA256"
  frameSize      u32             in [4096, 4194304]; Bulla seals with 65536
  noncePrefix    7 bytes         random per value
  commit         bytes8          |H| bytes on open (§6.4); 32 for SHA-256
key section
  slotCount      u8              1..8
  slot (repeated; no two slots with the same (alg, kid)):
    alg          str8
    kid          str16           ≤ 2048 bytes; the configured key id (§8)
    keyVersion   str8            empty = absent; advisory only
    fieldCount   u8
    field:       name str8, value bytes16    exact set and exact lengths per alg (§7.3);
                                              sorted by name bytewise; no duplicates
    ek           48 bytes        ciphertext ‖ tag
signature section
  present        u8              0 or 1; any other value → refused
  if 1:  sigAlg  str8
         sid     str8
         sigSalt 32 bytes      random per signature
         encSigLength u16      length of encSig, the trailer after the final frame (§6.1, §9):
                               2 + maxSignatureLength + 16 for the configured scheme
header MAC
  hdrMac         bytes8          |H| bytes on open (§6.4); always the last field of the header
```

- **Multiple slots** are a common pattern (LUKS key slots, CMS `RecipientInfos`, OpenPGP
  recipients, JWE `recipients`, age stanzas, AWS Encryption SDK encrypted data keys).
  Every slot wraps the same DEK.
- **Slot selection on open:** consider slots in header order; skip any whose (`alg`, `kid`)
  isn't configured, is forbidden, or whose `alg` has no module here. Try the first
  remaining slot; if it fails for any reason (generic, unavailable, unusable,
  configuration), try the next.
  At most 8 backend calls per open. A slot that unwraps a DEK only counts as success if the
  header MAC and `commit` then verify; otherwise the open fails (it does not fall through:
  a slot that unwraps but fails the MAC means a wrong context or an altered header). If
  no slot succeeds: the generic failure if any slot failed generically, else the
  unavailable, unusable or configuration failure of the last slot tried. A configuration
  failure is an algorithm missing from the runtime (§10): one of core's own, or a
  wrapper's `BullaConfigurationException` that the wrapper's argument-free
  `checkAvailable()` confirms; an unconfirmed one counts as generic.
- **Garbage or foreign slots** can therefore only cause failure, never success: a slot an
  attacker adds is covered by the MAC, which they can't compute without the DEK.
- **Slots for keys not configured here** (e.g. a disaster-recovery key another team holds)
  are parsed structurally only (generic field grammar and limits; no per-`alg` field
  checks) and are opaque but authenticated.
- Parser limits (refuse beyond): header ≤ 512 KiB (524288 bytes, the container's `bytes32`
  header length: the §6.2 header including `hdrMac`); ≤ 8 slots; ≤ 16 fields per slot,
  each value ≤ 65535 bytes, the `bytes16` maximum (room for one FrodoKEM-1344 ciphertext,
  21,696 bytes, as a single field);
  `encSigLength` ≤ 65535, the `u16` maximum, so a scheme's `maxSignatureLength` is at most
  65517 bytes (2 + 65517 + 16 = 65535; room for SLH-DSA, whose largest signature is 49,856
  bytes; JDK 25 does not yet provide it); `kid` ≤ 2 KiB. The parser does not consult the registry: an unknown `enc` or
  `sigAlg` parses, and is refused (generically) by policy on open. `commit` and
  `hdrMac` are length-prefixed, so the parser needs no knowledge of the suite;
  on open, before any slot is tried, both must be exactly |H| bytes long for the data
  cipher's declared hash, or the open fails generically.
- Decoders refuse invalid UTF-8, and non-ASCII bytes in identifiers (`enc`, `alg`, field
  names, `sigAlg`). Comparisons are bytewise and case-sensitive.

### 6.3 Context encoding

```
ctxBytes = u8 ctxVersion = 1 ‖ u16 count ‖ entries
entry    = str16(key) ‖ str16(value)
```

- Entries sorted by the key's UTF-8 bytes compared **unsigned bytewise**
  (`Arrays.compareUnsigned`), not `String.compareTo` or a `TreeMap<String>`, which
  order some characters differently (e.g. U+FF61 vs U+1F600). A key that is a prefix of
  another sorts first.
- Encoding uses a `CharsetEncoder` with `CodingErrorAction.REPORT` (`String.getBytes`
  silently turns a lone surrogate into `?`, which would make distinct contexts collide).
- Keys non-empty and unique; values may be empty; null keys or values refused.
- At most 32 entries; the whole `ctxBytes`, including its 3-byte prefix, ≤ 4096 bytes.
- An empty context is allowed only through an explicit `Context.none()`, encoded as
  exactly `01 00 00`, and documented as making envelopes interchangeable between records.
- Technique lifted from the demo's `Envelope.encryptionContext` (version byte, every value
  length-prefixed); the sorting rule is new.

### 6.4 Derivations (no salt unless stated)

H is the data cipher suite's hash, which the data cipher declares (§6.6): SHA-256 for both
built-ins. Hk is the slot suite's hash, which the slot's key wrapper declares (§7.1):
SHA-256 for every v1 slot algorithm. `HKDF-H` and `HMAC-H` are HKDF (RFC 5869) and HMAC
over H, `HKDF-Hk` is HKDF over Hk, and |H|, |Hk| are output lengths. Each slot uses its own
Hk, so the slots of one envelope may differ; the DEK, `ek` and every other slot field have
the same length whatever Hk is.

```
encKey    = HKDF-H(DEK, info = label(data1/enc)    ‖ str8(enc), L = keyLength(enc))
commit    = HKDF-H(DEK, info = label(data1/commit) ‖ str8(enc), L = |H|)
dataAAD   = label(data1/frame) ‖ dataSection
dataSection = u8 dataVersion ‖ str8(enc) ‖ u32 frameSize ‖ noncePrefix ‖ bytes8(commit)
                                                                                    (as stored)
slotId    = label(key1/slot) ‖ u8 headerVersion ‖ dataSection ‖ str8(alg) ‖ str16(kid)
fieldBytes = u8 fieldCount ‖ (str8(name) ‖ bytes16(value))*        (as stored)
slotAAD   = slotId ‖ str8(keyVersion) ‖ fieldBytes
wrapKey ‖ wrapNonce = HKDF-Hk(KWK, no salt, info = label(key1/wrap) ‖ Hk(slotId), L = 44)
                      (wrapKey = first 32 bytes, wrapNonce = last 12 bytes)
ek        = AES-256-GCM(wrapKey, nonce = wrapNonce, plaintext = DEK, aad = slotAAD)
bindHash  = Hk(label(key1/bind) ‖ slotId)               (|Hk| bytes, sent to backends, §7.2)
hdrKey    = HKDF-H(DEK, info = label(key1/header), L = |H|)
hdrMac    = HMAC-H(hdrKey, label(key1/header) ‖ u8 headerVersion
                        ‖ headerBytesBeforeMac ‖ bytes16(ctxBytes))
```

`headerBytesBeforeMac` is every byte of the §6.2 header from `dataVersion` up to (not
including) the `bytes8(hdrMac)` field, its length byte excluded, exactly as stored. Verification is constant-time.

- `slotId` uses only values known before the backend is called (no circularity);
  `slotAAD` adds the backend's outputs (`keyVersion`, fields), so they are authenticated
  by the slot's own AEAD as well as by the header MAC.

- The key-layer wrap is always AES-256-GCM with this derivation over the slot's Hk; the
  construction is part of `headerVersion` 1 (§6.7), its hash is not. A different wrap
  construction is a new key-layer version. It does not depend on the data cipher registry: forbidding the data cipher `AES-256-GCM-SHA256` changes
  neither `ek` nor `encSig` (the signature box is AES-256-GCM too, §9).
- `encKey` is as long as the data cipher's key (32 bytes for both built-ins). Its `info`
  contains `enc`, so keys for different cipher ids are independent. Changing `enc` changes
  the `info` (and H, if the other suite's hash differs), so a swapped `enc` fails the
  length check, the header MAC or `commit` like any other edit.
- `commit` in `dataAAD` is redundant with the commitment check but harmless; kept so frames
  are self-contained.
- HKDF without salt is used only on uniform inputs: the DEK, the KWK and the ML-KEM shared
  secret. The one salted use (LOCAL, §7.3) requires the salt to be exactly 32 bytes (HKDF
  pads short salts with zeros, so a 32-byte salt and the same salt plus a `00` byte derive
  the same key; verified on JDK 25).
- Order of operations on seal: generate DEK and `noncePrefix`; derive `encKey`, `commit`;
  draw `sigSalt` if signing (the header needs only it and `encSigLength`, which the
  configured scheme fixes); for each sealing key: build `slotId`, call `newKwk(bindHash)`,
  build `slotAAD` from the returned `keyVersion` and fields, wrap; serialize the header;
  compute `hdrMac`; seal the frames, feeding each into `bodyHash`; then, if signing, sign
  `sigInput` (which ends with `bodyHash`) and append `encSig` as the trailer. The signature
  depends on no slot. No step depends on a later one.
- Because the header MAC (not the slots) covers the signature section and the context,
  stripping, adding or swapping a signature by anyone who does not hold the data key is
  detected even under `signatures: optional` (a reader holds the data key and can strip it,
  so under `optional` the application must check `Opened.writer()`), and re-context, `resign` and `attest` only recompute the MAC (and the signature, with the
  frames kept byte for byte): no backend wraps, and every slot, including ones for keys this
  service can't reach, is preserved.
- Open order: parse with limits → allowlist → `commit` and `hdrMac` are |H| bytes → select a slot → `recoverKwk` → unwrap the DEK
  (slot AEAD) → verify `hdrMac` with the caller's context → check `commit` → frames, each
  verified and fed into `bodyHash` → at the end of the body, decrypt the trailer `encSig`,
  check its padding, verify the signature over `sigInput`, and apply signature policy.
  The allowlist step covers everything the header names (inv. 6): `enc` is enabled and not
  forbidden; a slot is usable only if its (`alg`, `kid`) is configured and neither is
  forbidden; and, if a signature is present, its `sid` is a configured, non-forbidden signer
  whose configured `alg` equals `sigAlg` and is not forbidden, and `encSigLength` is exactly
  that scheme's `2 + maxSignatureLength + 16` (§9). The signer part does not
  refuse the attest-open of `attest` (§9): an unknown or forbidden signer is a retired one,
  and replacing its signature is its purpose; it still applies the rest of the allowlist,
  and verifies a signature from a signer that does pass it. Signature *policy* (an
  unsigned envelope under a key that requires signatures) depends on the slot that opened;
  an unsigned envelope under such a key is refused right after `commit`, before any frame.
  Before `recoverKwk`, the selected slot's fields are checked against its `alg`'s exact
  field set and lengths (§7.3).
- Streaming opens hold back the last `encSigLength` bytes to find the trailer, and release
  the final frame's plaintext, and report the end of the stream, only after the signature
  verifies. A single-frame signed value is therefore fully verified before any byte is
  released; earlier frames of a longer value are released as they authenticate, as for any
  stream (§10: do not act before the end).

### 6.5 Frames (STREAM, `dataVersion` 1)

- Plaintext is split into frames of exactly `frameSize` bytes; the **final frame holds
  1..`frameSize` bytes**, so a plaintext that is an exact multiple of `frameSize` ends with a
  full final frame. **Empty plaintext is exactly one empty final frame.** A zero-frame body
  is invalid.
- Frames are numbered from 0. Frame *i* nonce = `noncePrefix(7) ‖ u32 i ‖ u8 last ‖ 0^(n−12)`
  for a cipher with nonce length `n` ≥ 12 (`last` = 1 only for the final frame); for both
  built-ins `n` = 12, so there is no padding. Only the prefix is stored. STREAM (Hoang, Reyhanitabar, Rogaway, Vizár), as in
  Tink's streaming AEAD.
- Frame = AEAD(encKey, nonce, plaintextᵢ, dataAAD) = ciphertext ‖ tag, where the tag is
  `tagLength(enc)` bytes (16 for both built-ins). Non-final frames are exactly
  `frameSize + tagLength` bytes; in the rules below, "16" stands for `tagLength`.
- The final frame is the one that ends the input (readers look ahead). Refused: trailing
  bytes after it; a missing final frame; a final frame whose ciphertext is exactly 16
  bytes (empty) unless it is frame 0; a tail shorter than 16 bytes; more than 2³² frames.
  Hence every plaintext has exactly one valid encoding.

### 6.6 Data ciphers and algorithm ids

Data ciphers are pluggable (`DataCipher` SPI; design:
`2026-12-13-bulla-algorithm-spis-design.md`). A cipher is a nonce-based AEAD with fixed
key (32..64 bytes), nonce (12..32) and tag (16..32) lengths; core owns derivation, nonces,
framing and AAD. Built-ins are enabled by default; an add-on is usable only once named in
`allow.ciphers` or as `seal.cipher`. At startup every enabled, non-forbidden cipher,
built-in or add-on, must be available in the runtime (§8, startup validation), and each
enabled add-on must then pass a self-test under a random key: a 64-byte and an empty
plaintext round-trip with the right lengths, and flipping a bit of the ciphertext, the
tag, the AAD, the first nonce byte or the last nonce byte must each make `open` fail
authentication. A failure, or any exception, refuses the configuration.

**An id permanently fixes the algorithm, its parameter set, its hash and all of its
lengths**; it is never reused. A data cipher declares the data layer's hash H (§6.4),
SHA-256 or SHA-384, which fixes the length of `commit` and `hdrMac` (32 or 48 bytes); a key
wrapper declares its slot suite's hash Hk (§6.4, §7.1). Every cipher and slot id ends in the
hash it declares (`-SHA256`, `-SHA384`); core never parses the id, and a build test checks
the built-ins. A hash is never configured or negotiated apart from its id. Ids are 1..64 bytes of `[A-Za-z0-9._+-]`, unique across key wrappers, data
ciphers and signature schemes, and an id differing only by case from another is refused.
An add-on may not use a built-in id. Reserved:

| Kind | Id | Meaning |
|---|---|---|
| cipher | `AES-256-GCM-SHA256` | built-in, default (12-byte nonce, 16-byte tag) |
| cipher | `ChaCha20-Poly1305-SHA256` | built-in (12, 16). The key layer's wrap is AES-256-GCM regardless. |
| cipher | `AES-256-GCM-SIV-SHA256` | RFC 8452 (12, 16) |
| cipher | `XChaCha20-Poly1305-SHA256` | draft-irtf-cfrg-xchacha (24, 16) |
| cipher | `AEGIS-256-SHA256` | AEGIS-256 with a 32-byte tag (32, 32) |
| signature | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | built-in, FIPS 204, pure, empty context |
| signature | `SLH-DSA-SHA2-128s` … `SLH-DSA-SHAKE-256f` (12 ids) | FIPS 205, pure, empty context |
| signature | `FN-DSA-512`, `FN-DSA-1024` | reserved for final FIPS 206 only; pre-standard Falcon must use another id |
| key | `LOCAL-HKDF-SHA256`, `ML-KEM-768-SHA256`, `ML-KEM-1024-SHA256` | built-in (§7.3) |
| key | `AWS-KMS-AES-256-GCM-SHA256`, `OPENBAO-AES-256-GCM-SHA256` | backend modules (§7.3) |

### 6.7 Fixed in format v1

These are fixed by `headerVersion` 1 and `dataVersion` 1; changing any of them is a new
format version. Everything else, every hash included, is named by an id (§6.6, §7.3).

- **Containers and encodings:** magic, versions and forms, the text form (§6.1); the
  primitives and the three unprefixed inputs (§6 Primitives); the header grammar and field
  order (§6.2); the context encoding (§6.3); `fieldBytes`, `slotAAD`, `slotId`, `dataAAD`
  and the `hdrMac` input (§6.4); `sigInput` and `sigPlain` (§9).
- **Labels:** every `label(…)` string (§6.4, §9).
- **Data framing:** STREAM frames, the frame nonce `noncePrefix(7) ‖ u32 i ‖ u8 last ‖ 0^(n−12)`,
  the final-frame rules and the 2³² frame limit (§6.5).
- **Key sizes:** the DEK is 32 random bytes; the KWK is 32 bytes (§7.1).
- **Slot wrap:** AES-256-GCM with `wrapKey` (32 bytes) and `wrapNonce` (12 bytes) from 44
  bytes of `HKDF-Hk`, so `ek` is 48 bytes (§6.4).
- **Signature box:** AES-256-GCM with `sigKey` (32 bytes) and `sigNonce` (12 bytes) from 44
  bytes of `HKDF-H`; `sigSalt` is 32 random bytes; zero padding to `maxSignatureLength`
  (§9).
- **Limits:** every length and count bound of §6.2 and §6.3 (header, slots, fields, `kid`,
  `encSigLength`, context entries), and the id grammar (§6.6).

Outside the format, and so not listed here: the SHA-256 key fingerprints in the configuration
summary (§8) and the SHA-256 digests in audit records. Neither is ever in an envelope.

## 7. Key layer: the `KeyWrapper` SPI

### 7.1 Shape

```java
public interface KeyWrapper {
  String alg();                                          // exactly one alg id
  SuiteHash hash();                                      // Hk: SHA_256 or SHA_384, required
  NewKwk newKwk(KeyRef key, BindHash bind);              // fresh 32-byte KWK + backend fields
  RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind);
  default void validate(KeyRef key) {}                   // startup check of settings
  default void validateFields(Fields fields) {}          // exact field shape, before any call
  default boolean sealsWithPublicKey() { return false; } // true for ML-KEM and other KEMs
  default boolean allowsEquivalents() { return false; }  // true for AWS-KMS-AES-256-GCM-SHA256
  default boolean canOpen(KeyRef key) { return true; }   // false for a writer-only ML-KEM key
  default String describe(KeyRef key) { return "kid " + key.kid(); } // startup summary (§8)
  default void checkAvailable() {}                       // startup: local algorithms present
}

record KeyRef(String name, String alg, String kid, KeySettings settings) {}   // from configuration only; name = configured key name, used in exceptions
record NewKwk(Kwk kwk, Fields fields, Optional<String> keyVersion) {}
record RecoveredKwk(Kwk kwk, Optional<String> keyVersion) {}
```

- `Fields` and `BindHash` are immutable, defensively copied, value-equal, and never print
  key bytes. `Kwk` is defensively copied, wipeable (`close()`), refuses use after it is
  wiped, and has identity equality (key material is never compared).
- Wrappers throw only `EnvelopeOpenException` (bad or unrecoverable fields, generic),
  `KeyUnusableException` and `KeyServiceUnavailableException` (both built with
  `KeyRef.name`) from `newKwk`/`recoverKwk`, per each backend's mapping table;
  `BullaConfigurationException` from `validate` and `checkAvailable`. The one exception: an
  algorithm the wrapper needs that the runtime's providers lack is a
  `BullaConfigurationException` naming it. `recoverKwk` reads attacker-chosen fields, so on
  open core lets it through only when the wrapper's argument-free `checkAvailable()`
  confirms it, and then reports that check's message; an unconfirmed one is generic. Slot
  selection treats a confirmed one like `KeyUnusableException` (§6.2, §10).
- **Retention contract:** a wrapper never keeps a call's arguments beyond the call: the
  slot's fields, the bind hash, the key material it is given or returns (the wrapped key,
  the KWK), or anything derived from them. Caches of configuration (per `KeyRef`: parsed
  settings, resolved key ids) and of the key service's own state (clients, connections)
  are allowed; the AWS KMS and OpenBao wrappers keep such caches. The confirmation rule
  above depends on it (§10).
- **Capabilities** are declared by the wrapper, never inferred from its `alg` id, so an
  add-on gets the same treatment as a core wrapper. `sealsWithPublicKey()` (anyone with
  public material can seal, as with a KEM) makes the key's signature policy default to
  `REQUIRED` and makes startup warn when it is set to `optional` (§8, §9).
  `allowsEquivalents()` lets a key list `equivalents` (§8); any other key that lists them is
  refused at startup. `canOpen(key)` says whether a configured key can recover KWKs here;
  `false` marks a writer-only key (ML-KEM with no private key), which an open-only
  configuration refuses (§8). `describe(key)` is the key's description in the configuration
  summary (§8): never secret, never derived from a secret; AWS KMS shows Region and key id instead
  of the `kid` ARN, OpenBao adds its address, mount, key, namespace and auth method, ML-KEM
  a public-key fingerprint.
- Backends never see the DEK, the context or plaintext. Every rewrap, including a move
  between backends, is done by core: recover the old KWK, unwrap the DEK, check `commit`,
  get a new KWK from the target, wrap again.
- There is no same-backend fast path in v1 (no AWS `ReEncrypt`). It would bypass core's
  header checks, and dropping it lets `alg` and `kid` be bound explicitly in `slotId`.
- `KeyRef.kid` is the configured `kid`; for `equivalents`, the header's `kid` selects the entry. Backend key derivations (LOCAL, ML-KEM) do not
  include `kid`; it is bound through `slotId` and `wrapKey` instead, so `slotId` always
  uses the `kid` bytes exactly as written in the header.
- Permissions: AWS needs `kms:GenerateDataKey` and `kms:Decrypt` only. Granting
  `kms:Encrypt` adds nothing Bulla uses; least privilege is the reason. (A holder of a KWK
  already chooses the DEK it wraps, so `Encrypt` is not a distinct forgery power.)

### 7.2 Binding hash

Backends receive `bindHash` (§6.4), |Hk| bytes (32 for every v1 slot algorithm), unique per
envelope because it covers `commit` and the `noncePrefix`. Backends that can bind data (AWS encryption context) do:
`EncryptionContext = {"bulla:bind": lowercase-hex(bindHash)}`. Backends that can't ignore it.

- Defence in depth: the KMS also refuses a slot moved to another envelope.
- Nothing about the context reaches a KMS or its audit log, not even a hash. The value
  differs for every envelope, so it links nothing.
- No other context reaches a KMS in v1 (no secret-keyed binding, no clear-text audit
  context): both would be configuration that strands data if changed.

### 7.3 v1 implementations

| Module | `alg` | Fields (exact) | KWK |
|---|---|---|---|
| core | `LOCAL-HKDF-SHA256` | `salt`: exactly 32 B, random | `HKDF(ikm = masterKey, salt, info = label(key1/local))`. Master key: exactly 32 bytes, configured as base64; anything else refused at startup (no passwords). |
| core | `ML-KEM-768-SHA256`, `ML-KEM-1024-SHA256` | `kemct`: exactly 1088 / 1568 B | `HKDF(ikm = sharedSecret, info = label(key1/mlkem) ‖ str8(alg) ‖ SHA-256(ekRaw) ‖ bytes16(kemct))`, where `ekRaw` is the raw FIPS 203 encapsulation-key encoding (not X.509 SPKI). The id names the whole suite (ML-KEM + this HKDF + the §6.4 wrap). |
| `bulla-aws-kms` | `AWS-KMS-AES-256-GCM-SHA256` | `blob`: 1..6144 B (opaque; bound by `slotAAD` and by KMS) | `GenerateDataKey(KeyId = configured ARN, NumberOfBytes = 32, EncryptionContext = §7.2)`; recover with `Decrypt` always passing the configured `KeyId`. Symmetric keys only. |
| `bulla-openbao` | `OPENBAO-AES-256-GCM-SHA256` | `ciphertext`: 1..6144 B, the Transit ciphertext string as UTF-8 (`vault:v<N>:…`) | `POST {address}/v1/{mount}/datakey/plaintext/{key}` with `bits = 256` → `plaintext` (base64, 32 bytes) and `ciphertext`; recover with `POST {address}/v1/{mount}/decrypt/{key}`. `keyVersion` = the `<N>` in the ciphertext prefix. Binding: `bindHash` is sent as Transit associated data only if the target version supports it on data keys (§16); otherwise ignored (core binds every slot regardless). Key types `aes256-gcm96` or `chacha20-poly1305`, not derived/convergent. |

Every v1 slot algorithm declares SHA-256 as Hk, as its `-SHA256` says. For `LOCAL-HKDF-SHA256`
and `ML-KEM-*-SHA256` the same id also names the suite's own KWK derivation above
(HKDF-SHA256, and SHA-256 of `ekRaw`); a SHA-384 suite of either is a new id.

Reserved, not in v1: X-Wing, whose id names its draft revision and ends in its slot hash (for
example `X-WING-DRAFT-11-SHA256`; JDK 25 lacks arbitrary-length SHAKE256; the spec is an
individual IETF draft). Add-on modules since: `GCP-KMS-AES-256-GCM-SHA256` (`bulla-gcp-kms`),
`AZURE-KV-AES-256-GCM-SHA256` (`bulla-azure-keyvault`), `PKCS11-SP800-108-HMAC-SHA256`
(`bulla-pkcs11`).

Since 0.2.0 (see `docs/backends/index.md`, "How an id is named"): an id names the step distinctive
to its key type plus the declared hash; a key service that wraps the KWK itself has its cipher
named; core's fixed AES-256-GCM slot wrap is never repeated; custody is never in an id. 0.1.0's
`AWS-KMS-SHA256` and `OPENBAO-TRANSIT-SHA256` became `AWS-KMS-AES-256-GCM-SHA256`,
`OPENBAO-AES-256-GCM-SHA256` (Transit `aes256-gcm96`) and `OPENBAO-CHACHA20-POLY1305-SHA256`
(`chacha20-poly1305`); OpenBao reads the key at startup and refuses another type, a derived or a
convergent key. Every key service has a `-SHA384` sibling that changes only Hk
(`AWS-KMS-`, `GCP-KMS-`, `AZURE-KV-`, `OPENBAO-AES-256-GCM-SHA384`,
`PKCS11-SP800-108-HMAC-SHA384` with HMAC-SHA384 as the PRF, leftmost 256 bits).

**OpenBao** is the open-source fork of HashiCorp Vault. Its Transit API is shared with
Vault, so `bulla-openbao` may also work against Vault, but OpenBao is the supported and
tested target. It is in v1 alongside AWS so that the `KeyWrapper` SPI is proven against
two very different backends (cloud SDK vs. self-hosted HTTP with its own authentication)
before the SPI is frozen.

- **Configuration** per key: `address` (https; plain http only for loopback hosts),
  `mount` (default `transit`), `key` (the Transit key name), optional `namespace`
  (`X-Vault-Namespace` header), and `auth`: `token` (value or `token-file`, re-read when it
  changes), `approle` (`role-id`, `secret-id` or `secret-id-file`), or `kubernetes`
  (`role`, service-account token file, default
  `/var/run/secrets/kubernetes.io/serviceaccount/token`). Login tokens are cached until
  shortly before their lease expires, then renewed by logging in again.
- **`kid`** is explicit and permanent like every other key (§8); `address`, `mount` and
  `key` can change (for example a migration to a new cluster that imported the key)
  without touching stored data.
- **HTTP** uses the JDK `HttpClient`; the module's only dependency besides core is a JSON
  library (Jackson, version managed by the Spring Boot BOM).
- **Least privilege:** the Bulla policy needs `update` on `{mount}/datakey/plaintext/{key}`
  and `{mount}/decrypt/{key}` only.

**OpenBao error mapping** (permanent):

| OpenBao response | Bulla exception |
|---|---|
| On decrypt: 400 (invalid ciphertext, authentication failure), 403 | `EnvelopeOpenException` (generic) |
| On data key: 403; any operation: 404 (key or mount missing), 400 "key is disabled for this operation" style refusals | `KeyUnusableException` |
| 429, 5xx (including 503 sealed or standby), timeouts, connection errors, login failures that are not 4xx | `KeyServiceUnavailableException` |
| Login refused (400/403 from the auth method) | `KeyUnusableException` |

**AWS error mapping** (permanent):

| AWS error | Bulla exception |
|---|---|
| On open/recover: `InvalidCiphertextException`, `IncorrectKeyException`, `AccessDeniedException` (incl. encryption-context policy conditions) | `EnvelopeOpenException` (generic) |
| On seal/new KWK: `AccessDeniedException`, `InvalidKeyUsageException` | `KeyUnusableException` |
| Throttling, timeouts, network errors, 5xx, `KMSInternalException`, `DependencyTimeoutException`, `KeyUnavailableException` | `KeyServiceUnavailableException` |
| `DisabledException`, `KMSInvalidStateException`, `NotFoundException`, `InvalidKeyUsageException` (on open) for the configured key | `KeyUnusableException` |

AWS `kid` values must be key ARNs, never aliases (an alias can be retargeted, which would
look like tampering). Aliases may be used only as `call-as` and are resolved at startup.

A header can only steer `KeyUnusable` or `Unavailable` failures toward keys that are in
the configuration. Documented: an attacker with write access can cause noisy failures
for those keys, but never a decrypt under an unconfigured key.

Approximate key-layer size per slot: local ~120 B; AWS ~300 B; ML-KEM-768 ~1.2 KB.

## 8. Policy

```yaml
bulla:
  deployment: prod                       # bound into signatures (§9)
  open-only: false                       # true: opens, never seals (see Open-only below)
  seal:
    cipher: AES-256-GCM-SHA256
    keys: [ prod-aws, dr-kem ]           # one slot per key; first is the primary
    signer: api-svc                      # required if any sealing key requires signatures
  keys:                                  # complete allowlist; nothing else is ever used
    prod-aws:
      alg: AWS-KMS-AES-256-GCM-SHA256
      kid: arn:aws:kms:us-east-2:111122223333:key/mrk-1234   # stored in headers
      call-as: arn:aws:kms:us-east-2:111122223333:key/mrk-1234 # what Bulla calls (Region)
      equivalents: [ arn:aws:kms:us-west-2:111122223333:key/mrk-1234 ]
      signatures: optional
    intake-kem:
      alg: ML-KEM-768-SHA256
      kid: intake-kem-2026               # required, explicit, permanent
      public-key: …                      # raw FIPS 203 encoding, base64
      private-key: …                     # omit on writer-only services
      signatures: required
    dr-kem:                              # disaster-recovery copy; private key kept offline
      alg: ML-KEM-1024-SHA256
      kid: dr-kem-2026
      public-key: …
      signatures: required
    local-2025:
      alg: LOCAL-HKDF-SHA256
      kid: local-2025
      secret: ${BULLA_LOCAL_2025}
      state: decrypt-only                # opens, never seals; urgent-stale
  signers:                               # keys base64; ML-DSA: raw public key, 32-byte seed
    api-svc: { sid: api-svc-2026, alg: ML-DSA-65, public-key: …, private-key: … }
  allow:
    ciphers: [ ]                         # add-on data ciphers to enable (built-ins always are)
  forbid:
    keys: [ ]
    algs: [ ]
    ciphers: [ ]
    signers: [ ]
```

- **Every key has an explicit, permanent `kid`, and every signer an explicit `sid`.** They
  are bound into derivations and signatures, so configuration entry names (`intake-kem`)
  can be renamed freely; `kid` and `sid` never change.
- **Allowlist:** a slot is usable only if (`alg`, `kid`) matches a configured key (its
  `kid`, or, for a key whose wrapper allows equivalents (`AWS-KMS-AES-256-GCM-SHA256`), an `equivalent`).
  Unmatched slots are never used (they stay in the header, authenticated by the tag). No
  usable slot → refused before any backend call. `equivalents` exist only for keys whose
  wrapper declares `allowsEquivalents()` (§7.1): in v1, AWS multi-Region keys.
- **Signature policy follows the slot that opened the envelope:** if that slot's key
  requires signatures, an unsigned envelope is refused, whatever other slots say. A
  public-key holder can create an envelope only with slots for keys they can wrap to
  (ML-KEM, or any wrapper that declares `sealsWithPublicKey()`), and those default to
  `required`.
- **Sealing keys:** `seal.keys` lists the keys every new envelope gets a slot for (at
  least one, at most 8, all `active`). Writer-only keys (ML-KEM with no private key here)
  can be sealing keys. An empty `seal.keys` means unset, never "seal nothing": a service
  that never seals is open-only (below).
- `forbid.keys` is keyed by `kid`, not by entry name. A signer is retired by removing its
  entry; `forbid.algs` covers signature schemes.
  `forbid.algs` covers key algs and signature algs in one namespace (ids are globally
  unique, §6.6); forbidding an unknown id is legal.
- **Data ciphers:** since 0.2.0, `allow.ciphers` is an exact allowlist and there is no
  `forbid.ciphers`. Unset, every built-in is enabled and no add-on is; set, exactly the listed
  ciphers are, built-ins included, and `seal.cipher` must be one of them. Allowing an id no
  module provides is a startup error. On open, an `enc` that is unknown or not allowed fails
  generically.
- **The scheme used to verify comes from configuration, never the header:** the signer is
  looked up by the header's `sid`, and the header's `sigAlg` must equal that signer's
  configured `alg`, else the generic failure.
- **Backends are called with configuration, not header text.** AWS calls use the matched
  entry's `call-as` ARN (choosing the Region); the header's `kid` only selects the entry.
- **Key states:** `active` (default; may seal if current), `decrypt-only` (opens, never
  seals, always reported stale so it can be migrated off), forbidden (refused). Forbidding a
  key strands its data, so retire keys through `decrypt-only` first.
- **Stale** (from recovered values, inv. 7): the cipher differs from current; the set of
  slots for keys configured here differs from `seal.keys`; any slot uses a `decrypt-only`
  or forbidden key; or the signer or `sigAlg` differs from current. (Only when a current
  `seal.signer` exists. A sealing service whose sealing keys don't require signatures may
  have none; a signed envelope it opens is not `SIGNER`-stale, because there is no re-sign
  target to `resign` onto. An open-only service has no seal configuration at all, so it
  reports no staleness: `Opened.staleness()` throws there.)
  `keyVersion` alone never makes data stale. An unsigned envelope under an `optional` key
  is not stale (`Opened.writer()` reports `Unsigned`). `Opened` says whether a rewrap or a
  re-encrypt fixes it.
- **Startup validation:** every algorithm present in the runtime's security providers,
  checked by lookup only (`getInstance`, no key material, no I/O), each once and before
  anything uses it: the format's own (HKDF-SHA256 `KDF`, `HmacSHA256`, SHA-256 and the key
  layer's AES-256-GCM), every allowed data cipher and its suite's hash H, every configured key's
  alg and every configured signer's scheme, the last three through the SPIs'
  `checkAvailable()` (core's built-ins look up their JCA services; an add-on reports its
  own, and the default accepts); a missing one is a `BullaConfigurationException` naming
  the cipher, key alg or scheme, the missing service and a remedy (leave the cipher out of
  `allow.ciphers`; remove the keys or signers that use the alg). Forbidden keys and
  signers are still checked, as their settings are still validated and their keys decoded;
  a cipher that is not allowed, which has no entry to validate, is not; every configured key's
  backend present; ML-KEM key pairs checked with a test encapsulate/decapsulate; AWS
  aliases resolved; master keys exactly 32 bytes; `seal.signer` present if a sealing key
  requires signatures; every signer's `alg` known and its keys decoded (a private key
  checked against its public key with a test signature); allowed add-on ciphers
  self-tested; a sealing configuration whose keys are all `decrypt-only` refused; warnings
  for keys whose wrapper seals with a public key (ML-KEM) set to `signatures: optional`
  (anyone with the public key can then plant data).
- **Open-only.** `open-only: true` (builder: `openOnly()`) is a service that opens
  envelopes and never seals one, such as a reader holding an ML-KEM private key and only
  its writer's ML-DSA public key. Its startup validation differs from the above only in
  this:
  - `seal.keys`, `seal.signer` and `seal.cipher` must not be set; each
    one set is a `BullaConfigurationException` naming the setting.
  - No sealing key or seal signer is resolved, so no key need be `active` (all may be
    `decrypt-only`) and signers need only public keys.
  - Every key must be able to open: a key whose wrapper reports `canOpen` false (§7.1), a
    writer-only ML-KEM key, is refused naming the key, since it can neither seal nor open
    there. At least one key must not be forbidden.
  - If every key that is not forbidden requires signatures, at least one trusted,
    non-forbidden signer (its public key) must be configured, else nothing could ever open;
    the refusal names those keys.
  - Every other check is unchanged: allowlist, forbid lists, signature policy, deployment
    required when signers exist, and the rest.

  Every operation that produces an envelope refuses (§10), and `Opened.staleness()` throws,
  since staleness is measured against seal configuration. Opening, in every form, and
  `Envelope.header` are unchanged. A configuration is either open-only or able to seal;
  nothing in between.
- **Startup summary.** A successful build logs one `INFO` record on the
  `org.jwcarman.bulla.config` logger (through `System.Logger`, so Spring Boot routes it):
  deployment, mode, seal cipher and frame size; one line per key with its role (`seal`,
  `open`, `decrypt-only`, `forbidden`), alg, signature policy and `KeyWrapper.describe`
  text; one line per signer with its role (`seal`, `verify`, `forbidden`), `sid`, alg and
  public-key fingerprint (`sha256:` + first 8 + `…` + last 4 hex of SHA-256 over the raw
  key); then `allow.ciphers` and the forbid lists, with forbidden `kid`s counted, not
  listed. It never contains key material, credentials, a hash of any secret, full ARNs,
  account ids, plaintext or context. Free text is escaped, and names, `sid`s, the deployment
  and each key's description are quoted with their own quotes escaped, so no value can start
  a line or forge a field; a description keeps at most its first 256 code points. Raising
  that logger above `INFO` silences it and skips computing it; there is no API flag. The log
  text is rendered from one redacted model, `ConfigurationSummary`, which
  `Bulla.configurationSummary()` returns and the Spring Boot `bulla` actuator endpoint
  (read-only, default access `none`) serializes, so no view can show what another redacts.
  The model is computed once and holds raw strings; the log escapes and quotes them, and
  JSON does its own escaping. `describe` must be cheap and do no I/O; a throwing one logs
  one warning naming the key.
  `forbid.algs` entries must have the form of an algorithm id (§6.6),
  so a pasted ARN is refused rather than shown or silently matching nothing.

## 9. Writer signatures

**Why.** With a KEM, anyone holding the public key can seal an envelope that opens as
genuine. A writer signature proves that a trusted writer sealed this header and this body,
for this context and deployment. Optional elsewhere.

**Signed content** (ML-DSA-44/65/87 built in, from the JDK; *pure* ML-DSA per FIPS 204 with
an empty context string; other schemes plug in through the `SignatureScheme` SPI, whose
`maxSignatureLength` must be at most 65517 so `encSigLength` fits a `u16`):

```
bodyHash = H(label(sig1/body) ‖ frame_0 ‖ frame_1 ‖ … ‖ frame_last)     (H: §6.4)
           (each frame exactly as stored: ciphertext ‖ tag, in order)
sigInput = label(sig1) ‖ str8(deployment) ‖ str8(sigAlg) ‖ str8(sid)
         ‖ u8 dataVersion ‖ str8(enc) ‖ u32 frameSize ‖ noncePrefix ‖ bytes8(commit) ‖ bytes16(ctxBytes)
         ‖ bodyHash
```

- The hash covers every frame's ciphertext, not only the tags: a DEK holder knows the GHASH
  and Poly1305 keys, and both MACs are linear, so a frame's ciphertext can be changed while
  its tag is kept.
- `commit`, `noncePrefix` and the ciphertext together fix the plaintext. `frameSize` is
  signed and the exact body bytes are hashed, so the frame count and every frame boundary are
  fixed without fields of their own.
- The hash is the plain suite hash H: a key derived from the DEK adds nothing against a DEK holder;
  what is needed is second-preimage resistance.
- The key slots are not signed, so `rewrap` keeps the signature valid.

**Sign-then-encrypt.** The signature is stored encrypted under a key derived from the DEK,
as OpenPGP, CMS (SignedData inside EnvelopedData) and nested JWTs do. Otherwise anyone with
a stored envelope and the signer's public key (which is not secret) could test guesses of
the context offline, one verification per guess.

```
sigKey ‖ sigNonce = HKDF-H(DEK, no salt, info = label(sig1/enc) ‖ sigSalt, L = 44)
                    (sigKey = first 32 bytes, sigNonce = last 12 bytes)
sigPlain = u16 sigLength ‖ sig ‖ zero padding up to maxSignatureLength
           (2 + maxSignatureLength bytes)
encSig  = AES-256-GCM(sigKey, nonce = sigNonce, plaintext = sigPlain,
                      aad = label(sig1/enc) ‖ str8(sigAlg) ‖ str8(sid))
encSigLength = 2 + maxSignatureLength + 16
```

`encSig` is the **trailer**: the last `encSigLength` bytes of the body, right after the final
frame, in the attached and detached forms (§6.1). The header carries only `encSigLength`
(§6.2). Padding to the scheme's maximum fixes the length per scheme, so a streaming writer
knows it before the first frame; ML-DSA signatures are already fixed-length, so ML-DSA pays
only the 2-byte length prefix. A reader refuses `sigLength > maxSignatureLength` and any
non-zero padding byte, generically.

- `sigSalt` is fresh for every signature, so `resign`, re-context and `attest` (which
  re-sign under the same DEK) never reuse a (key, nonce) pair: the key and the nonce are
  both derived from `sigSalt`, so both are unique per signature.
- `sigAlg` and `sid` stay in clear for key-less inventory; they are authenticated by the
  GCM tag and the header MAC.
- Only DEK holders can see or check the signature; that is everyone who can open the
  envelope, which is who signature policy is for.
- The signature covers `commit` and a hash of every frame, so it pins the data, against DEK
  holders too, without covering the key layer. The DEK and the body never change on rewrap,
  so the trailer is carried over untouched. **Rewraps keep signatures valid.**
- `deployment` stops cross-environment moves.
- The signature is known only after the last frame: writers sign at the end of the body and
  append the trailer, and readers verify it at the end of the body, after every frame (§6.4
  open order). A streaming reader holds back the trailer and releases the final frame's
  plaintext, and reports the end of the stream, only after the signature verifies.
- JDK ML-DSA signing is randomized (hedged), so signed test vectors are verify-only unless
  a deterministic test hook is available.
- On open, an `encSigLength` other than the configured scheme's `2 + maxSignatureLength + 16`
  is refused at the allowlist step, before any backend call or decryption (§6.4 open order).
  Exceptions and wrong-length results from an add-on cipher or scheme become the generic
  failure on open, and an `IllegalStateException` naming the algorithm on seal. No add-on
  code runs before the header MAC verifies.
- The context is signed, so a re-context must be re-signed by a trusted signer on the
  service doing it.

**Accepted limits (documented):**
- **Forwarding.** The signature does not name the recipient key: a reader of one key can
  rewrap the writer's exact content (header data, body and trailer, unchanged) onto another
  configured key in the same deployment, and it opens there as signed by the writer, as in
  CMS and OpenPGP. Any change to the body, the context or the deployment makes it fail.
  Deployments with several tenants or trust domains should put a tenant/domain entry in the
  context.
- **Replay and rollback.** A genuine signed envelope stays genuine: anyone who stores
  envelopes can put back an older one for the same context. Bulla does not track versions.
- **Former readers.** Anyone who ever held one envelope's DEK (a reader whose access was
  later revoked; rewrap keeps the DEK) can reuse that envelope's genuine slots with a new
  body and any context, because the context is bound by the DEK-keyed header MAC, not at
  the KMS. That record was already exposed to them. Without a signing key they can't make
  such an envelope open as signed, so under `signatures: required` it does not open; under
  `signatures: optional` it opens as unsigned. Binding the context at the KMS instead was
  rejected: it leaks a guessable hash of the context into KMS audit logs.
- **Streaming.** A stream releases every frame but the last as it authenticates, before the
  signature at the end is checked. Under `signatures: required`, a holder of only the public
  key (no signing key) can therefore get the frames before the last released before the
  refusal. The streaming contract (do not act before the end of the stream) covers this;
  `open` and `openVerified` release nothing before the signature verifies.

**Policy per key:** `signatures: required | optional`. Defaults: `required` for keys whose
wrapper declares `sealsWithPublicKey()` (§7.1: ML-KEM, and any add-on KEM); `optional` for
the rest (local and KMS).

| Key setting | Unsigned | Valid trusted signature | Invalid / unknown / forbidden signer |
|---|---|---|---|
| `required` | refused | opens | refused |
| `optional` | opens | opens | refused |

`Opened.writer()` is a sealed type, `Signed(sid, sigAlg)` or `Unsigned`.

**Operations:**
- `rewrap` keeps an existing signature (only the header MAC is recomputed). It checks that
  the signer is configured and allowed and carries the signature section and the trailer
  over unchanged; `RewrapOption.VERIFY_BODY` reads the body and verifies the frames and the signature.
  It must verify the signature anyway when the key whose slot opened the envelope is
  `required` and any sealing key is `optional`: a holder of an ML-KEM public key can fake a
  signature, and once the slot is moved onto an `optional` key they could strip it and the
  forgery would open as unsigned. `rewrapHeader` without the body refuses that case with an
  `IllegalStateException`. Otherwise the signature is carried, not recreated, so a forged
  body still fails under a `required` key. It would open as unsigned wherever that same key
  is `optional`, so a key's signature policy must be the same in every service that uses it,
  and relaxing a key from `required` to `optional` is preceded by a rewrap with `VERIFY_BODY`. Rewrapping an
  **unsigned** envelope onto a key that requires signatures is **refused** (it would be
  unopenable, and auto-signing would launder it); the error points to `attest`.
- `reencrypt` changes the DEK and therefore `commit`, so the old signature can't survive:
  a signed envelope is re-signed by the current `seal.signer` only if its existing
  signature verified under a trusted signer (the new signature names the re-encrypting
  service, not the original writer; documented). Re-encrypting an unsigned envelope onto a
  `required` key is refused, as for `rewrap`.
- `resign(env, ctx)` re-signs only an envelope whose existing signature verifies under a
  trusted, non-forbidden signer, after authenticating the header; it reads the body and
  verifies the old signature over the real `bodyHash`, so a forged body is refused. The new
  signature covers the same frames, which are kept byte for byte. A re-context of a signed
  envelope does the same. It is for **planned**
  signer or `sigAlg` rotation. It cannot recover from a compromised signer (it would
  re-sign the attacker's forgeries too).
- Signer compromise: remove the signer (its envelopes stop opening), then `attest` the
  envelopes whose provenance is re-established out of band.
- `attest(env, ctx, reason)` signs a previously unsigned (or retired-signer) envelope. It
  asserts provenance established out of band. It runs an **attest-open**: every check of a
  normal open (cipher and key allowlist, unwrap, header MAC, commitment, every frame)
  *except* signature policy, which is the thing being replaced. The existing signature is
  treated by who signed it:
  - **A signer configured here and not forbidden (nor its `sigAlg`):** the signature is
    verified over the body as it stands, exactly as an open would, before it is replaced. A
    body that fails (for example one a reader re-bodied under the writer's header) is refused
    with the generic open failure, so `attest` never launders a forgery under a trusted
    writer.
  - **A signer that is unknown here or forbidden (a retired signer):** the old trailer is
    dropped unread (an unknown or forbidden signer does not stop an attest-open, inv. 6).
    This is the signer-compromise recovery path, and it means the operator **vouches for such
    envelopes unchecked**: nothing proves the body is what that signer signed.
  - **No signature:** the envelope is signed as it is.

  The frames are the body minus the old trailer (by the header's `encSigLength`); they are
  kept byte for byte, and the new signature covers them. It logs signer, `sid`, reason and a
  header digest (never content or context).
- Moving unsigned legacy data onto a key that requires signatures (the main post-quantum
  migration) is `rewrap(attest(env, ctx, reason), ctx)`, with the key already in
  `seal.keys`. It may be run in bulk, but only by an operator-invoked tool that records the
  reason; it is never invoked by library automation (stale handling on read, add-on
  modules' implicit paths).

## 10. API (shape)

```java
byte[]  env    = bulla.seal(bytes, ctx);
Opened  opened = bulla.open(env, ctx);             // fully verified before returning
byte[]  moved  = bulla.rewrap(env, ctx);            // onto the current key; data untouched
byte[]  moved2 = bulla.recontext(env, oldCtx, newCtx); // new context; re-sign if signed
byte[]  fresh  = bulla.reencrypt(env, ctx);         // stale cipher; new DEK and KWK
byte[]  signed = bulla.resign(env, ctx);            // §9
byte[]  att    = bulla.attest(env, ctx, reason);    // §9, deliberate only
HeaderView h = Envelope.header(env); // no keys; unauthenticated view (inv. 7)

Bulla bulla = Bulla.builder()
    .key(…).signer(new SignerConfig(name, sid, SignatureSchemes.ML_DSA_65, publicKey, seed))
    .sealCipher(Ciphers.AES_256_GCM)                // String ids; Ciphers holds the built-ins
    .dataCipher(addOn).allowCipher(addOn.id())      // add-on SPIs: DataCipher,
    .signatureScheme(scheme)                        //   SignatureScheme, KeyWrapper
    .forbidCipher(id).forbidAlg(alg)
    .build();

try (SealingStream out = bulla.sealing(target, ctx)) { …; out.finish(); } // close alone abandons
try (InputStream in  = bulla.opening(source, ctx)) { … }        // see caveat
Opened all = bulla.openVerified(source, ctx, maxBytes);         // buffer, verify, return
// detached variants take/return header and body separately
```

- **Rewrap and slots:** `rewrap` unwraps the DEK through a usable slot, then produces the
  slot set `seal.keys` (fresh KWK per new slot; slots already present for those keys are
  rewrapped too), drops slots for `decrypt-only` and forbidden keys, and **keeps slots for
  keys not configured here** unchanged (they still wrap the same DEK), unless called with
  `RewrapOption.DROP_FOREIGN`. Then it recomputes the header MAC. Adding a disaster-recovery key
  to existing data is just adding it to `seal.keys` and rewrapping: no re-encryption.
- **Re-context** keeps every slot and only recomputes the header MAC (and re-signs if
  signed, §9).
- **`reencrypt`** changes the DEK, which invalidates every slot, including foreign ones this
  service can't recreate. It refuses when foreign slots are present unless called with
  `RewrapOption.DROP_FOREIGN`, so a disaster-recovery copy is never lost silently. (Writer-only ML-KEM keys configured here *can* be recreated, since
  only the public key is needed.)
- **Header authentication:** `rewrap` recovers the KWK, unwraps the DEK, verifies the
  header MAC under the given context (which authenticates every header byte per inv. 5),
  checks `commit` and checks that any signer is allowed. It doesn't read the body, so a
  detached multi-GB body is never read to change keys; the body, and the signature over it,
  are checked on every open. `rewrap(…, RewrapOption.VERIFY_BODY)` also reads and authenticates the body
  and verifies the signature, for migrations that want proof before retiring a key.
  `resign`, the re-context of a signed envelope, `reencrypt` and `attest` always read
  the whole body.
- **Streaming caveat:** `opening()` releases plaintext frame by frame; truncation, and in a
  signed envelope the writer signature, are only checked at the end. The final frame and the
  end of the stream are released only after both pass. Callers must not act on partial
  output. `openVerified` is the
  documented default for anything that fits in memory.
- **Exceptions** (permanent API):
  - `EnvelopeOpenException`: generic. Tampering, wrong context, wrong key, commitment,
    unknown/forbidden key/cipher/signer, bad or missing required signature, malformed
    input. One message; nothing indicates which check failed.
  - `KeyServiceUnavailableException`: retryable (throttling, timeouts, network).
  - `KeyUnusableException`: a configured key is disabled, pending deletion or missing.
  - `BullaConfigurationException`: missing backend or invalid configuration, including
    an algorithm the runtime's security providers lack. Startup refuses that (§8); if one
    disappears later (a provider removed, or a mode such as BC-FIPS approved-only mode
    that hides some algorithms per thread), the open or seal that needs it throws this,
    naming the service, and never `EnvelopeOpenException`: a missing algorithm is not
    tampering. Core's own lookups take only constant algorithm names. On open, a
    `BullaConfigurationException` from an add-on (cipher `open`, scheme `verify`, wrapper
    `recoverKwk` or `validateFields`) reaches the caller only if the algorithm's own
    argument-free `checkAvailable()` also throws one; what then reaches the caller is that
    check's report, which is given no envelope data; otherwise it is the generic failure.
    This matters most for key wrappers, which run before the header MAC and read
    attacker-chosen fields (§7.1); ciphers and schemes run only after it. So an add-on
    that keeps its SPI's retention contract (§7.1 for key wrappers; SPI design §4.1 and
    §4.2 for ciphers and schemes) cannot turn an envelope into a distinguishable error
    (one that stashed envelope data and threw it from its check could, against that
    contract). A tag mismatch stays the generic failure. A stream from `opening()` that
    hits one is poisoned: every later read throws the same exception, and the frame key
    is wiped.
- **Open-only refusal:** on an open-only instance (§8) every operation that produces an
  envelope (`seal`, `sealDetached`, `sealing`, `sealingDetached`, `rewrap`, `rewrapHeader`,
  `recontext`, `reencrypt`, `resign`, `attest`) throws
  `IllegalStateException("this Bulla instance is open-only")`, the operator-refusal class
  these operations already use, before anything is parsed or any backend is called. A
  sealing stream's target is closed. `Opened.staleness()` throws the same exception.
- **Rollback is not detected:** an attacker with write access can replace a record's
  envelope with an older genuine envelope for the same context. Applications needing
  freshness put a version in the context.

## 11. Modules, Spring Boot, plain Java

- Mirrors codec: `bulla-bom`, `bulla-core`, `bulla-aws-kms`, `bulla-openbao`, `bulla-autoconfigure` (one
  `@ConditionalOnClass` auto-configuration per backend module, activating when the module
  and its SDK are on the classpath), `bulla-spring-boot-starter`.
- Without Spring: add-on key wrappers, data ciphers and signature schemes via
  `ServiceLoader` (loaded lazily, only for ids that configuration names; built-ins are
  constructed by core and have no service entries) or explicit builder registration, which
  also settles a conflict between two discovered add-ons; keys and policy via a builder.
- `@ConfigurationProperties` binds §8–§9 and runs §8's startup validation.

### 11.1 Drop-in use

```xml
<dependency>
  <groupId>org.jwcarman.bulla</groupId>
  <artifactId>bulla-spring-boot-starter</artifactId>
</dependency>
<dependency>  <!-- only if using AWS KMS -->
  <groupId>org.jwcarman.bulla</groupId>
  <artifactId>bulla-aws-kms</artifactId>
</dependency>
```

```yaml
bulla:
  keys:
    main:
      alg: AWS-KMS-AES-256-GCM-SHA256
      kid: arn:aws:kms:us-east-2:111122223333:key/mrk-1234
```

```java
byte[] env = bulla.seal(record, Context.of("table", "patients", "id", id));
byte[] rec = bulla.open(env, Context.of("table", "patients", "id", id)).bytes();
```

- Defaults: AES-256-GCM-SHA256, 64 KiB frames, `seal.keys` = the only configured key when there
  is exactly one, `signatures` per §9, `deployment` required only when signers are
  configured. Everything else in §8 is optional.
- There are no knobs for nonces, tag sizes, KDFs, wrap modes or frame layout: those are
  fixed by the format or the cipher's id. Configuration names keys, signers, the seal
  cipher, and which add-on ciphers to allow (`allow.ciphers`). Signer keys are base64:
  for ML-DSA the raw FIPS 204 public key and the 32-byte private seed.
- Startup fails fast with a `BullaConfigurationException` naming the setting at fault,
  never at first use.

## 12. Scope and phasing

- **v1:** core (format, both ciphers, framing, attached + detached, commitment, policy,
  multiple slots with the header MAC, local keys, ML-KEM-768/1024, ML-DSA writer
  signatures, exceptions),
  AWS KMS, OpenBao Transit, autoconfigure, starter, BOM, docs, test vectors.
- **Add-on modules after the core settles:**
  - `bulla-jpa`: seal/open entity fields via lifecycle callbacks (an `AttributeConverter`
    can't see other entity fields). Context from **explicit logical names** in the
    annotation, never table/column names. Decide then whether stale data is rewrapped on
    save (reads would cause writes). Requires ids before first save.
  - GCP KMS and Azure Key Vault backends (verify each one's binding semantics;
    those without binding support ignore `bindHash`).
  - Bulk rewrap/re-encrypt job (never attests; uses recovered values, not headers).
  - `bulla-bouncycastle`: algorithms the JDK lacks, from BouncyCastle (core stays
    dependency-free). Additional KEMs are `KeyWrapper` plugins and need no core change:
    X-Wing (ML-KEM-768 + X25519), HQC, FrodoKEM, Classic McEliece. Additional signatures
    (SLH-DSA, FN-DSA) are `SignatureScheme` plugins and additional data ciphers
    (AES-GCM-SIV, XChaCha20-Poly1305, AEGIS) are `DataCipher` plugins (§6.6), through the
    SPIs that ship in v1. A future module, out of scope for 0.1.0.
- **Later, maybe:** a same-backend move (needs its own design),
  composite signatures, frame-covering signatures, KEK epochs,
  random access, blind indexes.

## 13. Constraints

- Java 25. Spring Boot 4.x. Maven multi-module, `org.jwcarman.bulla`, mirroring codec's
  layout and Maven Central release process.
- Core has no runtime dependencies; `bulla-aws-kms` depends only on AWS SDK for Java v2;
  `bulla-openbao` depends only on a JSON library (Jackson).
- James's rules: no warning suppression, no star imports, Spotless formatting.

## 14. Verification

- **Test vectors** (fixed DEK, KWK/master keys, prefixes, contexts, signer keys → exact
  bytes) for every `enc` × local `alg` × signed/unsigned × attached/detached, plus
  empty plaintext, exact-multiple plaintext, `Context.none()`, and context sorting
  edge cases (characters where UTF-16 and UTF-8 order differ). Checked in, run in CI,
  published as the format contract. ML-KEM and ML-DSA vectors use deterministic test
  hooks; production code never accepts injected randomness.
- **Tamper tests**, all expecting the identical `EnvelopeOpenException`: every header byte
  (including `frameSize`, `noncePrefix`, `kid`, fields, `present`); frame
  reorder/drop/duplicate/truncate/bit-flip/trailing bytes/zero frames/empty final frame after frame 0/short tail
  frame; wrong context; detached header/body splices; two headers over one body with
  different DEKs (commitment); unconfigured `kid`; forbidden key/alg/cipher/signer;
  unsigned under `required`; signature stripped, added or swapped under `optional`;
  signature from another `deployment`; edited `sigAlg`/`sid`/`keyVersion`; slots added, removed, reordered or duplicated;
  `slotCount` 0 or > 8; a garbage slot naming a configured key (fails generically, after
  at most 8 backend calls); a valid slot copied from another envelope;
  33-byte LOCAL salt; detached body with a different `dataVersion`;
  non-canonical text form; unsorted, duplicate or unknown fields.
- **KWK-repeat test:** a deliberately broken test backend that returns the same KWK every
  time still never produces the same (wrapKey, wrapNonce) pair for different DEKs.
- **Multi-slot tests:** an envelope sealed to two keys opens with either; a reader with only
  the second key falls through to it when the first is unavailable; rewrap keeps foreign
  slots and their bytes; re-context keeps every slot; `reencrypt` refuses with foreign slots
  unless told to drop them; adding a key to `seal.keys` and rewrapping adds a slot without
  touching data bytes; signature policy follows the slot used. Test vectors include a two-slot
  envelope.
- **Agility tests:** rewrap local → ML-KEM → AWS keeps data bytes and signatures identical;
  re-context needs re-signing; `resign` refuses unsigned or untrusted envelopes; rewrap of
  unsigned onto a `required` key is refused; `attest` is the only path for unsigned;
  `decrypt-only` keys open but never seal; stale status ignores edited `keyVersion`.
- **Fast by default:** the whole default suite runs in memory with no containers or network.
  AWS is tested with an in-memory fake `KmsClient` that implements `GenerateDataKey` and
  `Decrypt`, refuses a mismatched encryption context, and can be scripted to throw every
  error in the §7.3 mapping table. OpenBao is tested with an in-memory fake of the Transit
  data-key, decrypt and login endpoints behind the module's HTTP seam, scriptable to return
  every status in its mapping table.
- **Live KMS tests** are opt-in (off unless an environment variable is set): real AWS for
  multi-Region equivalents, `KeyMaterialId` and the real error behaviour; a local OpenBao
  dev server (`bao server -dev`) for Transit, token and AppRole login. Later backends (GCP,
  Azure) follow the same pattern.
- **Independent decoder:** a small second implementation in another language (Python with
  `cryptography`), written from this spec alone, must open every test vector. Any
  disagreement is a spec bug.
- **Fuzzing:** the parser and open paths are fuzzed (Jazzer) in CI; any exception other
  than the four documented types, or any success on mutated input, is a bug.
- **Before 1.0:** an outside cryptographic review of **this byte-level spec**.

## 15. Left to the builder

- Type and method names beyond those listed; internal package structure.
- How streams look ahead for the final frame; buffer sizes.
- Logging (subject to the no-secrets rule).

## 16. To verify before building

- AWS SDK v2 hybrid post-quantum TLS to KMS; enable where available (the KWK crosses it).
- AWS encryption-context size limits; `KeyMaterialId` in `Decrypt` responses.
- OpenBao Transit: whether data-key generation and decrypt accept `associated_data` for
  `aes256-gcm96`/`chacha20-poly1305` keys in the current release (if yes, send `bindHash`;
  if no, don't); exact error bodies and statuses; the ciphertext prefix (`vault:v<N>:`).
- JDK 25 ML-KEM key encodings: obtaining the raw FIPS 203 encapsulation key from a JDK
  `PublicKey`, and the PKCS#8 private-key form the JDK accepts (seed vs expanded).
- JDK provider support for deterministic ML-KEM/ML-DSA in tests.
- `java.util.Base64` strictness (the re-encode check in §6.1 covers it either way).
- Tink's envelope malleability note (cited in §4 as reported, not verified).
