# Operations

Beyond seal and open, Bulla has five operations for changing how stored data is protected.
Each takes an envelope and the context it was sealed under, and returns a new envelope to
store in place of the old one. [`Envelope.header()`](#reading-a-header-without-keys) reads
what protects an envelope without any key, to plan them.

```java
Envelope env    = bulla.seal(bytes, ctx);
Opened<byte[]> opened = bulla.open(env, ctx);             // fully verified before returning
Envelope moved  = bulla.rewrap(env, ctx);            // onto the current key; data untouched
Envelope moved2 = bulla.recontext(env, oldCtx, newCtx); // new context; re-sign if signed
Envelope fresh  = bulla.reencrypt(env, ctx);         // stale cipher; new DEK and KWK
Envelope signed = bulla.resign(env, ctx);
Envelope att    = bulla.attest(env, ctx, reason);    // deliberate only
HeaderView h    = env.header();                      // no keys; unauthenticated view
```

| Operation | Use it to | Data re-encrypted? | Reads the body? |
|---|---|---|---|
| [`rewrap`](#rewrap) | Move to the current keys | No | No (optional) |
| [`recontext`](#recontext) | Change the context | No | No |
| [`reencrypt`](#reencrypt) | Change the data cipher | Yes | Yes |
| [`resign`](#resign) | Rotate the signer | No | No |
| [`attest`](#attest) | Sign unsigned data | No | Yes |

!!! note "Open-only services"
    An [open-only](configuration.md#open-only-services) instance opens envelopes and never
    produces one. `seal` (with `sealing`, `sealDetached` and `sealingDetached`) and every
    operation in the table above throw
    `IllegalStateException("this Bulla instance is open-only")` before anything is read or
    any key service is called. What an open returns reports `Staleness.Unmeasured`. Every open and
    `Envelope.header()` work as usual.

!!! note "Detached envelopes"
    Only `rewrap` has a detached form (`rewrapHeader`). `recontext`, `reencrypt`,
    `resign` and `attest` take attached envelopes only; detached variants are
    planned.

## Seal and open

`seal` returns an `Envelope`, and `open` takes one. `open` verifies everything (header, context, key
commitment, signature policy and every frame) before it returns anything.

```java
Envelope envelope = bulla.seal(bytes, ctx);
Opened<byte[]> opened = bulla.open(envelope, ctx);
```

### Streaming

`sealing` and `opening` wrap streams, for values of any size. Both streams hold the frame key
and **must be closed**, also when you stop early: closing wipes the key and closes the
underlying stream. A stream that is abandoned without being closed keeps the key in memory
until it is garbage collected. Always use try-with-resources.

`sealing` returns a `SealingStream`, and **only its `finish()` completes the envelope**: it
writes the final frame and any writer signature, then closes the stream. Call it once the whole
value is written. Closing without `finish()` abandons the envelope: no final frame and no
signature are written, so if the value's source fails part-way (a dropped upload, a read
error), the exception leaves the try block before `finish()` and what reached the target never
opens. It is never a valid envelope of the part that was read. A failed write, flush or
`finish()` abandons it the same way. Don't hand the stream to code that closes it when done,
as some serializers do: that abandons the envelope too. With a wrapper such as a `Writer`,
flush the wrapper, then call `finish()`; closing the wrapper afterwards is harmless.

The streaming methods take over the stream you give them: it is closed when the returned
stream is closed, or at once if the call itself throws (a refused header, an unavailable key
service), so the idiom below never leaks a file handle.

```java
try (SealingStream out = bulla.sealing(Files.newOutputStream(path), ctx)) {
  value.transferTo(out);
  out.finish();                                                 // only on success
}

try (InputStream in = bulla.opening(Files.newInputStream(path), ctx)) {
  in.transferTo(sink);                                          // see caveat
}

Opened<byte[]> all = bulla.openVerified(source, ctx, maxBytes);         // buffer, verify, return
```

`sealing` makes every key service call before it returns, and writes nothing to the target
until the first frame is sealed. Its envelope is the same as `seal` would produce for the same
bytes, apart from the random values; a writer signature is made by `finish()`, after the final
frame, and written after it. `opening` authenticates the header (context, key commitment and
the signer allowlist, and refuses an unsigned envelope a key requires to be signed) before it
returns, so no byte is released from an envelope whose header is unauthentic; after that, each
frame is released once it authenticates. The final frame, and the end of the stream, are
released only after the writer signature over the whole body verifies.

!!! warning "Streaming caveat"
    `opening()` releases plaintext frame by frame, and truncation, and the writer signature,
    are only checked at the end of the stream: a stream cut at a frame boundary, with bytes
    after the last frame, or with a body the signature does not cover, fails only on the read
    that reaches the end. Don't act on partial output. `openVerified`
    buffers, verifies and then returns: it is the default for anything that fits in memory.

`openVerified` stops reading as soon as the envelope is certainly larger than `maxBytes` and
throws `IllegalStateException`. Otherwise it reads up to the end of the envelope. It never
closes the source: you own it.

### Detached envelopes

The [detached form](concepts/envelopes.md#forms) keeps a small header (for a database row)
apart from the body (for an object store). Each part must belong to the other: a body from
another envelope fails the key commitment, and a body with another `dataVersion` is refused.

```java
DetachedEnvelope detached = bulla.sealDetached(bytes, ctx);
Opened<byte[]> opened = bulla.openDetached(detached.header(), detached.body(), ctx);

try (DetachedSealing sealing = bulla.sealingDetached(objectStoreOut, ctx)) {
  value.transferTo(sealing.body());                             // the header is ready already
  sealing.body().finish();                                      // only on success
  rows.saveHeader(id, sealing.header().text());
}

try (InputStream in = bulla.openingDetached(header, objectStoreIn, ctx)) {
  in.transferTo(sink);                                          // same caveat as opening()
}
```

### Text form

`Envelope` and `DetachedHeader` are values you store. `text()` gives `bulla1.` followed by
unpadded base64url, for text columns, JSON and caches; `bytes()` gives the raw bytes, for
binary columns, files and queues. `fromText` and `fromBytes` rebuild them, parsing the header
eagerly. Decoding is strict: padding, whitespace, the standard base64 alphabet, non-zero
trailing bits, a header of another form and anything malformed are refused with the generic
`RefusedException`. A detached body is plain bytes (`DetachedEnvelope.body()`) and has no
text form.

```java
String text       = envelope.text();
Envelope envelope = Envelope.fromText(text);        // or Envelope.fromBytes(bytes)
String headerText = detached.header().text();       // a DetachedHeader, the same shape
```

## Rewrap

Moves an envelope onto the current [sealing keys](concepts/slots.md#sealing-keys) without
touching the data. Bulla unwraps the data key through a usable slot, then builds the new
slot set:

- a fresh slot for every key in `seal.keys`, in that order, each with a new key-wrapping
  key (slots already present for those keys are rewrapped too),
- then the **slots for keys not configured here**, unchanged and in their original order
  (they still wrap the same data key), unless called with `RewrapOption.DROP_FOREIGN`,
- and nothing else: slots for `decrypt-only` keys, forbidden keys and configured keys no
  longer in `seal.keys` are dropped.

The data key, the data section (cipher, frame size, nonce prefix, key commitment), the body
and the signature section stay byte for byte the same; only the header MAC is recomputed.

```java
Envelope moved   = bulla.rewrap(env, ctx);
Envelope checked = bulla.rewrap(env, ctx, RewrapOption.VERIFY_BODY);  // also open every frame
Envelope trimmed = bulla.rewrap(env, ctx, RewrapOption.DROP_FOREIGN); // drop foreign slots

DetachedHeader header2 = bulla.rewrapHeader(header, ctx);                    // detached: body untouched
DetachedHeader header3 = bulla.rewrapHeader(header, bodyIn, ctx, RewrapOption.VERIFY_BODY);
```

Rewrap authenticates the whole header first (it unwraps the data key, verifies the header
MAC under the given context, checks the key commitment and checks any signer against the
allowlist and signature policy), before any key service is asked for a new key. It usually
doesn't read the body, so a detached multi-gigabyte body is never read to change keys, and it
then can't verify the signature, which covers the body; the body and the signature are still
checked on every open. With `RewrapOption.VERIFY_BODY` every frame and the signature are
verified too, for migrations that want proof before retiring a key. `rewrapHeader` then streams the body frame
by frame and never buffers it; it reads the stream you pass to the end but never closes it.

One case always verifies the signature: a signed envelope whose opening key requires
signatures, rewrapped onto a set of sealing keys that includes one that does not. A holder of
an ML-KEM public key can fake a signature; carried onto a key that accepts unsigned
envelopes, it could be stripped and the forgery would open as unsigned. So `rewrap` verifies
it first, the `rewrapHeader` that takes the body reads it, and the header-only
`rewrapHeader` refuses with `IllegalStateException`: pass the body.

Rewrap keeps an existing signature, which stays valid because the signature covers the data
section, the context and the body, not the slots; the body and the signature after it are
carried over unchanged. Rewrapping an **unsigned** envelope onto a key that
requires signatures is refused with `IllegalStateException`: it would be unopenable, and
signing it automatically would launder it. [Attest it first](#moving-unsigned-data-onto-a-key-that-requires-signatures).
A rewrap whose result would have more than 8 slots is refused the same way; drop the
foreign slots with `RewrapOption.DROP_FOREIGN`.

## Recontext

`recontext(env, oldCtx, newCtx)` changes the [context](concepts/context.md) an envelope is bound
to: for example after a record's id changes. It authenticates the header under `oldCtx`
exactly as an open would, keeps every slot, the data key, the data section and the frames
byte for byte, and recomputes the header MAC under `newCtx`. No key service is called.
Afterwards the envelope opens only under `newCtx`.

```java
Envelope moved = bulla.recontext(env, oldCtx, newCtx);
```

A signed envelope is re-signed over the new context, because the context is signed: Bulla
reads the body and verifies the existing signature over it (a changed body fails with the
generic `RefusedException`), then the signing key of the identity that wrote it signs the
same frames with a fresh salt, so the value keeps its writer. When that writer is not one of
this service's [signer identities](configuration.md#bullasignersname-and-bullaverifiersname)
(a verifier, say), re-contexting it is refused with `IllegalStateException`, before the body
is read. An unsigned envelope stays unsigned, and its body is not read.

## Reencrypt

Changes the data layer: a new data key, new frames under the current cipher, new slots. Use
it when the **cipher** is stale; key changes never need it.

Because the data key changes, every slot is invalidated, including foreign slots this
service can't recreate. Reencrypt therefore **refuses** when foreign slots are present unless
told to drop them, so a disaster-recovery copy is never lost silently. (Writer-only ML-KEM
keys configured here *can* be recreated, since only the public key is needed.)

```java
byte[] fresh   = bulla.reencrypt(env, ctx);
Envelope dropped = bulla.reencrypt(env, ctx, RewrapOption.DROP_FOREIGN);
```

Reencrypt always fully opens and verifies the envelope first, every frame included, then
seals the same bytes with a new data key and nonce prefix, the current cipher and frame
size, and a fresh slot for every key in `seal.keys`.

A signed envelope is re-signed by the signing key of the identity that wrote it, but only if
its existing signature verified under a trusted signer, so the value keeps its writer. A
signed envelope whose writer is not one of this service's signer identities is refused (its
provenance would be lost silently); an unsigned one stays unsigned, and
reencrypting it onto a key that requires signatures is refused, as for rewrap. Every refusal
is an `IllegalStateException`, raised before the body is decrypted.

## Resign

Re-signs an envelope with the signing key of the identity that wrote it, for **planned**
signer or signature-algorithm rotation: the envelope reported stale for its signer
(`Reason.SIGNER`), because an earlier key of one of this service's signer identities signed it.
A value never moves to another identity.

```java
Envelope signed = bulla.resign(env, ctx);
```

Resign authenticates the header first exactly as an open would: it unwraps the data key,
verifies the header MAC under the given context and checks the key commitment and that the
existing signature names a trusted, non-forbidden signer. It then reads the body and
verifies the existing signature over it. Anything else (an untrusted, forbidden or invalid
signature, a changed body, a wrong context, a tampered header) fails with the generic
`RefusedException`.

Only the signature and the header MAC change. Every slot, the data section and the frames
are kept byte for byte, and no key service is called. The new signature covers the same
data, context and frames, under a fresh salt, and names the identity's signing key.

Resigning an **unsigned** envelope is refused with `IllegalStateException` (use
[`attest`](#attest)), and so is resigning a value whose writer is not one of this service's
signer identities.
Both refusals come only after the header authenticates.

It cannot recover from a compromised signer: that would re-sign the attacker's forgeries
too. For that, see [attest](#attest).

## Attest

Signs a previously unsigned envelope (or one from a retired signer) with the current
`seal.signer`. It asserts provenance that **you** established out of band, so it is never
run by library automation and always takes a reason.

```java
Envelope attested = bulla.attest(env, ctx, "restored from the 2026-11 audited backup");
```

!!! danger "Attest signs whatever it is given"
    Attest signs **any** envelope whose header MAC verifies under the context you pass. That
    includes content forged by anyone who can make such an envelope (a holder of an ML-KEM
    public key), envelopes sealed in another deployment, and envelopes signed by a **retired
    signer** (one that is unknown here or of a forbidden algorithm): their signature is dropped unread, so
    Bulla can't tell them from genuine data. Your reason and the audit record are the only
    control: attest only what you have vouched for some other way.

Attest runs an *attest-open*: every check of a normal open (allowlist, unwrap, header MAC,
commitment, every frame) except signature policy, which is the thing being replaced. What
happens to the old signature depends on who signed it:

- **A signer configured here whose algorithm is not forbidden:** the signature is
  verified over the body as it stands before it is replaced. A body that fails, such as one a
  reader re-bodied under a trusted writer's header, or a header whose algorithm or signature
  length isn't that signer's configured scheme, is refused with the generic
  `RefusedException`; attest does not launder it.
- **A retired signer** (unknown here, or of a forbidden algorithm): the trailer is dropped unread. Nothing
  checks that the body is what that signer signed, so you are vouching for it unchecked.
- **No signature:** the envelope is signed as it is.

Every slot, the data section and the frames are kept byte for byte, and no key service is
asked for a new key; only the signature (with a fresh salt, over the same frames) and the
header MAC change.

On success it logs one `INFO` record on the `org.jwcarman.bulla.audit` logger:

```
attest sid=api-svc-2026 header=3f9a… out=81c0… reason="restored from the 2026-11 audited backup"
```

`header` and `out` are the hex SHA-256 of the attested envelope's header and of the returned
envelope's header, each without its MAC, so a stored envelope can be matched to the record
that produced it. The record never contains the context or the content.

The reason must be non-blank and may not contain control, format, line-separator or
paragraph-separator characters, so the record is always a single line. It is always the
last field, in double quotes, with `\` and `"` escaped as `\\` and `\"`. Every field before it
is written by Bulla, so a reason can't change what `sid`, `header` or `out` say to a parser
that reads the fields in order and the reason as a quoted string. It can still contain text
that looks like fields (`reason="ok sid=x"`), so don't match fields by searching the whole
line.

Attest refuses with `IllegalStateException`, before anything is read or any key service is
called, when there is no `seal.signer`, or when the `org.jwcarman.bulla.audit` logger
doesn't record `INFO`: the record is what accounts for bypassing signature policy, so attest
never runs without it.

Route the `org.jwcarman.bulla.audit` logger to durable storage: Bulla can only check that
`INFO` is enabled, not that a handler keeps the record. With Spring Boot, see
[The audit logger](spring-boot.md#the-audit-logger) for the level setting and a Logback
appender.

**Signer compromise:** remove the signer (its envelopes stop opening), then attest the
envelopes whose provenance you can re-establish. Because an unknown signer's signature is
dropped unread, this is exactly the case where attest vouches for the body unchecked.

## Moving unsigned data onto a key that requires signatures

A rewrap refuses to put an unsigned envelope onto a key that requires signatures, such as an
ML-KEM key: this is the main post-quantum migration path (local or KMS keys onto ML-KEM).
Add the key to `seal.keys`, then attest each envelope and rewrap the result:

```java
Envelope moved = bulla.rewrap(bulla.attest(env, ctx, "legacy intake, verified in OPS-7"), ctx);
```

The warning on [`attest`](#attest) applies in full. Run it only from an operator-invoked tool
that records the reason; it is never invoked by library automation, such as stale handling
on read.

## Reading a header without keys

`Envelope.header()` (and `DetachedHeader.header()`) reads an envelope or a detached header without any key, for
inventory and planning: which cipher, keys, key versions and signer protect what. It also
gives the names and byte lengths (never the values) of each slot's fields, the wrapped key's
length and the encrypted signature's length, as unauthenticated as the rest.

```java
HeaderView h = env.header();                   // from text: Envelope.fromText(text).header()
h.cipher();                                    // "AES-256-GCM-SHA256"
h.slots();                                     // [SlotView[alg=AWS-KMS-AES-256-GCM-SHA256, kid=arn:…, keyVersion=Optional.empty,
                                               //   fields=[FieldView[name=…, length=…]], wrappedKeyLength=48], …]
h.signer();                                    // Optional[SignerView[sid=api-svc-2026, sigAlg=ML-DSA-65, encSigLength=3327]]

boolean stillOnOldKey = h.slots().stream().anyMatch(s -> s.kid().equals("local-2025"));
```

Typical uses: find the envelopes that still have a slot for a key you want to retire, the
ones that use a cipher you want to move away from, or the ones signed by a signer you are
rotating, then rewrap, reencrypt or resign them.

!!! danger "The view is unauthenticated"
    The header MAC needs the data key, so nothing in this view is checked. Anyone who can
    edit stored envelopes can make it say anything: add or hide slots, name another signer,
    claim another cipher. **Never make a security decision from it** (whether to trust, open,
    skip or delete a record). Use it only to choose what to process; `rewrap`, `reencrypt`,
    `resign` and `open` authenticate every header byte before acting, and Bulla's own
    decisions (stale status, the reported key and key version) always use values
    authenticated on open.

    Every string in the view (cipher, `alg`, `kid`, key version, `sid`, signature algorithm)
    is **attacker-chosen** and may hold line breaks, terminal escapes, NULs or bidirectional
    overrides: escape it before logging or displaying it. `toString()` on the view, its slots
    and its signer does this for you, writing such characters as `\uXXXX` (`\u{XXXXX}` beyond
    the BMP) and doubling backslashes; the accessors return the raw values.

The header is parsed structurally only, without consulting configuration or key services:
a cipher, key algorithm or signature algorithm this deployment doesn't know (from a newer
version, or another team's disaster-recovery key) is shown as it is, not refused. Slot
contents (wrapped keys, KMS ciphertexts, ML-KEM encapsulations) are not part of the view,
and only the header is read, never the body. Input that is not a well-formed attached
envelope or detached header (including a detached body, which has no header) fails with
the usual `RefusedException`.

## Startup summary

Every successful `build()`, and so every Spring Boot start, logs one `INFO` record on the
`org.jwcarman.bulla.config` logger saying what the instance uses. Plain Java gets it through
`System.Logger` (JUL by default); Spring Boot routes it into its own log. This one is from the
example application's `vault` profile:

```
INFO org.jwcarman.bulla.config : Bulla configuration: deployment 'example', mode sealing, cipher AES-256-GCM-SHA256, frame-size 65536
  stale reads: logged
  key 'kem': role seal, alg ML-KEM-768-SHA256, signatures required, description 'kid vault-kem-2026, public-key sha256:874b9f26…fe01'
  key 'main': role seal, alg LOCAL-HKDF-SHA256, signatures optional, description 'kid vault-main-2026'
  signer 'app': sids 'example-app-2026'; signs with 'example-app-2026'
  sid 'example-app-2026' of 'app': role seal, alg ML-DSA-65, public-key sha256:80d36ea4…fee1
```

- The first line has the deployment and the mode, `sealing` or `open-only`. A sealing
  instance adds its data cipher and frame size.
- Each key has a line in configuration order. Its role is `seal` (it gets a slot in every new
  envelope), `open`, `decrypt-only` or `forbidden`. The line also gives its alg and the
  signature policy in force, then its `description`, which is what its backend reports:
    - Local keys show the `kid`.
    - ML-KEM keys add a public-key fingerprint, and `writer-only` when there is no private key.
    - X-Wing and HQC keys show the same as ML-KEM keys.
    - OpenBao Transit keys add the address, mount, Transit key, namespace and auth method.
    - PKCS#11 keys add the slot and key label.
    - AWS KMS keys show only the Region and the key id (and the same for `call-as`, with an
      alias by name), not the `kid`.
    - Google Cloud KMS keys show the location, key ring and key, not the project; Azure Key
      Vault keys show the vault (or managed HSM) and key name.
- Each identity has a line too: `signer` or `verifier`, its name and its `sid`s; a signer
  adds the `sid` it signs with and, when it has earlier keys, the `sid`s whose values it
  re-signs (`re-signs values from …`). Then each of its keys has a line: role `seal` (the
  signing key of the `seal.signer`), `sign` (another signer's signing key), `earlier`,
  `verify` or `forbidden`, its alg and a public-key fingerprint.
- Last come `allow.ciphers` and the forbid lists, when set. `forbid.keys` is a count only.
  No `allow.ciphers` line means it is unset: every built-in cipher is allowed.

The same summary, as JSON, is what Spring Boot's read-only
[`bulla` actuator endpoint](spring-boot.md#actuator-endpoint) shows, and
`Bulla.configurationSummary()` returns it as a `ConfigurationSummary` record. The log is
rendered from that record, so neither can show something the other leaves out. The record
is computed once and holds raw strings; each view escapes them for its own medium.

A fingerprint is `sha256:`, then the first 8 and last 4 hex characters of SHA-256 over the raw
public key. Compare it with the same digest of the key you deployed.

**Never shown:**

- Key material of any kind: local master keys, ML-KEM and ML-DSA private keys and seeds.
- Any credential: OpenBao tokens, AppRole role ids and secret ids, Kubernetes role names,
  credential file paths.
- Any hash or fingerprint of a secret. Only public keys are fingerprinted.
- Full AWS ARNs and account ids. A forbidden `kid` may be one, so only the count is shown.
- Plaintext and context values.

Free text such as the deployment name is escaped, so no value can start a line of its own.
Names, `sid`s, the deployment and each description are in single quotes, with any quote
inside escaped as `\'`, so no value can forge a field either. A description keeps at most
its first 256 characters (code points); a backend whose `describe` throws shows
`description unavailable`, startup logs one warning on the `org.jwcarman.bulla.Bulla` logger
naming the key (never the exception's message), and startup goes on.

To silence the summary, raise the `org.jwcarman.bulla.config` logger above `INFO`. Nothing is
computed then. Bulla's startup warnings use another logger and still show. A root level of
`warn`, as in [the audit logger example](spring-boot.md#the-audit-logger), hides it too. With
Spring Boot:

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/quiet-summary.yml"
```

With JUL in plain Java, set `org.jwcarman.bulla.config.level = WARNING` in your
`logging.properties`. A key backend add-on supplies its part of the line through
`KeyWrapper.describe` (see [Key backends](backends/index.md#the-keywrapper-spi)).

## Crypto inventory (CBOM)

`Bulla.cbom()` returns a [CycloneDX](https://cyclonedx.org/) 1.6 cryptographic bill of materials
(CBOM) as a JSON `String`: what this instance's configuration uses, for an auditor or a
crypto-agility inventory. It is built from the same configuration as the startup summary and
holds:

- the algorithms in use (the seal cipher, each key's algorithm, each signer's scheme and what the
  format itself uses), each with its primitive, parameter set, security levels and, where a
  standard assigns one, its OID;
- one entry per usable key, with its state and custody (`local`, `aws-kms`, `gcp-kms`,
  `azure-key-vault`, `openbao`, `pkcs11` or `unknown`). A forbidden key is left out;
- each key of every signer and verifier identity (`bom-ref` `signer:<sid>`), named by its
  identity, with its public key's fingerprint;
- the dependencies between them.

It never contains key material, and leaves out each key's `kid` and `private-key-ref` unless you
pass `CbomOption.INCLUDE_KEY_REFS`:

```java
String cbom = bulla.cbom();
String withRefs = bulla.cbom(CbomOption.INCLUDE_KEY_REFS);
```

An open-only instance works too and lists only what opens. A Spring Boot application can serve
the document at [`/actuator/bulla/cbom`](spring-boot.md#crypto-inventory-cbom).
