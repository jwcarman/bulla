# Operations

Bulla has four verbs: `seal`, `open`, `refresh` and `endorse`, the same in every size. Sealing
and opening are covered in the guides ([Your own data](guides/own-data.md),
[Bytes and streams](guides/bytes-and-streams.md)); this page is the reference for what `refresh`
does to an envelope, for `endorse`, and for the key-less and configuration views: the header,
the startup summary and the CBOM.

```java
Sealer<R, V> sealer    = bulla.sealer(kind);            // seal, endorse
Opener<R, V> opener    = bulla.opener(kind);            // open
ByteSealer<R> bytes    = bulla.sealer(byteKind);        // also streamed seal and sealBody
ByteOpener<R> reader   = bulla.opener(byteKind);        // also streamed open and openBody
Refresher<R> refresher = bulla.refresher(kind);         // refresh, refreshHeader, refreshBody
Refresher<R> onReader  = bulla.readerRefresher(kind);
Header h               = envelope.header();             // no keys; a claim until opened

Envelope                 env    = sealer.seal(ref, value);
Opened<V>                opened = opener.open(ref, env);
RefreshOutcome<Envelope> r      = refresher.refresh(ref, env, options...);
Envelope                 e      = sealer.endorse(ref, env, reason);
```

The object you call holds the keys the operation needs: a `Sealer` seals and endorses, an
`Opener` opens, a `Refresher` refreshes. `Envelope`, `Header` and `Body` need no keys. Each verb
has a streamed overload that takes streams instead of an `Envelope` and returns a `Header`:
`refresh` and `endorse` on every refresher and sealer, `seal` and `open` on the `ByteSealer` and
`ByteOpener` of a byte kind (`Kind.ofBytes`) or a raw kind; see
[Bytes and streams](guides/bytes-and-streams.md#streams).

!!! note "Open-only services"
    An [open-only](configuration.md#open-only-services) instance opens envelopes and never
    produces one. Creating a sealer, a refresher or a reader refresher there fails with a
    `ConfigurationException` naming the kind; openers and `Envelope.header()` work as usual.
    What an open returns reports `Staleness.Unmeasured()`.

## Refresh

`refresher.refresh(ref, envelope, options...)` authenticates the value fully (header, context,
key commitment, every frame and the signature), checks the kind's writer rule, computes what is
stale, and applies every fix this service can, choosing them itself. It returns a
[`RefreshOutcome`](guides/keeping-values-current.md#the-outcome) saying what it did and what is
left: `Current`, `Replaced` or `Blocked`. A writer the kind doesn't accept throws
`RejectedWriterException`, with nothing applied.
It authenticates and unwraps once and applies its steps from that state: a re-encrypt fixes
cipher, slots and signer in one step; otherwise at most a context move, a rewrap and a re-sign
are needed. Refresh bounds its steps, and throws `IllegalStateException` if they don't converge,
which would be a bug.

| Fix | For | Data re-encrypted? | Changes |
|---|---|---|---|
| [Rewrap](#rewrap) | `SLOT_SET`, `DECRYPT_ONLY_KEY` | No | the slots and the header MAC |
| [Context move](#context-move) | `CONTEXT` | No | the header MAC, and the signature of a signed value |
| [Re-encrypt](#re-encrypt) | `CIPHER` | Yes | everything: a new data key, frames, slots and signature |
| [Re-sign](#re-sign) | `SIGNER` | No | the signature and the header MAC |

A header stored apart from its body is refreshed with `refreshHeader`, which applies only the
fixes confined to the header, or `refreshBody`, which reads the body and writes a new one; see
[Refreshing a header stored apart](guides/bytes-and-streams.md#refreshing-a-header-stored-apart).

### Rewrap

Moves an envelope onto the current [sealing keys](concepts/slots.md#sealing-keys) without
touching the data. Bulla unwraps the data key through a usable slot, then builds the new slot
set:

- a fresh slot for every key in `seal.keys`, in that order, each with a new key-wrapping key
  (slots already present for those keys are rewrapped too),
- then the **slots for keys not configured here**, unchanged and in their original order (they
  still wrap the same data key), unless refreshed with `RefreshOption.DROP_FOREIGN_SLOTS`,
- and nothing else: slots for `decrypt-only` keys, forbidden keys and configured keys no longer
  in `seal.keys` are dropped.

The data key, the data section (cipher, frame size, nonce prefix, key commitment), the body and
the signature section stay byte for byte the same; only the header MAC is recomputed. An existing
signature stays valid, because it covers the data section, the context and the body, not the
slots. A key version alone never makes a value stale; `RefreshOption.ALWAYS_REWRAP` rewraps a
current value anyway, onto each sealing key's current version.

A rewrap that can't apply is left in `Remaining`:

- an **unsigned** value going onto a sealing key that requires signatures: `UnsignedValue()`. It
  would be unopenable there, and signing it automatically would launder it;
  [endorse it first](#moving-unsigned-data-onto-a-key-that-requires-signatures);
- a result with more than 8 slots: `SlotLimit()`. Drop the foreign slots with
  `DROP_FOREIGN_SLOTS`;
- a signed value whose opening key requires signatures going onto a sealing key that doesn't,
  refreshed by `refreshHeader`, `refreshBody` or the streamed `refresh`:
  `NeedsInMemoryRefresh()`. A holder of an ML-KEM public key can fake a signature; carried onto a
  key that accepts unsigned envelopes, it could be stripped and the forgery would open as
  unsigned, so the signature must be verified before the slots move. A streamed refresh writes
  the header before it reaches the signature, so only the in-memory `refresh` makes this move.

### Context move

Moves a value read under one of its kind's [previous contexts](guides/changing-context.md) onto
the kind's context. Every slot, the data key, the data section and the frames are kept byte for
byte, and the header MAC is recomputed under the new context. No key service is asked for a new
key.

A signed value is re-signed over the new context, because the context is signed: the signing key
of the identity that wrote it signs the same frames with a fresh salt, so the value keeps its
writer. When that writer is not one of this service's
[signer identities](configuration.md#bullasignersname-and-bullaverifiersname) (a verifier, say),
the move is left with `OutsideIdentity()`. An unsigned value stays unsigned.

### Re-encrypt

Changes the data layer: a new data key, new frames under the current cipher and frame size, and
a fresh slot for every key in `seal.keys`. It is only ever chosen for a stale **cipher**; key
changes never need it. To re-encrypt a value whose cipher is current (a new data key, same
cipher), open and seal it again.

Because the data key changes, every slot is replaced, including slots for keys not configured
here, which this service can't recreate. So a re-encrypt is left with `ForeignSlots()` when they
are present, unless refreshed with `DROP_FOREIGN_SLOTS`: a disaster-recovery copy is never lost
silently. (Writer-only ML-KEM keys configured here *can* be recreated, since only the public key
is needed.)

A signed value is re-signed by the signing key of the identity that wrote it, after its existing
signature verified; when its writer is not one of this service's signer identities, the
re-encrypt is left with `OutsideIdentity()` rather than drop the signature. An unsigned value
stays unsigned, and re-encrypting it onto a key that requires signatures is left with
`UnsignedValue()`.

### Re-sign

Re-signs a value with the signing key of the identity that wrote it, for planned signing-key or
signature-algorithm rotation: the value is stale with `SIGNER` because an earlier key of one of
this service's signer identities signed it. A value never moves to another identity. Only the
signature (with a fresh salt, over the same frames) and the header MAC change; every slot, the
data section and the frames are kept byte for byte, and no key service is called.

Re-signing can't recover from a compromised signing key: it would re-sign the attacker's
forgeries too. See [Rotating a signing key](concepts/key-rotation.md#rotating-a-signing-key).

## Endorse

`sealer.endorse(ref, envelope, reason)` is the deliberate escape hatch: it signs a value as this
sealer's identity whoever wrote it, and returns the new envelope under the context it was found
under (the kind's, or a previous one). Endorsing a check is signing something you didn't write
and taking responsibility for it, which is exactly this operation. It asserts provenance that
**you** established out of band, so it is never run by library automation and always takes a
reason.

```java
Envelope endorsed = sealer.endorse(ref, envelope, "restored from the 2026-11 audited backup");
```

The sealer must be able to sign: its kind names its writer with `writtenBy(...)` (or names none
and the settings have a `bulla.seal.signer`), and this service holds that identity's signing key.
An `.unsigned()` kind has no identity to endorse as, so it can't endorse. In tests,
`TestBulla.signingAs(identity)` from `bulla-test` gives a Bulla that can (see [Testing](testing.md)).

It returns a plain `Envelope`: you already know who wrote the value before (that is why you are
endorsing it), and the audit record keeps the before and after. The streamed
`sealer.endorse(ref, in, out, reason)` does the same for a value of any size and returns the new
`Header`; if it throws, discard what it wrote to `out`.

!!! danger "Endorse signs whatever it is given"
    Endorse signs **any** value whose header MAC verifies under the kind's context or a previous
    one. That includes content forged by anyone who can make such an envelope (a holder of an
    ML-KEM public key, or of the data key), a value from a writer the kind doesn't accept, an
    unsigned value, and a value signed by a **retired** signing key (one that is unknown here or
    of a forbidden algorithm): such a signature is dropped unread, so Bulla can't tell it from
    genuine data. Your reason and the audit record are the only control: endorse only what you
    have established some other way. A sweep must never endorse a value that threw
    `RejectedWriterException` or came back with `UnsignedValue` without a person deciding to.

Endorse runs every check of a normal open (unwrap, header MAC, commitment, every frame) except
the kind's writer rule and the opening key's signature policy, which are the things being
replaced, so it can reach an unsigned value on a key whose policy is `required`. What happens to
the old signature depends on who signed it:

- **A trusted signer whose algorithm is not forbidden:** the signature is verified over the body
  as it stands before it is replaced. A body that fails is refused with `RefusedException`;
  endorse does not launder it.
- **A retired signer** (unknown here, or of a forbidden algorithm): the signature is dropped
  unread. Nothing checks that the body is what that signer signed, so you are endorsing it
  unchecked.
- **No signature:** the value is signed as it is.

It replaces the signature and nothing else: the header's signature fields, the sealed signature
at the end of the body, and the header MAC. Every slot, the context, the cipher and the frames
stay byte for byte, and no key service is asked for anything new.

On success it logs one `INFO` record on the `org.jwcarman.bulla.audit` logger:

```
endorse kind="acme.plaid-access-token" sid=api-svc-2026 previous=unsigned header=3f9a… out=81c0… reason="restored from the 2026-11 audited backup"
```

- `kind` is the purpose, or `raw` for a raw kind; `sid` is the key that signed the new value.
- `previous` is who signed the value before: `identity/sid`, `unsigned`, or `dropped unread`.
- `header` and `out` are the hex SHA-256 of the endorsed envelope's header and of the returned
  envelope's header, each without its MAC, so a stored envelope can be matched to the record that
  produced it. The record never contains the context or the content.

The reason must be non-blank and may not contain control, format, line-separator or
paragraph-separator characters, so the record is always a single line. It is always the last
field, in double quotes, with `\` and `"` escaped as `\\` and `\"`. Every field before it is
written by Bulla, so a reason can't change what the fields before it say to a parser that reads
them in order and the reason as a quoted string. It can still contain text that looks like
fields (`reason="ok sid=x"`), so don't match fields by searching the whole line.

| Condition | Exception |
|---|---|
| `reason` is blank, or not one line | `IllegalArgumentException` |
| The kind is `unsigned()`, so there's no identity to endorse as | `IllegalStateException` |
| The settings give this service no signing key (open-only, or no signer) | `ConfigurationException` naming `bulla.seal.signer` and `writtenBy(...)` |
| The `org.jwcarman.bulla.audit` logger isn't recording `INFO` | `ConfigurationException` |
| Malformed, tampered, under neither the kind's context nor a previous one, or no key here opens it | `RefusedException` |
| A trusted signer's existing signature fails | `RefusedException` |
| A key service is unreachable, or a key is unusable | `KeyServiceUnavailableException`, `KeyUnusableException` |

Deliberately not failures: an unsigned value, a writer the kind doesn't accept, a signature from
an unknown or retired signer, and an opening key that requires signatures.

The audit record is what accounts for bypassing signature policy, so endorse never runs without
it. Route that logger to durable storage: Bulla can only check that `INFO` is enabled, not that
a handler keeps the record. With Spring Boot, see [The audit logger](spring-boot.md#the-audit-logger).

**A compromised signing key:** remove it (its values stop opening), then endorse the values
whose provenance you can re-establish from a source you trust. Because an unknown signer's
signature is dropped unread, this is exactly the case where endorse takes the body unchecked.

## Moving unsigned data onto a key that requires signatures

A refresh never puts an unsigned value onto a key that requires signatures, such as an ML-KEM
key: it reports `UnsignedValue()`. This is the main post-quantum migration path (local or KMS keys
onto ML-KEM). Add the key to `seal.keys`, have a person endorse each value, then refresh the
result:

```java
Envelope endorsed = sealer.endorse(ref, envelope, "legacy intake, verified in OPS-7");
RefreshOutcome<Envelope> moved = refresher.refresh(ref, endorsed);
```

The warning on [endorse](#endorse) applies in full. Run it only from an operator-invoked tool that
records the reason; it is never invoked by library automation, such as stale handling on read or
a sweep.

## Reading a header without keys

`Envelope.header()` gives an envelope's `Header` without any key, and `Header.fromText`,
`Header.fromBytes` and `Header.fromStream` read a stored one; they serve inventory and planning: which cipher, keys, key versions and signer protect what. It also
gives the names and byte lengths (never the values) of each slot's fields, the wrapped key's
length and the encrypted signature's length, as unauthenticated as the rest.

```java
Header h = env.header();                   // from text: Envelope.fromText(text).header()
h.cipher();                                    // "AES-256-GCM-SHA256"
h.slots();                                     // [Slot[alg=AWS-KMS-AES-256-GCM-SHA256, kid=arn:…, keyVersion=Optional.empty,
                                               //   fields=[Field[name=…, length=…]], wrappedKeyLength=48], …]
h.signer();                                    // Optional[Signer[sid=api-svc-2026, sigAlg=ML-DSA-65, encSigLength=3327]]

boolean stillOnOldKey = h.slots().stream().anyMatch(s -> s.kid().equals("local-2025"));
```

To ask whether this instance has a key for an envelope at all, use `hasKeyFor`. It tells a record
whose key is gone from one that is damaged, which `open` reports alike, and makes no key service
call:

```java
if (!bulla.hasKeyFor(envelope.header())) {
  return "no key configured here opens this record";
}
```

A forbidden or writer-only key doesn't count. It is a hint: anyone who can edit the header can
rename its key, and a matching key doesn't mean the envelope opens. If you destroy keys on
purpose, keep your own list of them rather than treating every `false` as destroyed.

Typical uses of a header: find the envelopes that still have a slot for a key you want to retire, the
ones that use a cipher you want to move away from, or the ones signed by a signer you are
rotating, then refresh them.

!!! danger "The header is unauthenticated"
    The header MAC needs the data key, so nothing in it is checked. Anyone who can
    edit stored envelopes can make it say anything: add or hide slots, name another signer,
    claim another cipher. **Never make a security decision from it** (whether to trust, open,
    skip or delete a record). Use it only to choose what to process; `refresh`, `endorse`
    and `open` authenticate every header byte before acting, and Bulla's own
    decisions (stale status, the reported key and key version) always use values
    authenticated on open.

    Every string in the header (cipher, `alg`, `kid`, key version, `sid`, signature algorithm)
    is **attacker-chosen** and may hold line breaks, terminal escapes, NULs or bidirectional
    overrides: escape it before logging or displaying it. `toString()` on the header, its slots
    and its signer does this for you, writing such characters as `\uXXXX` (`\u{XXXXX}` beyond
    the BMP) and doubling backslashes; the accessors return the raw values.

The header is parsed structurally only, without consulting configuration or key services:
a cipher, key algorithm or signature algorithm this deployment doesn't know (from a newer
version, or another team's disaster-recovery key) is shown as it is, not refused. Slot
contents (wrapped keys, KMS ciphertexts, ML-KEM encapsulations) are not exposed, and only the
header is read, never the body. Input that is not a well-formed envelope or stored header fails
with `RefusedException`; a stored body is refused with a message saying it is a body.

## Startup summary

Every successful `build()`, and so every Spring Boot start, logs one `INFO` record on the
`org.jwcarman.bulla.config` logger saying what the instance uses. Plain Java gets it through
`System.Logger` (JUL by default); Spring Boot routes it into its own log. This one is from the
example application's `vault` profile:

```
INFO org.jwcarman.bulla.config : Bulla configuration: deployment 'example', mode sealing, cipher AES-256-GCM-SHA256, frame-size 65536
  stale reads: reported to org.jwcarman.bulla.autoconfigure.MicrometerStaleListener
  default signer: 'app'
  key 'kem': role seal, alg ML-KEM-768-SHA256, signatures required, description 'kid vault-kem-2026, public-key sha256:874b9f26…fe01'
  key 'main': role seal, alg LOCAL-HKDF-SHA256, signatures optional, description 'kid vault-main-2026'
  signer 'app': sids 'example-app-2026'; signs with 'example-app-2026'
  sid 'example-app-2026' of 'app': role seal, alg ML-DSA-65, public-key sha256:80d36ea4…fee1
```

- The first line has the deployment and the mode, `sealing` or `open-only`. A sealing
  instance adds its data cipher and frame size.
- `stale reads:` says what happens to [stale reads](guides/keeping-values-current.md#the-stale-listener):
  `logged` (no listener configured), `reported to <class>` (the listener's class, such as the
  starter's `org.jwcarman.bulla.autoconfigure.MicrometerStaleListener`), `ignored`
  (`StaleListener.ignore()`), or `not measured (open-only)`.
- `default signer:` (sealing only) names the `seal.signer` identity, which signs for kinds that
  don't name a writer with `writtenBy`. Without one it says `none` and what that means: such
  kinds seal unsigned or, when a sealing key requires signatures, can't seal at all, and the
  line names that key. A sealer for such a kind is refused when it is created.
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
`Bulla.summary()` returns it as a `ConfigurationSummary` record. The log is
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
