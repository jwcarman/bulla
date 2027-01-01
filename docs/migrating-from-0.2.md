# Migrating from 0.2

0.3 replaces Bulla's public API with kinds, sealers, openers and refreshers, and four verbs that
are the same in every size: `seal`, `open`, `refresh` and `endorse`. Pre-1.0, the old API is
replaced, not deprecated: there are no compatibility shims. **The byte format is unchanged**
(`headerVersion` 1 / `dataVersion` 1), so every envelope 0.2 wrote opens under 0.3, provided it
is opened under the same context.

## Where each 0.2 call goes

The shortest path for code that built its own `Context`s is a [raw kind](guides/bytes-and-streams.md#raw-kinds):
the same contexts, the same bytes, no purpose added. For new code, and for values you can
migrate, declare a [kind](guides/own-data.md) instead, with `.previously(...)` naming the old
context (see [Changing a kind's context](guides/changing-context.md)).

| 0.2 | 0.3 |
|---|---|
| every type in `org.jwcarman.bulla` | the front door (`Bulla`, kinds, sealers, openers, refreshers, `Envelope`, `Opened`) stays there; `KeyConfig`, `Identity`, `ValueCodec` and other settings move to `org.jwcarman.bulla.config`, every exception to `org.jwcarman.bulla.error`, `RefreshOutcome`, `Obstacle`, `RefreshOption` and `StaleListener` to `org.jwcarman.bulla.refresh` |
| `bulla.seal(bytes, ctx)` | `bulla.sealer(Kind.raw()).seal(ctx, bytes)` |
| `bulla.open(bytes, ctx)` | `bulla.opener(Kind.raw()).open(ctx, Envelope.fromBytes(bytes)).value()` |
| `sealDetached`, `Detached` | `sealer.seal(ref, value)`, then `envelope.header()` and `envelope.body()`, stored apart |
| `sealing`, `SealingStream`, `finish()` | `sealer.seal(ref, out, body -> ...)`, which returns the `Header`; the envelope is finished when the lambda returns |
| `sealingDetached`, `DetachedSealing` | `sealer.sealBody(ref, bodyOut, body -> ...)`, which returns the `Header` to store apart |
| `opening` | `opener.open(ref, in, body -> ...)`, which returns `Opened<T>` with what the lambda returned |
| `openingDetached`, `openDetached(header, body, ctx)` | `opener.openBody(ref, header, bodyIn, body -> ...)`, or in memory `opener.open(ref, Envelope.of(header, body))` |
| `openVerified(in, ctx, maxBytes)` | `opener.open(ref, Envelope.fromBytes(in.readAllBytes()))` for small values, or the streamed `open` |
| `Envelope` utility class (`toText`, `fromText`, `header`) | `Envelope`, `Header` and `Body` value types, each with `bytes()`, `text()`, `fromBytes` and `fromText` |
| `Opened(bytes, writer, keyName, keyVersion, staleness)` | `Opened<V>(value, provenance, staleness, openedBy)`; `bytes()` is `value()`; `writer()` is `provenance()`; key name and version are `openedBy()` |
| `Staleness(stale, fix, reasons)`, `stale()`, `Fix` | `Current()` / `Stale(reasons)` / `Unmeasured()`; no `Fix` |
| `Opened.staleness()` throwing on open-only | `Unmeasured()` |
| `rewrap`, `reencrypt`, `resign` | `bulla.refresher(kind).refresh(ref, env)` (`readerRefresher` on a reader) |
| unconditional `rewrap` (onto new key versions) | `refresh(ref, env, ALWAYS_REWRAP)` |
| unconditional `reencrypt` (a new data key, cipher unchanged) | open and seal again |
| `resign` of a value signed by a different signer entry | add that key to the identity, then `refresh`; or `endorse` |
| `rewrapHeader(header, ctx, options)` | `refreshHeader(ref, header, options)`, which never reads the body |
| `rewrapHeader` with the body | `refreshBody(ref, header, bodyIn, bodyOut, options)`, or `refresh(ref, Envelope.of(header, body))` |
| `recontext` (kind-wide) | `.previously(...)` on the kind or raw kind, plus `refresh` |
| `recontext` (one value to another reference) | a raw refresher with the old context as previous (see [Moving one value](guides/changing-context.md#moving-one-value-to-another-reference)) |
| `attest` | `Sealer.endorse(ref, envelope, reason)` |
| `RewrapOption.VERIFY_BODY`, `DROP_FOREIGN` | `RefreshOption`: refresh always verifies the body; `DROP_FOREIGN_SLOTS`, `ALWAYS_REWRAP` |
| `IllegalStateException` from fix operations that can't proceed | `Obstacle`s in a `RefreshOutcome` (`Replaced` or `Blocked`) |
| `EnvelopeOpenException` for a value from a writer you don't accept | `RejectedWriterException`, naming the verified writer in `provenance()` |
| `Writer.Signed(sid, sigAlg)` | `Provenance.Signed(identity, sid, alg)` |
| `configurationSummary()`, `ConfigurationSummary` | `summary()`, with identities, lineages and stale reporting |
| `BullaConfigurationException`, `EnvelopeOpenException` | `ConfigurationException`, `RefusedException` |
| (none) | `CodecException` |
| `BullaBuilder.signer(SignerConfig)`, `sealSigner(name)` | identities with key lists (`Identity`, `IdentityKey`); `sealSigner` names an identity |
| `bulla.signers` (one key per entry) | `bulla.signers` and `bulla.verifiers`, identities with `keys` |
| rotating by pointing `seal.signer` at a new entry | adding a key to the identity (see [Rotating a signing key](concepts/key-rotation.md#rotating-a-signing-key)) |
| rewrap reads only the header unless asked | refresh always verifies the body (a cost on large values; a header stored apart uses `refreshHeader`) |
| (none) | `TestBulla` in `bulla-test` (test scope), a throwaway instance for unit tests, with a signing kit and stale values |

## A 0.2 sweep, in 0.3

A 0.2 sweep opened each value, read `Staleness.fix()`, and switched on it to call `rewrap`,
`reencrypt` or `resign`. Replace the whole switch with one `refresh`, which chooses and applies
every fix, and says what it couldn't do:

```java
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Refresher;
import org.jwcarman.bulla.error.RejectedWriterException;
import org.jwcarman.bulla.refresh.RefreshOutcome;

// Create the refresher once, before the sweep, not per value
Refresher<Context> refresher = bulla.refresher(Kind.raw());

Envelope envelope = Envelope.fromBytes(bytes);
try {
  if (refresher.refresh(ctx, envelope) instanceof RefreshOutcome.Replaced(var fresh, var _)) {
    storeIfUnchanged(envelope, fresh);
  }
} catch (RejectedWriterException e) {
  review(e.provenance());                 // a person decides: endorse or delete
}
```

What a refresh couldn't fix is reported to the stale listener for you (logged, or counted in
Micrometer with the starter), so the sweep needs no list of its own. See
[Keeping values current](guides/keeping-values-current.md) for the whole sweep.

## Configuration

Signers are identities with key lists. The 0.2 flat form, with `sid`, `alg`, `public-key`,
`private-key` or `private-key-ref` directly under `bulla.signers.<name>`, fails startup in 0.3
with a message that says where each entry moves: under `bulla.verifiers.<name>.keys` if it is
another service whose values this service accepts, or into the `keys` of one of this service's
signers if it is an earlier key of that signer. That message, and the binding behind it, are
removed in 0.4.

```yaml
# 0.2
bulla:
  seal:
    signer: api-svc-2026
  signers:
    api-svc-2026:
      sid: api-svc-2026
      alg: ML-DSA-65
      public-key: ${API_SVC_PUBLIC_KEY}
      private-key: ${API_SVC_PRIVATE_KEY}
    pricing:
      sid: pricing-2026
      alg: ML-DSA-65
      public-key: ${PRICING_PUBLIC_KEY}
```

```yaml
# 0.3
bulla:
  seal:
    signer: acme.api-svc
  signers:
    acme.api-svc:
      keys:
        - sid: api-svc-2026
          alg: ML-DSA-65
          public-key: ${API_SVC_PUBLIC_KEY}
          private-key: ${API_SVC_PRIVATE_KEY}
  verifiers:
    acme.pricing-svc:
      keys:
        - sid: pricing-2026
          alg: ML-DSA-65
          public-key: ${PRICING_PUBLIC_KEY}
```

`sid`s don't change, so every signed envelope keeps opening. Identity names are new: they are
what kinds' `writtenBy` refers to, so choose qualified names shared across services.

## Behaviour changes

- **Rotating a signer by pointing `seal.signer` at a new entry now creates a new identity:** the
  old identity's values are never signer-stale and never re-signed. To rotate, add the new key to
  the identity's `keys`, with the private key, and keep the old key, public key only, as an
  earlier key. See [Rotating a signing key](concepts/key-rotation.md#rotating-a-signing-key).
- **Refresh always verifies a value's body and signature.** 0.2's `rewrap` read only the header
  unless asked with `VERIFY_BODY`. That costs a full read of large values; a header stored apart
  and refreshed with `refreshHeader` still reads nothing but the header.
- **Re-signing never changes who a value is from.** 0.2's `resign` and `attest` signed with
  `seal.signer`; refresh re-signs only with the identity that owns the writer's key, and only
  `endorse` signs as someone else.
- **`open` always returns `Opened<V>`**, so reading a value is `open(ref, envelope).value()`.
  A value from a writer the kind doesn't accept throws `RejectedWriterException` on `open` and
  `refresh`, where every other failure to authenticate is `RefusedException`.
- **Opening reports staleness by default:** logged, or counted in Micrometer with the starter.
  Set `StaleListener.ignore()` to turn it off.
- **A sealer, opener or refresher fails when it is created** for a configuration that can't use
  it (a sealer on an open-only service, say), where 0.2 threw `IllegalStateException` on first
  use.
- **Values sealed under a kind carry its purpose in their context.** Values sealed under a 0.2
  hand-built context don't open under a kind until the kind declares that context with
  `.previously(...)`; a raw kind opens them as before.

## From the revision 7 preview

If you built against the unreleased preview of this API (revision 7 of its design), these names
changed before 0.3:

| Preview | 0.3 |
|---|---|
| `opener.open(ref, env)` returning `V`, `openDetailed` | `opener.open(ref, env)` returning `Opened<V>`; add `.value()` |
| `Writer` (`Signed`, `Unsigned`), `Opened.writer()` | `Provenance` (`Signed`, `Unsigned`), `Opened.provenance()` |
| `Refreshed<E>`: `Unchanged`, `Updated`, `Partial`, `Blocked` | `RefreshOutcome<E>`: `Current`, `Replaced` (both `Updated` and `Partial`), `Blocked` |
| `Refreshed.Rejected(writer)` | `RejectedWriterException`, with `provenance()` |
| `Obstacle.NeedsReseal`, `Obstacle.BodyRequired` | `Obstacle.NeedsBody`; and the new `Obstacle.NeedsInMemoryRefresh` |
| `Sealer.vouch` | `Sealer.endorse`; with no signing key in the settings, `ConfigurationException` |
| `bulla.streamSealer(kind)`, `StreamSealer`, `SealingStream`, `finish()` | `sealer.seal(ref, out, body -> ...)`, `sealer.sealBody(ref, bodyOut, body -> ...)`, on the `ByteSealer` of a `ByteKind` (`Kind.ofBytes`) or `Kind.raw()` |
| `bulla.streamOpener(kind)`, `StreamOpener`, `OpeningStream`, `StreamResult` | `opener.open(ref, in, body -> ...)`, `opener.openBody(ref, header, bodyIn, body -> ...)`, on a `ByteOpener` |
| `DetachedHeader`, `DetachedEnvelope`, `DetachedSealing` | `Header`, `Body`, `Envelope.of(header, body)` |
| `Envelope.header()` returning `HeaderView` | `Envelope.header()` returning `Header` |
| `refreshHeader(ref, header, options)` returning `Refreshed<DetachedHeader>` | `refreshHeader(ref, header, options)` returning `RefreshOutcome<Header>`, still without reading the body |
| `refreshHeader(ref, header, body, options)` returning `Refreshed<DetachedHeader>` | `refreshBody(ref, header, bodyIn, bodyOut, options)` returning `RefreshOutcome<Header>` |
| `openVerified(ref, in, maxBytes)` | `opener.open(ref, Envelope.fromBytes(in.readAllBytes()))`, or the streamed `open` |
| `StaleRead(purpose, stale, writer)` | `StaleRead(purpose, stale, provenance)`; leftovers go to `StaleListener.refreshLeftover` |
