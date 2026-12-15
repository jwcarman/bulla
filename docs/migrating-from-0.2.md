# Migrating from 0.2

0.3 replaces Bulla's public API with kinds, sealers, openers and refreshers. Pre-1.0, the old API
is replaced, not deprecated: there are no compatibility shims. **The byte format is unchanged**
(`headerVersion` 1 / `dataVersion` 1), so every envelope 0.2 wrote opens under 0.3, provided it
is opened under the same context.

## Where each 0.2 call goes

The shortest path for code that built its own `Context`s is a [raw kind](guides/bytes-and-streams.md#raw-kinds):
the same contexts, the same bytes, no purpose added. For new code, and for values you can
migrate, declare a [kind](guides/own-data.md) instead, with `.previously(...)` naming the old
context (see [Changing a kind's context](guides/changing-context.md)).

| 0.2 | 0.3 |
|---|---|
| `bulla.seal(bytes, ctx)` | `bulla.sealer(Kind.raw()).seal(ctx, bytes)` |
| `bulla.open(bytes, ctx)` | `bulla.opener(Kind.raw()).open(ctx, env)` |
| `sealDetached`, `Detached` | `streamSealer(kind).sealDetached(ref, bytes)`, `DetachedEnvelope` |
| `sealing`, `SealingStream`, `finish()` | `streamSealer(kind).sealing(ref, out)`, `SealingStream`, `finish()`, unchanged |
| `sealingDetached`, `DetachedSealing` | `streamSealer(kind).sealingDetached(ref, out)`, `DetachedSealing` with a `DetachedHeader` and a `SealingStream` |
| `opening`, `openingDetached` | `streamOpener(kind).opening(...)`, `openingDetached(...)`, returning `OpeningStream` with `result()` |
| `openDetached(header, body, ctx)`, `openVerified` | `streamOpener(kind).openDetached(ref, detached)`, `openVerified(ref, in, max)` |
| `Envelope` utility class (`toText`, `fromText`, `header`) | `Envelope` and `DetachedHeader` value types; detached bodies have no text form |
| `Opened(bytes, writer, keyName, keyVersion, staleness)` | `Opened<V>(value, provenance, staleness)`; `bytes()` is `value()`; `writer()` is `provenance()`; the key version of a slot is `Slot.keyVersion()` on `Envelope.header()` |
| `Staleness(stale, fix, reasons)`, `stale()`, `Fix` | `Current()` / `Stale(reasons)` / `Unmeasured()`; no `Fix` |
| `Opened.staleness()` throwing on open-only | `Unmeasured()` |
| `rewrap`, `reencrypt`, `resign` | `bulla.refresher(kind).refresh(ref, env)` (`readerRefresher` on a reader) |
| unconditional `rewrap` (onto new key versions) | `refresh(ref, env, ALWAYS_REWRAP)` |
| unconditional `reencrypt` (a new data key, cipher unchanged) | open and seal again |
| `resign` of a value signed by a different signer entry | add that key to the identity, then `refresh`; or `vouch` |
| `rewrapHeader(header, ctx, options)`, with or without a body | `refreshHeader(ref, header, options)`, `refreshHeader(ref, header, body, options)` |
| `recontext` (kind-wide) | `.previously(...)` on the kind or raw kind, plus `refresh` |
| `recontext` (one value to another reference) | a raw refresher with the old context as previous (see [Moving one value](guides/changing-context.md#moving-one-value-to-another-reference)) |
| `attest` | `Sealer.vouch` |
| `RewrapOption.VERIFY_BODY`, `DROP_FOREIGN` | `RefreshOption`: always verifies attached bodies; `DROP_FOREIGN_SLOTS`, `ALWAYS_REWRAP` |
| `IllegalStateException` from fix operations that can't proceed | `Obstacle`s in `Refreshed` |
| `Writer.Signed(sid, sigAlg)` | `Provenance.Signed(identity, sid, alg)` |
| `configurationSummary()`, `ConfigurationSummary` | `summary()`, with identities, lineages and stale reporting |
| `BullaConfigurationException`, `EnvelopeOpenException` | `ConfigurationException`, `RefusedException` |
| (none) | `CodecException` |
| `BullaBuilder.signer(SignerConfig)`, `sealSigner(name)` | identities with key lists (`Identity`, `IdentityKey`); `sealSigner` names an identity |
| `bulla.signers` (one key per entry) | `bulla.signers` and `bulla.verifiers`, identities with `keys` |
| rotating by pointing `seal.signer` at a new entry | adding a key to the identity (see [Rotating a signing key](concepts/key-rotation.md#rotating-a-signing-key)) |
| rewrap reads only the header unless asked | refresh always verifies an attached body (a cost on large values; detached headers use `refreshHeader`) |

## A 0.2 sweep, in 0.3

A 0.2 sweep opened each value, read `Staleness.fix()` and called `rewrap`, `reencrypt` or
`resign`. In 0.3 one call chooses and applies every fix, and says what it couldn't do:

```java
// 0.2
Opened opened = bulla.open(bytes, ctx);
switch (opened.staleness().fix()) {
  case REWRAP -> store(bulla.rewrap(bytes, ctx));
  case REENCRYPT -> store(bulla.reencrypt(bytes, ctx));
  case RESIGN -> store(bulla.resign(bytes, ctx));
  case NONE -> { }
}

// 0.3: create the refresher once, before the sweep, not per value
Refresher<Context> refresher = bulla.refresher(Kind.raw());

switch (refresher.refresh(ctx, envelope)) {
  case Refreshed.Unchanged<Envelope>() -> { }
  case Refreshed.Updated<Envelope>(Envelope fresh) -> storeIfUnchanged(envelope, fresh);
  case Refreshed.Partial<Envelope>(Envelope fresh, List<Remaining> left) -> {
    storeIfUnchanged(envelope, fresh);
    report(left);
  }
  case Refreshed.Blocked<Envelope>(List<Remaining> left) -> report(left);
  case Refreshed.Rejected<Envelope>(Provenance provenance) -> suspicious(provenance);
}
```

See [Keeping values current](guides/keeping-values-current.md) for the whole sweep.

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
- **Refresh always verifies an attached value's body and signature.** 0.2's `rewrap` read only
  the header unless asked with `VERIFY_BODY`. That costs a full read of large attached values; a
  detached header refreshed without its body still reads nothing but the header.
- **Re-signing never changes who a value is from.** 0.2's `resign` and `attest` signed with
  `seal.signer`; refresh re-signs only with the identity that owns the writer's key, and only
  `vouch` signs as someone else.
- **Opening reports staleness by default:** logged, or counted in Micrometer with the starter.
  Set `StaleListener.ignore()` to turn it off.
- **A sealer, opener or refresher fails when it is created** for a configuration that can't use
  it (a sealer on an open-only service, say), where 0.2 threw `IllegalStateException` on first
  use.
- **Values sealed under a kind carry its purpose in their context.** Values sealed under a 0.2
  hand-built context don't open under a kind until the kind declares that context with
  `.previously(...)`; a raw kind opens them as before.
