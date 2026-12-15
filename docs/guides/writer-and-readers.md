# One Writer, Other Readers

A writer puts values somewhere its readers don't control: a cache, a queue, a shared table,
object storage. Readers must be able to insist that a value was written by that writer. Writer
and readers are separate services, often separate codebases.

## Lead with `writtenBy`

Declare the kind once, in a small module both sides depend on, and name its writer:

```java
public final class PricingKinds {

  public record QuoteRef(UUID tenantId, UUID quoteId) {}

  public static final Kind<QuoteRef, Quote> PRICE =
      Kind.of("acme.quote-price", QuoteRef.class, QUOTE_CODEC)
          .contextUuid("tenant", QuoteRef::tenantId)
          .contextUuid("quote", QuoteRef::quoteId)
          .writtenBy("acme.pricing-svc");

  private PricingKinds() {}
}
```

```java
// the writer
Sealer<QuoteRef, Quote> prices = bulla.sealer(PricingKinds.PRICE);
store.put(ref, prices.seal(ref, quote).text());                   // signs as acme.pricing-svc

// a reader
Opener<QuoteRef, Quote> prices = bulla.opener(PricingKinds.PRICE);
Quote quote = prices.open(ref, Envelope.fromText(stored)).value();  // accepts only acme.pricing-svc
```

Because purpose, context, codec and writer are declared once and shared, writer and reader can't
disagree about any of them. `writtenBy` takes one or more identity names. On the writer, exactly
one of them must be a signer identity of this service, and that is the identity it signs as. On a
reader, only values signed by one of those identities open; an unsigned value, or one signed by
any other trusted writer, throws `RejectedWriterException` (see [Identities](#identities)), and a
signer that isn't trusted at all is a `RefusedException`, like any forgery.

## Identities

An identity is a name and a list of signature keys. The writer configures its own identity under
`bulla.signers`, with the private key of the one key that signs; each reader configures the same
name under `bulla.verifiers`, public keys only:

```yaml
# the writer: acme.pricing-svc
bulla:
  deployment: prod
  signers:
    acme.pricing-svc:
      keys:
        - sid: pricing-2026
          alg: ML-DSA-65
          public-key: ${PRICING_PUBLIC_KEY}
          private-key: ${PRICING_PRIVATE_KEY}
```

```yaml
# a reader
bulla:
  deployment: prod
  verifiers:
    acme.pricing-svc:
      keys:
        - sid: pricing-2026
          alg: ML-DSA-65
          public-key: ${PRICING_PUBLIC_KEY}
```

Identity names are what `writtenBy` refers to, so across services they are a shared contract. A
shared kind binds to whatever each service's configuration calls that name, so use **qualified
names** (`acme.pricing-svc`, not `pricing`) for identities used across teams. The details of
identities, earlier keys and rotation are in
[Configuration](../configuration.md#bullasignersname-and-bullaverifiersname) and
[Writer Signatures](../concepts/signatures.md).

When a reader opens a value, `opener.open(ref, envelope).provenance()` is
`Provenance.Signed(identity, sid, alg)`, naming the identity that owns the verified signing key, or
`Provenance.Unsigned()`.

A value that authenticates in full but was written by someone the kind does not accept (a signer
outside `writtenBy`, or no signer where the kind names its writers) is not a generic refusal: the
open throws `RejectedWriterException`, whose `provenance()` names the verified writer. A person who
trusts that writer can endorse the value with `Sealer.endorse(...)`, or delete it.

## What creation checks

Each check runs when the sealer, opener or refresher is created, so a mistake stops startup
rather than the first request:

- **A sealer** is refused (`ConfigurationException`, naming the purpose and the identities) on an
  open-only service; when none, or more than one, of the kind's `writtenBy` identities is a
  signer here; and when it would not sign (an `.unsigned()` kind, or no `writtenBy` and no
  default signer) while a sealing key requires signatures.
- **An opener** is refused when none of the kind's `writtenBy` names is configured here, as a
  signer or a verifier. A listed name that isn't configured is logged once, at `WARNING`; values
  it signed are refused, which fails closed.
- **A refresher** is refused on an open-only service, and for a `writtenBy` kind none of whose
  identities is a signer here. Use `readerRefresher` on a reader that is meant to refresh (below).

## Readers that only read

A reader that never seals runs [open-only](../configuration.md#open-only-services): its writers
under `verifiers`, no `signers`, no seal settings. It can only create openers. An open-only
service has no seal policy to measure against, so what it opens reports
`Staleness.Unmeasured()` and the stale listener is never called.

A reader that does have seal settings of its own measures staleness against its own keys and
identities, so it may report values only the writer can fix. A reader that doesn't refresh should
run open-only, or set `StaleListener.ignore()`.

## Who refreshes

Refreshing moves values onto **this** service's seal policy: its sealing keys and cipher. A
rewrap writes a fresh slot for each sealing key here, keeps slots for keys not configured here,
and drops slots for every other key this service configures. On the writer that is exactly
right. On a reader with seal settings of its own, it would quietly move the writer's values onto
the reader's keys and drop the writer's slot. The signature survives, so nothing looks wrong, but
the writer and other readers could no longer open them.

So, per topology:

- **Own data:** the application sweeps with a refresher per kind and watches the stale
  counter. With several signer identities, refresh re-signs each value with the identity that
  owns it, so one sweep covers all of them.
- **Writer and readers with local or KMS keys:** the writer sweeps with
  `bulla.refresher(kind)`. Readers can't tell when the writer's data is stale, so progress is
  measured on the writer.
- **ML-KEM, where the writer holds only the public key:** the writer can't open, so it can't
  refresh. A reader holding the private key can, with `bulla.readerRefresher(kind)`.
- **Several services writing their own kinds** each sweep their own.

`bulla.refresher(kind)` is still allowed for a kind with no `writtenBy`, an `.unsigned()` kind and
a raw kind, where this service is assumed to be the writer. A reader with seal settings of its
own can still cut a writer off that way, so each refresher logs once, at `INFO`, the sealing keys
and cipher it will move values onto.

### `readerRefresher` and its precondition

`bulla.readerRefresher(kind)` is the explicit opt-in for a reader that is meant to refresh, such
as an ML-KEM reader holding the private key. It is refused on an open-only service, and logs once
at creation, at `WARNING`, with this service's sealing keys and cipher.

**Precondition: this service's sealing keys and cipher must be the writer's**, or refreshing will
move the writer's values onto the reader's keys and cut the writer off. With that in place,
rewraps apply, and fixes that need the writer's signature (a cipher change, a context move of a
signed value) come back as `Remaining(reason, OutsideIdentity())`: only the writer can fix them,
by sealing again from the source.

## Re-signing keeps the writer

Refresh never re-signs a value as someone else. A signed value is re-signed only with the signing
key of the signer identity here that owns the writer's key, whatever identity that is and whatever
the kind's own writer rule says. A value whose writer is not one of this service's signer
identities can't be re-signed here, and is left with `OutsideIdentity()`. Unsigned values stay
unsigned. The only way to sign a value as someone other than its writer is
[`endorse`](../operations.md#endorse), which a person runs on purpose.
