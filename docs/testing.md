# Testing

`bulla-test` is a test kit for code that uses Bulla. It builds a `Bulla` with no configuration,
signs as an identity for `writtenBy` kinds and `endorse`, seals stale values for refresh sweeps,
and records what the stale listener hears. Add it at test scope only:

```xml
<dependency>
  <groupId>org.jwcarman.bulla</groupId>
  <artifactId>bulla-test</artifactId>
  <scope>test</scope>
</dependency>
```

Its version comes from `bulla-bom`, like every other Bulla module.

!!! warning "Never in production"
    A kit's keys are random and live only as long as the kit: what one kit seals opens only in
    that same kit, never after a restart. A `RefusedException` in a test usually means two kits
    are being mixed; seal and open with the same one.

## No configuration

```java
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.test.TestBulla;

TestBulla test = TestBulla.create();
Bulla bulla = test.bulla();

Envelope envelope = bulla.sealer(DIAGNOSIS).seal(ref, "flu");
assertThat(bulla.opener(DIAGNOSIS).open(ref, envelope).value()).isEqualTo("flu");
```

`test.bulla()` returns the same instance on every call: hand it to the code under test. The
deployment is `test`. `create()` has no signer, so it suits kinds that are `.unsigned()` or name
no writer.

## Signing

```java
TestBulla test = TestBulla.signingAs("acme.api-svc");
```

The kit signs as `acme.api-svc` with a random in-memory `ML-DSA-65` key. The identity is both a
signer and the default signer (`seal.signer`), so:

- kinds `.writtenBy("acme.api-svc")` and kinds that name no writer are signed, and open with
  `Provenance.Signed("acme.api-svc", ...)`;
- `.unsigned()` kinds stay unsigned;
- `sealer.endorse(ref, envelope, reason)` works;
- a kind written only by other identities is refused with `ConfigurationException` when its
  sealer is created, as it would be in production.

## Stale values and refresh sweeps

`sealStale` seals a value as it was sealed before a key rotation: under the kit's retired key,
which `test.bulla()` holds `decrypt-only`. It opens as `Stale`, with `DECRYPT_ONLY_KEY` among the
reasons, and a refresh replaces it with a current value.

```java
TestBulla test = TestBulla.create();
Envelope old = test.sealStale(DIAGNOSIS, ref, "flu");

RefreshOutcome<Envelope> outcome = test.bulla().refresher(DIAGNOSIS).refresh(ref, old);
assertThat(outcome).isInstanceOf(RefreshOutcome.Replaced.class);
```

On a signing kit the stale value is signed as `test.bulla()`'s sealer would sign it. Use it to
test a [refresh sweep](guides/keeping-values-current.md) end to end: store a few stale values,
run the sweep, and check that every value now opens `Current`.

## Stale reads and refresh leftovers

Every kit reports to a `RecordingStaleListener`, which remembers what it hears:

```java
test.bulla().opener(DIAGNOSIS).open(ref, old);

assertThat(test.staleListener().staleReads())
    .singleElement()
    .extracting(StaleRead::purpose)
    .isEqualTo("acme.diagnosis");
```

`staleReads()` and `refreshLeftovers()` return snapshots, oldest first, and `clear()` forgets
everything for a fresh start within one test. It is thread-safe, and it also works on its own
with `Bulla.builder().staleListener(new RecordingStaleListener())`.
