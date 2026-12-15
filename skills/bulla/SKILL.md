---
name: bulla
description: Use when writing or reviewing Java code that seals, opens, refreshes or endorses values with the Bulla envelope-encryption library (org.jwcarman.bulla), configures it (bulla.* properties, Bulla.builder(), Bulla.forTests()), streams large values through it, or writes a refresh sweep for key rotation.
---

# Bulla

Bulla encrypts values into self-describing envelopes. Keys, ciphers and key services change by
configuration; stored values are brought up to date by `refresh`, never by re-sealing by hand.
Full docs: https://jwcarman.github.io/bulla/ (index for agents: `llms.txt`).

## Setup

Spring Boot: add `org.jwcarman.bulla:bulla-spring-boot-starter` (version from `bulla-bom`), and
configure a key. The secret comes from the environment or a secrets manager, never a literal:

```yaml
bulla:
  keys:
    main:
      alg: LOCAL-HKDF-SHA256
      kid: main-2026                 # stored in every envelope; never change it
      secret: ${BULLA_LOCAL_KEY}     # 32 random bytes, base64
```

Then inject the `Bulla` bean. Plain Java: add `bulla-core` and build one instance, shared by the
whole application (it is thread-safe):

```java
Bulla bulla =
    Bulla.builder()
        .key(KeyConfig.local("main", "main-2026", System.getenv("BULLA_LOCAL_KEY")))
        .build();
```

Unit tests: `Bulla.forTests()` needs no configuration. Each call has a fresh random key, so a
value it seals opens only in that same instance; never use it outside tests (it logs a warning
on every call). Seal and open with the same instance.

```java
Bulla bulla = Bulla.forTests();
```

## Kinds

Declare each kind of value once, as a constant. The purpose is a hand-written name that never
changes once data exists; the context binds each value to its record, built from the reference.

```java
record PatientRef(UUID tenantId, UUID patientId) {}

static final Kind<PatientRef, String> DIAGNOSIS =
    Kind.ofString("acme.patient-diagnosis", PatientRef.class)
        .contextUuid("tenant", PatientRef::tenantId)
        .contextUuid("patient", PatientRef::patientId)
        .unsigned();                  // or .writtenBy("acme.billing") when others read it

static final Kind<UUID, byte[]> SCAN =
    Kind.ofBytes("acme.document-scan", UUID.class)
        .contextUuid("document", id -> id)
        .unsigned();
```

`Kind.of(purpose, refType, ValueCodec.of(encode, decode))` takes any codec. `Kind.raw()` is for
bytes under a `Context` you build yourself (`Context.of("table", "patients", "id", id)`).

## The four operations

Create the sealer, opener and refresher once (they are thread-safe), then:

```java
Sealer<PatientRef, String> sealer = bulla.sealer(DIAGNOSIS);
Opener<PatientRef, String> opener = bulla.opener(DIAGNOSIS);
Refresher<PatientRef> refresher = bulla.refresher(DIAGNOSIS);

Envelope envelope = sealer.seal(ref, "flu");
String column = envelope.text();                                      // "bulla1...", for a text column

String value = opener.open(ref, Envelope.fromText(column)).value();   // open returns Opened<V>
Opened<String> opened = opener.open(ref, envelope);                   // also provenance(), staleness(), openedBy()

RefreshOutcome<Envelope> outcome = refresher.refresh(ref, envelope);  // Current, Replaced or Blocked

Envelope endorsed = sealer.endorse(ref, envelope, "checked against the paper chart");  // a person's decision only
```

The arguments choose the size. Streams mean streamed, for values too large for memory; the
streamed forms return the `Header` where the in-memory form returns an `Envelope`:

```java
Sealer<UUID, byte[]> scans = bulla.sealer(SCAN);
Opener<UUID, byte[]> scanOpener = bulla.opener(SCAN);
Refresher<UUID> scanRefresher = bulla.refresher(SCAN);

Header sealedHeader = scans.seal(id, out, body -> Files.copy(source, body));         // BodyWriter
Opened<Long> copied = scanOpener.open(id, in, body -> body.transferTo(target));      // BodyReader: return what you computed, or the byte count
RefreshOutcome<Header> streamed = scanRefresher.refresh(id, in, out);
Header endorsedHeader = scans.endorse(id, in, out, "restored from the audited backup");
```

A header stored apart from its body (header in a row, body in object storage):

```java
Header header = scans.sealBody(id, bodyOut, body -> Files.copy(source, body));
Opened<Long> read = scanOpener.openBody(id, header, bodyIn, body -> body.transferTo(target));
RefreshOutcome<Header> headerOnly = scanRefresher.refreshHeader(id, header);        // never reads the body
RefreshOutcome<Header> withBody = scanRefresher.refreshBody(id, header, bodyIn, bodyOut);
```

`Envelope`, `Header` and `Body` each have `bytes()`, `text()`, `fromBytes` and `fromText`;
`envelope.header()`, `envelope.body()` and `Envelope.of(header, body)` split and join them.
`Header.fromStream(in)` reads only the header, without keys; everything on a `Header` is an
unauthenticated claim until opened, never a basis for a security decision.

Streamed methods throw `IOException`, never close your streams, and can fail at the end, after
output was written (a bad signature, `RejectedWriterException`): write to a temporary place and
move it into place only when the call returns.

## A sweep

Bulla doesn't own the loop. Page through storage, refresh each value, and write a replacement
back only if the row is unchanged:

```java
for (Row row : rows.page(after, 500)) {
  try {
    if (refresher.refresh(row.ref(), Envelope.fromText(row.token()))
          instanceof RefreshOutcome.Replaced(var fresh, var _)) {
      rows.replaceIfUnchanged(row, fresh);            // compare-and-set on the old token
    }
  } catch (RejectedWriterException e) {
    review.record(row.ref(), e.provenance());       // a person decides: endorse or delete
  } catch (RefusedException e) {
    suspicious.record(row.ref());                   // forged or tampered
  }
  // KeyServiceUnavailableException propagates: stop the pass and retry later
}
```

What a refresh couldn't fix (`Replaced` with `remaining`, and `Blocked`) is reported for you to
the `StaleListener` (`refreshLeftover`): logged on `org.jwcarman.bulla.stale`, or counted in
`bulla.refresh.leftovers` with the starter and Micrometer. Each `Remaining(reason, obstacle)`
names the obstacle, whose name says the fix (`UnsignedValue`: a person must endorse;
`NeedsBody`: refresh with the body; `NeedsInMemoryRefresh`: refresh the whole envelope in
memory; `ForeignSlots`: `RefreshOption.DROP_FOREIGN_SLOTS`; `OutsideIdentity`: only the writer
can fix it; `SlotLimit`: drop slots).

## Errors

| Category | Reported as | Do |
|---|---|---|
| Your code is wrong | `IllegalArgumentException`, `IllegalStateException`, `NullPointerException` | fix the code |
| Data, settings or environment | unchecked `BullaException`s, below | handle it, or fix the settings |
| A normal situation | an arm of a sealed result (`Staleness`, `RefreshOutcome`, `Provenance`) | switch over it, no `default` |

- `RefusedException`: malformed, forged, tampered, or the wrong ref or context. Treat it as
  suspicious; never retry it or swallow it.
- `RejectedWriterException`: authenticated, but written by a writer the kind doesn't accept;
  `provenance()` names the writer and is safe to log. A person decides to endorse or delete.
- `KeyServiceUnavailableException`: retry later. `KeyUnusableException`: a key is disabled or
  lacks permission.
- `ConfigurationException`: fix the setting it names (startup, creating a sealer, opener or
  refresher, `seal`, `endorse`). `CodecException`: the codec failed.

Every exception message names its fix. Read it and do what it says.

## Mistakes to avoid

1. **Ignoring staleness.** `open` reports a stale value, but nothing changes until a sweep calls
   `refresh` and writes back each `Replaced`. A key can't be retired until the sweep reports
   nothing stale on it.
2. **Swallowing `RefusedException` or `RejectedWriterException`.** They mean a forged, tampered,
   misplaced or untrusted value. Record them for a person; never catch and ignore, and never
   fall back to the stored bytes.
3. **Endorsing automatically.** `endorse` signs whatever it is given, forgeries included. Only a
   person, with a real one-line reason, ever calls it; never in a sweep, a catch block or a
   retry path.
4. **Buffering large values in memory.** For values of unknown or large size, use the streamed
   overloads; don't `readAllBytes()` a large stream into `Envelope.fromBytes`, and don't wrap a
   large value in a `byte[]` to call the in-memory `seal`.
5. **Streaming with a non-byte kind.** Streamed `seal` and `open` need `Kind.ofBytes(...)`,
   `Kind.raw()` or a kind with `ValueCodec.bytes()`; any other kind throws
   `IllegalStateException`. Declare a value that may be large as a byte kind from the start.
