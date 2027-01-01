---
name: bulla
description: Use when Java code must encrypt or decrypt fields, database columns, blobs or files with envelope encryption using the Bulla library (org.jwcarman.bulla) - sealing, opening, refreshing or endorsing values, configuring it (bulla.* properties, Bulla.builder()), testing it with bulla-test (TestBulla), streaming large values through it, writing a refresh sweep for key rotation, or sealing Hibernate entity fields with bulla-hibernate (@Sealed).
---

# Bulla

Bulla encrypts values into self-describing envelopes. Keys, ciphers and key services change by
configuration; stored values are brought up to date by `refresh`, never by re-sealing by hand.
Full docs: https://jwcarman.org/bulla/ (index for agents: `llms.txt`).

## Setup

Spring Boot: add `org.jwcarman.bulla:bulla-spring-boot-starter` (version from `bulla-bom`), and
configure a key. The secret comes from the environment or a secrets manager, never a literal:

```yaml
bulla:
  keys:
    main:
      alg: LOCAL-HKDF-SHA256
      kid: main-2026                 # stored in every envelope; to rotate, add a new key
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

Unit tests: add `org.jwcarman.bulla:bulla-test` at test scope. `TestBulla.create()` needs no
configuration; each kit has its own random keys, so a value it seals opens only in that same kit.
Never use it outside tests. Seal and open with the same kit's `bulla()`.

```java
TestBulla test = TestBulla.create();
Bulla bulla = test.bulla();                                   // same instance every call
TestBulla signing = TestBulla.signingAs("acme.api-svc");      // writtenBy kinds, endorse
Envelope old = test.sealStale(KIND, ref, value);              // opens Stale(DECRYPT_ONLY_KEY)
test.staleListener().staleReads();                            // what was reported
```

## Where things live

- `org.jwcarman.bulla`: `Bulla`, `BullaBuilder`, `Kind`, `ByteKind`, `RawKind`, `Context`,
  `Sealer`, `ByteSealer`, `Opener`, `ByteOpener`, `Refresher`, `Envelope`, `Header`, `Body`,
  `Opened`, `OpenedBy`, `Provenance`, `Staleness`, `BodyWriter`, `BodyReader`.
- `org.jwcarman.bulla.config`: `KeyConfig`, `Identity`, `IdentityKey`, `ValueCodec`,
  `WriterRule`, `SignaturePolicy`, `KeyAlgs`, `Ciphers`, `SignatureSchemes`, `KeyState`,
  `ConfigurationSummary`, `CbomOption`.
- `org.jwcarman.bulla.error`: `BullaException` and every exception.
- `org.jwcarman.bulla.refresh`: `RefreshOutcome`, `Remaining`, `Obstacle`, `RefreshOption`,
  `StaleListener`, `StaleRead`, `RefreshLeftover`.
- `org.jwcarman.bulla.internal.*` is not API.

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

static final ByteKind<UUID> SCAN =                    // Kind.ofBytes returns a ByteKind: it streams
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
```

Switch over a `RefreshOutcome` exhaustively, with record patterns and no `default`:

```java
switch (refresher.refresh(ref, envelope)) {
  case RefreshOutcome.Current<Envelope>() -> { }
  case RefreshOutcome.Replaced<Envelope>(Envelope fresh, List<Remaining> left) ->
      store.replaceIfUnchanged(ref, envelope, fresh);              // compare-and-set
  case RefreshOutcome.Blocked<Envelope>(List<Remaining> left) -> { } // reported for you
}
```

`endorse` signs a value as this service's identity, so it needs a kind that names its writer
and a sealer with a signing key: an `.unsigned()` kind throws `IllegalStateException`, and
settings with no signer throw `ConfigurationException`. It also needs the
`org.jwcarman.bulla.audit` logger at `INFO`. Only a person decides to call it:

```java
static final Kind<PatientRef, String> REFERRAL =
    Kind.ofString("acme.referral", PatientRef.class)
        .contextUuid("patient", PatientRef::patientId)
        .writtenBy("acme.api-svc");   // a signer identity configured on this service

Sealer<PatientRef, String> referrals = bulla.sealer(REFERRAL);
Envelope endorsed = referrals.endorse(ref, stored, "checked against the paper chart");
Header endorsedHeader = referrals.endorse(ref, in, out, "checked against the paper chart");  // streamed
```

The arguments choose the size. Streams mean streamed, for values too large for memory; the
streamed forms return the `Header` where the in-memory form returns an `Envelope`. Streamed
`seal` and `open` are on `ByteSealer` and `ByteOpener`, which a `ByteKind` (or `Kind.raw()`)
gets; streamed `refresh` and `endorse` work on every kind:

```java
ByteSealer<UUID> scans = bulla.sealer(SCAN);         // a Sealer<UUID, byte[]> that also streams
ByteOpener<UUID> scanOpener = bulla.opener(SCAN);    // an Opener<UUID, byte[]> that also streams
Refresher<UUID> scanRefresher = bulla.refresher(SCAN);

Header sealedHeader = scans.seal(id, out, body -> Files.copy(source, body));         // BodyWriter
Opened<Long> copied = scanOpener.open(id, in, body -> body.transferTo(target));      // BodyReader: return what you computed, or the byte count
RefreshOutcome<Header> streamed = scanRefresher.refresh(id, in, out);
// the streamed endorse(ref, in, out, reason) is shown above, on a writtenBy kind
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
`bulla.hasKeyFor(header)` (since 0.4.0) says whether a configured key matches, without calling a
key service: a hint for telling "the key is gone" from "damaged". `header.dataSection()` (since
0.4.0) is what to sign, with the record's identity and `body.bytes()`, when an application signs a
body stored apart; it survives rewraps.

Streamed methods throw `IOException`, never close your streams, and some can fail at the end,
after output was written. Write to a temporary place and move it into place only when the call
returns:

- streamed `open`: a truncated body or bad signature throws `RefusedException` after your
  `BodyReader` ran; discard what it produced. A writer the kind doesn't accept is known from the
  header, so the reader is never called and `RejectedWriterException` comes with nothing handed
  out;
- streamed `refresh` and `refreshBody`: `RefusedException` or `RejectedWriterException` can come
  after the new envelope or body was partly written to `out`;
- streamed `endorse`: `RefusedException` (an existing trusted signature fails) can come after
  output was written. Endorse never applies the writer rule, so never `RejectedWriterException`.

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
can fix it; `SlotLimit`: configure fewer `seal.keys`, or drop foreign slots with
`RefreshOption.DROP_FOREIGN_SLOTS`). `NeedsInMemoryRefresh` is the sanctioned exception to
mistake 4 below: that one value must be loaded whole (`Envelope.of(header, Body.fromBytes(...))`),
so it must fit in memory.

The sweep above runs on the writer. A reader that holds the only private key (an ML-KEM reader)
sweeps with `bulla.readerRefresher(kind)`, whose sealing keys and cipher must be the writer's; see
https://jwcarman.org/bulla/guides/writer-and-readers/ ("Who refreshes").

## Hibernate entity fields

With `bulla-hibernate`, a `@Sealed` field of a Hibernate entity is sealed on write and opened on
load; never seal or open it by hand. Spring Boot installs it; plain Hibernate takes
`BullaHibernate.create(bulla).integrator()`.

```java
@Sealed("patient.ssn")          // purpose; bound to the row's id and tenant
@Column(length = 1000)          // envelopes are long: under 512 is refused (8192 with writtenBy)
private String ssn;
```

- Ids must be assigned before insert (UUID in the constructor, or a sequence), not `IDENTITY`.
- Write the bindings test first: `sealed.assertBindingsUnchanged()` against a committed
  `src/test/resources/bulla-bindings.txt`. Renaming an id field breaks every row: use `@BindAs`.
- Never query by a sealed field; it is refused (`where ssn = :p`, `findBySsn`).
- Sweep stale rows with `sealed.refresh(em, Entity.class, offset, limit)` per transaction until
  `next()` is empty. `sealed.kind(...)` and `sealed.rowKey(...)` open a column read elsewhere.
- Docs: https://jwcarman.org/bulla/hibernate/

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
   large value in a `byte[]` to call the in-memory `seal`. (The one exception is an
   `Obstacle.NeedsInMemoryRefresh`, above.)
5. **Streaming a value kind.** Streamed `seal` and `open` are on `ByteSealer` and `ByteOpener`
   only, which `Kind.ofBytes(...)` (a `ByteKind`) and `Kind.raw()` get; on any other kind's
   sealer or opener the call doesn't compile. Declare a value that may be large with
   `Kind.ofBytes` from the start, and keep it typed `ByteKind`, not `Kind<R, byte[]>`.
