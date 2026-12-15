# Your Own Data

The most common use: one application writes values and reads them back, typically in a database
column. It holds a local or KMS key. Signatures add little, since it is both writer and reader.
What matters is that a value copied to another row doesn't open there, and that rotation
finishes.

## Declare the kind

```java
record TokenRef(UUID tenantId, UUID itemId) {}

static final Kind<TokenRef, String> ACCESS_TOKEN =
    Kind.ofString("acme.plaid-access-token", TokenRef.class)
        .contextUuid("tenant", TokenRef::tenantId)
        .contextUuid("item", TokenRef::itemId)
        .unsigned();
```

A `Kind<R, V>` holds no keys and performs no operations. It is immutable: every builder method
returns a new kind.

**`R`, the reference,** is the identity of what the value belongs to: what a reader has when it
wants the value back. It is deliberately not the object that contains the value, since a reader
usually holds only the id. An entity can serve as `R`. `Kind.of(purpose, R.class, codec)` takes
the class so that the chained calls infer `R`.

**`V`, the value type,** comes with a codec (below). `Kind.ofString(purpose, R.class)` stores
`String`s as UTF-8, and `Kind.ofBytes(purpose, R.class)` stores `byte[]` as they are.

**The purpose** is required. It names the kind of value, goes into the context under the key
`purpose`, and names the kind in errors, logs and metrics. Write it by hand, never derive it from
a class, field or column name, and never change it once data exists. Since it can't change
later, it is checked when the kind is built: it must be printable (letters, digits and
punctuation such as `acme.plaid-access-token`; no spaces, control, format or other invisible
characters), at most 128 bytes in UTF-8 (`Kind.MAX_PURPOSE_BYTES`), and not `raw`, which labels
[raw kinds](bytes-and-streams.md#raw-kinds) in errors, logs, metrics and the vouch audit.

**Context entries** come from the reference, one key per call. Each method takes a different
function type, so a lambda is never ambiguous:

| Method | Value |
|---|---|
| `.context(key, "static")` | a fixed string |
| `.context(key, Function<R, String>)` | a string from the reference |
| `.contextUuid(key, Function<R, UUID>)` | a UUID, in its standard lowercase form |
| `.contextLong(key, ToLongFunction<R>)` | a `long`, in decimal |
| `.contextInt(key, ToIntFunction<R>)` | an `int`, in decimal |

There is deliberately no `toString()` fallback: a record's or enum's `toString()` changes on a
rename, and the stored values would stop opening.

**Context comes only from the reference.** No request-scoped, thread-local or ambient values: a
tenant must be on `R`. Bulla can't enforce that (a function could still read ambient state), so
keep context functions pure. A version or sequence number on `R` is the natural place for
rollback protection; see [Context](../concepts/context.md).

**Who writes it** is one of three states, and stating it is better than leaving it to the
default:

- `.unsigned()`: this kind's writer never signs. Readers accept unsigned values (as far as the
  opening key's signature policy allows), and still accept signed values from any trusted
  writer: the declaration says what the writer does, it doesn't refuse signatures. A key that
  requires signatures, such as an ML-KEM key, refuses a sealer for it.
- `.writtenBy("acme.billing")`: the writer signs as that identity, and readers accept only it.
  See [One writer, other readers](writer-and-readers.md).
- Neither: the writer signs as the service's default signer (`bulla.seal.signer`) if it has
  one, and readers accept any trusted writer.

Building a kind refuses, with `IllegalArgumentException`, a blank, unprintable, over-long or
`raw` purpose (the message names the rule, never the purpose), a blank key, a key
declared twice, `purpose` used as a key, more entries than a `Context` allows, an empty or blank
`writtenBy` name, and a second writer rule (`writtenBy` and `unsigned` together, say). At every
operation, a context function that returns `null`, or a string function that returns a blank
string, is refused with a message naming the purpose and the key, never a value.

### Kinds are constants

A purpose names one kind per `Bulla`. Creating a sealer, opener or refresher for a kind whose
purpose this `Bulla` has already seen on a different kind is refused with a
`ConfigurationException` naming the purpose. Two kinds are equal when they have the same purpose,
reference class, writer rule, context entries (key, type, and static value or function), codec and
previous-context functions. Functions are compared by identity, and whether the JVM reuses a
lambda instance is not something to rely on, so a kind rebuilt inside a method may be refused on
its second use. Declare kinds as `static final` constants, typically in a small module that
writer and readers share.

## Seal, open and refresh

```java
Sealer<TokenRef, String> sealer = bulla.sealer(ACCESS_TOKEN);
Opener<TokenRef, String> opener = bulla.opener(ACCESS_TOKEN);
Refresher<TokenRef> refresher = bulla.refresher(ACCESS_TOKEN);

Envelope envelope = sealer.seal(ref, token);                  // store envelope.text() or .bytes()
String token = opener.open(ref, Envelope.fromText(stored)).value();
```

They have no configuration methods: everything they need is on the kind and in the service's
configuration. All are immutable and thread-safe, so create each once (as a Spring `@Bean`, say).
Every configuration mistake fails when one is created, not on first use.

- `seal(ref, value)` refuses a `null` value, encodes the value with the codec, builds the
  context from the reference and seals under the seal policy. It returns an
  [`Envelope`](bytes-and-streams.md#text-form): `text()` for text columns, JSON and caches,
  `bytes()` for binary columns, files and queues.
- `open(ref, envelope)` returns `Opened<V>(value, provenance, staleness, openedBy)`: the value, who wrote
  it (`Provenance.Signed` or `Provenance.Unsigned`), whether it is stale and which key (and key
  version) opened it. A value that
  authenticates but was written by someone the kind does not accept throws
  `RejectedWriterException`, which names that writer.
- Both authenticate fully, compute staleness, report a stale value to the
  [stale listener](keeping-values-current.md#the-stale-listener), and only then decode. A refused
  value is never decoded or reported. Opening never writes anything back.
- `refresh(ref, envelope)` brings a value up to the current seal policy; see
  [Keeping values current](keeping-values-current.md).

## Codecs

A codec turns values into bytes and back. Core defines its own two-method interface, so it
depends on no codec library:

```java
public interface ValueCodec<V> {
  byte[] encode(V value);
  V decode(byte[] bytes);
}
```

`ValueCodec.utf8()` (strict UTF-8 `String`s) and `ValueCodec.bytes()` (`byte[]`, copied) each
return one shared instance. `ValueCodec.of(encoder, decoder)` adapts any other codec in one line:

```java
static final ValueCodec<Address> ADDRESS = ValueCodec.of(addressCodec::encode, addressCodec::decode);

static final Kind<CustomerRef, Address> HOME_ADDRESS =
    Kind.of("acme.customer-home-address", CustomerRef.class, ADDRESS)
        .contextUuid("customer", CustomerRef::id)
        .unsigned();
```

- Bulla never passes `null` to `encode`. A codec that returns `null` or throws is a
  `CodecException` carrying the purpose and the cause's class name only. It never chains the
  cause, since codec messages (Jackson's especially) can quote the input. Decoding happens only
  after full authentication, so it is not an oracle.
- Bulla zeroes the encoded bytes after sealing and the plaintext bytes after `decode` returns,
  so `decode` must not keep a reference to its array.
- A codec is a storage format. Once data exists it changes only through a migration, or by a
  codec that writes a version marker inside the plaintext.
- A codec built with `ValueCodec.of` is compared by identity, so keep it in a constant too.

## Large values

Streaming bypasses the codec, so only byte kinds stream, and a purpose belongs to one kind. A
value that may be too large to hold in memory is therefore declared as a byte kind from the start
(`Kind.ofBytes`), with the application doing its own encoding around the stream. See
[Bytes and streams](bytes-and-streams.md).

## API conventions

Every outcome in Bulla's API follows one rule, so the compiler checks that you handled them all:

- **A closed set of alternatives where any one carries data** is a sealed interface with one
  nested record per case: `Staleness` (`Current`, `Stale`, `Unmeasured`), `Provenance` (`Signed`,
  `Unsigned`), `Refreshed`, `Obstacle`, `StreamResult`. Switch over them exhaustively with no
  `default`, so a new case is a compile error rather than a silent fall-through.
- **A closed set of plain labels** is an enum: `Staleness.Reason`, `RefreshOption`.
- **A single shape** is a record: `Opened`, `Remaining`, `StaleRead`. Records that
  hold arrays copy them in and out. The one exception is `Opened<byte[]>`, whose array is handed
  over once, fresh, and compared by reference.
- A collection inside a case is never empty: `Stale` has at least one reason, and `Partial` and
  `Blocked` at least one `Remaining`. There is never a flag plus fields that mean something only
  sometimes, never a `null` standing for a case, and no accessor throws to stand for one.

**Exceptions are not outcomes.** Every Bulla exception is a `BullaException`, named for what
happened:

| Exception | When |
|---|---|
| `ConfigurationException` | startup, or creating a sealer, opener or refresher, with a message naming what to change |
| `RefusedException` | an envelope or header can't be opened or parsed; one message whatever the cause |
| `RejectedWriterException` | an envelope authenticated in full but its writer is one the kind doesn't accept; names that writer |
| `KeyServiceUnavailableException` | a key service can't be reached; retryable |
| `KeyUnusableException` | a key service refuses a key (disabled, destroyed, no permission) |
| `CodecException` | the codec failed; the purpose and the cause's class only |

Plain Java exceptions are for programming errors: `IllegalArgumentException` for a kind built
wrongly or a context function that returns `null` or blank, `NullPointerException` for `null`
arguments, and `IllegalStateException` for `vouch` on a sealer that doesn't sign, an
`openVerified` that reads more than its limit, and a refresh that doesn't converge or would
re-sign outside a value's own identity (both bugs). No exception message or log ever contains a
secret, plaintext, context value or reference.
