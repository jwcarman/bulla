# Keeping Values Current

Keys and algorithms change over a value's life. A value sealed under a key that is now
`decrypt-only`, a cipher that is no longer the seal cipher, or an earlier signing key is
**stale**: it still opens, and it should be brought up to date before the old key or algorithm
can be retired. Bulla reports staleness on every open without being asked, and keeping values
current is one verb, `refresh`.

## Staleness

`Staleness` is one of:

- `Current()`;
- `Stale(reasons)`, with a non-empty set of `Staleness.Reason`:
    - `CIPHER`: the data cipher is not the current seal cipher;
    - `SLOT_SET`: the slots for keys configured here are not exactly the current sealing keys;
    - `DECRYPT_ONLY_KEY`: a slot is for a `decrypt-only` or forbidden key;
    - `SIGNER`: the writer's key is an earlier key of a signer identity configured here;
    - `CONTEXT`: the value authenticated only under one of its kind's
      [previous contexts](changing-context.md);
- `Unmeasured()`: opened by an open-only service, which has no seal policy to measure against.

It says what is wrong, not what to do: `refresh` decides that. A changed key version alone
(an OpenBao Transit key rotated in place, say) never makes a value stale, and neither do slots
for keys this service doesn't configure. Staleness is always computed from values authenticated
on open, never from header values, so editing a stored header cannot hide a stale value. Values
signed by a verifier identity, and unsigned values, are never stale for their signer.

`opener.open(ref, envelope).staleness()` gives it directly. Most code never looks: the
stale listener hears about every stale read.

## The stale listener

A `Bulla` has one `StaleListener`, called with a `StaleRead(purpose, stale, provenance)` after
every successful, accepted open of a stale value, once the value is decoded (for a streamed open,
once the reader has returned and the whole envelope has verified); a value the codec fails on is
not reported. `purpose` is `raw` for a raw kind. It is for metrics and alerts: it carries no value,
context or reference, and sweeps find values by scanning storage, not from it.

- **With no listener configured,** Bulla logs stale reads: a count per purpose and reason, at
  `WARNING` on the `org.jwcarman.bulla.stale` logger, never a value or reference. The first stale
  read is written at once; after that, the first stale read a minute or more after the last line
  writes one line with everything counted since. There is no background thread, so counts
  gathered after the last line are not written at shutdown.
- **With the Spring Boot starter and Micrometer,** stale reads are counted in the
  [`bulla.stale.reads` counter](../spring-boot.md#stale-reads), tagged by purpose and reason.
- **Your own listener:** `BullaBuilder.staleListener(listener)`, or a `StaleListener` bean with
  the starter. It is called on the opening thread, so it must be thread-safe and quick.
- `StaleListener.ignore()` turns reporting off explicitly.
- A listener that throws is logged, naming the purpose, never the value, and the open (or
  refresh) still succeeds.
- An open-only service measures nothing, so it never calls a listener. Configuring one there is
  accepted, so a listener shared across profiles, or the starter's default, never stops a reader
  from starting.

The same listener hears what refreshes leave unfixed: see
[What is left is reported](#what-is-left-is-reported).

The [startup summary](../operations.md#startup-summary) says which is in effect:
`stale reads: logged`, `reported to <listener class>`, `ignored`, or `not measured (open-only)`.

A reader with seal settings of its own measures against its own policy, so it may report values
only the writer can fix. A reader that doesn't refresh should run open-only, or set
`StaleListener.ignore()`.

## Refresh

`refresher.refresh(ref, envelope, options...)` brings a value up to the current seal policy as far
as this service can, choosing the operations itself, in one pass:

- moving a value off a previous context (`CONTEXT`);
- rewrapping onto the current sealing keys (`SLOT_SET`, `DECRYPT_ONLY_KEY`);
- re-encrypting under the current cipher (`CIPHER`), which also fixes slots and signer;
- re-signing (`SIGNER`, and whenever a context move or re-encrypt re-signs a signed value).

It authenticates the value under the kind's context or a previous one, accepting any trusted
writer, and unsigned values as far as the opening key's signature policy allows, so it sees the
values it reports on. It always verifies the whole body and its signature. Only then does it
check the kind's writer rule: a value from a writer the kind doesn't accept throws
`RejectedWriterException`, naming the writer in `provenance()`, and nothing is applied. A value
that doesn't authenticate at all throws `RefusedException`, as on open.

It never calls the codec, so a sweep survives codec or schema problems, and it never reports a
stale read; it reports what it [leaves unfixed](#what-is-left-is-reported) instead.
[Operations](../operations.md#refresh) describes each fix in detail.

### The outcome

`refresh` returns a `RefreshOutcome<Envelope>`; the streamed and header forms return a
`RefreshOutcome<Header>` (see [Bytes and streams](bytes-and-streams.md)). It is a sealed type,
and every arm is generic in the stored form, so a switch over it is exhaustive with no
`default`:

| Outcome | Meaning | What the sweep does |
|---|---|---|
| `Current()` | nothing was stale | nothing |
| `Replaced(replacement, remaining)` | fixes applied; `remaining` is what this service couldn't fix, empty when it fixed everything | write `replacement` back, with compare-and-set |
| `Blocked(remaining)` | stale, and nothing could be applied; `remaining` is never empty | nothing |

`Current` means the same as `Staleness.Current`: a value that opens as current refreshes as
`Current`. Whether `remaining` is empty doesn't change what the sweep does, so there is one arm
for both. Two situations are not arms, because a healthy system doesn't hit them routinely:

- **`RejectedWriterException`:** the value authenticated, but its writer isn't one the kind
  accepts. `e.provenance()` names the verified writer; it is safe to log. A person decides
  whether to [endorse](../operations.md#endorse) it or delete it.
- **`RefusedException`:** the value doesn't authenticate at all: malformed, forged, tampered or
  under the wrong context. A planted unsigned value on a key that requires signatures is refused
  here too.

### A sweep

```java
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.error.RejectedWriterException;
import org.jwcarman.bulla.refresh.RefreshOutcome;

for (Row row : rows.page(after, 500)) {
  try {
    if (refresher.refresh(row.ref(), Envelope.fromText(row.token()))
          instanceof RefreshOutcome.Replaced(var fresh, var _)) {
      rows.replaceIfUnchanged(row, fresh);
    }
  } catch (RejectedWriterException e) {
    review.record(row.ref(), e.provenance());       // a person decides: endorse or delete
  } catch (RefusedException e) {
    suspicious.record(row.ref());                   // forged or tampered
  }
  // KeyServiceUnavailableException propagates: stop the pass and retry later
}
```

`refresher` is `bulla.refresher(kind)`, created once. Bulla doesn't own the loop: storage pages
and writes too differently for a `sweep(...)` helper to be simpler than the loop.

**The caller owns the write and its concurrency.** Write a replacement back only if the stored
value hasn't changed since it was read (compare-and-set), so a value an application replaced
meanwhile is never overwritten with an older one:

```java
boolean replaceIfUnchanged(Row row, Envelope fresh) {
  return jdbc.sql("UPDATE item SET token = :fresh WHERE id = :id AND token = :read")
          .param("fresh", fresh.text())
          .param("id", row.id())
          .param("read", row.token())
          .update() == 1;                   // 0: changed meanwhile; the next pass looks again
}
```

`KeyServiceUnavailableException` means a key service is out of reach: let it stop the pass, and
retry later. The [Spring Boot example](../examples.md#spring-boot) runs a sweep like this in
`ConnectionService`.

### What is left is reported

A sweep doesn't need a table of what it couldn't fix. Every `Replaced` with reasons remaining,
and every `Blocked`, is reported the way stale reads are, as a `RefreshLeftover(purpose,
remaining)` that carries no value or reference:

- **With no listener configured,** it is logged at `WARNING` on the `org.jwcarman.bulla.stale`
  logger, counted by purpose, reason and obstacle, at most one line a minute.
- **With the Spring Boot starter and Micrometer,** it is counted in the
  [`bulla.refresh.leftovers` counter](../spring-boot.md#stale-reads), tagged `purpose`, `reason`
  and `obstacle` (such as `foreign_slots`).
- **Your own listener** hears it through `StaleListener.refreshLeftover`, a default method that
  does nothing, so a listener written only for stale reads keeps compiling:

```java
Bulla.builder()
    .staleListener(new StaleListener() {
      @Override
      public void staleRead(StaleRead read) {
        metrics.count(read.purpose(), read.stale().reasons());
      }

      @Override
      public void refreshLeftover(RefreshLeftover leftover) {
        metrics.count(leftover.purpose(), leftover.remaining());
      }
    });
```

To find the values themselves, sweep again: they are still stale, and each pass reports them
until the obstacle is resolved.

### `Remaining` and obstacles

`Replaced` and `Blocked` carry one `Remaining(reason, obstacle)` per stale reason refresh
couldn't fix, with the first obstacle that applies, in this order, which is the order of who can
resolve it:

1. `OutsideIdentity()`: the fix must re-sign a value whose writer is not one of this service's
   signer identities. Only its writer can fix it.
2. `UnsignedValue()`: the target sealing keys require signatures and the value is unsigned. A
   person must decide to [endorse](../operations.md#endorse) it.
3. `NeedsBody()`: a header-only refresh (`refreshHeader`) can't make a fix that changes the body.
   Refreshing with the body (`refreshBody`, or `refresh` on the whole envelope) resolves it.
4. `NeedsInMemoryRefresh()`: a signed value whose opening key requires signatures is moving onto
   a key that accepts unsigned values, so its signature must be proven before the slots move.
   Only the in-memory `refresh(ref, envelope)` makes that move; the header-only and streamed
   forms report this.
5. `ForeignSlots()`: a cipher change is needed and slots for keys not configured here are
   present. Re-encrypting can't recreate them; `DROP_FOREIGN_SLOTS` drops them.
6. `SlotLimit()`: the rewrap would exceed eight slots.

| Reason | Fix | Possible obstacles |
|---|---|---|
| `CONTEXT` | move to the kind's context (re-signs a signed value) | `OutsideIdentity`, `NeedsBody` (signed, header only) |
| `SLOT_SET`, `DECRYPT_ONLY_KEY` | rewrap | `UnsignedValue`, `NeedsInMemoryRefresh` (header only or streamed), `SlotLimit` |
| `CIPHER` | re-encrypt | `OutsideIdentity`, `UnsignedValue`, `NeedsBody` (header only), `ForeignSlots` |
| `SIGNER` | re-sign | `NeedsBody` (header only) |

For example, a value on a `decrypt-only` key that also needs a cipher change but has foreign
slots is rewrapped off the retiring key (the urgent part) and comes back `Replaced` with
`Remaining(CIPHER, ForeignSlots())`.

### Never endorse automatically

`Sealer.endorse` signs a value as this service whoever wrote it, so it takes responsibility for
whatever it is given, forgeries included. Nothing calls it automatically, and a sweep must never
endorse a value that threw `RejectedWriterException` or came back with `UnsignedValue` without a
person deciding to. See [Endorse](../operations.md#endorse).

## Options

Every form of `refresh` (in memory, streamed, `refreshHeader`, `refreshBody`) takes
`RefreshOption`s:

`DROP_FOREIGN_SLOTS`
:   Drops slots for keys not configured here (a disaster-recovery key another team holds, say)
    whenever a value is rewrapped or re-encrypted. Without it a rewrap keeps them unchanged,
    since they may be how another service opens the value, and a cipher change, which can't
    recreate them, is left with `ForeignSlots()`. **It never makes a value stale by itself:**
    foreign slots aren't staleness, so on a value that is otherwise current a refresh with only
    `DROP_FOREIGN_SLOTS` returns `Current()` and drops nothing. To strip foreign slots from
    current values too, combine it with `ALWAYS_REWRAP`.

`ALWAYS_REWRAP`
:   Treats every value as stale with `SLOT_SET`, so even a current value is rewrapped: a fresh
    slot for each current sealing key, wrapped with that key's current version. It is for
    backends such as OpenBao, whose key versions staleness deliberately ignores. It never reports
    `Current()`; a rewrap it can't apply is reported like any `SLOT_SET` that can't be fixed.

Since every row `ALWAYS_REWRAP` touches comes back `Replaced`, a sweep using it should select only
the rows still on an old key version. The header names each slot's key version without any key:

```java
static boolean onAnOldVersion(Envelope envelope, String kid, String currentVersion) {
  return envelope.header().slots().stream()
      .filter(slot -> slot.kid().equals(kid))
      .anyMatch(slot -> !slot.keyVersion().orElse("").equals(currentVersion));
}

if (onAnOldVersion(stored, "transit/keys/orders", "7")) {
  refresher.refresh(ref, stored, RefreshOption.ALWAYS_REWRAP);
}
```

The header is unauthenticated, which is fine for choosing rows: `refresh` authenticates
everything before it acts. Never use it to decide whether to trust a value. An application may
also copy the slot kids or key versions into an indexed column, to find such rows without
reading every envelope.

## Finishing a rotation

A rotation is finished when the sweep reports nothing stale for the reason it was about:

- **A key:** nothing reports `DECRYPT_ONLY_KEY` (or `SLOT_SET` for it). Then forbid the old key;
  see [Key Rotation](../concepts/key-rotation.md).
- **A cipher:** nothing reports `CIPHER`. Then leave the old cipher out of `allow.ciphers`.
- **A signing key:** nothing reports `SIGNER`. Then remove the old key; see
  [Rotating a signing key](../concepts/key-rotation.md#rotating-a-signing-key).
- **A context:** nothing reports `CONTEXT`. Then delete the `.previously` line; see
  [Changing a kind's context](changing-context.md).

A value that throws `RejectedWriterException` is left where it is, so if it sits on a
`decrypt-only` key it holds that key back from retirement until a person endorses it or deletes
it.

Who sweeps depends on the topology (the writer, or a reader that holds the only private key);
see [Who refreshes](writer-and-readers.md#who-refreshes).
