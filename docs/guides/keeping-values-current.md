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

A `Bulla` has one `StaleListener`, called with a `StaleRead(purpose, stale, writer)` after every
successful, accepted open of a stale value, before decoding (for a stream, when it has been read
to the end). `purpose` is `raw` for a raw kind. It is for metrics and alerts: it carries no value,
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
- A listener that throws is logged, naming the purpose, never the value, and the open still
  succeeds.
- An open-only service measures nothing, so it never calls a listener. Configuring one there is
  accepted, so a listener shared across profiles, or the starter's default, never stops a reader
  from starting.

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
values it reports on. It always verifies an attached value's whole body and signature. Only then
does it check the kind's writer rule: a value from a writer the kind doesn't accept is
`Rejected(writer)`, and nothing is applied. A value that doesn't authenticate at all throws
`RefusedException`, as on open.

It never calls the codec, so a sweep survives codec or schema problems, and it never reports to
the stale listener. [Operations](../operations.md#refresh) describes each fix in detail.

### The outcome

`refresh` returns a `Refreshed<Envelope>` (`refreshHeader` a `Refreshed<DetachedHeader>`). Every
arm is generic in the stored form, so a switch over it is exhaustive with no `default`:

| Outcome | Meaning | What the sweep does |
|---|---|---|
| `Unchanged()` | nothing was stale | nothing |
| `Updated(fresh)` | fixed; the value is now current | write `fresh` back, with compare-and-set |
| `Partial(fresh, remaining)` | some fixes applied; `remaining` is what this service couldn't fix | write `fresh` back, with compare-and-set, and record `remaining` |
| `Blocked(remaining)` | stale, and nothing could be applied | record `remaining` |
| `Rejected(writer)` | authenticated, but written by a writer the kind doesn't accept | leave it, and report it for a person to look at |

### A sweep

```java
Refresher<TokenRef> refresher = bulla.refresher(ACCESS_TOKEN);

for (Row row : rows.page(after, 500)) {
  Envelope stored = Envelope.fromText(row.token());
  try {
    switch (refresher.refresh(row.ref(), stored)) {
      case Refreshed.Unchanged<Envelope>() -> { }
      case Refreshed.Updated<Envelope>(Envelope fresh) -> rows.replaceIfUnchanged(row, fresh);
      case Refreshed.Partial<Envelope>(Envelope fresh, List<Remaining> left) -> {
        rows.replaceIfUnchanged(row, fresh);
        residue.record(row.ref(), left);
      }
      case Refreshed.Blocked<Envelope>(List<Remaining> left) -> residue.record(row.ref(), left);
      case Refreshed.Rejected<Envelope>(Provenance provenance) -> suspicious.record(row.ref(), provenance);
    }
  } catch (RefusedException e) {
    refused.record(row.ref());              // doesn't authenticate: never refreshed or vouched for
  }
}
```

**The caller owns the write and its concurrency.** Write a result back only if the stored value
hasn't changed since it was read (compare-and-set), so a value an application replaced meanwhile
is never overwritten with an older one:

```java
boolean replaceIfUnchanged(Row row, Envelope fresh) {
  return jdbc.sql("UPDATE item SET token = :fresh WHERE id = :id AND token = :read")
          .param("fresh", fresh.text())
          .param("id", row.id())
          .param("read", row.token())
          .update() == 1;                   // 0: changed meanwhile; the next pass looks again
}
```

A sweep also catches `RefusedException` per row: a value that doesn't authenticate at all, such
as a planted unsigned value on a key that requires signatures, is refused, not `Rejected`.
`KeyServiceUnavailableException` means a key service is out of reach: stop or retry the pass
later. The [Spring Boot example](../examples.md#spring-boot) runs exactly this sweep in
`ConnectionService`.

### What is left: `Remaining` and obstacles

`Partial` and `Blocked` carry one `Remaining(reason, obstacle)` per stale reason refresh couldn't
fix, with the first obstacle that applies, in this order, which is the order of who can resolve
it:

1. `OutsideIdentity()`: the fix must re-sign a value whose writer is not one of this service's
   signer identities. Only its writer can fix it.
2. `UnsignedValue()`: the target sealing keys require signatures and the value is unsigned. A
   person must decide to [vouch](../operations.md#vouch) for it.
3. `NeedsReseal()`: the fix changes the body of a detached value, so it can only be done by
   opening and sealing the value again.
4. `BodyRequired()`: the fix is a rewrap of a detached header that must verify the body first,
   and the body wasn't passed. Passing it resolves this.
5. `ForeignSlots()`: a cipher change is needed and slots for keys not configured here are
   present. Re-encrypting can't recreate them; `DROP_FOREIGN_SLOTS` drops them.
6. `SlotLimit()`: the rewrap would exceed eight slots.

| Reason | Fix | Possible obstacles |
|---|---|---|
| `CONTEXT` | move to the kind's context (re-signs a signed value) | `OutsideIdentity`, `NeedsReseal` (signed, detached) |
| `SLOT_SET`, `DECRYPT_ONLY_KEY` | rewrap | `UnsignedValue`, `BodyRequired` (detached), `SlotLimit` |
| `CIPHER` | re-encrypt | `OutsideIdentity`, `UnsignedValue`, `NeedsReseal` (detached), `ForeignSlots` |
| `SIGNER` | re-sign | `NeedsReseal` (detached) |

For example, a value on a `decrypt-only` key that also needs a cipher change but has foreign
slots is rewrapped off the retiring key (the urgent part) and comes back `Partial` with
`Remaining(CIPHER, ForeignSlots())`.

### Never vouch automatically

`Sealer.vouch` signs a value as this service whoever wrote it, so it endorses whatever it is given,
forgeries included. Nothing calls it automatically, and a sweep must never vouch for `Rejected` or
`UnsignedValue` results without a person deciding to. See [Vouch](../operations.md#vouch).

## Options

`refresh` and `refreshHeader` take `RefreshOption`s:

`DROP_FOREIGN_SLOTS`
:   Drops slots for keys not configured here (a disaster-recovery key another team holds, say)
    whenever a value is rewrapped or re-encrypted. Without it a rewrap keeps them unchanged,
    since they may be how another service opens the value, and a cipher change, which can't
    recreate them, is left with `ForeignSlots()`. **It never makes a value stale by itself:**
    foreign slots aren't staleness, so on a value that is otherwise current a refresh with only
    `DROP_FOREIGN_SLOTS` returns `Unchanged()` and drops nothing. To strip foreign slots from
    current values too, combine it with `ALWAYS_REWRAP`.

`ALWAYS_REWRAP`
:   Treats every value as stale with `SLOT_SET`, so even a current value is rewrapped: a fresh
    slot for each current sealing key, wrapped with that key's current version. It is for
    backends such as OpenBao, whose key versions staleness deliberately ignores. It never reports
    `Unchanged()`; a rewrap it can't apply is reported like any `SLOT_SET` that can't be fixed.

Since every row `ALWAYS_REWRAP` touches comes back `Updated`, a sweep using it should select only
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

The header view is unauthenticated, which is fine for choosing rows: `refresh` authenticates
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

A `Rejected` value is left where it is, so if it sits on a `decrypt-only` key it holds that key
back from retirement until a person vouches for it or deletes it.

Who sweeps depends on the topology (the writer, or a reader that holds the only private key);
see [Who refreshes](writer-and-readers.md#who-refreshes).
