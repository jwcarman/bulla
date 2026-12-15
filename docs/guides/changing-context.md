# Changing a Kind's Context

Values sealed before a kind existed (with a hand-built `table`/`column`/`id` context and no
`purpose`, say), or before its context changed, don't authenticate under the kind's context. The
kind declares the contexts they were sealed under, and the ordinary refresh sweep moves them.

```java
static final Kind<TokenRef, String> ACCESS_TOKEN =
    Kind.ofString("acme.plaid-access-token", TokenRef.class)
        .contextUuid("item", TokenRef::itemId)
        .unsigned()
        .previously(ref -> Context.of("table", "items", "column", "token", "id", ref.itemId().toString()));
```

`.previously` may be called more than once; earlier declarations are tried first. A raw kind has
`.previously(UnaryOperator<Context>)`, mapping the current context to a previous one.

## Reading

Openers authenticate under the kind's context or, failing that, each previous one in order. Slot
unwrapping doesn't depend on the context, so Bulla unwraps once and checks the header MAC under
each context in turn: a value that isn't migrated yet costs one key-service call, as any other.
Only an authentication failure falls through to the next context;
`KeyServiceUnavailableException` and `KeyUnusableException` propagate. A value that fails under
all of them is refused.

A previous context that equals the current one for some reference is skipped, since it would only
repeat the same check. That is normal for a raw kind's mapping over mixed contexts (one that
drops a `version` key, say, maps contexts without it to themselves).

## Migrating

A value read under a previous context is stale with `CONTEXT`, so the ordinary
[refresh sweep](keeping-values-current.md#a-sweep) moves it, with any other fixes, in one write.

- **Moving re-signs a signed value** within its owning identity, since the context is signed. A
  value whose writer is not one of this service's signer identities is left with
  `Remaining(CONTEXT, OutsideIdentity())`.
- **Unsigned values stay unsigned** when moved, since refresh never endorses. On a key whose
  signature policy is `optional` they open and move (a context move doesn't touch slots); a rewrap
  onto sealing keys that require signatures is left with `UnsignedValue()`. On a key whose policy
  is `required` (it changed after sealing), the value can't be opened, but
  [`endorse`](../operations.md#endorse) can still reach it: an operator who stands behind it
  endorses it first, and the sweep then moves it.
- **A header stored apart from its body:** `refreshHeader` moves an unsigned value's context,
  which changes only the header. A signed one needs its body re-signed, so it is left with
  `NeedsBody()`; `refreshBody` moves it, writing the re-signed body.

## While a previous context is declared

**Its weaker binding still opens values.** If the new context adds, say, a tenant or a version for
rollback protection, values under the old context keep opening without it until the declaration
is removed. So each sealer, opener and refresher created for a kind with previous contexts logs
once per purpose and `Bulla`, at `WARNING`, naming the purpose and saying the previous context
should be removed when the sweep finishes. Raw kinds don't log it: their previous contexts are
built per call.

## Finishing

When the sweep reports nothing stale with `CONTEXT`, delete the `.previously` line from the kind,
on writer and readers alike.

## Moving one value to another reference

To move a single value to a different reference (another id or tenant) without decrypting it,
refresh it with a raw kind whose previous context is the value's current one, under the new
context:

```java
Context from = Context.of("purpose", "acme.api-token", "tenant", oldTenant, "id", id);
Context to = Context.of("purpose", "acme.api-token", "tenant", newTenant, "id", id);

RefreshOutcome<Envelope> moved =
    bulla.refresher(Kind.raw().unsigned().previously(c -> from)).refresh(to, env);
```

The value authenticates under `from`, is stale with `CONTEXT`, and is moved to `to`, re-signed
within its owning identity as any move is. This is the one supported way. The caller spells out
both contexts in full, `purpose` included, which is the deliberate cost of stepping outside a
kind. Use the same writer rule the value's kind declares (`.unsigned()` here); for a signed kind,
`.writtenBy(...)` with its identity.
