# Context

A **context** names what a value belongs to: a purpose, a tenant, an id. It is used on seal
and again on open, and an envelope only opens under the context it was sealed with.

A [kind](../guides/own-data.md) builds it for you from the value's reference, with its purpose
under the key `purpose`, so writer and reader can't build it differently:

```java
static final Kind<PatientRef, String> DIAGNOSIS =
    Kind.ofString("acme.patient-diagnosis", PatientRef.class)
        .contextUuid("tenant", PatientRef::tenantId)
        .contextUuid("patient", PatientRef::patientId)
        .unsigned();
// the context for a reference: {patient=…, purpose=acme.patient-diagnosis, tenant=…}
```

A [raw kind](../guides/bytes-and-streams.md#raw-kinds) takes a context you build yourself:

```java
Context ctx = Context.of("purpose", "acme.upload", "file", fileId);
```

## Why bind context

Without it, a ciphertext is portable: anyone who can write to your database could copy one
patient's encrypted record into another patient's row, and it would decrypt cleanly. Binding
the context makes the envelope refuse to open anywhere but the record it was sealed for.

## How Bulla binds it

The context is **never stored and never sent to a key backend**, not even as a hash. Core
binds it once, uniformly, in the header MAC, which is keyed from the data key. So:

- nobody without the data key can test guesses of the context,
- nothing about the context reaches a KMS or its audit log (AWS logs encryption context in
  plain text to CloudTrail, so patient ids there would leak),
- every backend behaves the same, including asymmetric keys and vaults that accept no
  associated data at all,
- changing the context touches no slot: a [context move](../operations.md#context-move) only
  recomputes the header MAC (and re-signs a signed value).

Backends receive a per-envelope *binding hash* instead, which ties each slot to its
envelope and links nothing between envelopes. See [Key Backends](../backends/index.md).

## Rules

- A context is a map of string keys to string values. Keys are non-empty and unique; values
  may be empty; nulls are refused.
- At most 32 entries, and at most 4096 bytes encoded.
- Strings are UTF-8, encoded strictly: unpaired surrogates are refused, never replaced. No
  Unicode normalization is applied; normalize first if you need it.
- An empty context is allowed only through an explicit `Context.none()`, which makes
  envelopes interchangeable between records. Use it only when that is what you mean.

## Choosing a context

- Use **logical names**, not table or column names that a schema migration might change.
  Changing a context later means declaring the old one with `.previously(...)` and moving every
  value with a refresh sweep; see [Changing a kind's context](../guides/changing-context.md).
- If your deployment has several tenants or trust domains, put a tenant or domain entry in
  the context. See [Security](../security.md#accepted-limits).
- Bulla does not detect **rollback**: someone with write access can replace a record's
  envelope with an older genuine envelope for the same context. If you need freshness, put a
  version in the context: on the reference, read by a `contextLong` entry, say.
- Context comes only from the reference: never from request-scoped, thread-local or ambient
  state, which a reader can't reconstruct. Bulla can't enforce this, so keep context functions
  pure.
