# bulla-hibernate: sealed entity fields

Status: approved for planning after two reviews, 2026-12-15. Builds on the revision 8 API (`2026-12-15-envelope-api-design.md`).
A working spike is in `.superpowers/spike-jpa` (untracked, 22 tests): use it for inspiration, not
as the code to ship.

## Intent

An application on Hibernate marks an entity field as sealed. Bulla seals the field's value when the row is
written and opens it when the row is loaded. Application code reads and writes a plain `String`; the
database only ever holds the envelope. Each value is bound to its row (the entity's id) and, in a
multi-tenant application, to its tenant: a value copied to another row or tenant does not open.

The users are teams on Spring Boot and Hibernate who want field-level encryption with Bulla's
guarantees (binding, crypto agility, key rotation) without hand-writing sealer and opener calls around
every repository method.

```java
@Entity
class Customer extends BaseEntity {          // jpa-utils: UUID id assigned before save
  @TenantId String tenantId;
  @Sealed("customer.ssn") String ssn;
}
```

## Goals

- Transparent sealing of annotated fields: plaintext in the entity, envelope in the column.
- Binding to the row's id (single or composite) and tenant, so moved values are refused.
- Reads never write. A stale value (old key, old algorithm) is fixed the next time its row is written.
- Renaming Java classes, fields, tables or columns never breaks existing rows silently.
- Fail at startup, with a message naming the entity and field, for every mapping the module can't
  bind safely.

## Non-goals

- Plain JPA portability. This module is Hibernate-specific (Hibernate 7, the version Spring Boot 4.2
  manages): only Hibernate exposes the hooks, custom types and session tenant this needs. Hence the
  name `bulla-hibernate`, not `bulla-jpa`, so nobody on another provider adds it expecting it to work.
  Spring Boot, Quarkus and WildFly use Hibernate; EclipseLink (Payara, GlassFish, Open Liberty) is not
  covered. The provider-neutral parts (the annotations, the binding rules and text forms, the bindings
  file and its check) are kept apart from the Hibernate hooks inside the module, so a later
  `bulla-eclipselink` could reuse them, and data sealed under one provider would open under the other.
- Stateless sessions, including Hibernate's Jakarta Data repositories: reads return the envelope in
  the field because no post-load runs, and the module can't detect them to refuse. Documented as
  unsupported in version 1; stateless writes fail loudly (below).
- Querying, sorting, indexing or joining on a sealed column. Sealing is randomized; the docs say so up
  front.
- Database-generated ids (`IDENTITY`, and any id with no value before insert).
- Sealed fields inside embeddables or element collections (version 1).

## Anti-goals (a failure even if it works)

- Plaintext reaching the database (as a column value or a query parameter), an audit table, an
  exception message or a cache. Known exceptions the module can't prevent, each documented: Hibernate's
  debug logging of entities (see Logging), a plaintext parameter compared with a function of a sealed
  field or a plaintext literal in query text (see Queries), and the old state after a read-only
  entity is made writable and then changed (see Logging).
- A read causing a write.
- A rename in the IDE silently making old rows unreadable.
- Every flush re-sealing unchanged values (needless writes, version bumps, optimistic-lock conflicts).

## Approaches considered

1. **Plaintext in the entity, sealed by Hibernate event listeners plus a custom type (chosen).**
   Pre-insert and pre-update listeners put the envelope into the state Hibernate writes, without
   touching the entity; post-load opens the column into the field. A custom Hibernate type on every
   sealed field does change detection and refuses plaintext parameters. The nicest to use;
   Hibernate-only.
2. **The entity holds the envelope; code opens on request** (`customer.ssn().open()`). Plain JPA, only
   decrypts what is read, staleness visible. Rejected: more ceremony, and not what people expect of
   "JPA support".
3. **A JPA `AttributeConverter`.** Rejected: a converter can't see the entity's id or tenant, so it
   can't bind.

The user chose 1.

## Decisions

### What a value is bound to

The kind's context for a sealed field is exactly:

| Entry | Value |
|---|---|
| purpose | the `@Sealed` value, e.g. `customer.ssn` |
| `id` | a single-part id's value as text |
| `id.<name>` | each part of a composite id, one entry per part |
| `tenant` | the tenant, when the entity has one (below) |

Nothing else: not the entity name, the field name, the table or the column. Renaming any of those
changes nothing (proven in the spike).

- **Purposes** are global: the same purpose on two entities is allowed only if their bindings are
  identical, otherwise startup fails. The docs recommend `<entity>.<field>` style purposes.
- **Key text forms:** `String` as is; `UUID` canonical lower-case; `int`/`long`/`short` and wrappers
  in decimal. Any other key type is refused at startup, enums included: renaming an enum constant
  would change the binding while the database (often storing ordinals) stays the same.
- **Composite keys** (`@EmbeddedId`, `@IdClass`): every part is bound, so a value can't move between
  rows that share part of the key. A part's `<name>` is its Java field name unless the part carries
  `@BindAs("name")`. The module never uses a key object's `toString()` (the spike showed a record's
  `toString` bakes in component names).
- **Ids are inherited:** the id and tenant may be declared on a `@MappedSuperclass` (jpa-utils
  `BaseEntity`).
- Ids must have their value before the first save. An entity with a database-generated id and a sealed
  field is refused at startup.

### Tenant

- When the entity has a Hibernate `@TenantId` attribute, or the session factory is multi-tenant
  (schema or database per tenant), the context includes `tenant`.
- **On insert** the tenant is the attribute's value if the application set one (a root tenant writing
  for another tenant), otherwise the session's current tenant. Hibernate has not filled the
  `@TenantId` attribute when the pre-insert listener runs (seen in the spike); the session tenant is
  the value Hibernate then writes.
- **On load and update** the tenant is the entity's `@TenantId` attribute value (read from the entity,
  never from Hibernate's snapshot, which read-only loads don't keep), or the session's tenant when the
  entity has no attribute.
- A multi-tenant session factory with no current tenant, while sealing or opening, is an error.
- **Text form:** the same rules as id parts (`String`, `UUID`, `int`/`long`/`short` and wrappers).
  Hibernate's session tenant is an `Object` and a `@TenantId` attribute can be any basic type; any
  other tenant type is refused at startup. This is part of the frozen contract.

### The custom type

`@Sealed` is meta-annotated with Hibernate's `@Type`, so every sealed field gets the module's type
(a `UserType<String>` in the spike) and the developer writes nothing else. The type:

- **Holds envelopes, not plaintext.** The column, Hibernate's snapshot and every event state hold the
  envelope; only the entity field holds plaintext. So later listeners (Envers, audit listeners) and
  the second-level cache only ever see envelopes (proven in the spike with a listener registered
  after the module's, over inserts and updates, old and new state).
- **Does change detection.** Hibernate asks the type whether the snapshot's value equals the entity's.
  The type answers from a lookup of what each envelope opened to (or was sealed from): equal when
  the envelope's plaintext equals the field. An untouched value is unchanged, stale or not ("fix on
  write": reads never write).
  - **The lookup is keyed by the identity of the envelope string object, never its text,** and holds
    it weakly. The spike's `WeakHashMap` keyed by text was wrong: it keeps the first string it was
    given for a key, so once that string is collected, a later session's equal string misses and a
    plain read re-seals and bumps the version (reproduced by the second review: two sessions in a row,
    overlapping sessions, `refresh`, `clear` then `find`). Hibernate keeps the same string object
    across the entity's snapshot for loads, cache hits, inserts and updates
    (`EntityInitializerImpl` `setValues`/`addEntry`, `CacheLoadHelper`, `AbstractEntityInsertAction`,
    `EntityEntryImpl.postUpdate`), so identity is enough.
  - **Identity first.** `equals(x, y)` returns true when `x == y`, before any lookup, and the type's
    `deepCopy` returns the same instance (it is immutable). Hibernate compares a deleted entity's
    state with itself (`DefaultFlushEntityEventListener.performDirtyCheck` on `getDeletedState()`) and
    copies state with `deepCopy` in `createDeletedState` and `setReadOnly`; without the shortcut those
    comparisons miss, and a delete is preceded by a needless UPDATE carrying plaintext old state.
  - **A miss answers "changed".** A rare miss is still possible (a serialized session, a lazily loaded
    attribute, an entity made writable again). It costs one needless re-seal and a version bump, never
    a lost edit or a leak. Accepted for version 1. If identity keys prove unreliable, the fallback is
    per-session state attached to Hibernate's entity entries (no misses, a larger build).
  - **Concurrency:** the lookup is JVM-global, so it is a concurrent weak identity map. The JDK has
    none; the builder writes one (weak references with identity hashing, purged from a reference
    queue).
  - **Second-level cache:** with a by-reference cache, the cache entry holds the envelope string, so
    the lookup (and the plaintext it maps to) lives as long as the cache entry. Document it.
- **Refuses plaintext.** Anything bound through a sealed field that isn't an envelope is refused, with
  a message that never contains the value. That stops queries on sealed fields (below), and is a
  safety net if the listeners are missing or misconfigured: plaintext can't be written.

**Testing the type honestly.** Embedded H2 hands back the very string object that was bound, so every
session shares one and the lookup bug above stays hidden. The module's tests run against a networked
Postgres using the user's own `org.jwcarman.mimeo:mimeo` (test scope): one Postgres for the whole run,
a template copy per test in milliseconds (`Mimeo.newDatabase()` for plain Hibernate tests,
`@MimeoDatabase` for Spring tests; Spring apps migrate with Liquibase). Any H2 tests force string
copies; tests that depend on the
lookup force a garbage collection. The first task of the plan proves the identity-keyed lookup under
those conditions before anything else is built.

### Writing

- **Insert:** seal each non-null sealed field; null stays null. The new envelope is recorded in the
  type's lookup.
- **Update:** any sealed value in the old state that isn't an envelope (possible after a read-only
  entity is made writable, below) is replaced with null before later listeners see it. Then for each
  sealed field, if the envelope in the old state opened to the field's current
  plaintext and wasn't stale, write that envelope, byte for byte. Otherwise seal anew. So an unchanged
  value is never re-sealed, and a stale one is fixed on the row's next write.
- There is no post-insert or post-update work: Hibernate's snapshot keeps the envelopes it wrote.
- **Delete:** a pre-delete hook replaces any sealed value in the deleted state that isn't an envelope
  with null, so later listeners (Envers' store-data-at-delete included) never see plaintext; envelopes
  are kept. Nulling there is safe: the deleted state is a private array shared only by the delete
  events, and the DELETE binds only id, version and tenant (version-less locking is refused). Needed because a
  read-only entity has no snapshot, and Hibernate then takes the deleted state from the entity, which
  holds plaintext (reproduced).

### Reading

- Post-load opens each non-null sealed column and sets the field to the plaintext. It doesn't depend
  on Hibernate's snapshot, which read-only loads (Spring's `@Transactional(readOnly = true)`,
  `@Immutable`, read-only queries) don't keep. Loading and committing an unchanged entity writes
  nothing, read-only or not (proven in the spike).
- A stale value is reported through Bulla's existing stale reporting, and recorded in the type's lookup
  for fix on write.
  Reads never write.
- A value that won't open (moved, tampered, wrong tenant) fails the load with Bulla's
  `RefusedException`, wrapped in a message naming the entity, id and field, never the value.

### The refresh sweep and direct access

"Fix on write" never reaches rows that are never written, so retiring an old key needs a sweep, and
bulk jobs and projections (`select c.ssn`) need to open values themselves. The module's public API:

- **A refresh sweep per entity.** The caller passes a tenant-scoped `EntityManager` (or `Session`) and
  the entity class; the module processes one batch per call and returns counts (current, replaced,
  blocked, skipped) plus where to continue. The caller owns transactions and the loop over tenants,
  since the module can't list tenants in schema- or database-per-tenant setups. Each batch reads
  each row's id, tenant and envelopes with an HQL projection, so the id and tenant come back as the
  same Java values the entity would hold, and builds the reference with the same internal code the
  listeners use. It calls Bulla's `Refresher`: `Current` writes nothing; `Replaced` writes the new
  envelope with `update ... set ssn = :fresh where <id> = :id and ssn = :old`, so a row the
  application changed meanwhile is skipped, not overwritten; `Blocked` is reported. Values are never
  opened into entities, versions aren't bumped, and Envers records nothing, which suits a key rotation
  (the data didn't change). Proven in the spike: only the stale row was written. Its tests must seal
  through the entity path, sweep, and load through the entity path, for single ids, composite ids,
  inherited ids, and with and without tenants.
- **The kind for an entity field**, e.g. `kind(Customer.class, "ssn")`, with its reference type and
  context layout documented, so code outside Hibernate can seal or open the same values with Bulla
  directly. This makes the layout a public, frozen contract: the names `id`, `id.<name>` and `tenant`
  and the text forms never change after the first release.

### Adopting existing plaintext data

An existing plaintext field is never converted in place: putting `@Sealed` on a field whose column
already holds plaintext is unsupported, and such rows fail to load. There is no mode that accepts
plaintext on read, since anyone with database write access could then plant values.

Instead, an application moves to a new sealed field the way it does any schema change, as a gradual
migration:

1. Add a new column and a new `@Sealed` field next to the old plaintext one.
2. Write both fields while the old one is still read.
3. Backfill: load each entity and copy the old field into the new one; the module seals it on save.
   No raw SQL or direct Bulla calls are needed.
4. Switch reads to the sealed field.
5. Remove the old field, and drop its column in a later migration.

The docs give this recipe, with a Liquibase/Flyway example.

### Envers and other listeners

Supported. Audit tables receive envelopes, because the snapshot and event state only ever hold
envelopes (and deletes are scrubbed, above). Audit rows keep envelopes under the key current when they
were written, and the refresh sweep only rewrites entity tables, so history stays openable only while
the old keys are kept as decrypt-only; the docs say so. Sweeping `_AUD` tables is later work. Reading history through Envers returns envelopes, not plaintext; opening them is up to the
application, with the kind from the API above. A friendlier history API is later work.

### Queries

Querying on a sealed field is unsupported, and enforced rather than only documented: the custom type
refuses to bind anything that isn't an envelope. The spike proves HQL `where c.ssn = :ssn`, the same
through Criteria, `in (:list)` and `update Customer set ssn = :v` all fail loudly (Spring Data's
derived queries such as `findBySsn(ssn)` bind parameters the same way). Envelope parameters are
allowed, which the refresh sweep relies on. Not caught, so documented: a plaintext literal written
into query text (`where c.ssn = '123-45-6789'`, which Hibernate renders straight into the SQL);
parameters compared with a function of the field (`lower(ssn) = :p`, `substring(...)`,
`concat(...)`, `cast(...)`), where Hibernate doesn't apply the sealed type to the parameter
(reproduced); and native SQL. (`like :p`, `:p = ssn` and `coalesce(ssn, 'x') = :p` are refused.)

Searching by a sealed value is planned as later work, not version 1: an opt-in blind index per field
(`@Sealed(value = "customer.ssn", searchable = true)`), meaning a second column holding an HMAC of the
normalized plaintext under a separate index key, with the purpose and tenant in the HMAC input and the
row id left out. The custom type would then rewrite an equality parameter into a match on that column.
Build the custom type so this can be added without changing how existing fields bind.

### Refused at startup

Each with a message naming the entity and field and what to change:

- a database-generated id;
- an unsupported key type (see above);
- a sealed field that isn't a `String`, or is also `@Id`, `@NaturalId`, `@Version`, or has its own
  `@Convert`;
- an entity with version-less optimistic locking (`@OptimisticLocking` `ALL` or `DIRTY`), which would
  put plaintext in the UPDATE's `WHERE` clause;
- a purpose used by two entities with different bindings;
- an entity audited by Hibernate core's own auditing (not Envers), whose delete path reads the loaded
  state directly (`DeleteCoordinatorAudit`) and would bypass the delete scrub;
- a column known to be too short (see Columns).

A `StatelessSession` write of a sealed entity fails loudly: stateless sessions fire the insert and
update hooks but never post-load, so values couldn't be opened.

### Logging

Plaintext lives in the entity, so Hibernate's flush-time entity logging (`EntityPrinter`, at debug)
prints it. The module can't prevent that; the docs name the logger to keep off in production.

Making a read-only entity writable again (`session.setReadOnly(entity, false)`) rebuilds Hibernate's
snapshot from the entity, so it holds plaintext. With the identity shortcut an untouched entity isn't
updated; a changed one is, and the pre-update hook nulls plaintext in the old state, but the snapshot
itself holds plaintext in memory until the session ends. Documented.

### Columns

The column holds the envelope's text form (`Envelope.text()`). Envelopes are much longer than their
values (an 11-character SSN sealed to 389 characters), so the default `varchar(255)` overflows. The
docs give sizing guidance; at startup the module refuses a sealed field whose mapped column length is
known to be under a minimum the builder works out (or warns, if the builder finds the length isn't
reliably known).

### Field types

Version 1 seals `String` fields. Other types are refused at startup. (`byte[]` and custom
`ValueCodec`s are left for later.)

### Signing

Kinds name no writer by default, so they sign as the Bulla's default signer when it has one. `@Sealed`
takes an optional `writtenBy` that maps to `Kind.writtenBy`.

### The bindings file

Defaulting composite key names to Java names is only safe if a rename is caught before it ships. The
module computes a layout line per purpose:

```
customer.ssn  id:UUID  tenant
order.card-note  id.lineNo:int  id.orderId:UUID  tenant
```

Lines are sorted by purpose; keys are sorted by name and carry their Java type's simple name.

The application commits this layout as `src/test/resources/bulla-bindings.txt` and keeps one test:

```java
@Test void sealed_bindings_are_unchanged() {
  BullaHibernate.assertBindingsUnchanged(entityManagerFactory);
}
```

- **File missing:** write it and fail, telling the developer to commit it (so a CI run can't pass
  without one).
- **Layout changed:** fail, showing the recorded and current layouts, with a remedy that fits the
  change:
  - a purpose's key names changed: "if you renamed a key part, put `@BindAs("<old name>")` on it" (the
    spike proves a renamed, annotated key still opens old rows);
  - a purpose disappeared while another appeared: "if you changed a `@Sealed` purpose, change it back;
    rows sealed under the old purpose won't open under the new one";
  - a key type or the tenant changed: say that existing rows won't open and must be re-sealed.

Moving rows to a new purpose (Bulla's `previously`) is deliberately left out of version 1.
- **Layout matches:** pass.

The getting-started docs lead with this test. A deliberate change of binding (not a rename) is out of
scope for version 1.

### Spring Boot

`bulla-autoconfigure` registers the listeners with Hibernate when `bulla-hibernate` and Hibernate are on the
classpath, using the application's `Bulla` bean. Without Spring, the module offers a way to register
the listeners against a `SessionFactory` given a `Bulla`.

## Constraints

- `bulla-core` stays dependency-free; everything here lives in `bulla-hibernate`.
- Java 25, no suppressed warnings, no star imports, 100% coverage, Sonar and CodeQL clean.
- The API is intuitive and agent-friendly: few annotations, startup errors that say what to change.
- Docs, `llms.txt` and the library skill cover the module; an example app uses it.

## Left to the builder

- Package and class names, including the final names of `@Sealed` and `@BindAs` (avoid clashing with
  Bulla's own `Sealer` types in a confusing way).
- How listeners are registered (an `Integrator` via `ServiceLoader`, a Spring
  `HibernatePropertiesCustomizer`, or both).
- The minimum column length check, and the test helper's home (`bulla-hibernate` itself or a test-support
  artifact).
- The custom type's final shape (`UserType` or a lower-level Hibernate type) and how its lookup is
  hardened.

## Verified by the second review

- Post-load fires on second-level cache hits and on `refresh()`; cache entries hold envelopes.
- A query returning an already-managed entity doesn't re-fire post-load, so nothing is opened twice.
- `merge()` works for unchanged detached (no update), changed detached and transient entities.
- Persist, change the field, then flush: no plaintext reaches later listeners.

## Open risks for the builder to verify

- **`@DynamicUpdate`:** unchanged columns are left out of the UPDATE, and the type reports an untouched
  stale value as unchanged, so fix on write doesn't reach it there. The refresh sweep covers it;
  document this, or decide to report stale values as changed for those entities only.
- **Lazy-loaded basic attributes** (bytecode enhancement): verify post-load sees the column.
