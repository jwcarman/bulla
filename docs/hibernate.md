# Hibernate

`bulla-hibernate` seals `String` fields of Hibernate entities. Mark a field `@Sealed` and its
column holds only a Bulla envelope; the application reads and writes plain strings. Each value is
bound to its row's id (and tenant): an envelope copied to another row, or another tenant's row,
won't open.

```java
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import java.util.UUID;
import org.hibernate.annotations.TenantId;
import org.jwcarman.bulla.hibernate.Sealed; // org.jwcarman.bulla:bulla-hibernate

@Entity
public class Patient {

  @Id private UUID id = UUID.randomUUID();

  @TenantId private String clinic;

  private String name;

  @Sealed("patient.ssn")
  @Column(length = 1000)
  private String ssn;
}
```

It works like an `AttributeConverter`: the entity and Hibernate's own copy of its state hold the
plaintext, and the value is sealed as Hibernate binds it into an `INSERT` or `UPDATE`, then opened
as the row is loaded. Loading and committing writes nothing; every write of a row reseals its
sealed columns under the current key.

The [example application](https://github.com/jwcarman/bulla/tree/main/examples/hibernate) is a
runnable Spring Boot service built this way.

## Setup

With Spring Boot, add the module next to the starter. The auto-configuration creates a
`BullaHibernate` bean from your `Bulla` bean and installs it in Spring Boot's
`EntityManagerFactory`; there is nothing else to configure.

```xml
<dependency>
  <groupId>org.jwcarman.bulla</groupId>
  <artifactId>bulla-hibernate</artifactId>
</dependency>
```

Without Spring Boot, create one `BullaHibernate` for your `Bulla` and give its integrator to
Hibernate:

```java
BullaHibernate sealed = BullaHibernate.create(bulla);

var registry = new BootstrapServiceRegistryBuilder()
    .applyIntegrator(sealed.integrator())
    .build();
// or, through JPA: properties.put(JpaSettings.INTEGRATOR_PROVIDER,
//     (IntegratorProvider) () -> List.of(sealed.integrator()));
```

Several session factories on one `Bulla` share one `BullaHibernate`: Bulla refuses two kinds
with the same purpose, and each `BullaHibernate` builds its own.

## Test the bindings first

A value opens only under exactly the binding it was sealed with. Renaming an id field, renaming
a purpose, or adding a tenant would leave every existing row unreadable. So the first test to
write is this one:

```java
@SpringBootTest
class SealedBindingsTest {

  @Test
  void sealed_bindings_are_unchanged(@Autowired BullaHibernate sealed) {
    sealed.assertBindingsUnchanged();
  }
}
```

Its first run writes `src/test/resources/bulla-bindings.txt` and fails: commit the file. It
lists one line per purpose:

```text
patient.ssn  id:UUID  tenant
```

From then on the test fails if a binding changes, and says how to fix it: put `@BindAs` back on
a renamed id part, change a renamed purpose back, or migrate the data (see
[Adopting existing data](#adopting-existing-data)). A new purpose is added to the file, and the
test fails until you commit it. `assertBindingsUnchanged(Path)` takes another file.

## What a value is bound to

Each sealed field is a [kind](guides/own-data.md) whose purpose is the `@Sealed` value and
whose context is the row:

| Context entry | From |
|---|---|
| `id` | the `@Id`, as text |
| `id.<part>` | each part of an `@EmbeddedId` or `@IdClass` id, by field name or `@BindAs` |
| `tenant` | the `@TenantId` attribute, or the session's tenant when tenants have their own schema or database |

Ids are `String`, `UUID`, `int`, `long` or `short` (or their wrappers), or a composite of those.
An id inherited from a `@MappedSuperclass` works the same way. The id must be known before the
row is written, so database-generated ids are refused: assign a UUID in the constructor, or use
a sequence.

A composite id's parts are read by their field names, never by `toString()`. Renaming a part
would change the binding; `@BindAs` keeps the old name:

```java
@Embeddable
public record OrderLineId(UUID orderId, @BindAs("lineNo") int line) {}
```

### Tenants

With `@TenantId`, Hibernate stores the tenant in the row and filters every query by it, and each
value is bound to it. With a tenant per schema or database (a `MultiTenantConnectionProvider`),
the session's tenant is used. A root tenant that reads every tenant's rows still opens each value
with its own row's tenant.

### Signing

`@Sealed(value = "patient.ssn", writtenBy = "patients.api")` names who may write the field (see
[One writer, other readers](guides/writer-and-readers.md)). Signed envelopes are much larger.

## Columns

The column holds the envelope's text form, which is much longer than the value: an 11-character
SSN seals to about 400 characters, and to about 4,900 when signed with ML-DSA-65. At startup a
sealed field is refused if its column is shorter than 512 characters, or 8,192 when its values
are signed: with `writtenBy`, or when the `Bulla` signs every new envelope (a `seal-signer`). The
default `varchar(255)` is refused, so set a length:

```java
@Sealed("patient.ssn")
@Column(length = 1000)
private String ssn;
```

## Keys and the refresh sweep

A value sealed under a key that has since become decrypt-only still opens, and Bulla's stale
listener hears about it (see [Keeping values current](guides/keeping-values-current.md)). Reading
it rewrites nothing; the next write of its row reseals it. Rows nobody writes stay stale until a
sweep reseals them:

```java
@Transactional
public RefreshBatch refresh() {
  return sealed.refresh(em, Patient.class, 500);
}

@Transactional
public RefreshBatch refresh(Object after) {
  return sealed.refresh(em, Patient.class, after, 500);
}
```

Run batches, each in its own transaction, passing each batch's `after()` to the next until it is
empty:

```java
var batch = service.refresh();
while (batch.after().isPresent()) {
  batch = service.refresh(batch.after().get());
}
```

Batches go in id order, and each starts after the last id the one before it read, so rows added or
deleted while the sweep runs can't make it miss a row. The sweep reads ids and envelopes without
loading entities, and replaces a value only if its column still holds the envelope it read: a value
someone changed meanwhile counts as `skipped` (its new value was sealed under the current key).
`current` and `replaced` count the rest, except two kinds of value the sweep leaves on the old key:

- `blocked`: the value couldn't be resealed yet (a key service is down, or the value must be
  re-endorsed). Bulla's stale listener hears why; fix that, then sweep again.
- `refused()`: the ids of rows with a value that can't be opened (moved, tampered with, or sealed
  under a key this `Bulla` doesn't hold), left alone so one bad row can't stop the sweep. Look into
  those rows.

Run the sweep once per tenant, with an entity manager scoped to that tenant and no unsaved
changes. Drop the old key only after a sweep of every tenant reports no `blocked` values and no
`refused()` rows: anything still sealed under it won't open once it's gone.

With `@DynamicUpdate`, Hibernate writes only the columns that changed, so writing other fields
never reseals a sealed one; rely on the sweep instead.

## Direct access

`kind(entity, field)` and `rowKey(entity, id, tenant)` give the same kind and context the module
uses, to open a column read some other way (a report, a migration script):

```java
var kind = sealed.kind(Patient.class, "ssn");
var key = sealed.rowKey(Patient.class, id, "north");
String ssn = bulla.opener(kind).open(key, Envelope.fromText(column)).value();
```

## Adopting existing data

Putting `@Sealed` on a field whose column already holds plaintext doesn't work: those rows fail to
load. There is no mode that accepts plaintext on read, since anyone who can write to the database
could then plant values. Move to a new sealed field instead, as you would any schema change:

1. Add a new column and a new `@Sealed` field next to the old one.
2. Write both fields; keep reading the old one.
3. Backfill: load each entity and copy the old field into the new one. The module seals it on save.
4. Read the sealed field.
5. Remove the old field, and drop its column in a later migration.

```yaml
databaseChangeLog:
  - changeSet:
      id: add-sealed-ssn
      author: you
      changes:
        - addColumn:
            tableName: patient
            columns:
              - column: {name: sealed_ssn, type: varchar(1000)}
  # ... after the backfill and the switch have shipped:
  - changeSet:
      id: drop-plaintext-ssn
      author: you
      changes:
        - dropColumn: {tableName: patient, columnName: ssn}
```

## Envers

Audit rows are bound like the entity's (same purpose, id and tenant), so history opens with the
same kind, and entities read back through Envers' `AuditReader` hold plaintext like any other. The sweep rewrites only entity tables, so audit rows stay sealed under the key that was
current when they were written: keep old keys as decrypt-only for as long as you keep history.
Audited entities with composite ids are refused for now.

## Queries

You can't search by a sealed value: the column holds a different envelope for every row. The
module refuses to bind anything but an envelope to a sealed field, so these fail loudly instead of
quietly matching nothing:

```java
em.createQuery("from Patient where ssn = :ssn").setParameter("ssn", "123-45-6789");  // refused
repository.findBySsn("123-45-6789");                                                 // refused
```

Not caught, so don't: a plaintext literal written into the query text (`where ssn = '123-...'`),
a parameter compared with a function of the field (`lower(ssn) = :p`, `substring`, `concat`,
`cast`), and native SQL. Each puts the plaintext into the SQL.

## Refused at startup

The session factory fails to build, naming the entity and field, for:

- a database-generated (`IDENTITY`) id;
- an id or tenant of a type other than those above;
- a sealed field that isn't a `String`, or is also `@Id`, `@NaturalId` or `@Version`, or has its
  own `@Convert`;
- a sealed field inside an `@Embeddable` or an `@ElementCollection`;
- a sealed field of an entity with property access (`@Id` on a getter), where Hibernate ignores
  the field's annotations and would write the plaintext: put `@Id` on a field;
- `@OptimisticLocking(type = ALL)` or `DIRTY`, which would put the value in an `UPDATE`'s
  `WHERE` clause;
- an entity in the second-level cache, which would cache plaintext;
- a column too short for its envelopes;
- a purpose used by two entities with different bindings, even in two session factories that
  share one `BullaHibernate`;
- more than 31 key parts.

At run time, writing a sealed entity through a `StatelessSession` fails: stateless sessions never
open values on load. A value that can't be opened (moved from another row or tenant, tampered with,
or sealed under a key this `Bulla` doesn't have) fails the load with a `SealedFieldException`
naming the entity, field and row, never the value; its cause is Bulla's exception.

## Known gaps

- **Logging.** The entity and Hibernate's state hold plaintext, as with any converter, and some
  Hibernate loggers print it. In production keep `org.hibernate.orm.jdbc.bind` below `TRACE`
  (it logs every bound value before the value is sealed; a warning is logged at startup if it's
  on), and `org.hibernate.orm.event` and `org.hibernate.orm.core` below `DEBUG` (flush-time entity
  listings). Other listeners see plaintext too.
- **Jakarta Data** repositories use stateless sessions, so they can't write sealed entities.
- **Lazily loaded basic attributes** under bytecode enhancement (`@Basic(fetch = LAZY)` on a
  sealed field) are not yet verified.
- **Field types.** Only `String` fields. `byte[]` and custom codecs are later work, as are
  searchable fields and sweeping audit tables.
