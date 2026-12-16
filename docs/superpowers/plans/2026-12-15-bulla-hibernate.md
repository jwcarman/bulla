# bulla-hibernate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A `bulla-hibernate` module that seals annotated `String` entity fields on write and opens them on load, bound to the row's id and tenant, with Spring Boot auto-configuration, docs and an example app.

**Architecture:** Hibernate pre-insert/pre-update/pre-delete/post-load listeners, installed by an `Integrator`, swap envelopes into the state Hibernate writes and open them into the entity on load. A custom `UserType<String>`, attached through `@Sealed`'s `@Type` meta-annotation, does change detection from a JVM-global weak identity lookup (envelope string object → what it opened to) and refuses plaintext parameters. Provider-neutral binding rules (text forms, key names, layout lines, `RowKey`) live apart from the Hibernate hooks.

**Tech Stack:** Java 25, Hibernate ORM 7.4.15 (Spring Boot 4.2 BOM), bulla-core 0.3.0-SNAPSHOT, JUnit 6 / AssertJ, `org.jwcarman.mimeo:mimeo` 0.1.0 (Postgres per test via Testcontainers), `bulla-test`, hibernate-envers (test), Spring Boot 4.2.

**Spec:** `docs/superpowers/specs/2026-12-15-bulla-hibernate-design.md`. Spike for inspiration only: `.superpowers/spike-jpa` (its lookup is keyed by text, which is wrong; see the spec).

> **Revised 2026-12-15:** the spec's custom type changed to the conventional design (plaintext in
> Hibernate's snapshot, sealed at JDBC bind with the row key the pre/post insert/update hooks record).
> Wherever a task below mentions the envelope lookup, identity `equals`, `deepCopy` identity, the
> delete scrub, or refusing Hibernate core `@Audited`, follow the spec instead; entities in the
> second-level cache are refused.

## Global Constraints

- `bulla-core` stays dependency-free; everything here lives in `bulla-hibernate` (plus `bulla-autoconfigure`, the BOM, docs and an example).
- Java 25; no `@SuppressWarnings`; no star imports; no fully-qualified type names in code; JUnit 5-style snake_case test names with `@DisplayNameGeneration(ReplaceUnderscores.class)` and `@Nested`; one throwing call per `assertThatThrownBy` lambda.
- 100% line and branch coverage for the module (JaCoCo, `-Pci`); Sonar and CodeQL clean. The parent's `maven-dependency-plugin:analyze-only` runs with `failOnWarning`: declare exactly what you use.
- Packages: `org.jwcarman.bulla.hibernate` (public API), `org.jwcarman.bulla.hibernate.binding` (provider-neutral rules, public types only where the API needs them), `org.jwcarman.bulla.hibernate.internal` (Hibernate hooks). `module.name` = `org.jwcarman.bulla.hibernate`.
- Context entries, frozen forever: purpose = the `@Sealed` value; `id` for a single-part id; `id.<name>` per composite part (`<name>` = Java field name or `@BindAs` value); `tenant` when the entity has a tenant. Nothing else (no entity, field, table or column names).
- Text forms, frozen: `String` as is; `UUID` canonical lower-case `toString()`; `int`/`long`/`short` and wrappers in decimal. Every other key or tenant type is refused at startup (enums included).
- Startup refusals throw bulla-core's `ConfigurationException` with a message naming the entity and field and what to change.
- Messages never contain a sealed value or plaintext.
- The custom type: `equals(x, y)` returns true when `x == y` before any lookup; `deepCopy` returns the same instance; a lookup miss answers "not equal" (changed).
- The lookup is keyed by the identity of the envelope `String` object, held weakly, concurrent.
- Tests run on Postgres through `Mimeo.newDatabase()` (plain Hibernate) or `@MimeoDatabase` (Spring). Tests that depend on the lookup force a garbage collection first. Docker is required for the module's tests.
- Every file carries the project's license header (copy from an existing source file).
- Feature branch `bulla-hibernate`; one PR at the end.

## Review Focus

- A null sealed value: insert null, load null, update null → value and value → null, with no exception and null stored as SQL NULL (Task 6).
- An empty string `""`: seals and opens back to `""`, never confused with null (Task 6).
- Two sealed fields on one entity, only one changed: only that one gets a new envelope; the other column is byte-for-byte unchanged (Task 6).
- A `@Version` entity: load and commit leaves the version unchanged; changing a sealed field bumps it exactly once (Task 6).
- Many rows loaded by one query in one session (including a row also fetched by `find`): each value opened, nothing written on commit (Task 2).

---

### Task 1: Module skeleton and the provider-neutral rules for single ids

**Files:**
- Modify: `pom.xml` (add `<module>bulla-hibernate</module>` after `bulla-test`; add `mimeo.version` 0.1.0 and its `dependencyManagement` entry), `bulla-bom/pom.xml` (add `bulla-hibernate`)
- Create: `bulla-hibernate/pom.xml` (copy `bulla-openbao/pom.xml`'s shape: deps `bulla-core`, `org.hibernate.orm:hibernate-core`, `jakarta.persistence:jakarta.persistence-api`; test: junit-jupiter, junit-jupiter-params, assertj-core, `bulla-test`, `mimeo`)
- Create: `bulla-hibernate/src/main/java/org/jwcarman/bulla/hibernate/Sealed.java`, `BindAs.java`, `RowKey.java`, `package-info.java`
- Create: `bulla-hibernate/src/main/java/org/jwcarman/bulla/hibernate/binding/TextForms.java`, `package-info.java`
- Test: `bulla-hibernate/src/test/java/org/jwcarman/bulla/hibernate/binding/TextFormsTest.java`, `.../hibernate/RowKeyTest.java`

**Interfaces:**
- Produces:
  - `@interface Sealed { String value(); String[] writtenBy() default {}; }`: `@Retention(RUNTIME) @Target(FIELD)`, meta-annotated `@Type(SealedStringType.class)` (added in Task 2; leave it off here).
  - `@interface BindAs { String value(); }`: `@Retention(RUNTIME) @Target(FIELD)`.
  - `public record RowKey(SortedMap<String, String> entries)`: the context entries other than purpose (`id`, `id.<name>`, `tenant`), copied immutably; `String entry(String name)` returns one or throws `IllegalArgumentException` naming the missing entry.
  - `TextForms.supports(Class<?> type) -> boolean`; `TextForms.text(Object value) -> String` (throws `IllegalArgumentException` for unsupported values; never includes the value in the message).

- [ ] **Step 1: Write failing tests**: `TextFormsTest`: `uuid_is_canonical_lower_case` (`UUID.fromString("0A1B…")` → lower case), `integers_are_decimal` (`int 3`, `Long -7L`, `short 12` → `"3"`, `"-7"`, `"12"`), `strings_are_unchanged`, `enums_are_not_supported`, `local_dates_are_not_supported`, `text_of_an_unsupported_value_names_its_type_not_its_value`. `RowKeyTest`: `entries_are_copied_and_sorted`, `a_missing_entry_is_refused_by_name`.
- [ ] **Step 2: Run** `./mvnw -q -B -pl bulla-hibernate -am test -Dlicense.skip=true`; expect compile failures.
- [ ] **Step 3: Implement** the annotations, `RowKey` and `TextForms`.
- [ ] **Step 4: Run** the same command; expect PASS.
- [ ] **Step 5: Commit** `Add the bulla-hibernate module with its binding text forms`.

### Task 2: The custom type, the identity lookup and the listeners, proven on Postgres

The risky piece. Single `UUID` `@Id`, no tenant yet; later tasks generalize the binding.

**Files:**
- Create: `internal/EnvelopeLookup.java` (concurrent weak identity map), `internal/SealedStringType.java`, `internal/SealingListener.java`, `internal/EntitySealing.java` (per-entity: property indexes of sealed fields, the `Kind<RowKey, String>` per field, how to build a `RowKey` from an id and tenant), `BullaHibernate.java` (public entry point, this task: `create(Bulla)` and `integrator()`), `internal/BullaIntegrator.java`
- Modify: `Sealed.java` (add `@Type(SealedStringType.class)`)
- Test: `internal/EnvelopeLookupTest.java`, `internal/SealedStringTypeTest.java`, `SealingLifecycleTest.java`, test support `support/Databases.java` (builds a `SessionFactory` on `Mimeo.newDatabase()` with `hbm2ddl.auto=create-drop`, statistics on, the integrator applied through `BootstrapServiceRegistryBuilder.applyIntegrator`), `support/Gc.java` (`static void collect()`: allocate a `WeakReference` sentinel and call `System.gc()` until it clears, bounded at 50 tries), `support/Snooper.java` (post-insert/post-update/post-delete listener recording every state value it is handed), test entity `support/Customer.java` (`@Id UUID id` assigned in the constructor, `String name`, `@Sealed("customer.ssn") @Column(length = 1000) String ssn`)

**Interfaces:**
- Consumes: Task 1's `Sealed`, `RowKey`, `TextForms`.
- Produces:
  - `public final class BullaHibernate`: `static BullaHibernate create(Bulla bulla)`; `Integrator integrator()`. One instance per `Bulla`; it caches each purpose's `Kind` and reuses it (Bulla refuses a second kind with the same purpose).
  - `EnvelopeLookup`: `static void remember(String envelope, String plaintext, boolean stale)`; `static Optional<Opened> find(String envelope)` where `record Opened(String plaintext, boolean stale)`; identity-keyed, weak, concurrent; stale entries purged via a `ReferenceQueue`.
  - `SealedStringType implements UserType<String>`: `equals` = identity first, then lookup either way round, miss → false; `nullSafeSet` refuses any non-null value that `Envelope.fromText` can't parse, with `IllegalArgumentException("A sealed field can't be sent to the database as plaintext: it can't be searched, and writes must go through the entity")`; `deepCopy` identity; `isMutable` false; `getSqlType` `Types.VARCHAR`.
  - `SealingListener`: pre-insert seals non-null fields into the event state and remembers them; pre-update keeps the old-state envelope when the lookup says it opened to the current plaintext and wasn't stale, else seals anew; post-load opens into the entity (via `persister.setValue`) and remembers `(envelope instance, plaintext, stale)`. No post-insert/post-update work.

- [ ] **Step 1: Write failing tests**
  - `EnvelopeLookupTest`: `finds_the_same_instance`, `misses_an_equal_but_different_instance` (`new String(text)`), `forgets_an_entry_after_its_envelope_is_collected` (drop the reference, `Gc.collect()`, assert the internal size shrinks), `concurrent_remember_and_find_never_fail` (8 threads × 10 000 ops).
  - `SealedStringTypeTest`: `the_same_instance_is_equal_without_a_lookup`, `an_envelope_equals_what_it_opened_to` (both argument orders), `a_miss_is_not_equal`, `deep_copy_returns_the_same_instance`, `binding_plaintext_is_refused_without_naming_it` (message must not contain the plaintext), `binding_an_envelope_or_null_is_allowed` (mock `PreparedStatement` via a tiny hand-written stub, no mocking library).
  - `SealingLifecycleTest` (each test opens its own `Databases` factory; values: `SSN = "123-45-6789"`):
    - `the_column_holds_only_the_envelope` (native `select ssn` → starts with `bulla`, doesn't contain `SSN`)
    - `loading_gives_back_the_plaintext`
    - `loading_and_committing_writes_nothing` (`getEntityUpdateCount() == 0`)
    - `a_second_session_after_gc_writes_nothing` (load in session 1, close, `Gc.collect()`, load in session 2, `Gc.collect()`, commit; 0 updates)
    - `overlapping_sessions_after_gc_write_nothing`
    - `refresh_after_gc_writes_nothing` (`find`, `refresh`, `Gc.collect()`, commit)
    - `clear_then_find_after_gc_writes_nothing`
    - `changing_another_field_keeps_the_envelope` (column byte-for-byte equal before and after)
    - `changing_the_sealed_field_reseals_it`
    - `a_query_opens_every_row_and_writes_nothing` (3 rows; `select c from Customer c` plus a `find` of one of them in the same session; all plaintext; 0 updates)
    - `a_read_only_session_opens_and_writes_nothing` (`setDefaultReadOnly(true)`, modify `name`, commit; 0 updates)
    - `later_listeners_never_see_plaintext` (`Snooper` appended after the module's listeners; insert, change `name`, change `ssn`; `seen` contains neither plaintext)
    - `an_envelope_moved_to_another_row_is_refused` (copy the column between rows with native SQL; loading row B throws; see Task 6 for the exception type, assert `RefusedException` in the cause chain here)
    - `plaintext_parameters_are_refused` (`@ParameterizedTest` over HQL `where ssn = :p`, `where :p = ssn`, `where ssn in (:p)`, `where ssn like :p`, `where coalesce(ssn, 'x') = :p`, Criteria `equal`, and `update Customer set ssn = :p`: each fails with the refusal message in the chain)
    - `an_envelope_parameter_is_allowed` (`where ssn = :p` with a stored envelope finds its row)
- [ ] **Step 2: Run** `./mvnw -q -B -pl bulla-hibernate -am test -Dlicense.skip=true`; expect failures.
- [ ] **Step 3: Implement** the classes above. `BullaIntegrator.integrate` appends the listener for `PRE_INSERT`, `PRE_UPDATE`, `POST_LOAD` on the factory's `EventListenerRegistry`. `EntitySealing` for this task reads only a single `@Id` field (walking superclasses) and `@Sealed` fields; Task 3 replaces how it is built.
- [ ] **Step 4: Run**; expect PASS. If any GC scenario updates, the identity assumption failed: stop and report (the spec's fallback is per-session state on Hibernate's entity entries).
- [ ] **Step 5: Commit** `Seal and open Hibernate entity fields with an identity-keyed lookup`.

### Task 3: Bindings from Hibernate's metamodel, and the startup refusals

**Files:**
- Create: `binding/EntityBinding.java` (public record: entity class, `List<KeyPart>` sorted by name, `boolean tenant`, `List<SealedAttribute>`), `binding/KeyPart.java` (record: `name` (`id` or `id.<name>`), Java type, accessor from the id value), `binding/SealedAttribute.java` (record: attribute name, purpose, writtenBy), `binding/Layout.java` (`String line(EntityBinding, SealedAttribute)`, `static String of(Collection<EntityBinding>)`: lines sorted by purpose, `<purpose>  <key>:<SimpleType> …  tenant`, two spaces between fields, trailing newline; refuses one purpose bound two ways), `internal/MetamodelReader.java` (Hibernate `Metadata`/`PersistentClass` → `EntityBinding`, plus the refusals)
- Modify: `internal/BullaIntegrator.java` (build all bindings from `Metadata` at `integrate`, run the refusals, build kinds), `internal/EntitySealing.java` (built from `EntityBinding`)
- Test: `binding/LayoutTest.java`, `internal/StartupRefusalTest.java` with one small entity per case under `src/test/java/.../refused/`

**Interfaces:**
- Consumes: Task 2's `EntitySealing`, `BullaIntegrator`, `BullaHibernate`.
- Produces: `EntityBinding`, `KeyPart`, `SealedAttribute`, `Layout.of(Collection<EntityBinding>) -> String`; `MetamodelReader.read(Metadata) -> List<EntityBinding>` (throws `ConfigurationException`).

- [ ] **Step 1: Write failing tests**
  - `LayoutTest`: `a_single_id_line` → `customer.ssn  id:UUID  tenant`; `composite_parts_sort_by_name` → `order.card-note  id.lineNo:int  id.orderId:UUID  tenant`; `lines_sort_by_purpose`; `one_purpose_bound_two_ways_is_refused` (message names both lines); `one_purpose_bound_the_same_way_twice_is_one_line`.
  - `StartupRefusalTest` (build a factory with one entity each; assert `ConfigurationException` whose message names entity and field): `a_generated_id`, `an_enum_id`, `a_local_date_id`, `a_sealed_long_field`, `a_sealed_id`, `a_sealed_natural_id`, `a_sealed_version`, `a_sealed_field_with_its_own_convert`, `optimistic_locking_all`, `optimistic_locking_dirty`, `hibernate_core_audited_entity` (`org.hibernate.annotations.Audited`), `a_column_shorter_than_the_minimum` (length 255), `a_key_too_wide_for_the_context` (composite id with 31 parts), `an_unsupported_tenant_type`. Plus `a_valid_entity_starts`.
- [ ] **Step 2: Run**; expect failures.
- [ ] **Step 3: Implement.** Kinds are built here from each `SealedAttribute`: `Kind.ofString(purpose, RowKey.class)` with one `context(name, r -> r.entry(name))` per key part and `tenant`, plus `writtenBy(...)` when `@Sealed.writtenBy` is non-empty (add `a_written_by_field_signs_as_that_identity` to `LayoutTest`'s neighbour `StartupRefusalTest`, using `TestBulla.signingAs`). Minimum column length: 512 characters (a short value seals to ~389 in the spike); refuse a mapped length known to be below it (`Column.getLength()` when explicitly set; Hibernate's default 255 counts as known). Composite ids are read here (Task 5 tests them end to end).
- [ ] **Step 4: Run**; expect PASS, and Task 2's tests still pass.
- [ ] **Step 5: Commit** `Read sealed bindings from Hibernate's metamodel and refuse unsafe mappings at startup`.

### Task 4: Tenants

**Files:**
- Modify: `internal/EntitySealing.java`, `internal/SealingListener.java`, `internal/MetamodelReader.java`
- Test: `TenantTest.java`, test entities `support/TenantCustomer.java` (`@TenantId String tenantId`), `support/SchemaTenantNote.java` (no tenant attribute), a test `MultiTenantConnectionProvider` that hands every tenant the same Mimeo database

**Interfaces:**
- Consumes: Tasks 2–3.
- Produces: tenant rules per the spec's Tenant section, used by every later task.

- [ ] **Step 1: Write failing tests**: `the_session_tenant_binds_on_insert` (the attribute is null at pre-insert); `an_attribute_set_by_a_root_tenant_binds_on_insert`; `the_attribute_binds_on_load_and_update`; `read_only_load_takes_the_tenant_from_the_entity`; `an_envelope_moved_to_another_tenant_is_refused`; `a_schema_per_tenant_entity_binds_the_session_tenant` (no attribute; factory configured with the connection provider); `no_current_tenant_is_an_error` (multi-tenant factory, session without a tenant, insert fails with a message saying so).
- [ ] **Step 2–4: Run, implement, run.**
- [ ] **Step 5: Commit** `Bind sealed values to the tenant`.

### Task 5: Composite ids, inherited ids and `@BindAs`

**Files:**
- Modify: `internal/MetamodelReader.java`, `internal/EntitySealing.java`
- Test: `CompositeIdTest.java`, entities `support/OrderLine.java` (`@EmbeddedId OrderLineId` record `(UUID orderId, int lineNo)`), `support/IdClassLine.java` (`@IdClass`), `support/RenamedOrderLine.java` (same table; key record `(@BindAs("orderId") UUID order, @BindAs("lineNo") int line)`), `support/InheritedCustomer.java` (id and `@TenantId` on a `@MappedSuperclass`)

- [ ] **Step 1: Write failing tests**: `embedded_id_round_trips`; `id_class_round_trips`; `an_envelope_moved_to_another_line_is_refused` (same order, other line); `renamed_parts_with_bind_as_open_old_rows`; `renamed_parts_without_bind_as_do_not_open` (documents why the bindings file exists); `an_inherited_id_and_tenant_bind`; `the_key_object_to_string_is_never_used` (a key class whose `toString` throws still works).
- [ ] **Step 2–4: Run, implement, run.**
- [ ] **Step 5: Commit** `Bind composite and inherited ids, with @BindAs`.

### Task 6: Fix on write, deletes, read-only edges, refusals on load, Envers, stateless sessions

**Files:**
- Create: `SealedFieldException.java` (public, `extends RuntimeException`; `entity()`, `field()`, `id()` as text; message `"<Entity>.<field> of row <id> could not be opened"`; cause = Bulla's exception)
- Modify: `internal/SealingListener.java` (pre-delete scrub; pre-update old-state scrub; wrap open failures), `internal/BullaIntegrator.java` (register `PRE_DELETE`)
- Modify: `bulla-hibernate/pom.xml` (test: `org.hibernate.orm:hibernate-envers`)
- Test: `WriteEdgesTest.java`, `EnversTest.java`, `StatelessTest.java`, entities `support/VersionedCustomer.java` (`@Version long version`, two sealed fields `ssn`, `taxId`), `support/AuditedCustomer.java` (`@org.hibernate.envers.Audited`, imported, not fully qualified)

- [ ] **Step 1: Write failing tests**
  - `WriteEdgesTest`: `a_stale_value_is_not_rewritten_on_read` (store `TestBulla.sealStale(...)` via native SQL; load, commit; 0 updates; stale reported to `TestBulla.staleListener()`); `a_stale_value_is_resealed_on_the_next_write` (change `name`; the column is new and opens `Current`); `null_round_trips` (insert null; load null; null → value; value → null; column is SQL NULL); `empty_string_round_trips`; `only_the_changed_field_is_resealed` (two sealed fields; change one; the other column unchanged); `version_is_untouched_by_reads_and_bumped_once_by_a_change`; `deleting_a_read_only_entity_hands_no_plaintext_to_listeners` (`Snooper` on post-delete; deleted state holds null for the sealed field); `deleting_a_normal_entity_keeps_envelopes_and_issues_no_update`; `making_a_read_only_entity_writable_and_changing_it_hands_no_plaintext_to_listeners`; `an_unopenable_value_fails_the_load_naming_entity_field_and_id` (`SealedFieldException`, message contains `Customer.ssn` and the id, not the value or envelope).
  - `EnversTest`: `audit_rows_hold_envelopes` (insert, update, delete with `org.hibernate.envers.store_data_at_delete=true`; native select of the `_AUD` table's `ssn` column: every non-null value starts with `bulla`, none contains the plaintext).
  - `StatelessTest`: `a_stateless_insert_fails_loudly` (with a message pointing at stateless sessions being unsupported).
- [ ] **Step 2–4: Run, implement, run.** The stateless refusal: in pre-insert/pre-update, if the event's session is a `StatelessSession`, throw `UnsupportedOperationException` with that message.
- [ ] **Step 5: Commit** `Handle stale values, deletes, read-only entities, refusals and stateless sessions`.

### Task 7: Direct access and the refresh sweep

**Files:**
- Create: `RefreshBatch.java` (public record `(int current, int replaced, int blocked, int skipped, OptionalInt next)`), sweep code in `internal/RefreshSweep.java`
- Modify: `BullaHibernate.java`
- Test: `DirectAccessTest.java`, `RefreshSweepTest.java`

**Interfaces:**
- Produces, on `BullaHibernate`:
  - `<E> Kind<RowKey, String> kind(Class<E> entity, String field)`: the same instance the listeners use; `IllegalArgumentException` naming the entity and field when it isn't sealed.
  - `RowKey rowKey(Class<?> entity, Object id, Object tenant)`: through the same code as the listeners (`tenant` null for an entity without one).
  - `RefreshBatch refresh(EntityManager em, Class<?> entity, int offset, int limit)`: one batch ordered by id; HQL projection of id, tenant and every sealed field; `bulla.refresher(kind).refresh(rowKey, envelope)` per value; `Replaced` → HQL `update <Entity> set <field> = :fresh where <id> = :id and <field> = :old` (`skipped` when it updates 0 rows); `Current` counted; `Blocked` counted. `next` = `offset + rows` when the batch was full, else empty. The caller owns the transaction and the tenant (pass a tenant-scoped `EntityManager`).

- [ ] **Step 1: Write failing tests**
  - `DirectAccessTest`: `the_kind_opens_a_column_read_with_native_sql` (using `rowKey`); `the_kind_is_the_one_the_listeners_use` (`assertThat(a).isSameAs(b)` across two calls); `an_unsealed_field_is_refused_by_name`.
  - `RefreshSweepTest`: `only_stale_rows_are_written` (two rows, one stale; batch reports `replaced 1, current 1`; the current row's column unchanged; both load); `a_row_changed_meanwhile_is_skipped` (change the column between projection and update by sealing anew through the entity in another session, using a test hook or by calling the sweep's compare-and-swap with a stale `old`); `batches_continue_from_next` (5 rows, limit 2 → next 2, 4, empty); `composite_ids_sweep` (`OrderLine`); `inherited_ids_sweep`; `tenants_sweep_per_entity_manager` (rows in two tenants; sweeping with tenant `acme` touches only `acme`); `envers_records_nothing_for_a_sweep`.
- [ ] **Step 2–4: Run, implement, run.**
- [ ] **Step 5: Commit** `Add direct access to sealed kinds and a refresh sweep`.

### Task 8: The bindings file

**Files:**
- Create: `binding/BindingsFile.java` (compare and write), add to `BullaHibernate`: `static void assertBindingsUnchanged(EntityManagerFactory emf)` (file `src/test/resources/bulla-bindings.txt` relative to the working directory) and `static void assertBindingsUnchanged(EntityManagerFactory emf, Path file)`
- Test: `BindingsFileTest.java`

**Interfaces:**
- Consumes: Task 3's `Layout.of` and `MetamodelReader` (read from the factory's metamodel; no `Bulla` needed).

- [ ] **Step 1: Write failing tests** (temp dir files): `a_missing_file_is_written_and_fails` (message says the file was created and must be committed; the file holds the layout); `a_matching_file_passes`; `a_renamed_key_part_suggests_bind_as` (message contains `@BindAs("lineNo")`, the recorded line and the current line); `a_changed_purpose_says_change_it_back` (message names the old and new purpose); `a_changed_key_type_says_rows_must_be_resealed`; `a_removed_tenant_says_rows_must_be_resealed`; `a_new_purpose_alone_fails_until_the_file_is_updated` (message says to commit the new line). Failures are `AssertionError`.
- [ ] **Step 2–4: Run, implement, run.**
- [ ] **Step 5: Commit** `Check sealed bindings against a committed bindings file`.

### Task 9: Spring Boot auto-configuration

**Files:**
- Create: `bulla-autoconfigure/src/main/java/org/jwcarman/bulla/autoconfigure/BullaHibernateAutoConfiguration.java`
- Modify: `bulla-autoconfigure/pom.xml` (optional `bulla-hibernate`, optional `org.springframework.boot:spring-boot-hibernate`; test: `spring-boot-starter-data-jpa` or the minimal set, `mimeo`), `META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports`
- Test: `bulla-autoconfigure/src/test/java/.../BullaHibernateAutoConfigurationTest.java`

**Interfaces:**
- Produces: `@AutoConfiguration(after = BullaAutoConfiguration.class)`, `@ConditionalOnClass({BullaHibernate.class, HibernatePropertiesCustomizer.class})`; beans `@ConditionalOnMissingBean BullaHibernate bullaHibernate(Bulla bulla)` and a `HibernatePropertiesCustomizer` that puts `"hibernate.integrator_provider"` (Hibernate's `JpaSettings.INTEGRATOR_PROVIDER`) → `(IntegratorProvider) () -> List.of(bullaHibernate.integrator())`.

- [ ] **Step 1: Write failing tests**: `ApplicationContextRunner` checks: `the_beans_exist_with_bulla_and_hibernate`, `nothing_without_bulla_hibernate_on_the_classpath` (`FilteredClassLoader`), `a_user_bean_wins`; and one `@SpringBootTest` + `@MimeoDatabase` test with a small entity: `an_entity_saved_through_spring_data_holds_an_envelope`.
- [ ] **Step 2–4: Run, implement, run** (`./mvnw -q -B -pl bulla-autoconfigure -am verify -Dlicense.skip=true`).
- [ ] **Step 5: Commit** `Auto-configure bulla-hibernate in Spring Boot`.

### Task 10: Example application

**Files:**
- Create: `examples/hibernate/` (module `bulla-example-hibernate`, added to `examples/pom.xml`): Spring Boot web + Spring Data JPA + Postgres driver + Liquibase + `bulla-spring-boot-starter` + `bulla-hibernate`; entity `Patient extends BaseEntity` from `org.jwcarman.jpa:jpa-utils` 0.2.0 with `@TenantId String clinic`, `String name`, `@Sealed("patient.ssn") String ssn`; a `CurrentTenantIdentifierResolver` reading the `X-Clinic` header; `PatientRepository extends AbstractEntityRepository` (per the user's JPA rules) or `JpaRepository` if `AbstractEntityRepository` doesn't fit; a controller to create and fetch patients; a scheduled or endpoint-triggered refresh sweep; Liquibase changelog with `ssn varchar(1000)`; `src/test/resources/bulla-bindings.txt`
- Test: `PatientIT`-style tests with `@MimeoDatabase`: `sealed_bindings_are_unchanged` (the documented one-liner), `a_patient_round_trips_and_the_column_holds_an_envelope`, `another_clinic_cannot_read_the_patient`, `the_sweep_refreshes_after_a_key_rotation`.

- [ ] **Steps:** write the tests, run (fail), build the app, run (pass), commit `Add a Hibernate example application`.

### Task 11: Docs, llms.txt, the library skill and the backlog

**Files:**
- Create: `docs/hibernate.md` (setup, the `@Sealed` example, what a value is bound to, tenants, composite ids and `@BindAs`, the bindings-file test up front, column sizing, the refresh sweep, direct access with `kind`/`rowKey`, adopting existing data (the five-step migration with a Liquibase example), Envers and decrypt-only keys, a by-reference second-level cache keeping the lookup alive, everything refused at startup, the known gaps: queries with functions or literals, native SQL, debug logging (`org.hibernate.internal.util.EntityPrinter`), read-only made writable, stateless sessions and Jakarta Data, `@DynamicUpdate` and the sweep, lazily loaded basic attributes under bytecode enhancement as not yet verified)
- Modify: `mkdocs.yml` (nav and the `llms.txt` section), `README.md` (Modules table), `docs/faq.md` ("What about JPA?" → points at bulla-hibernate), `docs/index.md`, `skills/bulla/SKILL.md` (a short bulla-hibernate section), `docs/BACKLOG.md` (later work: blind-index search, sweeping `_AUD` tables, `previously` for purposes, `byte[]`/codecs, EclipseLink, stateless sessions)
- Verify: `mkdocs build --strict` (as the repo's docs workflow runs it).

- [ ] **Steps:** write the docs, run `mkdocs build --strict` (pass), commit `Document bulla-hibernate`.

### Task 12: Whole-module verification

- [ ] **Step 1:** `./mvnw -B -Pci verify -Dlicense.skip=true`; expect BUILD SUCCESS and JaCoCo 0 missed lines and branches in `bulla-hibernate/target/site/jacoco/jacoco.xml`.
- [ ] **Step 2:** `./mvnw -B -Plicense validate` from a clean checkout path (the license check scans `.claude/worktrees` locally; run it in the worktree or rely on CI).
- [ ] **Step 3:** Commit any fixes; push the branch and open the PR.
