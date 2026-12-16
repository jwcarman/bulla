/*
 * Copyright © 2026 James Carman
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.jwcarman.bulla.hibernate;

import jakarta.persistence.EntityManager;
import java.nio.file.Path;
import java.util.Objects;
import org.hibernate.integrator.spi.Integrator;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.hibernate.binding.BindingsFile;
import org.jwcarman.bulla.hibernate.internal.BullaIntegrator;
import org.jwcarman.bulla.hibernate.internal.SealingRegistry;

/**
 * Sealed entity fields for one {@link Bulla}. Install its {@link #integrator()} in Hibernate (the
 * Spring Boot starter does it for you) and every {@link Sealed} field is sealed on write and opened
 * on load.
 *
 * <pre>{@code
 * BullaHibernate sealed = BullaHibernate.create(bulla);
 * var registry = new BootstrapServiceRegistryBuilder().applyIntegrator(sealed.integrator()).build();
 * }</pre>
 */
public final class BullaHibernate {

  /** Where {@link #assertBindingsUnchanged()} keeps the bindings file, from the project root. */
  public static final Path DEFAULT_BINDINGS_FILE =
      Path.of("src", "test", "resources", "bulla-bindings.txt");

  private final SealingRegistry registry;

  private BullaHibernate(Bulla bulla) {
    this.registry = new SealingRegistry(bulla);
  }

  /**
   * Sealed entity fields sealed and opened by a Bulla. Use one per Bulla: it keeps one kind per
   * purpose, and Bulla refuses two different kinds with the same purpose.
   *
   * @param bulla the Bulla
   * @return the module's entry point
   */
  public static BullaHibernate create(Bulla bulla) {
    return new BullaHibernate(bulla);
  }

  /**
   * The kind that seals and opens one sealed field: for reading or writing its column outside
   * Hibernate (native SQL, a report, an audit table). Available once the session factory is built.
   *
   * <pre>{@code
   * var opener = bulla.opener(sealed.kind(Customer.class, "ssn"));
   * String ssn = opener.open(sealed.rowKey(Customer.class, id, tenant), envelope).value();
   * }</pre>
   *
   * @param entity the entity class
   * @param field the sealed field's name
   * @return its kind, the same instance the listeners use
   * @throws IllegalArgumentException if that field isn't sealed
   */
  public Kind<RowKey, String> kind(Class<?> entity, String field) {
    return registry.kind(entity, field);
  }

  /**
   * The key a row's sealed values are bound to, built exactly as the listeners build it.
   *
   * @param entity the entity class
   * @param id the row's id
   * @param tenant the row's tenant, or null when the entity has none
   * @return the key
   * @throws IllegalArgumentException if the entity has no sealed fields, or an id part or the
   *     tenant has no text form
   */
  public RowKey rowKey(Class<?> entity, Object id, Object tenant) {
    return registry.rowKey(entity, id, tenant);
  }

  /**
   * Refreshes the first batch of an entity's sealed values: a stale value is replaced with a
   * current one, sealed under the current key; current values are left alone. Run each batch in a
   * transaction you own, with an entity manager scoped to the tenant to sweep, and pass each
   * batch's {@code after} to the next until it is empty. Batches go in id order and each starts
   * after the last id the one before it read, so rows added or deleted meanwhile can't make the
   * sweep miss a row. A value someone changed meanwhile is skipped, never overwritten.
   *
   * <pre>{@code
   * var batch = transactions.execute(tx -> sealed.refresh(em, Customer.class, 500));
   * while (batch.after().isPresent()) {
   *   var after = batch.after().get();
   *   batch = transactions.execute(tx -> sealed.refresh(em, Customer.class, after, 500));
   * }
   * }</pre>
   *
   * @param em an entity manager scoped to the tenant to sweep, in a transaction
   * @param entity the entity class
   * @param limit the most rows in this batch
   * @return what the batch did, and where the next one starts
   * @throws IllegalArgumentException if the entity has no sealed fields
   */
  public RefreshBatch refresh(EntityManager em, Class<?> entity, int limit) {
    return registry.refresh(em, entity, null, limit);
  }

  /**
   * Refreshes the next batch of an entity's sealed values: the rows whose ids come after {@code
   * after}, in id order. See {@link #refresh(EntityManager, Class, int)}.
   *
   * @param em an entity manager scoped to the tenant to sweep, in a transaction
   * @param entity the entity class
   * @param after the previous batch's {@link RefreshBatch#after() after}
   * @param limit the most rows in this batch
   * @return what the batch did, and where the next one starts
   * @throws IllegalArgumentException if the entity has no sealed fields
   * @throws NullPointerException if {@code after} is null
   */
  public RefreshBatch refresh(EntityManager em, Class<?> entity, Object after, int limit) {
    return registry.refresh(em, entity, Objects.requireNonNull(after, "after"), limit);
  }

  /**
   * What every sealed field is bound to, one line per purpose: {@code customer.ssn id:UUID tenant}.
   * Available once the session factory is built.
   *
   * @return the layout
   */
  public String bindings() {
    return registry.layout();
  }

  /**
   * Fails if a sealed binding changed since it was recorded in {@code
   * src/test/resources/bulla-bindings.txt}. Call it from one test. The first run writes the file
   * (commit it); later runs fail when a renamed key part, purpose or key type would leave existing
   * rows unreadable, and say how to fix it.
   *
   * <pre>{@code
   * @Test
   * void sealed_bindings_are_unchanged(@Autowired BullaHibernate sealed) {
   *   sealed.assertBindingsUnchanged();
   * }
   * }</pre>
   *
   * @throws AssertionError if the file is missing or differs
   */
  public void assertBindingsUnchanged() {
    assertBindingsUnchanged(DEFAULT_BINDINGS_FILE);
  }

  /**
   * Fails if a sealed binding changed since it was recorded in a bindings file.
   *
   * @param file the bindings file
   * @throws AssertionError if the file is missing or differs
   */
  public void assertBindingsUnchanged(Path file) {
    BindingsFile.assertUnchanged(bindings(), file);
  }

  /**
   * The Hibernate integrator that installs the sealing listeners.
   *
   * @return the integrator
   */
  public Integrator integrator() {
    return new BullaIntegrator(registry);
  }
}
