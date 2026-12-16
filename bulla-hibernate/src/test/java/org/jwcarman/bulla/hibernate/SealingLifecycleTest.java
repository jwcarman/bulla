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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.hibernate.Session;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.hibernate.support.Customer;
import org.jwcarman.bulla.hibernate.support.Databases;
import org.jwcarman.bulla.hibernate.support.Throwables;
import org.jwcarman.bulla.test.TestBulla;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SealingLifecycleTest {

  private static final String SSN = "123-45-6789";

  private final Databases db = Databases.open(TestBulla.create().bulla(), Customer.class);

  @AfterEach
  void close() {
    db.close();
  }

  private UUID saved(String name, String ssn) {
    var customer = new Customer(name, ssn);
    db.run(s -> s.persist(customer));
    db.clearStatistics();
    return customer.id();
  }

  @Test
  void the_column_holds_only_the_envelope() {
    var id = saved("Ann", SSN);
    var column = db.column("Customer", "ssn", id);
    assertThat(column).startsWith("bulla").doesNotContain(SSN);
  }

  @Test
  void loading_gives_back_the_plaintext() {
    var id = saved("Ann", SSN);
    assertThat(db.<String>in(s -> s.find(Customer.class, id).ssn())).isEqualTo(SSN);
  }

  @Test
  void the_inserted_entity_keeps_its_plaintext() {
    var customer = new Customer("Ann", SSN);
    db.run(s -> s.persist(customer));
    assertThat(customer.ssn()).isEqualTo(SSN);
  }

  @Test
  void loading_and_committing_writes_nothing() {
    var id = saved("Ann", SSN);
    db.run(s -> s.find(Customer.class, id));
    assertThat(db.updates()).isZero();
  }

  @Test
  void persisting_then_flushing_again_writes_nothing() {
    var customer = new Customer("Ann", SSN);
    db.run(s -> {
      s.persist(customer);
      s.flush();
    });
    assertThat(db.updates()).isZero();
  }

  @Test
  void a_second_session_writes_nothing() {
    var id = saved("Ann", SSN);
    db.run(s -> s.find(Customer.class, id));
    db.run(s -> {
      s.find(Customer.class, id);
    });
    assertThat(db.updates()).isZero();
  }

  @Test
  void overlapping_sessions_write_nothing() {
    var id = saved("Ann", SSN);
    try (var first = db.factory().openSession();
        var second = db.factory().openSession()) {
      var tx1 = first.beginTransaction();
      first.find(Customer.class, id);
      var tx2 = second.beginTransaction();
      second.find(Customer.class, id);
      tx1.commit();
      tx2.commit();
    }
    assertThat(db.updates()).isZero();
  }

  @Test
  void refresh_writes_nothing() {
    var id = saved("Ann", SSN);
    db.run(s -> {
      var customer = s.find(Customer.class, id);
      s.refresh(customer);
      assertThat(customer.ssn()).isEqualTo(SSN);
    });
    assertThat(db.updates()).isZero();
  }

  @Test
  void clear_then_find_writes_nothing() {
    var id = saved("Ann", SSN);
    db.run(s -> {
      s.find(Customer.class, id);
      s.clear();
      s.find(Customer.class, id);
    });
    assertThat(db.updates()).isZero();
  }

  @Test
  void changing_another_field_reseals_the_same_plaintext() {
    var id = saved("Ann", SSN);
    var before = db.column("Customer", "ssn", id);
    db.run(s -> s.find(Customer.class, id).rename("Bea"));
    assertThat(db.updates()).isEqualTo(1);
    assertThat(db.column("Customer", "ssn", id)).isNotEqualTo(before).startsWith("bulla");
    assertThat(db.<String>in(s -> s.find(Customer.class, id).ssn())).isEqualTo(SSN);
  }

  @Test
  void changing_the_sealed_field_reseals_it() {
    var id = saved("Ann", SSN);
    var before = db.column("Customer", "ssn", id);
    db.run(s -> s.find(Customer.class, id).changeSsn("999-99-9999"));
    var after = db.column("Customer", "ssn", id);
    assertThat(after).isNotEqualTo(before).startsWith("bulla").doesNotContain("999-99-9999");
    assertThat(db.<String>in(s -> s.find(Customer.class, id).ssn())).isEqualTo("999-99-9999");
  }

  @Test
  void a_query_opens_every_row_and_writes_nothing() {
    var a = saved("Ann", "111-11-1111");
    saved("Bea", "222-22-2222");
    saved("Cat", "333-33-3333");
    var ssns =
        db.in(s -> {
          var found = s.find(Customer.class, a);
          var all =
              s.createSelectionQuery("from Customer order by name", Customer.class).getResultList();
          assertThat(all).contains(found);
          return all.stream().map(Customer::ssn).toList();
        });
    assertThat(ssns).containsExactly("111-11-1111", "222-22-2222", "333-33-3333");
    assertThat(db.updates()).isZero();
  }

  @Test
  void a_read_only_session_opens_and_writes_nothing() {
    var id = saved("Ann", SSN);
    db.run(s -> {
      s.setDefaultReadOnly(true);
      var customer = s.find(Customer.class, id);
      assertThat(customer.ssn()).isEqualTo(SSN);
      customer.rename("Bea");
    });
    assertThat(db.updates()).isZero();
  }

  @Test
  void an_envelope_moved_to_another_row_is_refused() {
    var a = saved("Ann", SSN);
    var b = saved("Bea", "222-22-2222");
    db.setColumn("Customer", "ssn", b, db.column("Customer", "ssn", a));
    assertThatThrownBy(() -> db.run(s -> s.find(Customer.class, b)))
        .satisfies(thrown ->
            assertThat(Throwables.chain(thrown))
                .hasAtLeastOneElementOfType(RefusedException.class));
  }

  static Stream<Arguments> plaintextQueries() {
    List<Consumer<Session>> queries =
        List.of(
            s ->
                s.createSelectionQuery("from Customer where ssn = :p", Customer.class)
                    .setParameter("p", SSN)
                    .getResultList(),
            s ->
                s.createSelectionQuery("from Customer where :p = ssn", Customer.class)
                    .setParameter("p", SSN)
                    .getResultList(),
            s ->
                s.createSelectionQuery("from Customer where ssn in (:p)", Customer.class)
                    .setParameterList("p", List.of(SSN))
                    .getResultList(),
            s ->
                s.createSelectionQuery("from Customer where ssn like :p", Customer.class)
                    .setParameter("p", SSN)
                    .getResultList(),
            s ->
                s.createSelectionQuery(
                        "from Customer where coalesce(ssn, 'x') = :p", Customer.class)
                    .setParameter("p", SSN)
                    .getResultList(),
            s -> {
              var cb = s.getCriteriaBuilder();
              var query = cb.createQuery(Customer.class);
              var root = query.from(Customer.class);
              query.where(cb.equal(root.get("ssn"), SSN));
              s.createQuery(query).getResultList();
            },
            s ->
                s.createMutationQuery("update Customer set ssn = :p")
                    .setParameter("p", SSN)
                    .executeUpdate());
    var names = List.of("equals", "reversed", "in", "like", "coalesce", "criteria", "update");
    return IntStream.range(0, queries.size())
        .mapToObj(i -> Arguments.of(names.get(i), queries.get(i)));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("plaintextQueries")
  void plaintext_parameters_are_refused(String name, Consumer<Session> query) {
    saved("Ann", SSN);
    assertThatThrownBy(() -> db.run(query))
        .satisfies(thrown ->
            assertThat(Throwables.chain(thrown))
                .anySatisfy(t ->
                    assertThat(t.getMessage())
                        .contains("can't be sent to the database as plaintext")
                        .doesNotContain(SSN)));
  }

  @Test
  void an_envelope_parameter_is_refused_too() {
    var id = saved("Ann", SSN);
    var envelope = db.column("Customer", "ssn", id);
    assertThatThrownBy(() ->
            db.run(s ->
                s.createSelectionQuery("from Customer where ssn = :p", Customer.class)
                    .setParameter("p", envelope)
                    .getResultList()))
        .satisfies(thrown ->
            assertThat(Throwables.chain(thrown))
                .anySatisfy(t ->
                    assertThat(t.getMessage())
                        .contains("can't be sent to the database as plaintext")));
  }

  @Test
  void every_written_column_holds_an_envelope() {
    var customer = new Customer("Ann", SSN);
    db.run(s -> s.persist(customer));
    db.run(s -> s.find(Customer.class, customer.id()).rename("Bea"));
    var afterRename = db.column("Customer", "ssn", customer.id());
    db.run(s -> s.find(Customer.class, customer.id()).changeSsn("999-99-9999"));
    var afterChange = db.column("Customer", "ssn", customer.id());
    assertThat(List.of(afterRename, afterChange))
        .allSatisfy(c -> assertThat(c).startsWith("bulla").doesNotContain(SSN, "999-99-9999"));
  }

  @Test
  void a_failed_write_leaves_no_row_behind_for_later_queries() {
    var id = saved("Ann", SSN);
    var duplicate = new Customer("Ann", SSN);
    assertThatThrownBy(() ->
            db.run(s -> {
              s.createNativeMutationQuery("insert into Customer (id) values (:id)")
                  .setParameter("id", duplicate.id())
                  .executeUpdate();
              s.persist(duplicate);
              s.flush();
            }))
        .isNotNull();
    assertThatThrownBy(() ->
            db.run(s ->
                s.createSelectionQuery("from Customer where ssn = :p", Customer.class)
                    .setParameter("p", SSN)
                    .getResultList()))
        .satisfies(thrown ->
            assertThat(Throwables.chain(thrown))
                .anySatisfy(t ->
                    assertThat(t.getMessage())
                        .contains("can't be sent to the database as plaintext")));
    assertThat(db.<String>in(s -> s.find(Customer.class, id).ssn())).isEqualTo(SSN);
  }

  @Test
  void batched_inserts_bind_each_row() {
    try (var batched =
        Databases.open(
            TestBulla.create().bulla(),
            Map.of("hibernate.jdbc.batch_size", "10"),
            Customer.class)) {
      var customers =
          IntStream.range(0, 25).mapToObj(i -> new Customer("C" + i, "000-00-" + i)).toList();
      batched.run(s -> customers.forEach(s::persist));
      for (var customer : customers) {
        assertThat(batched.<String>in(s -> s.find(Customer.class, customer.id()).ssn()))
            .isEqualTo(customer.ssn());
      }
    }
  }
}
