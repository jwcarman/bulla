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

import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.hibernate.support.Customer;
import org.jwcarman.bulla.hibernate.support.Databases;
import org.jwcarman.bulla.hibernate.support.Plain;
import org.jwcarman.bulla.hibernate.support.Throwables;
import org.jwcarman.bulla.hibernate.support.VersionedCustomer;
import org.jwcarman.bulla.test.TestBulla;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class WriteEdgesTest {

  private static final String SSN = "123-45-6789";

  private final TestBulla test = TestBulla.create();
  private final Databases db =
      Databases.open(test.bulla(), Customer.class, VersionedCustomer.class, Plain.class);

  @AfterEach
  void close() {
    db.close();
  }

  private UUID saved(String ssn) {
    var customer = new Customer("Ann", ssn);
    db.run(s -> s.persist(customer));
    db.clearStatistics();
    return customer.id();
  }

  private UUID savedStale() {
    var id = saved("placeholder");
    var kind = db.bullaHibernate().kind(Customer.class, "ssn");
    var stale = test.sealStale(kind, db.bullaHibernate().rowKey(Customer.class, id, null), SSN);
    db.setColumn("Customer", "ssn", id, stale.text());
    test.staleListener().clear();
    return id;
  }

  private Staleness stalenessOfColumn(UUID id) {
    var kind = db.bullaHibernate().kind(Customer.class, "ssn");
    var key = db.bullaHibernate().rowKey(Customer.class, id, null);
    var envelope = Envelope.fromText(db.column("Customer", "ssn", id));
    return test.bulla().opener(kind).open(key, envelope).staleness();
  }

  @Test
  void a_stale_value_is_reported_and_not_rewritten_on_read() {
    var id = savedStale();
    var before = db.column("Customer", "ssn", id);
    assertThat(db.<String>in(s -> s.find(Customer.class, id).ssn())).isEqualTo(SSN);
    assertThat(db.updates()).isZero();
    assertThat(db.column("Customer", "ssn", id)).isEqualTo(before);
    assertThat(test.staleListener().staleReads()).hasSize(1);
  }

  @Test
  void a_stale_value_is_resealed_on_the_next_write() {
    var id = savedStale();
    db.run(s -> s.find(Customer.class, id).rename("Bea"));
    assertThat(stalenessOfColumn(id)).isInstanceOf(Staleness.Current.class);
    assertThat(db.<String>in(s -> s.find(Customer.class, id).ssn())).isEqualTo(SSN);
  }

  @Test
  void null_round_trips_as_sql_null() {
    var id = saved(null);
    assertThat(db.column("Customer", "ssn", id)).isNull();
    assertThat(db.<String>in(s -> s.find(Customer.class, id).ssn())).isNull();
    db.run(s -> s.find(Customer.class, id).changeSsn(SSN));
    assertThat(db.<String>in(s -> s.find(Customer.class, id).ssn())).isEqualTo(SSN);
    db.run(s -> s.find(Customer.class, id).changeSsn(null));
    assertThat(db.column("Customer", "ssn", id)).isNull();
  }

  @Test
  void the_empty_string_round_trips() {
    var id = saved("");
    assertThat(db.column("Customer", "ssn", id)).startsWith("bulla");
    assertThat(db.<String>in(s -> s.find(Customer.class, id).ssn())).isEmpty();
  }

  @Test
  void two_sealed_fields_each_open() {
    var customer = new VersionedCustomer(SSN, "98-7654321");
    db.run(s -> s.persist(customer));
    db.run(s -> s.find(VersionedCustomer.class, customer.id()).changeSsn("999-99-9999"));
    var found = db.<VersionedCustomer>in(s -> s.find(VersionedCustomer.class, customer.id()));
    assertThat(found.ssn()).isEqualTo("999-99-9999");
    assertThat(found.taxId()).isEqualTo("98-7654321");
  }

  @Test
  void the_version_is_untouched_by_reads_and_bumped_once_by_a_change() {
    var customer = new VersionedCustomer(SSN, "98-7654321");
    db.run(s -> s.persist(customer));
    db.run(s -> s.find(VersionedCustomer.class, customer.id()));
    assertThat(db.<Long>in(s -> s.find(VersionedCustomer.class, customer.id()).version())).isZero();
    db.run(s -> s.find(VersionedCustomer.class, customer.id()).changeSsn("999-99-9999"));
    assertThat(db.<Long>in(s -> s.find(VersionedCustomer.class, customer.id()).version()))
        .isEqualTo(1);
  }

  @Test
  void an_unopenable_value_fails_the_load_naming_entity_field_and_id() {
    var a = saved(SSN);
    var b = saved("222-22-2222");
    var moved = db.column("Customer", "ssn", a);
    db.setColumn("Customer", "ssn", b, moved);
    assertThatThrownBy(() -> db.run(s -> s.find(Customer.class, b)))
        .isInstanceOf(SealedFieldException.class)
        .hasMessageContaining("Customer.ssn")
        .hasMessageContaining(b.toString())
        .hasMessageNotContaining(SSN)
        .hasMessageNotContaining(moved)
        .satisfies(thrown ->
            assertThat(Throwables.chain(thrown))
                .hasAtLeastOneElementOfType(RefusedException.class));
  }

  @Test
  void the_load_failure_says_what_failed() {
    var exception =
        new SealedFieldException("Customer", "ssn", "7", new IllegalStateException("x"));
    assertThat(exception.entity()).isEqualTo("Customer");
    assertThat(exception.field()).isEqualTo("ssn");
    assertThat(exception.id()).isEqualTo("7");
  }

  @Test
  void a_stateless_insert_fails_loudly() {
    var customer = new Customer("Ann", SSN);
    assertThatThrownBy(
            () -> {
              try (var stateless = db.factory().openStatelessSession()) {
                var tx = stateless.beginTransaction();
                stateless.insert(customer);
                tx.commit();
              }
            })
        .satisfies(thrown ->
            assertThat(Throwables.chain(thrown))
                .anySatisfy(t -> assertThat(t.getMessage()).containsIgnoringCase("stateless")));
  }

  @Test
  void an_entity_with_nothing_sealed_is_left_alone() {
    var plain = new Plain("first");
    db.run(s -> s.persist(plain));
    db.run(s -> s.find(Plain.class, plain.id()).relabel("second"));
    assertThat(db.<String>in(s -> s.find(Plain.class, plain.id()).label())).isEqualTo("second");
  }
}
