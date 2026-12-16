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

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.hibernate.support.AuditedCustomer;
import org.jwcarman.bulla.hibernate.support.Customer;
import org.jwcarman.bulla.hibernate.support.Databases;
import org.jwcarman.bulla.hibernate.support.IdClassLine;
import org.jwcarman.bulla.hibernate.support.OrderLine;
import org.jwcarman.bulla.hibernate.support.OrderLineId;
import org.jwcarman.bulla.hibernate.support.TenantCustomer;
import org.jwcarman.bulla.test.TestBulla;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class RefreshSweepTest {

  private final TestBulla test = TestBulla.create();

  private UUID saved(Databases db, String ssn) {
    var customer = new Customer("Ann", ssn);
    db.run(s -> s.persist(customer));
    return customer.id();
  }

  private void makeStale(Databases db, UUID id, String ssn) {
    var hibernate = db.bullaHibernate();
    var stale =
        test.sealStale(
            hibernate.kind(Customer.class, "ssn"), hibernate.rowKey(Customer.class, id, null), ssn);
    db.setColumn("Customer", "ssn", id, stale.text());
  }

  private Staleness staleness(Databases db, UUID id) {
    var hibernate = db.bullaHibernate();
    return test.bulla()
        .opener(hibernate.kind(Customer.class, "ssn"))
        .open(
            hibernate.rowKey(Customer.class, id, null),
            Envelope.fromText(db.column("Customer", "ssn", id)))
        .staleness();
  }

  @Test
  void only_stale_values_are_written() {
    try (var db = Databases.open(test.bulla(), Customer.class)) {
      var current = saved(db, "111-11-1111");
      var stale = saved(db, "placeholder");
      makeStale(db, stale, "222-22-2222");
      var before = db.column("Customer", "ssn", current);
      var batch = db.<RefreshBatch>in(s -> db.bullaHibernate().refresh(s, Customer.class, 10));
      assertThat(batch).isEqualTo(new RefreshBatch(1, 1, 0, 0, List.of(), Optional.empty()));
      assertThat(db.column("Customer", "ssn", current)).isEqualTo(before);
      assertThat(staleness(db, stale)).isInstanceOf(Staleness.Current.class);
      assertThat(db.<String>in(s -> s.find(Customer.class, stale).ssn())).isEqualTo("222-22-2222");
    }
  }

  @Test
  void null_values_are_left_alone() {
    try (var db = Databases.open(test.bulla(), Customer.class)) {
      saved(db, null);
      var batch = db.<RefreshBatch>in(s -> db.bullaHibernate().refresh(s, Customer.class, 10));
      assertThat(batch).isEqualTo(new RefreshBatch(0, 0, 0, 0, List.of(), Optional.empty()));
    }
  }

  @Test
  void each_batch_starts_after_the_last_id_the_one_before_it_read() {
    try (var db = Databases.open(test.bulla(), Customer.class)) {
      for (int i = 0; i < 5; i++) {
        saved(db, "ssn-" + i);
      }
      var hibernate = db.bullaHibernate();
      var sorted = db.queryStrings("select cast(id as varchar) from Customer order by id");
      var first = db.<RefreshBatch>in(s -> hibernate.refresh(s, Customer.class, 2));
      assertThat(first.after()).hasValue(UUID.fromString(sorted.get(1)));
      var after = first.after().orElseThrow();
      var second = db.<RefreshBatch>in(s -> hibernate.refresh(s, Customer.class, after, 2));
      assertThat(second.after()).hasValue(UUID.fromString(sorted.get(3)));
      var afterSecond = second.after().orElseThrow();
      var last = db.<RefreshBatch>in(s -> hibernate.refresh(s, Customer.class, afterSecond, 2));
      assertThat(last.after()).isEmpty();
      assertThat(last.current()).isEqualTo(1);
    }
  }

  @Test
  void the_next_batch_needs_an_id_to_start_after() {
    try (var db = Databases.open(test.bulla(), Customer.class)) {
      var hibernate = db.bullaHibernate();
      assertThatThrownBy(() -> db.in(s -> hibernate.refresh(s, Customer.class, null, 2)))
          .isInstanceOf(NullPointerException.class)
          .hasMessage("after");
    }
  }

  @Test
  void rows_deleted_between_batches_leave_no_row_behind() {
    try (var db = Databases.open(test.bulla(), Customer.class)) {
      var ids = new ArrayList<UUID>();
      for (int i = 0; i < 6; i++) {
        var id = saved(db, "placeholder");
        makeStale(db, id, "ssn-" + i);
        ids.add(id);
      }
      var hibernate = db.bullaHibernate();
      var batch = db.<RefreshBatch>in(s -> hibernate.refresh(s, Customer.class, 2));
      for (var id : ids) {
        if (staleness(db, id) instanceof Staleness.Current) {
          db.execute("delete from Customer where id = ?", id);
        }
      }
      while (batch.after().isPresent()) {
        var after = batch.after().get();
        batch = db.<RefreshBatch>in(s -> hibernate.refresh(s, Customer.class, after, 2));
      }
      var left = db.queryStrings("select cast(id as varchar) from Customer");
      assertThat(left).hasSize(4);
      for (var id : left) {
        assertThat(staleness(db, UUID.fromString(id))).isInstanceOf(Staleness.Current.class);
      }
    }
  }

  @Test
  void composite_ids_sweep() {
    try (var db = Databases.open(test.bulla(), OrderLine.class)) {
      var id = new OrderLineId(UUID.randomUUID(), 3);
      db.run(s -> s.persist(new OrderLine(id, "gift wrap")));
      var hibernate = db.bullaHibernate();
      var stale =
          test.sealStale(
              hibernate.kind(OrderLine.class, "note"),
              hibernate.rowKey(OrderLine.class, id, null),
              "gift wrap");
      db.execute(
          "update OrderLine set note = ? where orderId = ? and lineNo = ?",
          stale.text(),
          id.orderId(),
          3);
      var batch = db.<RefreshBatch>in(s -> hibernate.refresh(s, OrderLine.class, 10));
      assertThat(batch.replaced()).isEqualTo(1);
      assertThat(db.<String>in(s -> s.find(OrderLine.class, id).note())).isEqualTo("gift wrap");
    }
  }

  /** Sweeps every row in batches of one and counts the values found current. */
  private static int sweptCurrent(Databases db, Class<?> entity) {
    var hibernate = db.bullaHibernate();
    var batch = db.<RefreshBatch>in(s -> hibernate.refresh(s, entity, 1));
    var current = batch.current();
    while (batch.after().isPresent()) {
      var after = batch.after().get();
      batch = db.<RefreshBatch>in(s -> hibernate.refresh(s, entity, after, 1));
      current += batch.current();
    }
    return current;
  }

  @Test
  void an_embedded_id_sweeps_one_row_per_batch_without_missing_any() {
    try (var db = Databases.open(test.bulla(), OrderLine.class)) {
      var a = UUID.randomUUID();
      var b = UUID.randomUUID();
      db.run(s -> s.persist(new OrderLine(new OrderLineId(a, 1), "one")));
      db.run(s -> s.persist(new OrderLine(new OrderLineId(a, 2), "two")));
      db.run(s -> s.persist(new OrderLine(new OrderLineId(b, 1), "three")));
      db.run(s -> s.persist(new OrderLine(new OrderLineId(b, 2), "four")));
      assertThat(sweptCurrent(db, OrderLine.class)).isEqualTo(4);
    }
  }

  @Test
  void an_id_class_sweeps_one_row_per_batch_without_missing_any() {
    try (var db = Databases.open(test.bulla(), IdClassLine.class)) {
      var a = UUID.randomUUID();
      var b = UUID.randomUUID();
      db.run(s -> s.persist(new IdClassLine(a, 1, "one")));
      db.run(s -> s.persist(new IdClassLine(a, 2, "two")));
      db.run(s -> s.persist(new IdClassLine(b, 1, "three")));
      db.run(s -> s.persist(new IdClassLine(b, 2, "four")));
      assertThat(sweptCurrent(db, IdClassLine.class)).isEqualTo(4);
    }
  }

  @Test
  void a_sweep_stays_in_its_tenant() {
    try (var db = Databases.open(test.bulla(), TenantCustomer.class)) {
      db.runInTenant("acme", s -> s.persist(new TenantCustomer("1")));
      db.runInTenant("acme", s -> s.persist(new TenantCustomer("2")));
      db.runInTenant("globex", s -> s.persist(new TenantCustomer("3")));
      var batch =
          db.<RefreshBatch>inTenant(
              "acme", s -> db.bullaHibernate().refresh(s, TenantCustomer.class, 10));
      assertThat(batch.current()).isEqualTo(2);
    }
  }

  @Test
  void envers_records_nothing_for_a_sweep() {
    try (var db = Databases.open(test.bulla(), AuditedCustomer.class)) {
      var customer = new AuditedCustomer("123-45-6789");
      db.runInTenant("acme", s -> s.persist(customer));
      var hibernate = db.bullaHibernate();
      var stale =
          test.sealStale(
              hibernate.kind(AuditedCustomer.class, "ssn"),
              hibernate.rowKey(AuditedCustomer.class, customer.id(), "acme"),
              "123-45-6789");
      db.setColumn("AuditedCustomer", "ssn", customer.id(), stale.text());
      var batch =
          db.<RefreshBatch>inTenant("acme", s -> hibernate.refresh(s, AuditedCustomer.class, 10));
      assertThat(batch.replaced()).isEqualTo(1);
      assertThat(db.queryStrings("select ssn from AuditedCustomer_AUD")).hasSize(1);
    }
  }

  @Test
  void a_value_the_refresher_cant_fix_is_counted_as_blocked() {
    var current = KeyConfig.local("current", "current-kid", secret());
    var foreign = KeyConfig.local("x", "x-kid", secret());
    var bulla = Bulla.builder().deployment("test").key(current).build();
    try (var db = Databases.open(bulla, Customer.class)) {
      var id = saved(db, "placeholder");
      var hibernate = db.bullaHibernate();
      var elsewhere =
          Bulla.builder()
              .deployment("test")
              .key(current)
              .key(foreign)
              .sealKeys("current", "x")
              .sealCipher(Ciphers.CHACHA20_POLY1305)
              .build();
      var sealed =
          elsewhere
              .sealer(hibernate.kind(Customer.class, "ssn"))
              .seal(hibernate.rowKey(Customer.class, id, null), "123-45-6789");
      db.setColumn("Customer", "ssn", id, sealed.text());
      var batch = db.<RefreshBatch>in(s -> hibernate.refresh(s, Customer.class, 10));
      assertThat(batch).isEqualTo(new RefreshBatch(0, 0, 1, 0, List.of(), Optional.empty()));
      assertThat(db.column("Customer", "ssn", id)).isEqualTo(sealed.text());
    }
  }

  private static String secret() {
    var bytes = new byte[32];
    new SecureRandom().nextBytes(bytes);
    return Base64.getEncoder().encodeToString(bytes);
  }

  @Test
  void a_value_that_cant_be_opened_is_listed_and_the_sweep_goes_on() {
    try (var db = Databases.open(test.bulla(), Customer.class)) {
      var a = saved(db, "111-11-1111");
      var b = saved(db, "222-22-2222");
      var stale = saved(db, "placeholder");
      makeStale(db, stale, "333-33-3333");
      db.setColumn("Customer", "ssn", b, db.column("Customer", "ssn", a));
      var batch = db.<RefreshBatch>in(s -> db.bullaHibernate().refresh(s, Customer.class, 10));
      assertThat(batch.refused()).containsExactly(b);
      assertThat(batch.replaced()).isEqualTo(1);
      assertThat(staleness(db, stale)).isInstanceOf(Staleness.Current.class);
    }
  }
}
