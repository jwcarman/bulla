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
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.hibernate.support.CarelessOrderLine;
import org.jwcarman.bulla.hibernate.support.CarelessOrderLineId;
import org.jwcarman.bulla.hibernate.support.Databases;
import org.jwcarman.bulla.hibernate.support.IdClassLine;
import org.jwcarman.bulla.hibernate.support.InheritedCustomer;
import org.jwcarman.bulla.hibernate.support.OrderLine;
import org.jwcarman.bulla.hibernate.support.OrderLineId;
import org.jwcarman.bulla.hibernate.support.Redeploys;
import org.jwcarman.bulla.hibernate.support.RenamedOrderLine;
import org.jwcarman.bulla.hibernate.support.RenamedOrderLineId;
import org.jwcarman.bulla.hibernate.support.Throwables;
import org.jwcarman.bulla.test.TestBulla;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class CompositeIdTest {

  private static final UUID ORDER = UUID.randomUUID();

  private final Bulla bulla = TestBulla.create().bulla();

  private final Redeploys redeploys = new Redeploys();

  @Test
  void embedded_id_round_trips_without_using_the_key_to_string() {
    try (var db = Databases.open(bulla, OrderLine.class)) {
      var id = new OrderLineId(ORDER, 1);
      db.run(s -> s.persist(new OrderLine(id, "gift wrap")));
      assertThat(db.<String>in(s -> s.find(OrderLine.class, id).note())).isEqualTo("gift wrap");
    }
  }

  @Test
  void id_class_round_trips() {
    try (var db = Databases.open(bulla, IdClassLine.class)) {
      db.run(s -> s.persist(new IdClassLine(ORDER, 2, "fragile")));
      var key = new IdClassLine.Key(ORDER, 2);
      assertThat(db.<String>in(s -> s.find(IdClassLine.class, key).note())).isEqualTo("fragile");
    }
  }

  @Test
  void an_envelope_moved_to_another_line_is_refused() {
    try (var db = Databases.open(bulla, OrderLine.class)) {
      db.run(s -> s.persist(new OrderLine(new OrderLineId(ORDER, 1), "one")));
      db.run(s -> s.persist(new OrderLine(new OrderLineId(ORDER, 2), "two")));
      var first = note(db, 1);
      db.execute("update OrderLine set note = ? where orderId = ? and lineNo = 2", first, ORDER);
      var second = new OrderLineId(ORDER, 2);
      assertThatThrownBy(() -> db.run(s -> s.find(OrderLine.class, second)))
          .hasMessageContaining("(lineNo=2, orderId=" + ORDER + ")")
          .satisfies(thrown ->
              assertThat(Throwables.chain(thrown))
                  .hasAtLeastOneElementOfType(RefusedException.class));
    }
  }

  @Test
  void renamed_parts_with_bind_as_open_old_rows() {
    var envelope = sealedLineNote();
    try (var db = Databases.open(redeploys.next(), RenamedOrderLine.class)) {
      db.execute(
          "insert into OrderLine (orderId, lineNo, note) values (?, ?, ?)", ORDER, 1, envelope);
      var id = new RenamedOrderLineId(ORDER, 1);
      assertThat(db.<String>in(s -> s.find(RenamedOrderLine.class, id).note()))
          .isEqualTo("gift wrap");
    }
  }

  @Test
  void renamed_parts_without_bind_as_do_not_open() {
    var envelope = sealedLineNote();
    try (var db = Databases.open(redeploys.next(), CarelessOrderLine.class)) {
      db.execute(
          "insert into OrderLine (orderId, lineNo, note) values (?, ?, ?)", ORDER, 1, envelope);
      var id = new CarelessOrderLineId(ORDER, 1);
      assertThatThrownBy(() -> db.run(s -> s.find(CarelessOrderLine.class, id)))
          .satisfies(thrown ->
              assertThat(Throwables.chain(thrown))
                  .hasAtLeastOneElementOfType(RefusedException.class));
    }
  }

  @Test
  void an_inherited_id_and_tenant_bind() {
    try (var db = Databases.open(bulla, InheritedCustomer.class)) {
      var customer = new InheritedCustomer("123-45-6789");
      db.runInTenant("acme", s -> s.persist(customer));
      assertThat(
              db.<String>inTenant(
                  "acme", s -> s.find(InheritedCustomer.class, customer.id()).ssn()))
          .isEqualTo("123-45-6789");
      db.execute("update InheritedCustomer set tenantId = 'globex' where id = ?", customer.id());
      assertThatThrownBy(
              () -> db.runInTenant("globex", s -> s.find(InheritedCustomer.class, customer.id())))
          .satisfies(thrown ->
              assertThat(Throwables.chain(thrown))
                  .hasAtLeastOneElementOfType(RefusedException.class));
    }
  }

  private String sealedLineNote() {
    try (var db = Databases.open(redeploys.next(), OrderLine.class)) {
      db.run(s -> s.persist(new OrderLine(new OrderLineId(ORDER, 1), "gift wrap")));
      return note(db, 1);
    }
  }

  private static String note(Databases db, int line) {
    return db.queryString(
        "select note from OrderLine where orderId = ? and lineNo = ?", ORDER, line);
  }
}
