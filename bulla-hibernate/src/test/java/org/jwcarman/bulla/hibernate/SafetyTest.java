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

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.hibernate.support.Customer;
import org.jwcarman.bulla.hibernate.support.Databases;
import org.jwcarman.bulla.hibernate.support.TenantCustomerSamePurpose;
import org.jwcarman.bulla.hibernate.support.Throwables;
import org.jwcarman.bulla.hibernate.support.Vetoes;
import org.jwcarman.bulla.test.TestBulla;

/** The final review's findings about plaintext reaching logs and a write outliving its flush. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SafetyTest {

  private static final String SSN = "123-45-6789";

  @Test
  void a_vetoed_update_leaves_no_row_behind_for_later_queries_in_the_same_session() {
    try (var db = Databases.openWith(TestBulla.create().bulla(), new Vetoes(), Customer.class)) {
      var customer = new Customer("Ann", SSN);
      db.run(s -> s.persist(customer));
      assertThatThrownBy(() ->
              db.run(s -> {
                s.find(Customer.class, customer.id()).rename("Bea");
                s.flush();
                s.createSelectionQuery("from Customer where ssn = :ssn", Customer.class)
                    .setParameter("ssn", SSN)
                    .getResultList();
              }))
          .satisfies(thrown ->
              assertThat(Throwables.chain(thrown))
                  .anySatisfy(t ->
                      assertThat(t.getMessage())
                          .contains("can't be sent to the database as plaintext")));
    }
  }

  @Test
  void the_jdbc_bind_trace_logger_is_warned_about_at_startup() {
    var bind = Logger.getLogger("org.hibernate.orm.jdbc.bind");
    var previous = bind.getLevel();
    var records = new ArrayList<LogRecord>();
    var capture = capture(records);
    var ours = Logger.getLogger("org.jwcarman.bulla.hibernate");
    ours.addHandler(capture);
    bind.setLevel(Level.FINEST);
    try (var db = Databases.open(TestBulla.create().bulla(), Customer.class)) {
      assertThat(db.factory().isOpen()).isTrue();
      assertThat(records)
          .anySatisfy(r -> {
            assertThat(r.getLevel()).isEqualTo(Level.WARNING);
            assertThat(r.getMessage()).contains("org.hibernate.orm.jdbc.bind", "plaintext");
          });
    } finally {
      bind.setLevel(previous);
      ours.removeHandler(capture);
    }
  }

  @Test
  void nothing_is_warned_when_the_bind_logger_is_quiet() {
    var records = new ArrayList<LogRecord>();
    var capture = capture(records);
    var ours = Logger.getLogger("org.jwcarman.bulla.hibernate");
    ours.addHandler(capture);
    try (var db = Databases.open(TestBulla.create().bulla(), Customer.class)) {
      assertThat(db.factory().isOpen()).isTrue();
      assertThat(records).isEmpty();
    } finally {
      ours.removeHandler(capture);
    }
  }

  @Test
  void factories_sharing_a_bullahibernate_cant_bind_one_purpose_two_ways() {
    var bulla = TestBulla.create().bulla();
    var shared = BullaHibernate.create(bulla);
    try (var first = Databases.openShared(shared, bulla, Customer.class)) {
      assertThat(first.factory().isOpen()).isTrue();
      assertThatThrownBy(
              () -> Databases.openShared(shared, bulla, TenantCustomerSamePurpose.class).close())
          .satisfies(thrown ->
              assertThat(Throwables.chain(thrown))
                  .filteredOn(ConfigurationException.class::isInstance)
                  .singleElement()
                  .satisfies(e ->
                      assertThat(e.getMessage())
                          .contains("customer.ssn  id:UUID", "customer.ssn  id:UUID  tenant")));
    }
  }

  @Test
  void factories_sharing_a_bullahibernate_may_map_the_same_entity() {
    var bulla = TestBulla.create().bulla();
    var shared = BullaHibernate.create(bulla);
    try (var first = Databases.openShared(shared, bulla, Customer.class);
        var second = Databases.openShared(shared, bulla, Customer.class)) {
      var customer = new Customer("Ann", SSN);
      first.run(s -> s.persist(customer));
      UUID id = customer.id();
      assertThat(first.<String>in(s -> s.find(Customer.class, id).ssn())).isEqualTo(SSN);
      assertThat(second.factory().isOpen()).isTrue();
    }
  }

  private static Handler capture(List<LogRecord> records) {
    return new Handler() {
      @Override
      public void publish(LogRecord logRecord) {
        records.add(logRecord);
      }

      @Override
      public void flush() {
        // Nothing buffered.
      }

      @Override
      public void close() {
        // Nothing to release.
      }
    };
  }
}
