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
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.hibernate.support.Customer;
import org.jwcarman.bulla.hibernate.support.Databases;
import org.jwcarman.bulla.hibernate.support.VersionedCustomer;
import org.jwcarman.bulla.test.TestBulla;

/**
 * With Hibernate's bean container extensions on, as Spring's JPA vendor adapter turns them on,
 * Hibernate may hand every attribute of one user type class the same instance. Each sealed field
 * must still seal under its own purpose.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SharedTypeInstanceTest {

  private static final String SSN = "123-45-6789";
  private static final String VERSIONED_SSN = "111-11-1111";
  private static final String TAX_ID = "98-7654321";

  private Databases db;

  @BeforeEach
  void open() {
    db =
        Databases.open(
            TestBulla.create().bulla(),
            Map.of("hibernate.cdi.extensions", true),
            Customer.class,
            VersionedCustomer.class);
  }

  @AfterEach
  void close() {
    db.close();
  }

  private record Field(Class<?> entity, String name, String table, String column) {}

  private static final List<Field> FIELDS =
      List.of(
          new Field(Customer.class, "ssn", "Customer", "ssn"),
          new Field(VersionedCustomer.class, "ssn", "VersionedCustomer", "ssn"),
          new Field(VersionedCustomer.class, "taxId", "VersionedCustomer", "taxId"));

  @Test
  void every_sealed_field_round_trips() {
    var customer = new Customer("Ann", SSN);
    var versioned = new VersionedCustomer(VERSIONED_SSN, TAX_ID);
    db.run(s -> {
      s.persist(customer);
      s.persist(versioned);
    });

    assertThat(db.<String>in(s -> s.find(Customer.class, customer.id()).ssn())).isEqualTo(SSN);
    var loaded = db.<VersionedCustomer>in(s -> s.find(VersionedCustomer.class, versioned.id()));
    assertThat(loaded.ssn()).isEqualTo(VERSIONED_SSN);
    assertThat(loaded.taxId()).isEqualTo(TAX_ID);
  }

  @Test
  void each_column_opens_with_its_own_kind_and_no_other() {
    var customer = new Customer("Ann", SSN);
    var versioned = new VersionedCustomer(VERSIONED_SSN, TAX_ID);
    db.run(s -> {
      s.persist(customer);
      s.persist(versioned);
    });
    var ids =
        Map.<Class<?>, UUID>of(
            Customer.class, customer.id(), VersionedCustomer.class, versioned.id());
    var hibernate = db.bullaHibernate();

    for (var field : FIELDS) {
      var id = ids.get(field.entity());
      var envelope = Envelope.fromText(db.column(field.table(), field.column(), id));
      var key = hibernate.rowKey(field.entity(), id, null);
      for (var other : FIELDS) {
        var opener = db.bulla().opener(hibernate.kind(other.entity(), other.name()));
        if (other.equals(field)) {
          assertThat(opener.open(key, envelope).value()).isNotBlank();
        } else {
          assertThatThrownBy(() -> opener.open(key, envelope))
              .as(
                  "%s.%s opened as %s.%s",
                  field.entity().getSimpleName(),
                  field.name(),
                  other.entity().getSimpleName(),
                  other.name())
              .isInstanceOf(RefusedException.class);
        }
      }
    }
  }
}
