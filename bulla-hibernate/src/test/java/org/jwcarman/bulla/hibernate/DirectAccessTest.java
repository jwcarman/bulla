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
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.hibernate.support.Customer;
import org.jwcarman.bulla.hibernate.support.Databases;
import org.jwcarman.bulla.test.TestBulla;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class DirectAccessTest {

  private final Databases db = Databases.open(TestBulla.create().bulla(), Customer.class);

  @AfterEach
  void close() {
    db.close();
  }

  @Test
  void the_kind_opens_a_column_read_outside_hibernate() {
    var customer = new Customer("Ann", "123-45-6789");
    db.run(s -> s.persist(customer));
    var hibernate = db.bullaHibernate();
    var opened =
        db.bulla()
            .opener(hibernate.kind(Customer.class, "ssn"))
            .open(
                hibernate.rowKey(Customer.class, customer.id(), null),
                Envelope.fromText(db.column("Customer", "ssn", customer.id())));
    assertThat(opened.value()).isEqualTo("123-45-6789");
  }

  @Test
  void the_kind_is_the_one_the_listeners_use() {
    var hibernate = db.bullaHibernate();
    assertThat(hibernate.kind(Customer.class, "ssn"))
        .isSameAs(hibernate.kind(Customer.class, "ssn"));
  }

  @Test
  void an_unsealed_field_is_refused_by_name() {
    var hibernate = db.bullaHibernate();
    assertThatIllegalArgumentException()
        .isThrownBy(() -> hibernate.kind(Customer.class, "name"))
        .withMessageContaining("Customer.name");
  }

  @Test
  void an_entity_without_sealed_fields_is_refused_by_name() {
    var hibernate = db.bullaHibernate();
    var id = UUID.randomUUID();
    assertThatIllegalArgumentException()
        .isThrownBy(() -> hibernate.rowKey(String.class, id, null))
        .withMessageContaining("String");
  }
}
