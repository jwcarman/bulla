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
package org.jwcarman.bulla.hibernate.internal;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.hibernate.support.Customer;
import org.jwcarman.bulla.hibernate.support.Databases;
import org.jwcarman.bulla.test.TestBulla;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class RefreshSweepSwapTest {

  @Test
  void a_value_changed_since_it_was_read_is_not_overwritten() {
    try (var db = Databases.open(TestBulla.create().bulla(), Customer.class)) {
      var customer = new Customer("Ann", "123-45-6789");
      db.run(s -> s.persist(customer));
      var current = db.column("Customer", "ssn", customer.id());
      var other = new Customer("Bea", "999-99-9999");
      db.run(s -> s.persist(other));
      var stale = db.column("Customer", "ssn", other.id());
      var swapped =
          db.<Boolean>in(s -> RefreshSweep.swap(s, "Customer", "ssn", customer.id(), stale, stale));
      assertThat(swapped).isFalse();
      assertThat(db.column("Customer", "ssn", customer.id())).isEqualTo(current);
    }
  }
}
