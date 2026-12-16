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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.jwcarman.bulla.hibernate.support.Customer;
import org.jwcarman.bulla.hibernate.support.Databases;
import org.jwcarman.bulla.hibernate.support.TenantCustomer;
import org.jwcarman.bulla.test.TestBulla;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class BindingsCheckTest {

  @TempDir Path dir;

  @Test
  void the_layout_lists_every_sealed_purpose() {
    try (var db =
        Databases.open(TestBulla.create().bulla(), Customer.class, TenantCustomer.class)) {
      assertThat(db.bullaHibernate().bindings())
          .isEqualTo("customer.ssn  id:UUID\ntenant-customer.ssn  id:UUID  tenant\n");
    }
  }

  @Test
  void the_check_passes_against_a_matching_file() throws IOException {
    try (var db = Databases.open(TestBulla.create().bulla(), Customer.class)) {
      var file = dir.resolve("bulla-bindings.txt");
      Files.writeString(file, "customer.ssn  id:UUID\n");
      db.bullaHibernate().assertBindingsUnchanged(file);
    }
  }

  @Test
  void the_default_file_is_the_test_resources_one() {
    try (var db = Databases.open(TestBulla.create().bulla(), Customer.class)) {
      assertThat(BullaHibernate.DEFAULT_BINDINGS_FILE)
          .isEqualTo(Path.of("src", "test", "resources", "bulla-bindings.txt"));
      assertThatThrownBy(() -> db.bullaHibernate().assertBindingsUnchanged(dir.resolve("x.txt")))
          .isInstanceOf(AssertionError.class);
    }
  }
}
