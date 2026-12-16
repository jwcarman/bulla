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

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import java.util.UUID;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.hibernate.support.Databases;
import org.jwcarman.bulla.test.TestBulla;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class WrittenByTest {

  @Entity(name = "Payment")
  static class Payment {
    @Id UUID id = UUID.randomUUID();

    @Sealed(value = "payment.card", writtenBy = "billing")
    @Column(length = 10000)
    String card;
  }

  @Test
  void a_written_by_field_signs_as_that_identity_and_opens() {
    try (var db = Databases.open(TestBulla.signingAs("billing").bulla(), Payment.class)) {
      var payment = new Payment();
      payment.card = "4111";
      db.run(s -> s.persist(payment));
      assertThat(db.<String>in(s -> s.find(Payment.class, payment.id).card)).isEqualTo("4111");
      assertThat(db.column("Payment", "card", payment.id)).startsWith("bulla");
    }
  }

  @Test
  void another_signer_cannot_write_it() {
    try (var db = Databases.open(TestBulla.signingAs("intruder").bulla(), Payment.class)) {
      var payment = new Payment();
      payment.card = "4111";
      assertThatThrownBy(() -> db.run(s -> s.persist(payment))).isNotNull();
    }
  }
}
