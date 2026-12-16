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
import org.hibernate.envers.AuditReaderFactory;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.hibernate.support.AuditedCustomer;
import org.jwcarman.bulla.hibernate.support.AuditedLine;
import org.jwcarman.bulla.hibernate.support.AuditedNote;
import org.jwcarman.bulla.hibernate.support.AuditedPerson;
import org.jwcarman.bulla.hibernate.support.Customer;
import org.jwcarman.bulla.hibernate.support.Databases;
import org.jwcarman.bulla.hibernate.support.Throwables;
import org.jwcarman.bulla.test.TestBulla;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class EnversTest {

  @Test
  void audit_rows_hold_envelopes_that_open_with_the_entity_kind() {
    try (var db =
        Databases.open(
            TestBulla.create().bulla(),
            Map.of("org.hibernate.envers.store_data_at_delete", "true"),
            AuditedCustomer.class)) {
      var customer = new AuditedCustomer("123-45-6789");
      db.runInTenant("acme", s -> s.persist(customer));
      db.runInTenant("acme", s -> s.find(AuditedCustomer.class, customer.id()).rename("Bea"));
      db.runInTenant(
          "acme", s -> s.find(AuditedCustomer.class, customer.id()).changeSsn("999-99-9999"));
      db.runInTenant("acme", s -> s.remove(s.find(AuditedCustomer.class, customer.id())));
      var values =
          db.queryStrings(
              "select ssn from AuditedCustomer_AUD where id = ? order by REV", customer.id());
      assertThat(values).hasSize(4);
      assertThat(values)
          .allSatisfy(
              v -> assertThat(v).startsWith("bulla").doesNotContain("123-45-6789", "999-99-9999"));
      var kind = db.bullaHibernate().kind(AuditedCustomer.class, "ssn");
      var key = db.bullaHibernate().rowKey(AuditedCustomer.class, customer.id(), "acme");
      var opener = db.bulla().opener(kind);
      assertThat(values.stream().map(v -> opener.open(key, Envelope.fromText(v)).value()))
          .containsExactly("123-45-6789", "123-45-6789", "999-99-9999", "999-99-9999");
    }
  }

  @Test
  void an_audited_entity_with_a_composite_id_is_refused() {
    var bulla = TestBulla.create().bulla();
    assertThatThrownBy(() -> Databases.open(bulla, AuditedLine.class).close())
        .satisfies(thrown ->
            assertThat(Throwables.chain(thrown))
                .filteredOn(ConfigurationException.class::isInstance)
                .singleElement()
                .satisfies(
                    e -> assertThat(e.getMessage()).contains("AuditedLine", "composite id")));
  }

  @Test
  void an_audited_entity_without_a_tenant_is_bound_to_its_id() {
    try (var db = Databases.open(TestBulla.create().bulla(), AuditedNote.class, Customer.class)) {
      var note = new AuditedNote("call back");
      db.run(s -> s.persist(note));
      var value = db.queryString("select text from AuditedNote_AUD where id = ?", note.id());
      var kind = db.bullaHibernate().kind(AuditedNote.class, "text");
      var key = db.bullaHibernate().rowKey(AuditedNote.class, note.id(), null);
      assertThat(db.bulla().opener(kind).open(key, Envelope.fromText(value)).value())
          .isEqualTo("call back");
    }
  }

  @Test
  void a_custom_audit_suffix_is_followed() {
    try (var db =
        Databases.open(
            TestBulla.create().bulla(),
            Map.of("org.hibernate.envers.audit_table_suffix", "_HIST"),
            AuditedNote.class)) {
      var note = new AuditedNote("call back");
      db.run(s -> s.persist(note));
      assertThat(db.queryString("select text from AuditedNote_HIST where id = ?", note.id()))
          .startsWith("bulla")
          .doesNotContain("call back");
    }
  }

  @Test
  void history_read_through_envers_is_opened() {
    try (var db =
        Databases.open(
            TestBulla.create().bulla(),
            Map.of("org.hibernate.envers.store_data_at_delete", "true"),
            AuditedCustomer.class)) {
      var customer = new AuditedCustomer("123-45-6789");
      db.runInTenant("acme", s -> s.persist(customer));
      db.runInTenant(
          "acme", s -> s.find(AuditedCustomer.class, customer.id()).changeSsn("999-99-9999"));
      var ssns =
          db.<List<String>>inTenant(
              "acme",
              s -> {
                var reader = AuditReaderFactory.get(s);
                return reader.getRevisions(AuditedCustomer.class, customer.id()).stream()
                    .map(rev -> reader.find(AuditedCustomer.class, customer.id(), rev).ssn())
                    .toList();
              });
      assertThat(ssns).containsExactly("123-45-6789", "999-99-9999");
    }
  }

  @Test
  void each_audited_sealed_field_keeps_its_own_purpose() {
    try (var db = Databases.open(TestBulla.create().bulla(), AuditedPerson.class)) {
      var person = new AuditedPerson("123-45-6789", "98-7654321");
      db.run(s -> s.persist(person));
      var hibernate = db.bullaHibernate();
      var key = hibernate.rowKey(AuditedPerson.class, person.id(), null);
      var ssn = db.queryString("select ssn from AuditedPerson_AUD where id = ?", person.id());
      var taxId = db.queryString("select taxId from AuditedPerson_AUD where id = ?", person.id());
      assertThat(
              db.bulla()
                  .opener(hibernate.kind(AuditedPerson.class, "ssn"))
                  .open(key, Envelope.fromText(ssn))
                  .value())
          .isEqualTo("123-45-6789");
      assertThat(
              db.bulla()
                  .opener(hibernate.kind(AuditedPerson.class, "taxId"))
                  .open(key, Envelope.fromText(taxId))
                  .value())
          .isEqualTo("98-7654321");
    }
  }

  @Test
  void a_null_audited_value_stays_null() {
    try (var db = Databases.open(TestBulla.create().bulla(), AuditedPerson.class)) {
      var person = new AuditedPerson("123-45-6789", null);
      db.run(s -> s.persist(person));
      assertThat(db.queryString("select taxId from AuditedPerson_AUD where id = ?", person.id()))
          .isNull();
    }
  }
}
