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

import java.util.Map;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.hibernate.support.Databases;
import org.jwcarman.bulla.hibernate.support.RootTenants;
import org.jwcarman.bulla.hibernate.support.SchemaNote;
import org.jwcarman.bulla.hibernate.support.SharedConnections;
import org.jwcarman.bulla.hibernate.support.TenantCustomer;
import org.jwcarman.bulla.hibernate.support.Throwables;
import org.jwcarman.bulla.test.TestBulla;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class TenantTest {

  private static final String SSN = "123-45-6789";

  @Nested
  class With_a_tenant_attribute {

    @Test
    void the_session_tenant_binds_on_insert() {
      try (var db = Databases.open(TestBulla.create().bulla(), TenantCustomer.class)) {
        var customer = new TenantCustomer(SSN);
        db.runInTenant("acme", s -> s.persist(customer));
        assertThat(
                db.<String>inTenant("acme", s -> s.find(TenantCustomer.class, customer.id()).ssn()))
            .isEqualTo(SSN);
        assertThat(db.column("TenantCustomer", "ssn", customer.id())).doesNotContain(SSN);
      }
    }

    @Test
    void an_update_binds_the_attribute() {
      try (var db = Databases.open(TestBulla.create().bulla(), TenantCustomer.class)) {
        var customer = new TenantCustomer(SSN);
        db.runInTenant("acme", s -> s.persist(customer));
        db.runInTenant("acme", s -> s.find(TenantCustomer.class, customer.id()).rename("Bea"));
        assertThat(
                db.<String>inTenant("acme", s -> s.find(TenantCustomer.class, customer.id()).ssn()))
            .isEqualTo(SSN);
      }
    }

    @Test
    void read_only_load_takes_the_tenant_from_the_entity() {
      try (var db = Databases.open(TestBulla.create().bulla(), TenantCustomer.class)) {
        var customer = new TenantCustomer(SSN);
        db.runInTenant("acme", s -> s.persist(customer));
        var ssn =
            db.<String>inTenant(
                "acme",
                s -> {
                  s.setDefaultReadOnly(true);
                  return s.find(TenantCustomer.class, customer.id()).ssn();
                });
        assertThat(ssn).isEqualTo(SSN);
      }
    }

    @Test
    void an_envelope_moved_to_another_tenant_is_refused() {
      try (var db = Databases.open(TestBulla.create().bulla(), TenantCustomer.class)) {
        var customer = new TenantCustomer(SSN);
        db.runInTenant("acme", s -> s.persist(customer));
        db.setColumn("TenantCustomer", "tenantId", customer.id(), "globex");
        assertThatThrownBy(
                () -> db.runInTenant("globex", s -> s.find(TenantCustomer.class, customer.id())))
            .satisfies(thrown ->
                assertThat(Throwables.chain(thrown))
                    .hasAtLeastOneElementOfType(RefusedException.class));
      }
    }

    @Test
    void a_root_tenant_writing_for_another_tenant_binds_that_tenant() {
      try (var db =
          Databases.open(
              TestBulla.create().bulla(),
              Map.of("hibernate.tenant_identifier_resolver", new RootTenants()),
              TenantCustomer.class)) {
        var customer = new TenantCustomer("globex", SSN);
        db.runInTenant("root", s -> s.persist(customer));
        assertThat(
                db.<String>inTenant(
                    "globex", s -> s.find(TenantCustomer.class, customer.id()).ssn()))
            .isEqualTo(SSN);
      }
    }

    @Test
    void no_current_tenant_is_an_error() {
      try (var db = Databases.open(TestBulla.create().bulla(), TenantCustomer.class)) {
        var customer = new TenantCustomer(SSN);
        assertThatThrownBy(() -> db.run(s -> s.persist(customer)))
            .satisfies(thrown ->
                assertThat(Throwables.chain(thrown))
                    .anySatisfy(t -> assertThat(t.getMessage()).contains("tenant")));
      }
    }
  }

  @Nested
  class With_a_tenant_per_schema {

    private Databases open() {
      return Databases.open(
          TestBulla.create().bulla(),
          db -> Map.of("hibernate.multi_tenant_connection_provider", new SharedConnections(db)),
          SchemaNote.class);
    }

    @Test
    void the_session_tenant_binds() {
      try (var db = open()) {
        var note = new SchemaNote("hello");
        db.runInTenant("acme", s -> s.persist(note));
        assertThat(db.<String>inTenant("acme", s -> s.find(SchemaNote.class, note.id()).text()))
            .isEqualTo("hello");
      }
    }

    @Test
    void another_tenant_cannot_open_it() {
      try (var db = open()) {
        var note = new SchemaNote("hello");
        db.runInTenant("acme", s -> s.persist(note));
        assertThatThrownBy(() -> db.runInTenant("globex", s -> s.find(SchemaNote.class, note.id())))
            .satisfies(thrown ->
                assertThat(Throwables.chain(thrown))
                    .hasAtLeastOneElementOfType(RefusedException.class));
      }
    }
  }
}
