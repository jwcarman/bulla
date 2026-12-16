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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import jakarta.persistence.AttributeConverter;
import jakarta.persistence.Cacheable;
import jakarta.persistence.Column;
import jakarta.persistence.Convert;
import jakarta.persistence.Converter;
import jakarta.persistence.ElementCollection;
import jakarta.persistence.Embeddable;
import jakarta.persistence.Embedded;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Version;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.hibernate.annotations.NaturalId;
import org.hibernate.annotations.OptimisticLockType;
import org.hibernate.annotations.OptimisticLocking;
import org.hibernate.annotations.TenantId;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.hibernate.Sealed;
import org.jwcarman.bulla.hibernate.support.Databases;
import org.jwcarman.bulla.hibernate.support.Throwables;
import org.jwcarman.bulla.test.TestBulla;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class StartupRefusalTest {

  enum Color {
    RED
  }

  @Entity(name = "Valid")
  static class Valid {
    @Id UUID id;

    @Sealed("valid.secret")
    @Column(length = 1000)
    String secret;
  }

  @Entity(name = "PropertyAccess")
  static class PropertyAccess {
    UUID id;

    @Sealed("property-access.secret")
    @Column(length = 1000)
    String secret;

    @Id
    UUID getId() {
      return id;
    }

    void setId(UUID id) {
      this.id = id;
    }

    String getSecret() {
      return secret;
    }

    void setSecret(String secret) {
      this.secret = secret;
    }
  }

  @Embeddable
  static class Address {
    String city;

    @Sealed("address.street")
    @Column(length = 1000)
    String street;
  }

  @Entity(name = "EmbeddedSealed")
  static class EmbeddedSealed {
    @Id UUID id;

    @Embedded Address home;
  }

  @Entity(name = "CollectedSealed")
  static class CollectedSealed {
    @Id UUID id;

    @ElementCollection List<Address> addresses;
  }

  @Entity(name = "UuidGenerated")
  static class UuidGenerated {
    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    UUID id;

    @Sealed("uuid-generated.secret")
    @Column(length = 1000)
    String secret;
  }

  @Entity(name = "GeneratedId")
  static class GeneratedId {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    Long id;

    @Sealed("generated.secret")
    @Column(length = 1000)
    String secret;
  }

  @Entity(name = "EnumId")
  static class EnumId {
    @Id Color id;

    @Sealed("enum.secret")
    @Column(length = 1000)
    String secret;
  }

  @Entity(name = "DateId")
  static class DateId {
    @Id LocalDate id;

    @Sealed("date.secret")
    @Column(length = 1000)
    String secret;
  }

  @Entity(name = "SealedLong")
  static class SealedLong {
    @Id UUID id;

    @Sealed("long.secret")
    @Column(length = 1000)
    Long secret;
  }

  @Entity(name = "SealedId")
  static class SealedId {
    @Id
    @Sealed("id.secret")
    @Column(length = 1000)
    String id;
  }

  @Entity(name = "SealedNaturalId")
  static class SealedNaturalId {
    @Id UUID id;

    @NaturalId
    @Sealed("natural.secret")
    @Column(length = 1000)
    String secret;
  }

  @Entity(name = "SealedVersion")
  static class SealedVersion {
    @Id UUID id;

    @Version
    @Sealed("version.secret")
    @Column(length = 1000)
    String secret;
  }

  @Converter
  static class Upper implements AttributeConverter<String, String> {
    @Override
    public String convertToDatabaseColumn(String value) {
      return value;
    }

    @Override
    public String convertToEntityAttribute(String value) {
      return value;
    }
  }

  @Entity(name = "SealedConverted")
  static class SealedConverted {
    @Id UUID id;

    @Convert(converter = Upper.class)
    @Sealed("converted.secret")
    @Column(length = 1000)
    String secret;
  }

  @Entity(name = "LockAll")
  @OptimisticLocking(type = OptimisticLockType.ALL)
  static class LockAll {
    @Id UUID id;

    @Sealed("all.secret")
    @Column(length = 1000)
    String secret;
  }

  @Entity(name = "LockDirty")
  @OptimisticLocking(type = OptimisticLockType.DIRTY)
  static class LockDirty {
    @Id UUID id;

    @Sealed("dirty.secret")
    @Column(length = 1000)
    String secret;
  }

  @Entity(name = "Cached")
  @Cacheable
  static class Cached {
    @Id UUID id;

    @Sealed("cached.secret")
    @Column(length = 1000)
    String secret;
  }

  @Entity(name = "ShortColumn")
  static class ShortColumn {
    @Id UUID id;

    @Sealed("short.secret")
    String secret;
  }

  @Entity(name = "SignedShort")
  static class SignedShort {
    @Id UUID id;

    @Sealed(value = "signed.secret", writtenBy = "billing")
    @Column(length = 2000)
    String secret;
  }

  @Entity(name = "DateTenant")
  static class DateTenant {
    @Id UUID id;

    @TenantId LocalDate tenant;

    @Sealed("tenant.secret")
    @Column(length = 1000)
    String secret;
  }

  @Entity(name = "Conflict")
  static class Conflict {
    @Id long id;

    @Sealed("valid.secret")
    @Column(length = 1000)
    String secret;
  }

  private static void refused(Class<?> entity, String... fragments) {
    refused(Map.of(), new Class<?>[] {entity}, fragments);
  }

  private static void refused(
      Map<String, Object> settings, Class<?>[] entities, String... fragments) {
    var bulla = TestBulla.create().bulla();
    assertThatThrownBy(() -> Databases.open(bulla, settings, entities).close())
        .satisfies(thrown ->
            assertThat(Throwables.chain(thrown))
                .filteredOn(ConfigurationException.class::isInstance)
                .singleElement()
                .satisfies(e -> assertThat(e.getMessage()).contains(fragments)));
  }

  @Test
  void a_valid_entity_starts() {
    try (var db = Databases.open(TestBulla.create().bulla(), Valid.class)) {
      assertThat(db.factory().isOpen()).isTrue();
    }
  }

  @Test
  void a_sealed_field_of_an_entity_with_property_access() {
    refused(PropertyAccess.class, "PropertyAccess.secret", "property access");
  }

  @Test
  void an_id_generated_in_java_starts() {
    try (var db = Databases.open(TestBulla.create().bulla(), UuidGenerated.class)) {
      assertThat(db.factory().isOpen()).isTrue();
    }
  }

  @Test
  void a_sealed_field_inside_an_embeddable() {
    refused(EmbeddedSealed.class, "EmbeddedSealed.home.street", "embeddable");
  }

  @Test
  void a_sealed_field_inside_an_element_collection() {
    refused(CollectedSealed.class, "CollectedSealed.addresses.street", "embeddable");
  }

  @Test
  void a_column_too_short_for_the_default_signer() {
    var bulla = TestBulla.signingAs("orders.api").bulla();
    assertThatThrownBy(() -> Databases.open(bulla, Valid.class).close())
        .satisfies(thrown ->
            assertThat(Throwables.chain(thrown))
                .filteredOn(ConfigurationException.class::isInstance)
                .singleElement()
                .satisfies(
                    e -> assertThat(e.getMessage()).contains("Valid.secret", "signed", "8192")));
  }

  @Test
  void a_generated_id() {
    refused(GeneratedId.class, "GeneratedId", "generated");
  }

  @Test
  void an_enum_id() {
    refused(EnumId.class, "EnumId", "id", "Color");
  }

  @Test
  void a_local_date_id() {
    refused(DateId.class, "DateId", "id", "LocalDate");
  }

  @Test
  void a_sealed_long_field() {
    refused(SealedLong.class, "SealedLong.secret", "String");
  }

  @Test
  void a_sealed_id() {
    refused(SealedId.class, "SealedId.id", "@Id");
  }

  @Test
  void a_sealed_natural_id() {
    refused(SealedNaturalId.class, "SealedNaturalId.secret", "@NaturalId");
  }

  @Test
  void a_sealed_version() {
    refused(SealedVersion.class, "SealedVersion.secret", "@Version");
  }

  @Test
  void a_sealed_field_with_its_own_convert() {
    refused(SealedConverted.class, "SealedConverted.secret", "@Convert");
  }

  @Test
  void optimistic_locking_all() {
    refused(LockAll.class, "LockAll", "optimistic locking");
  }

  @Test
  void optimistic_locking_dirty() {
    refused(LockDirty.class, "LockDirty", "optimistic locking");
  }

  @Test
  void an_entity_in_the_second_level_cache() {
    refused(
        Map.of("jakarta.persistence.sharedCache.mode", "ENABLE_SELECTIVE"),
        new Class<?>[] {Cached.class},
        "Cached",
        "second-level cache");
  }

  @Test
  void a_column_shorter_than_the_minimum() {
    refused(ShortColumn.class, "ShortColumn.secret", "512");
  }

  @Test
  void a_signed_field_in_a_column_shorter_than_a_signature_needs() {
    refused(SignedShort.class, "SignedShort.secret", "8192");
  }

  @Test
  void an_unsupported_tenant_type() {
    refused(DateTenant.class, "DateTenant", "tenant", "LocalDate");
  }

  @Test
  void one_purpose_bound_two_ways() {
    refused(Map.of(), new Class<?>[] {Valid.class, Conflict.class}, "valid.secret");
  }

  @Test
  void a_key_too_wide_for_the_context() {
    assertThatThrownBy(() -> MetamodelReader.checkWidth("Wide", 32))
        .isInstanceOf(ConfigurationException.class)
        .hasMessageContaining("Wide");
    MetamodelReader.checkWidth("Narrow", 31);
  }
}
