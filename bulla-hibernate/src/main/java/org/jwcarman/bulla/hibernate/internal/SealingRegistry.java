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

import jakarta.persistence.EntityManager;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.hibernate.boot.Metadata;
import org.hibernate.engine.spi.SharedSessionContractImplementor;
import org.hibernate.persister.entity.EntityPersister;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Opened;
import org.jwcarman.bulla.config.ConfigurationSummary;
import org.jwcarman.bulla.hibernate.RefreshBatch;
import org.jwcarman.bulla.hibernate.RowKey;
import org.jwcarman.bulla.hibernate.binding.EntityBinding;
import org.jwcarman.bulla.hibernate.binding.Layout;
import org.jwcarman.bulla.hibernate.binding.SealedAttribute;
import org.jwcarman.bulla.refresh.RefreshOutcome;

/**
 * Everything one {@code BullaHibernate} knows: the kind of each purpose, and which fields of which
 * entities are sealed. Filled when Hibernate builds the session factory.
 */
public final class SealingRegistry {

  /**
   * A sealed field, by its index in Hibernate's state arrays.
   *
   * @param index the index
   * @param name its attribute name
   * @param purpose its purpose
   */
  record SealedField(int index, String name, String purpose) {}

  private final Bulla bulla;
  private final Map<String, Kind<RowKey, String>> kinds = new ConcurrentHashMap<>();
  private final Map<String, EntityPlan> plans = new HashMap<>();
  private final Map<String, AuditPlan> audits = new HashMap<>();
  private final Map<String, List<SealedField>> fieldsByEntity = new ConcurrentHashMap<>();

  /**
   * Creates an empty registry.
   *
   * @param bulla the Bulla that seals and opens
   */
  public SealingRegistry(Bulla bulla) {
    this.bulla = bulla;
  }

  void read(Metadata metadata, Map<String, Object> settings, boolean tenantPerConnection) {
    var read = MetamodelReader.read(metadata, tenantPerConnection, signsByDefault());
    // One purpose, one binding, across every factory that shares this registry.
    var merged = new HashMap<>(plans);
    read.forEach(plan -> merged.put(plan.entityName(), plan));
    Layout.of(merged.values().stream().map(EntityPlan::binding).toList());
    for (var audit : MetamodelReader.readAudits(metadata, settings, read)) {
      audits.put(audit.entityName(), audit);
    }
    for (var plan : read) {
      plans.put(plan.entityName(), plan);
      for (var attribute : plan.binding().sealed()) {
        kinds.computeIfAbsent(attribute.purpose(), purpose -> kind(plan.binding(), attribute));
      }
    }
  }

  /**
   * Whether this Bulla signs every new envelope, so every one is the larger, signed size: only the
   * signing key of the identity new envelopes are signed as has the {@code seal} role.
   */
  private boolean signsByDefault() {
    return bulla.summary().signers().stream()
        .map(ConfigurationSummary.Signer::role)
        .anyMatch("seal"::equals);
  }

  private static Kind<RowKey, String> kind(EntityBinding binding, SealedAttribute attribute) {
    var kind = Kind.ofString(attribute.purpose(), RowKey.class);
    for (var part : binding.key()) {
      kind = kind.context(part.name(), key -> key.entry(part.name()));
    }
    if (binding.tenant()) {
      kind = kind.context("tenant", key -> key.entry("tenant"));
    }
    return attribute.writtenBy().isEmpty()
        ? kind
        : kind.writtenBy(attribute.writtenBy().toArray(String[]::new));
  }

  boolean writesSealedFields(EntityPersister persister) {
    return plans.containsKey(persister.getEntityName())
        || audits.containsKey(persister.getEntityName());
  }

  boolean hasSealedFields(EntityPersister persister) {
    return writesSealedFields(persister);
  }

  boolean isAudit(EntityPersister persister) {
    return audits.containsKey(persister.getEntityName());
  }

  List<SealedField> sealedFields(EntityPersister persister) {
    return fieldsByEntity.computeIfAbsent(
        persister.getEntityName(),
        name -> {
          var names = Arrays.asList(persister.getPropertyNames());
          var fields = new ArrayList<SealedField>();
          var plan = plans.containsKey(name) ? plans.get(name) : audits.get(name).original();
          for (var attribute : plan.binding().sealed()) {
            fields.add(
                new SealedField(
                    names.indexOf(attribute.attribute()),
                    attribute.attribute(),
                    attribute.purpose()));
          }
          return List.copyOf(fields);
        });
  }

  RowKey rowKey(
      EntityPersister persister,
      Object id,
      Object entity,
      SharedSessionContractImplementor session) {
    var audit = audits.get(persister.getEntityName());
    if (audit != null) {
      return audit.rowKey(id, entity, session.getTenantIdentifierValue());
    }
    var plan = plans.get(persister.getEntityName());
    Object tenant = null;
    if (plan.binding().tenant()) {
      tenant =
          plan.tenantAttribute() == null
              ? null
              : persister.getPropertyValue(entity, plan.tenantAttribute());
      if (tenant == null) {
        tenant = session.getTenantIdentifierValue();
      }
    }
    return plan.rowKey(id, tenant);
  }

  /**
   * The kind that seals and opens one sealed field.
   *
   * @param entity the entity class
   * @param field the sealed field's name
   * @return its kind
   * @throws IllegalArgumentException if that field isn't sealed
   */
  public Kind<RowKey, String> kind(Class<?> entity, String field) {
    return plan(entity).binding().sealed().stream()
        .filter(attribute -> attribute.attribute().equals(field))
        .findFirst()
        .map(attribute -> kinds.get(attribute.purpose()))
        .orElseThrow(() ->
            new IllegalArgumentException(
                entity.getSimpleName() + "." + field + " is not a @Sealed field"));
  }

  /**
   * The key a row's sealed values are bound to.
   *
   * @param entity the entity class
   * @param id the row's id
   * @param tenant the row's tenant, or null when the entity has none
   * @return the key
   */
  public RowKey rowKey(Class<?> entity, Object id, Object tenant) {
    return plan(entity).rowKey(id, tenant);
  }

  EntityPlan plan(Class<?> entity) {
    return plans.values().stream()
        .filter(plan -> plan.type() == entity)
        .findFirst()
        .orElseThrow(() ->
            new IllegalArgumentException(
                entity.getSimpleName() + " has no @Sealed fields in this session factory"));
  }

  /**
   * The layout of every sealed binding this registry knows.
   *
   * @return the layout
   */
  public String layout() {
    return Layout.of(plans.values().stream().map(EntityPlan::binding).toList());
  }

  RefreshOutcome<Envelope> refresh(String purpose, RowKey key, Envelope envelope) {
    return bulla.refresher(kinds.get(purpose)).refresh(key, envelope);
  }

  /**
   * Refreshes one batch of an entity's sealed values.
   *
   * @param em a tenant-scoped entity manager, in a transaction
   * @param entity the entity class
   * @param after the last id the previous batch read, or null for the first batch
   * @param limit the most rows
   * @return what the batch did
   */
  public RefreshBatch refresh(EntityManager em, Class<?> entity, Object after, int limit) {
    return RefreshSweep.refresh(this, em, entity, after, limit);
  }

  String seal(String purpose, RowKey key, String plaintext) {
    return bulla.sealer(kinds.get(purpose)).seal(key, plaintext).text();
  }

  Opened<String> open(String purpose, RowKey key, String envelope) {
    return bulla.opener(kinds.get(purpose)).open(key, Envelope.fromText(envelope));
  }
}
