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
import org.jwcarman.bulla.hibernate.RowKey;
import org.jwcarman.bulla.hibernate.binding.EntityBinding;
import org.jwcarman.bulla.hibernate.binding.SealedAttribute;

/**
 * Everything one {@code BullaHibernate} knows: the kind of each purpose, and which fields of which
 * entities are sealed. Filled when Hibernate builds the session factory.
 */
public final class SealingRegistry {

  /**
   * A sealed field, by its index in Hibernate's state arrays.
   *
   * @param index the index
   * @param purpose its purpose
   */
  record SealedField(int index, String purpose) {}

  private final Bulla bulla;
  private final Map<String, Kind<RowKey, String>> kinds = new ConcurrentHashMap<>();
  private final Map<String, EntityPlan> plans = new HashMap<>();
  private final Map<String, List<SealedField>> fieldsByEntity = new ConcurrentHashMap<>();

  /**
   * Creates an empty registry.
   *
   * @param bulla the Bulla that seals and opens
   */
  public SealingRegistry(Bulla bulla) {
    this.bulla = bulla;
  }

  void read(Metadata metadata) {
    for (var plan : MetamodelReader.read(metadata)) {
      plans.put(plan.entityName(), plan);
      for (var attribute : plan.binding().sealed()) {
        kinds.computeIfAbsent(attribute.purpose(), purpose -> kind(plan.binding(), attribute));
      }
    }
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

  boolean hasSealedFields(EntityPersister persister) {
    return plans.containsKey(persister.getEntityName());
  }

  List<SealedField> sealedFields(EntityPersister persister) {
    return fieldsByEntity.computeIfAbsent(
        persister.getEntityName(),
        name -> {
          var names = Arrays.asList(persister.getPropertyNames());
          var fields = new ArrayList<SealedField>();
          for (var attribute : plans.get(name).binding().sealed()) {
            fields.add(new SealedField(names.indexOf(attribute.attribute()), attribute.purpose()));
          }
          return List.copyOf(fields);
        });
  }

  RowKey rowKey(
      EntityPersister persister,
      Object id,
      Object entity,
      SharedSessionContractImplementor session) {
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
      if (tenant == null) {
        throw new IllegalStateException(
            plan.entityName()
                + " has sealed fields bound to the tenant, and there is no current tenant");
      }
    }
    return plan.rowKey(id, tenant);
  }

  String seal(String purpose, RowKey key, String plaintext) {
    return bulla.sealer(kinds.get(purpose)).seal(key, plaintext).text();
  }

  Opened<String> open(String purpose, RowKey key, String envelope) {
    return bulla.opener(kinds.get(purpose)).open(key, Envelope.fromText(envelope));
  }
}
