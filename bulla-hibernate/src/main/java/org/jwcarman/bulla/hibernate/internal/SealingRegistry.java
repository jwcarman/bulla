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

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.hibernate.boot.Metadata;
import org.hibernate.persister.entity.EntityPersister;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Opened;
import org.jwcarman.bulla.hibernate.RowKey;
import org.jwcarman.bulla.hibernate.Sealed;
import org.jwcarman.bulla.hibernate.binding.TextForms;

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
  private final Map<String, Map<String, String>> purposesByEntity = new HashMap<>();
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
    for (var entity : metadata.getEntityBindings()) {
      var purposes = new HashMap<String, String>();
      for (var type = entity.getMappedClass(); type != null; type = type.getSuperclass()) {
        for (Field field : type.getDeclaredFields()) {
          var sealed = field.getAnnotation(Sealed.class);
          if (sealed != null) {
            purposes.put(field.getName(), sealed.value());
            kinds.computeIfAbsent(sealed.value(), purpose -> kind(sealed));
          }
        }
      }
      if (!purposes.isEmpty()) {
        purposesByEntity.put(entity.getEntityName(), purposes);
      }
    }
  }

  private static Kind<RowKey, String> kind(Sealed sealed) {
    var kind = Kind.ofString(sealed.value(), RowKey.class).context("id", key -> key.entry("id"));
    return sealed.writtenBy().length == 0 ? kind : kind.writtenBy(sealed.writtenBy());
  }

  boolean hasSealedFields(EntityPersister persister) {
    return purposesByEntity.containsKey(persister.getEntityName());
  }

  List<SealedField> sealedFields(EntityPersister persister) {
    return fieldsByEntity.computeIfAbsent(
        persister.getEntityName(),
        name -> {
          var names = Arrays.asList(persister.getPropertyNames());
          var fields = new ArrayList<SealedField>();
          purposesByEntity
              .getOrDefault(name, Map.of())
              .forEach(
                  (field, purpose) -> fields.add(new SealedField(names.indexOf(field), purpose)));
          return List.copyOf(fields);
        });
  }

  RowKey rowKey(Object id) {
    return new RowKey(Map.of("id", TextForms.text(id)));
  }

  String seal(String purpose, RowKey key, String plaintext) {
    return bulla.sealer(kinds.get(purpose)).seal(key, plaintext).text();
  }

  Opened<String> open(String purpose, RowKey key, String envelope) {
    return bulla.opener(kinds.get(purpose)).open(key, Envelope.fromText(envelope));
  }
}
