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

import java.util.Map;
import java.util.TreeMap;
import java.util.function.Function;
import org.jwcarman.bulla.hibernate.RowKey;
import org.jwcarman.bulla.hibernate.binding.EntityBinding;
import org.jwcarman.bulla.hibernate.binding.TextForms;

/**
 * An entity with sealed fields: its binding, how to read the key parts from its id, and its
 * {@code @TenantId} attribute if it has one.
 *
 * @param type the entity's class
 * @param entityName the entity's name
 * @param binding what its values are bound to
 * @param keyParts each key part's value, read from the id object, by context entry name
 * @param tenantAttribute the {@code @TenantId} attribute's name, or null
 * @param idAttribute the id attribute's name, or null for an {@code @IdClass}
 */
record EntityPlan(
    Class<?> type,
    String entityName,
    EntityBinding binding,
    Map<String, Function<Object, Object>> keyParts,
    String tenantAttribute,
    String idAttribute) {

  RowKey rowKey(Object id, Object tenant) {
    var entries = new TreeMap<String, String>();
    keyParts.forEach((name, part) -> entries.put(name, TextForms.text(part.apply(id))));
    if (binding.tenant()) {
      entries.put("tenant", TextForms.text(tenant));
    }
    return new RowKey(entries);
  }
}
