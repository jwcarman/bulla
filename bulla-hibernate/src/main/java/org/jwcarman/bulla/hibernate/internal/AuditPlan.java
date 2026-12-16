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
import org.jwcarman.bulla.hibernate.RowKey;

/**
 * An Envers audit entity of an entity with sealed fields. Envers hands its rows over as maps: the
 * id is a map of the audited entity's id attribute and the revision, the row a map of attributes.
 *
 * @param entityName the audit entity's name
 * @param original the audited entity's plan
 */
record AuditPlan(String entityName, EntityPlan original) {

  RowKey rowKey(Object id, Object row, Object sessionTenant) {
    var tenant =
        original.tenantAttribute() == null || !(row instanceof Map<?, ?> values)
            ? null
            : values.get(original.tenantAttribute());
    return original.rowKey(
        ((Map<?, ?>) id).get(original.idAttribute()), tenant == null ? sessionTenant : tenant);
  }
}
