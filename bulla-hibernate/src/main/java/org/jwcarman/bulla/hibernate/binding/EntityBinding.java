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
package org.jwcarman.bulla.hibernate.binding;

import java.util.Comparator;
import java.util.List;

/**
 * What an entity's sealed values are bound to.
 *
 * @param entity the entity's name, for messages
 * @param key the parts of its row key, sorted by name
 * @param tenant whether values are also bound to the tenant
 * @param sealed its sealed attributes
 */
public record EntityBinding(
    String entity, List<KeyPart> key, boolean tenant, List<SealedAttribute> sealed) {

  /**
   * Sorts the key parts by name and copies the lists.
   *
   * @param entity the entity's name
   * @param key the parts of its row key
   * @param tenant whether values are also bound to the tenant
   * @param sealed its sealed attributes
   */
  public EntityBinding {
    key = key.stream().sorted(Comparator.comparing(KeyPart::name)).toList();
    sealed = List.copyOf(sealed);
  }
}
