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

import java.util.Collections;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;

/**
 * What a sealed value is bound to besides its purpose: {@code id} for a single-part id, {@code
 * id.<name>} for each part of a composite id, and {@code tenant} when the entity has one, each in
 * its text form. Code outside Hibernate uses it to seal or open a column's value with the kind the
 * module uses.
 *
 * @param entries the context entries, sorted by name
 */
public record RowKey(SortedMap<String, String> entries) {

  /**
   * Copies the entries, sorted by name.
   *
   * @param entries the context entries
   */
  public RowKey(Map<String, String> entries) {
    this(Collections.unmodifiableSortedMap(new TreeMap<>(entries)));
  }

  /**
   * Copies the entries, sorted by name.
   *
   * @param entries the context entries
   */
  public RowKey {
    entries = Collections.unmodifiableSortedMap(new TreeMap<>(entries));
  }

  /**
   * One entry by name.
   *
   * @param name the entry's name, such as {@code id} or {@code tenant}
   * @return its value
   * @throws IllegalArgumentException if there is no such entry
   */
  public String entry(String name) {
    var value = entries.get(name);
    if (value == null) {
      throw new IllegalArgumentException("this row key has no '" + name + "' entry");
    }
    return value;
  }
}
