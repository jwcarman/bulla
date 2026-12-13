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
package org.jwcarman.bulla.spi;

import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.SortedSet;
import java.util.TreeMap;
import org.jwcarman.bulla.EnvelopeOpenException;

/**
 * The backend-specific fields of one envelope slot, such as {@code salt}, {@code kemct} or {@code
 * blob}. Immutable: values are copied in and out, names are sorted, and equality compares the
 * contents. {@code toString} shows names only.
 */
public final class Fields {

  private final TreeMap<String, byte[]> values;

  private Fields(TreeMap<String, byte[]> values) {
    this.values = values;
  }

  /**
   * Creates fields from a copy of the given map.
   *
   * @param values field name to value; names and values must be non-null; values are copied
   * @return the fields
   */
  public static Fields of(Map<String, byte[]> values) {
    Objects.requireNonNull(values, "values");
    var copy = new TreeMap<String, byte[]>();
    values.forEach((name, value) -> {
      Objects.requireNonNull(name, "field name");
      Objects.requireNonNull(value, "field value");
      copy.put(name, value.clone());
    });
    return new Fields(copy);
  }

  /**
   * A copy of the named field's value.
   *
   * @param name the field name
   * @return a new array
   * @throws EnvelopeOpenException if the field is absent; the slot is malformed
   */
  public byte[] require(String name) {
    Objects.requireNonNull(name, "name");
    var value = values.get(name);
    if (value == null) {
      throw new EnvelopeOpenException();
    }
    return value.clone();
  }

  /**
   * The field names, sorted.
   *
   * @return an unmodifiable sorted set
   */
  public SortedSet<String> names() {
    return Collections.unmodifiableSortedSet(values.navigableKeySet());
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof Fields that) || !values.keySet().equals(that.values.keySet())) {
      return false;
    }
    return values.entrySet().stream()
        .allMatch(e -> Arrays.equals(e.getValue(), that.values.get(e.getKey())));
  }

  @Override
  public int hashCode() {
    var hash = 0;
    for (var entry : values.entrySet()) {
      hash += entry.getKey().hashCode() ^ Arrays.hashCode(entry.getValue());
    }
    return hash;
  }

  @Override
  public String toString() {
    return "Fields" + values.keySet();
  }
}
