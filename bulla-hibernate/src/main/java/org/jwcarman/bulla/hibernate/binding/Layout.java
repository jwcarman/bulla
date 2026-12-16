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

import java.util.Collection;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import org.jwcarman.bulla.error.ConfigurationException;

/**
 * The text layout of each purpose's binding: {@code customer.ssn id:UUID tenant}. One line per
 * purpose, sorted by purpose. The layout is what the bindings file records, so a change to what
 * values are bound to shows up as a changed line.
 */
public final class Layout {

  private static final Map<Class<?>, String> TYPE_NAMES =
      Map.of(
          String.class, "String",
          UUID.class, "UUID",
          int.class, "int",
          Integer.class, "int",
          long.class, "long",
          Long.class, "long",
          short.class, "short",
          Short.class, "short");

  private Layout() {}

  /**
   * One sealed attribute's line.
   *
   * @param binding the entity's binding
   * @param attribute one of its sealed attributes
   * @return the line, without a line break
   */
  public static String line(EntityBinding binding, SealedAttribute attribute) {
    var line = new StringBuilder(attribute.purpose());
    for (var part : binding.key()) {
      line.append("  ").append(part.name()).append(':').append(typeName(part.type()));
    }
    if (binding.tenant()) {
      line.append("  tenant");
    }
    return line.toString();
  }

  private static String typeName(Class<?> type) {
    return TYPE_NAMES.getOrDefault(type, type.getSimpleName());
  }

  /**
   * The layout of every sealed attribute: one line per purpose, sorted by purpose, each ending in a
   * line break.
   *
   * @param bindings the entities' bindings
   * @return the layout
   * @throws ConfigurationException if one purpose is bound two different ways
   */
  public static String of(Collection<EntityBinding> bindings) {
    var lines = new TreeMap<String, String>();
    for (var binding : bindings) {
      for (var attribute : binding.sealed()) {
        var line = line(binding, attribute);
        var earlier = lines.putIfAbsent(attribute.purpose(), line);
        if (earlier != null && !earlier.equals(line)) {
          throw new ConfigurationException(
              "The purpose '"
                  + attribute.purpose()
                  + "' is bound two different ways; give "
                  + binding.entity()
                  + "."
                  + attribute.attribute()
                  + " its own purpose:\n"
                  + earlier
                  + "\n"
                  + line
                  + "\n");
        }
      }
    }
    var layout = new StringBuilder();
    lines.values().forEach(line -> layout.append(line).append('\n'));
    return layout.toString();
  }
}
