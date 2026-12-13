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
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.SortedSet;
import java.util.TreeMap;
import org.jwcarman.bulla.BullaConfigurationException;

/**
 * Backend-specific settings of a configured key, such as a master key or an ARN. Settings can hold
 * secrets, so {@code toString} shows names only and exception messages name a setting without its
 * value.
 */
public final class KeySettings {

  private final TreeMap<String, String> values;

  private KeySettings(TreeMap<String, String> values) {
    this.values = values;
  }

  /**
   * Creates settings from a copy of the given map.
   *
   * @param values setting name to value; non-null names and values
   * @return the settings
   */
  public static KeySettings of(Map<String, String> values) {
    Objects.requireNonNull(values, "values");
    var copy = new TreeMap<String, String>();
    values.forEach((name, value) -> {
      Objects.requireNonNull(name, "setting name");
      Objects.requireNonNull(value, "setting value");
      copy.put(name, value);
    });
    return new KeySettings(copy);
  }

  /**
   * The value of a required setting.
   *
   * @param name the setting name
   * @return the value
   * @throws BullaConfigurationException naming the setting if it is absent
   */
  public String require(String name) {
    return optional(name)
        .orElseThrow(
            () -> new BullaConfigurationException("missing required key setting: " + name));
  }

  /**
   * The value of an optional setting.
   *
   * @param name the setting name
   * @return the value, or empty if absent
   */
  public Optional<String> optional(String name) {
    Objects.requireNonNull(name, "name");
    return Optional.ofNullable(values.get(name));
  }

  /**
   * The decoded value of a required base64 setting (standard alphabet).
   *
   * @param name the setting name
   * @return the decoded bytes
   * @throws BullaConfigurationException naming the setting if it is absent or not valid base64; the
   *     value is never included
   */
  public byte[] requireBase64(String name) {
    var encoded = require(name);
    try {
      return Base64.getDecoder().decode(encoded);
    } catch (IllegalArgumentException _) {
      throw new BullaConfigurationException("key setting is not valid base64: " + name);
    }
  }

  /**
   * The value of a comma-separated list setting; items are trimmed and blanks dropped.
   *
   * @param name the setting name
   * @return the items, empty if the setting is absent or blank
   */
  public List<String> list(String name) {
    return optional(name).stream()
        .flatMap(value -> Arrays.stream(value.split(",")))
        .map(String::trim)
        .filter(item -> !item.isEmpty())
        .toList();
  }

  /**
   * The names of all settings present, so a wrapper's {@code validate} can reject unknown ones.
   *
   * @return an unmodifiable sorted set of names
   */
  public SortedSet<String> names() {
    return Collections.unmodifiableSortedSet(values.navigableKeySet());
  }

  @Override
  public boolean equals(Object other) {
    return this == other || (other instanceof KeySettings that && values.equals(that.values));
  }

  @Override
  public int hashCode() {
    return values.hashCode();
  }

  @Override
  public String toString() {
    return "KeySettings" + values.keySet();
  }
}
