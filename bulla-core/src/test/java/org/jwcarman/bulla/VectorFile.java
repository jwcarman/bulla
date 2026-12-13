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
package org.jwcarman.bulla;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * One {@code .vec} test vector: UTF-8 lines of {@code key = value}, {@code #} comments and blank
 * lines, in the order written. Hex values are lowercase with no separators. The format is described
 * for other implementations in {@code docs/format/vectors.md}.
 */
final class VectorFile {

  private static final String HEADER =
      """
      # Bulla format test vector (headerVersion 1, dataVersion 1).
      # File format: docs/format/vectors.md. Generated; do not edit.
      """;
  private static final Pattern KEY = Pattern.compile("[a-z0-9][a-z0-9.-]*");
  private static final Pattern HEX = Pattern.compile("(?:[0-9a-f]{2})*");
  private static final Pattern PRINTABLE = Pattern.compile("[\\x20-\\x7e]*");
  private static final HexFormat HEX_FORMAT = HexFormat.of();

  private final Map<String, String> fields = new LinkedHashMap<>();

  /**
   * Parses a vector.
   *
   * @throws IllegalArgumentException on a malformed line, a bad key or a repeated key
   */
  static VectorFile parse(String text) {
    var vector = new VectorFile();
    for (String line : text.lines().toList()) {
      if (line.isBlank() || line.startsWith("#")) {
        continue;
      }
      int equals = line.indexOf('=');
      if (equals < 0) {
        throw new IllegalArgumentException("not a key = value line: " + line);
      }
      vector.put(line.substring(0, equals).strip(), line.substring(equals + 1).strip());
    }
    return vector;
  }

  /** Adds a field; a key may appear once. */
  VectorFile put(String key, String value) {
    if (!KEY.matcher(key).matches()) {
      throw new IllegalArgumentException("bad key: " + key);
    }
    if (!PRINTABLE.matcher(value).matches() || !value.equals(value.strip())) {
      throw new IllegalArgumentException("value of " + key + " must be trimmed printable ASCII");
    }
    if (fields.putIfAbsent(key, value) != null) {
      throw new IllegalArgumentException("repeated key: " + key);
    }
    return this;
  }

  VectorFile putHex(String key, byte[] value) {
    return put(key, HEX_FORMAT.formatHex(value));
  }

  /** Adds a field directly after {@code after}, which must exist. */
  VectorFile putAfter(String after, String key, String value) {
    if (!fields.containsKey(after)) {
      throw new IllegalArgumentException("missing key: " + after);
    }
    var tail = new LinkedHashMap<String, String>();
    boolean found = false;
    for (var it = fields.entrySet().iterator(); it.hasNext(); ) {
      var entry = it.next();
      if (found) {
        tail.put(entry.getKey(), entry.getValue());
        it.remove();
      }
      found |= entry.getKey().equals(after);
    }
    put(key, value);
    fields.putAll(tail);
    return this;
  }

  /** Replaces a field's value keeping its position; the field must exist. */
  VectorFile replace(String key, String value) {
    if (!fields.containsKey(key)) {
      throw new IllegalArgumentException("missing key: " + key);
    }
    fields.replace(key, value);
    return this;
  }

  VectorFile replaceHex(String key, byte[] value) {
    return replace(key, HEX_FORMAT.formatHex(value));
  }

  VectorFile remove(String key) {
    fields.remove(key);
    return this;
  }

  /** Removes every field whose key matches {@code regex}. */
  VectorFile removeMatching(String regex) {
    fields.keySet().removeIf(key -> key.matches(regex));
    return this;
  }

  VectorFile copy() {
    var copy = new VectorFile();
    copy.fields.putAll(fields);
    return copy;
  }

  boolean has(String key) {
    return fields.containsKey(key);
  }

  String get(String key) {
    return optional(key).orElseThrow(() -> new IllegalArgumentException("missing key: " + key));
  }

  Optional<String> optional(String key) {
    return Optional.ofNullable(fields.get(key));
  }

  byte[] hex(String key) {
    String value = get(key);
    if (!HEX.matcher(value).matches()) {
      throw new IllegalArgumentException("not lowercase hex: " + key);
    }
    return HEX_FORMAT.parseHex(value);
  }

  /** A comma-separated list; empty when the key is absent. */
  List<String> list(String key) {
    return optional(key)
        .map(value -> Arrays.stream(value.split(",")).map(String::strip).toList())
        .orElse(List.of());
  }

  /** The number of groups {@code prefix.1.name}, {@code prefix.2.name}, ... */
  int count(String prefix) {
    int n = 0;
    while (has(prefix + "." + (n + 1) + ".name")) {
      n++;
    }
    return n;
  }

  String name() {
    return get("name");
  }

  boolean expectsOpen() {
    return get("expect").equals("open");
  }

  boolean reproducible() {
    return optional("reproduce").map(Boolean::parseBoolean).orElse(false);
  }

  String format() {
    var out = new StringBuilder(HEADER);
    fields.forEach((key, value) -> out.append(key).append(" = ").append(value).append('\n'));
    return out.toString().replace(" = \n", " =\n");
  }

  @Override
  public String toString() {
    return optional("name").orElse("(unnamed)");
  }
}
