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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Utf8;

/**
 * The caller's context: a small map naming what a value belongs to (table, id, tenant). It is bound
 * into every envelope but never stored.
 *
 * <p>The canonical encoding is byte-exact (spec section 6.3): entries are sorted by the unsigned
 * bytes of the UTF-8 key, so insertion order never matters.
 */
public final class Context {

  private static final int VERSION = 1;
  private static final int MAX_ENTRIES = 32;
  private static final int MAX_ENCODED_BYTES = 4096;
  private static final int PREFIX_BYTES = 3;
  private static final int LENGTH_PREFIX_BYTES = 2;

  private static final Context NONE = new Context(new byte[] {1, 0, 0}, List.of());

  private final byte[] encoded;
  private final List<String> keys;

  private Context(byte[] encoded, List<String> keys) {
    this.encoded = encoded;
    this.keys = keys;
  }

  /**
   * An explicitly empty context. Envelopes sealed with it are interchangeable between records;
   * prefer a real context.
   *
   * @return the empty context
   */
  public static Context none() {
    return NONE;
  }

  /**
   * Builds a context from alternating key and value arguments.
   *
   * @param key the first key
   * @param value the first value
   * @param more further keys and values, alternating
   * @return the context
   * @throws IllegalArgumentException if {@code more} has an odd length or a key repeats
   */
  public static Context of(String key, String value, String... more) {
    Objects.requireNonNull(more, "more");
    if (more.length % 2 != 0) {
      throw new IllegalArgumentException("context arguments must be key/value pairs");
    }
    List<String> flat = new ArrayList<>();
    flat.add(key);
    flat.add(value);
    flat.addAll(Arrays.asList(more));
    List<Entry> entries = new ArrayList<>();
    Set<String> seen = new HashSet<>();
    for (int i = 0; i < flat.size(); i += 2) {
      String k = Objects.requireNonNull(flat.get(i), "context key");
      if (!seen.add(k)) {
        throw new IllegalArgumentException("duplicate context key");
      }
      entries.add(entry(k, flat.get(i + 1)));
    }
    return build(entries);
  }

  /**
   * Builds a context from a non-empty map.
   *
   * @param map keys to values
   * @return the context
   * @throws IllegalArgumentException if the map is empty; use {@link #none()}
   */
  public static Context of(Map<String, String> map) {
    Objects.requireNonNull(map, "map");
    if (map.isEmpty()) {
      throw new IllegalArgumentException("context must not be empty; use Context.none()");
    }
    List<Entry> entries = new ArrayList<>(map.size());
    for (Map.Entry<String, String> e : map.entrySet()) {
      entries.add(entry(e.getKey(), e.getValue()));
    }
    return build(entries);
  }

  /**
   * The canonical context bytes.
   *
   * @return a defensive copy
   */
  public byte[] encoded() {
    return encoded.clone();
  }

  /**
   * Whether this is the explicitly empty context.
   *
   * @return true for {@link #none()}
   */
  public boolean isNone() {
    return keys.isEmpty();
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof Context that && Arrays.equals(encoded, that.encoded);
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(encoded);
  }

  /** Lists keys only; values are never printed. */
  @Override
  public String toString() {
    return "Context[keys=" + keys + "]";
  }

  private static Entry entry(String key, String value) {
    Objects.requireNonNull(key, "context key");
    Objects.requireNonNull(value, "context value");
    if (key.isEmpty()) {
      throw new IllegalArgumentException("context key must not be empty");
    }
    return new Entry(key, value);
  }

  private static Context build(List<Entry> entries) {
    if (entries.size() > MAX_ENTRIES) {
      throw new IllegalArgumentException("context has more than " + MAX_ENTRIES + " entries");
    }
    long size = PREFIX_BYTES;
    for (Entry e : entries) {
      size += 2L * LENGTH_PREFIX_BYTES + e.keyBytes().length + e.valueBytes().length;
    }
    if (size > MAX_ENCODED_BYTES) {
      throw new IllegalArgumentException("encoded context exceeds " + MAX_ENCODED_BYTES + " bytes");
    }
    List<Entry> sorted = new ArrayList<>(entries);
    sorted.sort((a, b) -> Arrays.compareUnsigned(a.keyBytes(), b.keyBytes()));
    ByteWriter writer = new ByteWriter().u8(VERSION).u16(sorted.size());
    List<String> keys = new ArrayList<>(sorted.size());
    for (Entry e : sorted) {
      writer.bytes16(e.keyBytes()).bytes16(e.valueBytes());
      keys.add(e.key());
    }
    return new Context(writer.toByteArray(), List.copyOf(keys));
  }

  /**
   * A validated entry with its UTF-8 encodings. Holds no arrays, so record equality is sound; it
   * never leaves this class.
   */
  private record Entry(String key, String value) {

    byte[] keyBytes() {
      return Utf8.encode(key);
    }

    byte[] valueBytes() {
      return Utf8.encode(value);
    }
  }
}
