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

import java.util.ArrayDeque;
import java.util.Deque;

/**
 * A small JSON writer, so {@code bulla-core} needs no JSON library for the CBOM. It writes compact
 * output to a buffer; every string is escaped, so the result parses whatever the strings hold. The
 * caller keeps the structure right (names only inside objects, balanced ends) and skips nulls
 * itself.
 */
final class JsonWriter {

  private static final char[] HEX = "0123456789abcdef".toCharArray();

  private final StringBuilder out = new StringBuilder();

  /** One entry per open container: whether it already holds an item. */
  private final Deque<Boolean> holdsItem = new ArrayDeque<>();

  private boolean afterName;

  /** Starts an object. */
  JsonWriter object() {
    beforeValue();
    out.append('{');
    holdsItem.push(false);
    return this;
  }

  /** Ends the current object. */
  JsonWriter endObject() {
    holdsItem.pop();
    out.append('}');
    return this;
  }

  /** Starts an array. */
  JsonWriter array() {
    beforeValue();
    out.append('[');
    holdsItem.push(false);
    return this;
  }

  /** Ends the current array. */
  JsonWriter endArray() {
    holdsItem.pop();
    out.append(']');
    return this;
  }

  /** Writes a member name; the next value or container is its value. */
  JsonWriter name(String name) {
    separate();
    string(name);
    out.append(':');
    afterName = true;
    return this;
  }

  /** Writes a string value. */
  JsonWriter value(String value) {
    beforeValue();
    string(value);
    return this;
  }

  /** Writes a number value. */
  JsonWriter value(long value) {
    beforeValue();
    out.append(value);
    return this;
  }

  /** Writes a boolean value. */
  JsonWriter value(boolean value) {
    beforeValue();
    out.append(value);
    return this;
  }

  @Override
  public String toString() {
    return out.toString();
  }

  private void beforeValue() {
    if (afterName) {
      afterName = false;
    } else {
      separate();
    }
  }

  /** Writes the comma between items and marks the current container as holding one. */
  private void separate() {
    if (holdsItem.isEmpty()) {
      return;
    }
    if (Boolean.TRUE.equals(holdsItem.pop())) {
      out.append(',');
    }
    holdsItem.push(true);
  }

  private void string(String value) {
    out.append('"');
    int length = value.length();
    int i = 0;
    while (i < length) {
      char c = value.charAt(i);
      i++;
      switch (c) {
        case '"' -> out.append("\\\"");
        case '\\' -> out.append("\\\\");
        case '\n' -> out.append("\\n");
        case '\r' -> out.append("\\r");
        case '\t' -> out.append("\\t");
        case '\b' -> out.append("\\b");
        case '\f' -> out.append("\\f");
        default -> {
          if (Character.isHighSurrogate(c)
              && i < length
              && Character.isLowSurrogate(value.charAt(i))) {
            out.append(c).append(value.charAt(i));
            i++;
          } else if (c < 0x20
              || c == 0x7f
              || c == '\u2028'
              || c == '\u2029'
              || Character.isSurrogate(c)) {
            unicodeEscape(c);
          } else {
            out.append(c);
          }
        }
      }
    }
    out.append('"');
  }

  private void unicodeEscape(char c) {
    out.append("\\u")
        .append(HEX[(c >> 12) & 0xf])
        .append(HEX[(c >> 8) & 0xf])
        .append(HEX[(c >> 4) & 0xf])
        .append(HEX[c & 0xf]);
  }
}
