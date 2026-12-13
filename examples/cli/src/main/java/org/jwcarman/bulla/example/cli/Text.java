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
package org.jwcarman.bulla.example.cli;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Small text helpers for the commands' output. */
final class Text {

  /**
   * Code point types that must never reach the terminal as they are: controls (escape sequences),
   * format characters (bidirectional overrides), separators, surrogates, private use and unassigned
   * code points.
   */
  private static final Set<Integer> UNSAFE =
      Set.of(
          (int) Character.CONTROL,
          (int) Character.FORMAT,
          (int) Character.LINE_SEPARATOR,
          (int) Character.PARAGRAPH_SEPARATOR,
          (int) Character.SURROGATE,
          (int) Character.PRIVATE_USE,
          (int) Character.UNASSIGNED);

  private static final int BMP_LIMIT = 0xFFFF;

  private Text() {}

  /**
   * Makes a string safe to print: every unsafe code point is written as {@code \}{@code uXXXX}
   * ({@code \}{@code u{XXXXX}} beyond the BMP) and backslashes are doubled. Header fields and
   * configured names are printed through this, since a stored envelope's header can say anything.
   */
  static String safe(String raw) {
    var out = new StringBuilder(raw.length());
    raw.codePoints()
        .forEach(cp -> {
          if (cp == '\\') {
            out.append("\\\\");
          } else if (UNSAFE.contains(Character.getType(cp))) {
            out.append(
                cp > BMP_LIMIT
                    ? String.format(Locale.ROOT, "\\u{%X}", cp)
                    : String.format(Locale.ROOT, "\\u%04X", cp));
          } else {
            out.appendCodePoint(cp);
          }
        });
    return out.toString();
  }

  /** A count with thousands separators, the same in every locale: {@code 1,048,576}. */
  static String number(long value) {
    return String.format(Locale.ROOT, "%,d", value);
  }

  /** {@code 1 record}, {@code 2 records}. */
  static String count(long value, String noun) {
    return number(value) + " " + noun + (value == 1 ? "" : "s");
  }

  /** Pads every column but the last to its widest cell, two spaces apart. */
  static List<String> table(List<List<String>> rows) {
    int columns = rows.stream().mapToInt(List::size).max().orElse(0);
    int[] widths = new int[columns];
    for (List<String> row : rows) {
      for (int i = 0; i < row.size(); i++) {
        widths[i] = Math.max(widths[i], row.get(i).length());
      }
    }
    return rows.stream().map(row -> line(row, widths)).toList();
  }

  private static String line(List<String> row, int[] widths) {
    var out = new StringBuilder();
    for (int i = 0; i < row.size(); i++) {
      String cell = row.get(i);
      out.append(cell);
      if (i < row.size() - 1) {
        out.append(" ".repeat(widths[i] - cell.length() + 2));
      }
    }
    return out.toString().stripTrailing();
  }

  /** {@code it} for one, {@code them} for any other number. */
  static String them(long n) {
    return n == 1 ? "it" : "them";
  }
}
