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
import java.util.stream.Collectors;

/**
 * The one rule for which characters an identifier (a {@code kid}, {@code sid}, key or signer name)
 * may hold, and the escaping used to show identifiers read from untrusted headers.
 *
 * <p>An identifier is printable when no code point in it is a space or separator (Unicode Zs, Zl,
 * Zp; with the controls this covers every Java whitespace character), a control (Cc), a format
 * character (Cf, such as bidirectional overrides and zero-width spaces), a lone surrogate (Cs),
 * unassigned (Cn) or private-use (Co). Such an identifier is one visible token that can't split,
 * reorder or hide fields of a log line.
 */
final class Identifiers {

  /** The end of a configuration error message about an identifier that is not printable. */
  static final String NOT_PRINTABLE =
      "must not contain whitespace, control, format, separator, surrogate, unassigned or"
          + " private-use characters";

  private static final int BMP_LIMIT = 0xFFFF;

  private Identifiers() {}

  /** Whether every code point of {@code id} is printable. */
  static boolean isPrintable(String id) {
    return id.codePoints().noneMatch(Identifiers::isUnprintable);
  }

  /**
   * Returns {@code text} with every unprintable code point written as {@code \}{@code uXXXX} (or
   * {@code \}{@code u{XXXXX}} beyond the BMP) and every backslash doubled, so the result is one
   * visible line that can't be confused with an escape.
   */
  static String escape(String text) {
    var escaped = new StringBuilder(text.length());
    text.codePoints().forEach(codePoint -> appendEscaped(escaped, codePoint));
    return escaped.toString();
  }

  /**
   * Returns {@code text} escaped as {@link #escape} does, except that its plain spaces are kept,
   * for free text such as a deployment name or a wrapper's description.
   */
  static String escapeText(String text) {
    return Arrays.stream(text.split(" ", -1))
        .map(Identifiers::escape)
        .collect(Collectors.joining(" "));
  }

  private static void appendEscaped(StringBuilder out, int codePoint) {
    if (codePoint == '\\') {
      out.append("\\\\");
    } else if (!isUnprintable(codePoint)) {
      out.appendCodePoint(codePoint);
    } else if (codePoint > BMP_LIMIT) {
      out.append(String.format("\\u{%X}", codePoint));
    } else {
      out.append(String.format("\\u%04X", codePoint));
    }
  }

  private static boolean isUnprintable(int codePoint) {
    return switch (Character.getType(codePoint)) {
      case Character.SPACE_SEPARATOR,
          Character.LINE_SEPARATOR,
          Character.PARAGRAPH_SEPARATOR,
          Character.CONTROL,
          Character.FORMAT,
          Character.SURROGATE,
          Character.UNASSIGNED,
          Character.PRIVATE_USE ->
          true;
      default -> false;
    };
  }
}
