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

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * What the prompt shows first: the name, the version, and what new envelopes get right now (the key
 * algorithm, the data cipher, the signature scheme), what is retired, and how many records are
 * stored.
 */
final class Banner {

  static final String TAGLINE = "crypto you can change";

  /** "Bulla" in figlet's standard font. */
  private static final List<String> NAME =
      List.of(
          "  ____        _ _       ",
          " | __ ) _   _| | | __ _ ",
          " |  _ \\| | | | | |/ _` |",
          " | |_) | |_| | | | (_| |",
          " |____/ \\__,_|_|_|\\__,_|");

  private Banner() {}

  /** The banner's lines, ending with a blank one. */
  static List<String> lines(Paint paint, Setup setup, int records) {
    var lines = new ArrayList<String>();
    for (int i = 0; i < NAME.size(); i++) {
      String side =
          switch (i) {
            case 1 -> "   " + paint.bold(TAGLINE);
            case 2 -> "   " + paint.faint("version " + Cbom.VERSION);
            default -> "";
          };
      lines.add(paint.clay(NAME.get(i)) + side);
    }
    lines.add("");
    String signing = setup.signScheme().orElse("off");
    String store = Text.count(records, "record");
    lines.add(row(paint, "sealing", setup.sealAlg(), "cipher", setup.cipher()));
    lines.add(row(paint, "signing", signing, "store", store));
    if (!setup.retired().isEmpty()) {
      lines.add(row(paint, "retired", retired(setup.retired()), "", ""));
    }
    lines.add("");
    return lines;
  }

  private static String row(Paint paint, String label, String value, String label2, String value2) {
    String first = "  " + paint.faint(pad(label, 9)) + paint.cyan(pad(value, 22));
    return label2.isEmpty()
        ? first.stripTrailing()
        : first + paint.faint(pad(label2, 8)) + paint.cyan(value2);
  }

  private static String retired(Map<String, Setup.Retirement> retired) {
    var parts = new ArrayList<String>();
    retired.forEach((alg, how) ->
        parts.add(
            alg + (how == Setup.Retirement.DECRYPT_ONLY ? " (decrypt-only)" : " (forbidden)")));
    return String.join(", ", parts);
  }

  private static String pad(String text, int width) {
    return text.length() >= width ? text + "  " : text + " ".repeat(width - text.length());
  }
}
