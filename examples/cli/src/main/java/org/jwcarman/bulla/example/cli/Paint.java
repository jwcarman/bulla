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

/**
 * Colour for terminal output. The prompt and the scripted player use it on a terminal that
 * understands it; a single command run from the shell, and every test, gets plain text.
 */
final class Paint {

  /** No colour at all. */
  static final Paint PLAIN = new Paint(false);

  /** ANSI colour. */
  static final Paint COLOR = new Paint(true);

  private static final String ESCAPE = "\u001b[";
  private static final String RESET = ESCAPE + "0m";

  private final boolean color;

  private Paint(boolean color) {
    this.color = color;
  }

  /** Something failed or was refused. */
  String red(String text) {
    return paint("31", text);
  }

  /** Something worked, or is quantum-safe (post-quantum or 256-bit symmetric). */
  String green(String text) {
    return paint("32", text);
  }

  /** Something to act on: stale data, a classical asymmetric algorithm. */
  String yellow(String text) {
    return paint("33", text);
  }

  /** Names and ids. */
  String cyan(String text) {
    return paint("36", text);
  }

  /** The name in the banner: Bulla's clay colour, from the 256-colour palette. */
  String clay(String text) {
    return paint("1;38;5;173", text);
  }

  /** The current choice. */
  String bold(String text) {
    return paint("1", text);
  }

  /** Detail to glance at. */
  String faint(String text) {
    return paint("2", text);
  }

  private String paint(String code, String text) {
    return color ? ESCAPE + code + "m" + text + RESET : text;
  }
}
