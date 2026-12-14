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
package org.jwcarman.bulla.openbao.client;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Pattern;

/**
 * A credential that is either configured inline or read from a file each time it is needed. Files
 * are read whole and stripped of surrounding whitespace (a trailing newline is usual). {@code
 * toString} names the file, never a value.
 *
 * @param value the inline value, or null when read from {@code file}
 * @param file the file to read, or null when inline
 */
record Credential(String value, Path file) {

  /** What an OpenBao token, secret id or JWT may contain: printable ASCII, no spaces. */
  private static final Pattern PRINTABLE = Pattern.compile("[\\x21-\\x7E]+");

  static Credential inline(String value) {
    return new Credential(value, null);
  }

  static Credential fromFile(Path file) {
    return new Credential(null, file);
  }

  /**
   * The current value.
   *
   * @return the inline value, or the file's stripped contents
   * @throws IOException if the file cannot be read, or holds nothing usable; the message never
   *     contains the contents
   */
  String read() throws IOException {
    if (file == null) {
      return value;
    }
    var text = new String(Files.readAllBytes(file), UTF_8).strip();
    if (!printable(text)) {
      throw new IOException("credential file is empty or not printable ASCII: " + file);
    }
    return text;
  }

  /** Whether {@code text} is a non-empty run of printable ASCII without spaces. */
  static boolean printable(String text) {
    return PRINTABLE.matcher(text).matches();
  }

  @Override
  public String toString() {
    return file == null ? "Credential[inline]" : "Credential[file=" + file + "]";
  }
}
