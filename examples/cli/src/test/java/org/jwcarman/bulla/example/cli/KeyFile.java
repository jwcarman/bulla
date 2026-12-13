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

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;

/** Reads a data directory's key file, for tests that check no key material leaks. */
final class KeyFile {

  /**
   * How many characters of an encoded key count as a leak: 16 base64 characters are 12 bytes of
   * key, 16 hex digits 8 bytes. Shorter runs could match ordinary text by chance.
   */
  static final int WINDOW = 16;

  private KeyFile() {}

  /**
   * The names of the key entries (secrets, private keys and whole public keys) of which any run of
   * {@link #WINDOW} characters appears in the text, encoded as base64, base64url or hex in either
   * case. Every window of every encoding is checked, not only the start of each key.
   */
  static Set<String> leaks(Path dir, String text) throws IOException {
    var properties = new Properties();
    try (Reader reader = Files.newBufferedReader(dir.resolve(DemoKeys.FILE), UTF_8)) {
      properties.load(reader);
    }
    Set<String> windows = windows(text);
    Set<String> lowered = windows(text.toLowerCase(Locale.ROOT));
    var leaked = new TreeSet<String>();
    for (String name : properties.stringPropertyNames()) {
      if (name.endsWith(".kid") || name.endsWith(".sid")) {
        continue;
      }
      byte[] value = Base64.getDecoder().decode(properties.getProperty(name));
      boolean found =
          anyWindowIn(Base64.getEncoder().encodeToString(value), windows)
              || anyWindowIn(Base64.getUrlEncoder().encodeToString(value), windows)
              || anyWindowIn(HexFormat.of().formatHex(value), lowered);
      if (found) {
        leaked.add(name);
      }
    }
    return leaked;
  }

  private static Set<String> windows(String text) {
    var windows = new HashSet<String>();
    for (int i = 0; i + WINDOW <= text.length(); i++) {
      windows.add(text.substring(i, i + WINDOW));
    }
    return windows;
  }

  private static boolean anyWindowIn(String encoded, Set<String> windows) {
    for (int i = 0; i + WINDOW <= encoded.length(); i++) {
      if (windows.contains(encoded.substring(i, i + WINDOW))) {
        return true;
      }
    }
    return false;
  }
}
