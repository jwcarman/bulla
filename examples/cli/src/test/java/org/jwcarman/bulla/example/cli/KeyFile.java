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
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Properties;

/** Reads a data directory's key file, for tests that check no key material leaks. */
final class KeyFile {

  private KeyFile() {}

  /**
   * Every key value in the file (secrets, private keys and whole public keys), as stored in base64
   * and as hex, each cut to its first 24 characters so that any fragment long enough to matter is
   * caught.
   */
  static List<String> secrets(Path dir) throws IOException {
    var properties = new Properties();
    try (Reader reader = Files.newBufferedReader(dir.resolve(DemoKeys.FILE), UTF_8)) {
      properties.load(reader);
    }
    var values = new ArrayList<String>();
    for (String name : properties.stringPropertyNames()) {
      if (name.endsWith(".kid") || name.endsWith(".sid")) {
        continue;
      }
      String base64 = properties.getProperty(name);
      values.add(base64.substring(0, 24));
      values.add(HexFormat.of().formatHex(Base64.getDecoder().decode(base64)).substring(0, 24));
    }
    return values;
  }
}
