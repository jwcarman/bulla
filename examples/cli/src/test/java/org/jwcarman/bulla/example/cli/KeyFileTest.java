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
import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Properties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The leak check itself: it must catch any long-enough piece of any key, in any encoding. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class KeyFileTest {

  private static final String PRIVATE_KEY = "kem1024.private-key";

  @TempDir Path dir;
  private byte[] key;

  @BeforeEach
  void start() throws IOException, GeneralSecurityException {
    DemoKeys.loadOrGenerate(dir);
    var properties = new Properties();
    try (Reader reader = Files.newBufferedReader(dir.resolve(DemoKeys.FILE), UTF_8)) {
      properties.load(reader);
    }
    key = Base64.getDecoder().decode(properties.getProperty(PRIVATE_KEY));
  }

  private String middle(String encoded) {
    int from = encoded.length() / 2;
    return "before " + encoded.substring(from, from + KeyFile.WINDOW) + " after";
  }

  @Test
  void finds_nothing_in_text_without_key_material() throws IOException {
    assertThat(KeyFile.leaks(dir, "nothing to see here")).isEmpty();
  }

  @Test
  void catches_a_piece_from_the_middle_of_a_key_in_base64() throws IOException {
    String text = middle(Base64.getEncoder().encodeToString(key));

    assertThat(KeyFile.leaks(dir, text)).containsExactly(PRIVATE_KEY);
  }

  @Test
  void catches_a_piece_in_base64url() throws IOException {
    String encoded = Base64.getUrlEncoder().encodeToString(key);
    int from = encoded.indexOf('-') >= 0 ? encoded.indexOf('-') : encoded.length() / 2;
    int start = Math.max(0, Math.min(from, encoded.length() - KeyFile.WINDOW));

    String text = encoded.substring(start, start + KeyFile.WINDOW);

    assertThat(KeyFile.leaks(dir, text)).containsExactly(PRIVATE_KEY);
  }

  @Test
  void catches_a_piece_in_hex_of_either_case() throws IOException {
    String hex = HexFormat.of().formatHex(key);

    assertThat(KeyFile.leaks(dir, middle(hex))).containsExactly(PRIVATE_KEY);
    assertThat(KeyFile.leaks(dir, middle(hex.toUpperCase(Locale.ROOT))))
        .containsExactly(PRIVATE_KEY);
  }
}
