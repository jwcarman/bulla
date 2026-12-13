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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.spi.KeySettings;

/**
 * The README's plain-Java quick start is the body of {@link #quickStart}, between the marker
 * comments: these tests run it and check that the README shows it verbatim, so the README can
 * neither drift from this code nor show code that does not compile.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ReadmeExampleTest {

  private static final Path SOURCE =
      Path.of("src/test/java/org/jwcarman/bulla/ReadmeExampleTest.java");
  private static final Path README = Path.of("../README.md");
  private static final String BEGIN = "// README quick start: begin";
  private static final String END = "// README quick start: end";
  private static final String INDENT = "    ";

  private static byte[] quickStart(String masterKey, String patientId, byte[] record) {
    // README quick start: begin
    Bulla bulla =
        Bulla.builder()
            .key(
                new KeyConfig(
                    "main", // entry name: yours to choose and rename
                    "LOCAL-HKDF-SHA256",
                    "main-2026", // kid: stored in every envelope; never change it
                    KeyState.ACTIVE,
                    Optional.empty(), // signature policy: the default
                    List.of(), // equivalents: AWS KMS only
                    KeySettings.of(Map.of("secret", masterKey))))
            .build();

    Context ctx = Context.of("table", "patients", "id", patientId);
    byte[] envelope = bulla.seal(record, ctx);
    byte[] opened = bulla.open(envelope, ctx).bytes();
    // README quick start: end
    return opened;
  }

  /** The snippet as the README shows it: the marked lines, without the method's indentation. */
  private static String snippet() throws IOException {
    List<String> lines = Files.readAllLines(SOURCE, UTF_8);
    int begin = lines.indexOf(INDENT + BEGIN);
    int end = lines.indexOf(INDENT + END);
    assertThat(begin).isNotNegative().isLessThan(end);
    StringBuilder out = new StringBuilder();
    for (String line : lines.subList(begin + 1, end)) {
      out.append(line.startsWith(INDENT) ? line.substring(INDENT.length()) : line).append('\n');
    }
    return out.toString();
  }

  @Nested
  class The_quick_start {

    @Test
    void seals_and_opens_a_record() {
      byte[] record = "a patient record".getBytes(UTF_8);

      assertThat(quickStart(ConfigFixtures.secret(), "patient-42", record)).isEqualTo(record);
    }
  }

  @Nested
  class The_readme {

    @Test
    void shows_the_quick_start_verbatim() throws IOException {
      String readme = Files.readString(README, UTF_8);

      assertThat(readme).contains("```java\n" + snippet() + "```\n");
    }
  }
}
