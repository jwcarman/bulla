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
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.error.RefusedException;

/**
 * The README's plain-Java quick start is the {@link #SSN} kind and the body of {@link #quickStart},
 * each between marker comments: these tests run it and check that the README shows it verbatim, so
 * the README can neither drift from this code nor show code that does not compile.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ReadmeExampleTest {

  private static final Path SOURCE =
      Path.of("src/test/java/org/jwcarman/bulla/ReadmeExampleTest.java");
  private static final Path README = Path.of("../README.md");
  private static final String KIND = "README quick start kind";
  private static final String BODY = "README quick start";

  /** The types the README's snippet imports, in the order it lists them. */
  private static final List<Class<?>> IMPORTS =
      List.of(UUID.class, Bulla.class, Envelope.class, Kind.class, KeyConfig.class);

  // README quick start kind: begin
  // Declared once: a customer's SSN, bound to the customer it belongs to.
  static final Kind<UUID, String> SSN =
      Kind.ofString("acme.customer-ssn", UUID.class).contextUuid("customer", id -> id);

  // README quick start kind: end

  /** Runs the quick start and returns what it stored. */
  private static String quickStart(String masterKey, UUID customerId) {
    // README quick start: begin
    // "main" names the entry (yours to rename); "main-2026" is the kid, stored in every
    // envelope: to rotate, add a key with a new kid.
    Bulla bulla = Bulla.builder().key(KeyConfig.local("main", "main-2026", masterKey)).build();

    String column = bulla.sealer(SSN).seal(customerId, "123-45-6789").text(); // store this
    String ssn = bulla.opener(SSN).open(customerId, Envelope.fromText(column)).value();
    // README quick start: end
    assertThat(ssn).isEqualTo("123-45-6789");
    return column;
  }

  /** The snippet as the README shows it: the imports, the kind, then the method's lines. */
  private static String snippet() throws IOException {
    List<String> lines = Files.readAllLines(SOURCE, UTF_8);
    return imports() + "\n" + region(lines, KIND, "  ") + "\n" + region(lines, BODY, "    ");
  }

  private static String imports() {
    StringBuilder out = new StringBuilder();
    for (Class<?> type : IMPORTS) {
      out.append("import ").append(type.getName()).append(";\n");
    }
    return out.toString();
  }

  /** The lines between a marker pair, without their indentation or trailing blank lines. */
  private static String region(List<String> lines, String marker, String indent) {
    int begin = lines.indexOf(indent + "// " + marker + ": begin");
    int end = lines.indexOf(indent + "// " + marker + ": end");
    assertThat(begin).isNotNegative().isLessThan(end);
    while (lines.get(end - 1).isBlank()) {
      end--;
    }
    StringBuilder out = new StringBuilder();
    for (String line : lines.subList(begin + 1, end)) {
      out.append(line.startsWith(indent) ? line.substring(indent.length()) : line).append('\n');
    }
    return out.toString();
  }

  @Nested
  class The_quick_start {

    @Test
    void seals_and_opens_an_ssn() {
      assertThatCode(() -> quickStart(ConfigFixtures.secret(), UUID.randomUUID()))
          .doesNotThrowAnyException();
    }

    @Test
    void the_stored_value_refuses_to_open_for_another_customer() {
      var secret = ConfigFixtures.secret();
      var column = quickStart(secret, UUID.randomUUID());
      var bulla = Bulla.builder().key(KeyConfig.local("main", "main-2026", secret)).build();
      var opener = bulla.opener(SSN);
      var envelope = Envelope.fromText(column);
      var other = UUID.randomUUID();

      assertThatThrownBy(() -> opener.open(other, envelope)).isInstanceOf(RefusedException.class);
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
