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

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.arguments;

import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/** Output helpers. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class TextTest {

  /** Builds a string from its code points, so that this source stays ASCII. */
  private static String of(String before, int codePoint, String after) {
    return before + Character.toString(codePoint) + after;
  }

  static Stream<Arguments> unsafeText() {
    return Stream.of(
        arguments("plain text", "plain text"),
        arguments("back\\slash", "back\\\\slash"),
        arguments(of("esc", 0x1B, "[31m"), "esc\\u001B[31m"),
        arguments(of("bidi", 0x202E, "override"), "bidi\\u202Eoverride"),
        arguments(of("line", 0x2028, "separator"), "line\\u2028separator"),
        arguments(of("private", 0xF0000, "plane"), "private\\u{F0000}plane"),
        arguments(of("unassigned", 0x0378, ""), "unassigned\\u0378"),
        arguments(of("caf", 0xE9, ""), of("caf", 0xE9, "")));
  }

  @ParameterizedTest
  @MethodSource("unsafeText")
  void safe_escapes_what_must_not_reach_a_terminal(String raw, String printed) {
    assertThat(Text.safe(raw)).isEqualTo(printed);
  }

  @Test
  void numbers_and_counts_read_the_same_in_every_locale() {
    assertThat(Text.number(1_048_576)).isEqualTo("1,048,576");
    assertThat(Text.count(1, "record")).isEqualTo("1 record");
    assertThat(Text.count(0, "record")).isEqualTo("0 records");
  }

  @Test
  void table_pads_every_column_but_the_last() {
    var lines = Text.table(List.of(List.of("a", "bb", "c"), List.of("ccc", "d", "")));

    assertThat(lines).containsExactly("a    bb  c", "ccc  d");
  }

  @Test
  void table_of_nothing_is_nothing() {
    assertThat(Text.table(List.of())).isEmpty();
  }

  @Test
  void paint_wraps_text_in_ansi_codes_only_when_colour_is_on() {
    assertThat(Paint.PLAIN.red("x")).isEqualTo("x");
    assertThat(Paint.COLOR.red("x")).isEqualTo("\u001b[31mx\u001b[0m");
    assertThat(Paint.COLOR.green("x")).contains("[32m");
    assertThat(Paint.COLOR.yellow("x")).contains("[33m");
    assertThat(Paint.COLOR.cyan("x")).contains("[36m");
    assertThat(Paint.COLOR.bold("x")).contains("[1m");
    assertThat(Paint.COLOR.faint("x")).contains("[2m");
  }

  @Test
  void an_algorithm_nobody_here_knows_is_unknown() {
    var facts = AlgorithmFacts.of("SOMETHING-NEW");

    assertThat(facts.primitive()).isEqualTo("unknown");
    assertThat(facts.badge()).isEqualTo("unknown");
    assertThat(facts.quantumLevel()).isNull();
  }

  @Test
  void a_256_bit_symmetric_algorithm_is_symmetric_not_classical() {
    for (String id :
        List.of(
            "LOCAL-HKDF-SHA256", "AES-256-GCM-SHA256", "ChaCha20-Poly1305-SHA256", "HKDF-SHA256")) {
      assertThat(AlgorithmFacts.of(id).kind()).as(id).isEqualTo(AlgorithmFacts.Kind.SYMMETRIC);
      assertThat(AlgorithmFacts.of(id).note()).as(id).startsWith("symmetric: ");
    }
    assertThat(AlgorithmFacts.of("ML-KEM-768-SHA256").badge()).isEqualTo("post-quantum");
    assertThat(AlgorithmFacts.of("ML-DSA-44").note()).isEqualTo("post-quantum: NIST category 2");
  }

  @Test
  void the_drawing_paints_quantum_safe_badges_green_and_classical_ones_yellow() {
    assertThat(EnvelopeDrawing.badgePaint(Paint.COLOR, "post-quantum").apply("x"))
        .isEqualTo(Paint.COLOR.green("x"));
    assertThat(EnvelopeDrawing.badgePaint(Paint.COLOR, "symmetric").apply("x"))
        .isEqualTo(Paint.COLOR.green("x"));
    assertThat(EnvelopeDrawing.badgePaint(Paint.COLOR, "classical").apply("x"))
        .isEqualTo(Paint.COLOR.yellow("x"));
    assertThat(EnvelopeDrawing.badgePaint(Paint.COLOR, "unknown").apply("x")).isEqualTo("x");
  }

  @Test
  void pronouns_agree_with_the_count() {
    assertThat(Text.them(1)).isEqualTo("it");
    assertThat(Text.them(3)).isEqualTo("them");
  }
}
