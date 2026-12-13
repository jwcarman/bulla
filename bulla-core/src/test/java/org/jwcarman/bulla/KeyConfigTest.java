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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.spi.KeySettings;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class KeyConfigTest {

  private static final KeySettings SETTINGS = KeySettings.of(Map.of());

  static Stream<Arguments> nullComponents() {
    return Stream.of(
        nullCase(
            "name",
            () ->
                new KeyConfig(
                    null, "A", "k", KeyState.ACTIVE, Optional.empty(), List.of(), SETTINGS)),
        nullCase(
            "alg",
            () ->
                new KeyConfig(
                    "a", null, "k", KeyState.ACTIVE, Optional.empty(), List.of(), SETTINGS)),
        nullCase(
            "kid",
            () ->
                new KeyConfig(
                    "a", "A", null, KeyState.ACTIVE, Optional.empty(), List.of(), SETTINGS)),
        nullCase(
            "state",
            () -> new KeyConfig("a", "A", "k", null, Optional.empty(), List.of(), SETTINGS)),
        nullCase(
            "signatures",
            () -> new KeyConfig("a", "A", "k", KeyState.ACTIVE, null, List.of(), SETTINGS)),
        nullCase(
            "equivalents",
            () -> new KeyConfig("a", "A", "k", KeyState.ACTIVE, Optional.empty(), null, SETTINGS)),
        nullCase(
            "settings",
            () ->
                new KeyConfig("a", "A", "k", KeyState.ACTIVE, Optional.empty(), List.of(), null)));
  }

  private static Arguments nullCase(String component, ThrowingCallable construction) {
    return Arguments.of(component, construction);
  }

  @ParameterizedTest
  @MethodSource("nullComponents")
  void a_null_component_is_refused(String component, ThrowingCallable construction) {
    assertThatThrownBy(construction).isInstanceOf(NullPointerException.class).hasMessage(component);
  }

  @Test
  void equivalents_are_copied() {
    var equivalents = new ArrayList<>(List.of("x"));
    var config =
        new KeyConfig(
            "a", "AWS-KMS", "k", KeyState.ACTIVE, Optional.empty(), equivalents, SETTINGS);
    equivalents.add("y");

    assertThat(config.equivalents()).containsExactly("x");
  }

  @ParameterizedTest
  @CsvSource({"AWS-KMS,true", "LOCAL-HKDF-SHA256,false", "ML-KEM-768,false"})
  void only_aws_keys_allow_equivalents(String alg, boolean allowed) {
    assertThat(config(alg, Optional.empty()).allowsEquivalents()).isEqualTo(allowed);
  }

  @ParameterizedTest
  @CsvSource({"ML-KEM-768,true", "ML-KEM-1024,true", "AWS-KMS,false", "LOCAL-HKDF-SHA256,false"})
  void mlkem_keys_are_recognised(String alg, boolean mlKem) {
    assertThat(config(alg, Optional.empty()).isMlKem()).isEqualTo(mlKem);
  }

  @ParameterizedTest
  @CsvSource({"ML-KEM-768,REQUIRED", "AWS-KMS,OPTIONAL", "LOCAL-HKDF-SHA256,OPTIONAL"})
  void signatures_default_by_algorithm(String alg, SignaturePolicy expected) {
    assertThat(config(alg, Optional.empty()).effectiveSignatures()).isEqualTo(expected);
  }

  @ParameterizedTest
  @EnumSource(SignaturePolicy.class)
  void an_explicit_signature_policy_wins(SignaturePolicy explicit) {
    assertThat(config("ML-KEM-768", Optional.of(explicit)).effectiveSignatures())
        .isEqualTo(explicit);
  }

  private static KeyConfig config(String alg, Optional<SignaturePolicy> signatures) {
    return new KeyConfig("a", alg, "k", KeyState.ACTIVE, signatures, List.of(), SETTINGS);
  }
}
