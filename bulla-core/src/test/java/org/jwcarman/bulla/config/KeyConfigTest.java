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
package org.jwcarman.bulla.config;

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
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.error.ConfigurationException;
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
            "a",
            "AWS-KMS-AES-256-GCM-SHA256",
            "k",
            KeyState.ACTIVE,
            Optional.empty(),
            equivalents,
            SETTINGS);
    equivalents.add("y");

    assertThat(config.equivalents()).containsExactly("x");
  }

  @Nested
  class Factories {

    @Test
    void local_builds_an_active_local_key_with_the_default_policy() {
      var key = KeyConfig.local("main", "main-2026", "c2VjcmV0");

      assertThat(key.alg()).isEqualTo(KeyAlgs.LOCAL_HKDF_SHA256);
      assertThat(key.kid()).isEqualTo("main-2026");
      assertThat(key.state()).isEqualTo(KeyState.ACTIVE);
      assertThat(key.signatures()).isEmpty();
      assertThat(key.equivalents()).isEmpty();
      assertThat(key.settings().require("secret")).isEqualTo("c2VjcmV0");
    }

    @Test
    void local_with_an_alg_builds_a_local_key_of_that_suite() {
      var key = KeyConfig.local("main", KeyAlgs.LOCAL_HKDF_SHA384, "main-2026", "c2VjcmV0");

      assertThat(key.alg()).isEqualTo(KeyAlgs.LOCAL_HKDF_SHA384);
      assertThat(key.kid()).isEqualTo("main-2026");
      assertThat(key.state()).isEqualTo(KeyState.ACTIVE);
      assertThat(key.signatures()).isEmpty();
      assertThat(key.settings().require("secret")).isEqualTo("c2VjcmV0");
    }

    @Test
    void ml_kem_holds_both_keys() {
      var key = KeyConfig.mlKem("kem", KeyAlgs.ML_KEM_768, "kem-1", "cHVi", "cHJpdg==");

      assertThat(key.alg()).isEqualTo(KeyAlgs.ML_KEM_768);
      assertThat(key.settings().names()).containsExactly("private-key", "public-key");
      assertThat(key.settings().require("public-key")).isEqualTo("cHVi");
      assertThat(key.settings().require("private-key")).isEqualTo("cHJpdg==");
    }

    @Test
    void a_held_ml_kem_key_names_its_private_key_by_reference() {
      var key = KeyConfig.mlKemHeld("kem", KeyAlgs.ML_KEM_768, "kem-1", "cHVi", "arn:x");

      assertThat(key.settings().names()).containsExactly("private-key-ref", "public-key");
      assertThat(key.settings().require("private-key-ref")).isEqualTo("arn:x");
      assertThat(key.state()).isEqualTo(KeyState.ACTIVE);
    }

    @Test
    void a_writer_only_ml_kem_key_has_no_private_key() {
      var key = KeyConfig.mlKemWriterOnly("kem", KeyAlgs.ML_KEM_1024, "kem-1", "cHVi");

      assertThat(key.settings().names()).containsExactly("public-key");
      assertThat(key.state()).isEqualTo(KeyState.ACTIVE);
    }

    static Stream<Arguments> missingKeys() {
      return Stream.of(
          Arguments.of("secret", (ThrowingCallable) () -> KeyConfig.local("k", "kid", null)),
          Arguments.of(
              "secret",
              (ThrowingCallable)
                  () -> KeyConfig.local("k", KeyAlgs.LOCAL_HKDF_SHA384, "kid", null)),
          Arguments.of(
              "public-key",
              (ThrowingCallable)
                  () -> KeyConfig.mlKem("k", KeyAlgs.ML_KEM_768, "kid", null, "cHJpdg==")),
          Arguments.of(
              "private-key",
              (ThrowingCallable)
                  () -> KeyConfig.mlKem("k", KeyAlgs.ML_KEM_768, "kid", "cHVi", null)),
          Arguments.of(
              "public-key",
              (ThrowingCallable)
                  () -> KeyConfig.mlKemHeld("k", KeyAlgs.ML_KEM_768, "kid", null, "arn:x")),
          Arguments.of(
              "private-key-ref",
              (ThrowingCallable)
                  () -> KeyConfig.mlKemHeld("k", KeyAlgs.ML_KEM_768, "kid", "cHVi", null)),
          Arguments.of(
              "public-key",
              (ThrowingCallable)
                  () -> KeyConfig.mlKemWriterOnly("k", KeyAlgs.ML_KEM_768, "kid", null)));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("missingKeys")
    void a_null_key_is_refused_naming_the_entry_and_setting(
        String setting, ThrowingCallable factory) {
      assertThatThrownBy(factory)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("key 'k': " + setting + " is required");
    }

    @Test
    void a_null_name_is_refused() {
      assertThatThrownBy(() -> KeyConfig.local(null, "kid", null))
          .isInstanceOf(NullPointerException.class)
          .hasMessage("name");
    }

    @Test
    void with_state_and_with_signatures_change_only_that_component() {
      var key = KeyConfig.local("main", "main-2026", "c2VjcmV0");

      var retired = key.withState(KeyState.DECRYPT_ONLY);
      var strict = key.withSignatures(SignaturePolicy.REQUIRED);

      assertThat(retired)
          .isEqualTo(
              new KeyConfig(
                  "main",
                  KeyAlgs.LOCAL_HKDF_SHA256,
                  "main-2026",
                  KeyState.DECRYPT_ONLY,
                  Optional.empty(),
                  List.of(),
                  key.settings()));
      assertThat(strict.signatures()).contains(SignaturePolicy.REQUIRED);
      assertThat(strict.state()).isEqualTo(KeyState.ACTIVE);
    }

    @Test
    void with_signatures_refuses_null() {
      var key = KeyConfig.local("main", "main-2026", "c2VjcmV0");

      assertThatThrownBy(() -> key.withSignatures(null))
          .isInstanceOf(NullPointerException.class)
          .hasMessage("policy");
    }
  }
}
