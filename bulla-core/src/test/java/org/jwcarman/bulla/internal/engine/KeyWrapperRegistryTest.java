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
package org.jwcarman.bulla.internal.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.ServiceConfigurationError;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.StubKeyWrapper;
import org.jwcarman.bulla.spi.KeyWrapper;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class KeyWrapperRegistryTest {

  @ParameterizedTest
  @ValueSource(strings = {"LOCAL-HKDF-SHA256", "ML-KEM-768", "ML-KEM-1024"})
  void the_core_wrappers_are_discovered(String alg) {
    var registry = KeyWrapperRegistry.load(List.of());

    assertThat(registry.forAlg(alg)).hasValueSatisfying(w -> assertThat(w.alg()).isEqualTo(alg));
  }

  @Test
  void an_algorithm_nobody_provides_is_absent() {
    assertThat(KeyWrapperRegistry.load(List.of()).forAlg("AWS-KMS")).isEmpty();
  }

  @Test
  void an_explicit_wrapper_adds_an_algorithm() {
    var stub = new StubKeyWrapper("AWS-KMS");

    assertThat(KeyWrapperRegistry.load(List.of(stub)).forAlg("AWS-KMS")).containsSame(stub);
  }

  @Test
  void an_explicit_wrapper_overrides_a_discovered_one() {
    var stub = new StubKeyWrapper("ML-KEM-768");
    var registry = KeyWrapperRegistry.load(List.of(stub));

    assertThat(registry.forAlg("ML-KEM-768")).containsSame(stub);
    assertThat(registry.forAlg("ML-KEM-1024")).isPresent();
  }

  @Test
  void the_later_of_two_explicit_wrappers_wins() {
    var first = new StubKeyWrapper("X");
    var second = new StubKeyWrapper("X");

    assertThat(KeyWrapperRegistry.load(List.of(first, second)).forAlg("X")).containsSame(second);
  }

  @ParameterizedTest
  @CsvSource({"AWS-KMS,bulla-aws-kms", "OPENBAO-TRANSIT,bulla-openbao"})
  void future_modules_are_named(String alg, String module) {
    assertThat(KeyWrapperRegistry.moduleFor(alg)).contains(module);
  }

  @Test
  void a_core_or_unknown_algorithm_has_no_module() {
    assertThat(KeyWrapperRegistry.moduleFor("LOCAL-HKDF-SHA256")).isEmpty();
  }

  @Test
  void two_discovered_wrappers_for_one_alg_are_refused_naming_the_alg() {
    var discovered = List.<KeyWrapper>of(new StubKeyWrapper("X"), new StubKeyWrapper("X"));
    var explicit = List.<KeyWrapper>of();

    assertThatThrownBy(() -> KeyWrapperRegistry.of(discovered, explicit))
        .isExactlyInstanceOf(BullaConfigurationException.class)
        .hasMessageContaining("alg X");
  }

  @Test
  void an_explicit_wrapper_settles_a_duplicate_discovery() {
    var discovered = List.<KeyWrapper>of(new StubKeyWrapper("X"), new StubKeyWrapper("X"));
    var chosen = new StubKeyWrapper("X");

    var registry = KeyWrapperRegistry.of(discovered, List.of(chosen));

    assertThat(registry.forAlg("X")).containsSame(chosen);
  }

  @Test
  void a_loader_failure_is_reported_without_its_message() {
    Iterable<KeyWrapper> failing =
        () -> {
          throw new ServiceConfigurationError("LEAKED-VALUE");
        };
    var explicit = List.<KeyWrapper>of();

    assertThatThrownBy(() -> KeyWrapperRegistry.of(failing, explicit))
        .isExactlyInstanceOf(BullaConfigurationException.class)
        .hasMessage("a key wrapper could not be loaded")
        .hasNoCause();
  }
}
