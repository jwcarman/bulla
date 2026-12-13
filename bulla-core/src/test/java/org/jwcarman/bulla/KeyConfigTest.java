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
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.internal.engine.Forbidden;
import org.jwcarman.bulla.internal.engine.Seal;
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
    assertThatThrownBy(construction).isInstanceOf(NullPointerException.class);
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

  @Test
  void seal_copies_its_keys() {
    var keys = new ArrayList<>(List.of(ConfigFixtures.local("a")));
    var seal = new Seal(Cipher.AES_256_GCM, 4096, keys, Optional.empty());
    keys.clear();

    assertThat(seal.keys()).hasSize(1);
  }

  @Test
  void forbidden_copies_its_sets() {
    var kids = new HashSet<>(Set.of("a"));
    var forbidden = new Forbidden(kids, Set.of(), Set.of(), Set.of());
    kids.clear();

    assertThat(forbidden.kids()).containsExactly("a");
  }
}
