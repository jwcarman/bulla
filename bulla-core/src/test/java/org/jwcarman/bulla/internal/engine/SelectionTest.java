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

import java.util.Arrays;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.ConfigFixtures;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.SignerConfig;
import org.jwcarman.bulla.internal.header.SignatureSection;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SelectionTest {

  private static final KeyConfig KEY = ConfigFixtures.local("a");

  private static Selection selection(byte fill) {
    byte[] dek = new byte[32];
    Arrays.fill(dek, fill);
    return new Selection(KEY, Optional.of("v1"), dek);
  }

  @Nested
  class The_data_key {

    @Test
    void is_handed_out_as_a_copy() {
      var selection = selection((byte) 7);

      selection.dek()[0] = 0;

      assertThat(selection.dek()).containsOnly(7);
    }

    @Test
    void is_wiped_on_close_but_a_copy_survives() {
      var selection = selection((byte) 7);
      var copy = selection.copy();

      selection.close();

      assertThat(copy.dek()).containsOnly(7);
    }

    static Stream<Arguments> uses() {
      return Stream.of(
          Arguments.of("dek", (Consumer<Selection>) Selection::dek),
          Arguments.of("copy", (Consumer<Selection>) Selection::copy),
          Arguments.of("keys", (Consumer<Selection>) s -> s.keys("AES-256-GCM", 32)),
          Arguments.of(
              "openSignature",
              (Consumer<Selection>)
                  s ->
                      s.openSignature(
                          new SignatureSection.Present(
                              "ML-DSA-44", "sid", new byte[32], new byte[17]))));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("uses")
    void every_use_after_close_throws_rather_than_use_a_zero_key(
        String name, Consumer<Selection> use) {
      var selection = selection((byte) 7);
      selection.close();

      assertThatThrownBy(() -> use.accept(selection))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("Selection is closed");
    }

    @Test
    void the_key_and_version_stay_readable_after_close() {
      var selection = selection((byte) 7);
      selection.close();

      assertThat(selection.key()).isEqualTo(KEY);
      assertThat(selection.keyVersion()).contains("v1");
    }
  }

  @Nested
  class Equality {

    @Test
    void equal_contents_are_equal_with_equal_hashes() {
      assertThat(selection((byte) 7))
          .isEqualTo(selection((byte) 7))
          .hasSameHashCodeAs(selection((byte) 7));
    }

    static Stream<Object> others() {
      return Stream.of(
          selection((byte) 8),
          new Selection(KEY, Optional.empty(), new byte[32]),
          new Selection(ConfigFixtures.local("b"), Optional.of("v1"), new byte[32]),
          "a");
    }

    @ParameterizedTest
    @MethodSource("others")
    void a_different_key_version_or_data_key_is_unequal(Object other) {
      assertThat(selection((byte) 0)).isNotEqualTo(other);
    }

    @Test
    void the_data_key_is_not_printed() {
      assertThat(selection((byte) 0x5A)).hasToString("Selection[key=a, keyVersion=Optional[v1]]");
    }
  }

  @Nested
  class Trusted_signer {

    @Test
    void prints_only_its_configuration() {
      var config = new SignerConfig("w", "w-sid", "ML-DSA-65", new byte[] {1}, Optional.empty());
      var signer = new TrustedSigner(config, 10, (message, signature) -> true, Optional.empty());

      assertThat(signer)
          .hasToString("TrustedSigner[SignerConfig[name=w, sid=w-sid, alg=ML-DSA-65]]");
      assertThat(signer.sid()).isEqualTo("w-sid");
      assertThat(signer.alg()).isEqualTo("ML-DSA-65");
    }
  }
}
