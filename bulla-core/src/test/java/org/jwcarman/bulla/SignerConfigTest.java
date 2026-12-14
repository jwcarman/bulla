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

import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SignerConfigTest {

  private static final byte[] PUBLIC = {1, 2, 3};
  private static final byte[] PRIVATE = {4, 5, 6};

  private static SignerConfig config() {
    return new SignerConfig("billing", "signer-1", "ML-DSA-65", PUBLIC, Optional.of(PRIVATE));
  }

  @Nested
  class Construction {

    @Test
    void keeps_every_component() {
      var config = config();

      assertThat(config.name()).isEqualTo("billing");
      assertThat(config.sid()).isEqualTo("signer-1");
      assertThat(config.alg()).isEqualTo("ML-DSA-65");
      assertThat(config.publicKey()).containsExactly(PUBLIC);
      assertThat(config.privateKey()).get().isEqualTo(PRIVATE);
    }

    @Test
    void accepts_any_alg_because_the_builder_checks_it_against_the_schemes() {
      var config = new SignerConfig("b", "s", "SLH-DSA-SHA2-128s", PUBLIC, Optional.empty());

      assertThat(config.alg()).isEqualTo("SLH-DSA-SHA2-128s");
    }

    @Test
    void accepts_a_verify_only_signer_without_a_private_key() {
      var config = new SignerConfig("billing", "signer-1", "ML-DSA-65", PUBLIC, Optional.empty());

      assertThat(config.privateKey()).isEmpty();
    }

    @Test
    void the_five_argument_form_has_no_private_key_ref() {
      assertThat(config().privateKeyRef()).isEmpty();
    }

    @Test
    void keeps_a_private_key_ref() {
      var config =
          new SignerConfig(
              "b", "s", "ML-DSA-65", PUBLIC, Optional.empty(), Optional.of("arn:aws:kms:x"));

      assertThat(config.privateKeyRef()).contains("arn:aws:kms:x");
    }

    @Test
    void refuses_a_null_private_key_ref() {
      var empty = Optional.<byte[]>empty();

      assertThatThrownBy(() -> new SignerConfig("b", "s", "ML-DSA-65", PUBLIC, empty, null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("privateKeyRef");
    }

    @Test
    void configs_differing_only_in_private_key_ref_are_not_equal() {
      var one = new SignerConfig("b", "s", "ML-DSA-65", PUBLIC, Optional.empty(), Optional.of("a"));
      var two = new SignerConfig("b", "s", "ML-DSA-65", PUBLIC, Optional.empty(), Optional.of("b"));

      assertThat(one).isNotEqualTo(two);
      assertThat(one)
          .isEqualTo(
              new SignerConfig("b", "s", "ML-DSA-65", PUBLIC, Optional.empty(), Optional.of("a")));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 2, 3, 4})
    void refuses_a_null_component(int index) {
      var name = index == 0 ? null : "billing";
      var sid = index == 1 ? null : "signer-1";
      var alg = index == 2 ? null : "ML-DSA-65";
      var publicKey = index == 3 ? null : PUBLIC;
      var privateKey = index == 4 ? null : Optional.of(PRIVATE);

      assertThatThrownBy(() -> new SignerConfig(name, sid, alg, publicKey, privateKey))
          .isExactlyInstanceOf(NullPointerException.class);
    }
  }

  @Nested
  class Copies {

    @Test
    void the_keys_are_copied_in() {
      byte[] publicKey = {1, 2, 3};
      byte[] privateKey = {4, 5, 6};
      var config = new SignerConfig("b", "s", "ML-DSA-65", publicKey, Optional.of(privateKey));

      publicKey[0] = 9;
      privateKey[0] = 9;

      assertThat(config.publicKey()).containsExactly(1, 2, 3);
      assertThat(config.privateKey()).get().isEqualTo(new byte[] {4, 5, 6});
    }

    @Test
    void the_keys_are_copied_out() {
      var config = config();

      config.publicKey()[0] = 9;
      config.privateKey().orElseThrow()[0] = 9;

      assertThat(config.publicKey()).containsExactly(PUBLIC);
      assertThat(config.privateKey()).get().isEqualTo(PRIVATE);
    }
  }

  @Nested
  class Equality {

    @Test
    void equal_contents_are_equal() {
      var copy =
          new SignerConfig(
              "billing", "signer-1", "ML-DSA-65", PUBLIC.clone(), Optional.of(PRIVATE.clone()));

      assertThat(copy).isEqualTo(config()).hasSameHashCodeAs(config());
    }

    static Stream<SignerConfig> differing() {
      return Stream.of(
          new SignerConfig("other", "signer-1", "ML-DSA-65", PUBLIC, Optional.of(PRIVATE)),
          new SignerConfig("billing", "other", "ML-DSA-65", PUBLIC, Optional.of(PRIVATE)),
          new SignerConfig("billing", "signer-1", "ML-DSA-44", PUBLIC, Optional.of(PRIVATE)),
          new SignerConfig("billing", "signer-1", "ML-DSA-65", PRIVATE, Optional.of(PRIVATE)),
          new SignerConfig("billing", "signer-1", "ML-DSA-65", PUBLIC, Optional.of(PUBLIC)),
          new SignerConfig("billing", "signer-1", "ML-DSA-65", PUBLIC, Optional.empty()));
    }

    @ParameterizedTest
    @MethodSource("differing")
    void any_differing_component_is_unequal(SignerConfig other) {
      assertThat(config()).isNotEqualTo(other);
    }

    @Test
    void the_private_key_is_left_out_of_the_hash_code() {
      var other = new SignerConfig("billing", "signer-1", "ML-DSA-65", PUBLIC, Optional.of(PUBLIC));
      var verifyOnly =
          new SignerConfig("billing", "signer-1", "ML-DSA-65", PUBLIC, Optional.empty());

      assertThat(other).hasSameHashCodeAs(config()).hasSameHashCodeAs(verifyOnly);
    }

    @Test
    void is_not_equal_to_another_type() {
      assertThat(config()).isNotEqualTo("billing");
    }
  }

  @Nested
  class To_string {

    @Test
    void omits_both_keys() {
      assertThat(config()).hasToString("SignerConfig[name=billing, sid=signer-1, alg=ML-DSA-65]");
    }
  }
}
