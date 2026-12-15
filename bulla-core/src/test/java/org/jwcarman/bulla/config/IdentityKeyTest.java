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
class IdentityKeyTest {

  private static final byte[] PUBLIC = {1, 2, 3};
  private static final byte[] PRIVATE = {4, 5, 6};

  private static IdentityKey key() {
    return IdentityKey.signing("signer-1", "ML-DSA-65", PUBLIC, PRIVATE);
  }

  @Nested
  class Factories {

    @Test
    void signing_keeps_every_component() {
      var key = key();

      assertThat(key.sid()).isEqualTo("signer-1");
      assertThat(key.alg()).isEqualTo("ML-DSA-65");
      assertThat(key.publicKey()).containsExactly(PUBLIC);
      assertThat(key.privateKey()).get().isEqualTo(PRIVATE);
      assertThat(key.privateKeyRef()).isEmpty();
      assertThat(key.hasPrivateMaterial()).isTrue();
    }

    @Test
    void verifying_has_no_private_material() {
      var key = IdentityKey.verifying("signer-1", "ML-DSA-65", PUBLIC);

      assertThat(key.privateKey()).isEmpty();
      assertThat(key.privateKeyRef()).isEmpty();
      assertThat(key.hasPrivateMaterial()).isFalse();
    }

    @Test
    void held_keeps_the_private_key_ref() {
      var key = IdentityKey.held("signer-1", "ML-DSA-65", PUBLIC, "arn:aws:kms:x");

      assertThat(key.privateKey()).isEmpty();
      assertThat(key.privateKeyRef()).contains("arn:aws:kms:x");
      assertThat(key.hasPrivateMaterial()).isTrue();
    }

    @Test
    void accepts_any_alg_because_the_builder_checks_it_against_the_schemes() {
      var key = IdentityKey.verifying("s", "SLH-DSA-SHA2-128s", PUBLIC);

      assertThat(key.alg()).isEqualTo("SLH-DSA-SHA2-128s");
    }

    @Test
    void signing_refuses_a_null_private_key() {
      assertThatThrownBy(() -> IdentityKey.signing("s", "ML-DSA-65", PUBLIC, null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("privateKey");
    }

    @Test
    void held_refuses_a_null_reference() {
      assertThatThrownBy(() -> IdentityKey.held("s", "ML-DSA-65", PUBLIC, null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("privateKeyRef");
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 2, 3, 4})
    void refuses_a_null_component(int index) {
      var sid = index == 0 ? null : "signer-1";
      var alg = index == 1 ? null : "ML-DSA-65";
      var publicKey = index == 2 ? null : PUBLIC;
      var privateKey = index == 3 ? null : Optional.of(PRIVATE);
      var privateKeyRef = index == 4 ? null : Optional.<String>empty();

      assertThatThrownBy(() -> new IdentityKey(sid, alg, publicKey, privateKey, privateKeyRef))
          .isExactlyInstanceOf(NullPointerException.class);
    }
  }

  @Nested
  class Copies {

    @Test
    void the_keys_are_copied_in() {
      byte[] publicKey = {1, 2, 3};
      byte[] privateKey = {4, 5, 6};
      var key = IdentityKey.signing("s", "ML-DSA-65", publicKey, privateKey);

      publicKey[0] = 9;
      privateKey[0] = 9;

      assertThat(key.publicKey()).containsExactly(1, 2, 3);
      assertThat(key.privateKey()).get().isEqualTo(new byte[] {4, 5, 6});
    }

    @Test
    void the_keys_are_copied_out() {
      var key = key();

      key.publicKey()[0] = 9;
      key.privateKey().orElseThrow()[0] = 9;

      assertThat(key.publicKey()).containsExactly(PUBLIC);
      assertThat(key.privateKey()).get().isEqualTo(PRIVATE);
    }
  }

  @Nested
  class Equality {

    @Test
    void equal_contents_are_equal() {
      var copy = IdentityKey.signing("signer-1", "ML-DSA-65", PUBLIC.clone(), PRIVATE.clone());

      assertThat(copy).isEqualTo(key()).hasSameHashCodeAs(key());
    }

    static Stream<IdentityKey> differing() {
      return Stream.of(
          IdentityKey.signing("other", "ML-DSA-65", PUBLIC, PRIVATE),
          IdentityKey.signing("signer-1", "ML-DSA-44", PUBLIC, PRIVATE),
          IdentityKey.signing("signer-1", "ML-DSA-65", PRIVATE, PRIVATE),
          IdentityKey.signing("signer-1", "ML-DSA-65", PUBLIC, PUBLIC),
          IdentityKey.verifying("signer-1", "ML-DSA-65", PUBLIC),
          IdentityKey.held("signer-1", "ML-DSA-65", PUBLIC, "ref"));
    }

    @ParameterizedTest
    @MethodSource("differing")
    void any_differing_component_is_unequal(IdentityKey other) {
      assertThat(key()).isNotEqualTo(other);
    }

    @Test
    void the_private_key_is_left_out_of_the_hash_code() {
      var other = IdentityKey.signing("signer-1", "ML-DSA-65", PUBLIC, PUBLIC);
      var verifying = IdentityKey.verifying("signer-1", "ML-DSA-65", PUBLIC);

      assertThat(other).hasSameHashCodeAs(key()).hasSameHashCodeAs(verifying);
    }

    @Test
    void held_keys_that_differ_only_in_their_reference_are_unequal() {
      var held = IdentityKey.held("signer-1", "ML-DSA-65", PUBLIC, "ref");

      assertThat(held)
          .isEqualTo(IdentityKey.held("signer-1", "ML-DSA-65", PUBLIC, "ref"))
          .isNotEqualTo(IdentityKey.held("signer-1", "ML-DSA-65", PUBLIC, "other-ref"));
    }

    @Test
    void is_not_equal_to_another_type() {
      assertThat(key()).isNotEqualTo("signer-1");
    }
  }

  @Nested
  class To_string {

    @Test
    void omits_both_keys_and_the_reference() {
      var held = IdentityKey.held("signer-1", "ML-DSA-65", PUBLIC, "arn:aws:kms:secret-ref");

      assertThat(key()).hasToString("IdentityKey[sid=signer-1, alg=ML-DSA-65]");
      assertThat(held).hasToString("IdentityKey[sid=signer-1, alg=ML-DSA-65]");
    }
  }
}
