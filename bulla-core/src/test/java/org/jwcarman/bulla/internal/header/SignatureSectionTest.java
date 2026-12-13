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
package org.jwcarman.bulla.internal.header;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.filled;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.internal.header.SignatureSection.Absent;
import org.jwcarman.bulla.internal.header.SignatureSection.Present;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SignatureSectionTest {

  private static Present present(String alg, String sid, byte[] salt, int encSigLength) {
    return new Present(alg, sid, salt, encSigLength);
  }

  private static Present base() {
    return present("ML-DSA-65", "s1", filled(32, 1), 4);
  }

  @Nested
  class Validation {

    @Test
    void null_alg_is_refused() {
      byte[] salt = filled(32, 1);
      assertThatNullPointerException().isThrownBy(() -> present(null, "s1", salt, 4));
    }

    @Test
    void null_sid_is_refused() {
      byte[] salt = filled(32, 1);
      assertThatNullPointerException().isThrownBy(() -> present("ML-DSA-65", null, salt, 4));
    }

    @Test
    void wrong_length_salt_is_refused() {
      byte[] salt = filled(31, 1);
      assertThatIllegalArgumentException()
          .isThrownBy(() -> present("ML-DSA-65", "s1", salt, 4))
          .withMessage("sigSalt must be 32 bytes");
    }

    @ParameterizedTest
    @ValueSource(ints = {-1, 65536})
    void an_enc_sig_length_outside_a_u16_is_refused(int length) {
      byte[] salt = filled(32, 1);
      assertThatIllegalArgumentException()
          .isThrownBy(() -> present("ML-DSA-65", "s1", salt, length))
          .withMessage("encSigLength must fit a u16");
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 65535})
    void an_enc_sig_length_at_either_u16_bound_is_kept(int length) {
      assertThat(present("ML-DSA-65", "s1", filled(32, 1), length).encSigLength())
          .isEqualTo(length);
    }
  }

  @Nested
  class Defensive_copies {

    @Test
    void the_salt_accessor_returns_a_copy() {
      Present present = base();

      present.sigSalt()[0] = 99;

      assertThat(present.sigSalt()).isEqualTo(filled(32, 1));
    }

    @Test
    void constructor_copies_the_salt() {
      byte[] salt = filled(32, 1);
      Present present = present("ML-DSA-65", "s1", salt, 4);

      salt[0] = 99;

      assertThat(present.sigSalt()).isEqualTo(filled(32, 1));
    }
  }

  @Nested
  class Equality {

    @Test
    void equal_content_is_equal_with_the_same_hash_code() {
      assertThat(base()).isEqualTo(base()).hasSameHashCodeAs(base()).isEqualTo(base());
    }

    @Test
    void a_different_alg_is_not_equal() {
      assertThat(base()).isNotEqualTo(present("X", "s1", filled(32, 1), 4));
    }

    @Test
    void a_different_sid_is_not_equal() {
      assertThat(base()).isNotEqualTo(present("ML-DSA-65", "s2", filled(32, 1), 4));
    }

    @Test
    void a_different_salt_is_not_equal() {
      assertThat(base()).isNotEqualTo(present("ML-DSA-65", "s1", filled(32, 9), 4));
    }

    @Test
    void a_different_signature_length_is_not_equal() {
      assertThat(base()).isNotEqualTo(present("ML-DSA-65", "s1", filled(32, 1), 5));
    }

    @Test
    void null_other_types_and_absent_are_not_equal() {
      assertThat(base()).isNotEqualTo(null).isNotEqualTo("Present").isNotEqualTo(new Absent());
    }
  }

  @Test
  void to_string_omits_the_salt_and_shows_the_signature_length() {
    assertThat(base()).hasToString("Present[sigAlg=ML-DSA-65, sid=s1, encSig=4 bytes]");
  }

  @Test
  void absent_sections_are_equal() {
    assertThat(new Absent()).isEqualTo(new Absent());
  }
}
