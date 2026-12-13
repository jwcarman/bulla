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
package org.jwcarman.bulla.internal.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.internal.format.Hex;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class HkdfTest {

  @Nested
  class Rfc_5869 {

    @Test
    void test_case_1_matches() {
      byte[] ikm = Hex.decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
      byte[] salt = Hex.decode("000102030405060708090a0b0c");
      byte[] info = Hex.decode("f0f1f2f3f4f5f6f7f8f9");
      assertThat(Hex.encode(Hkdf.derive(JcaHash.SHA_256, ikm, salt, info, 42)))
          .isEqualTo(
              "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    }

    @Test
    void test_case_3_with_no_salt_matches() {
      byte[] ikm = Hex.decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
      assertThat(Hex.encode(Hkdf.derive(JcaHash.SHA_256, ikm, null, new byte[0], 42)))
          .isEqualTo(
              "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
    }
  }

  @Nested
  class Salt_handling {

    @Test
    void no_salt_equals_32_zero_bytes() {
      byte[] ikm = new byte[32];
      byte[] info = {1, 2, 3};
      assertThat(Hkdf.derive(JcaHash.SHA_256, ikm, null, info, 32))
          .isEqualTo(Hkdf.derive(JcaHash.SHA_256, ikm, new byte[32], info, 32));
    }

    @Test
    void salt_of_32_bytes_and_33_bytes_ending_00_derive_the_same_key() {
      byte[] ikm = new byte[32];
      byte[] info = {1};
      byte[] s32 = new byte[32];
      s32[0] = 7;
      byte[] s33 = new byte[33];
      s33[0] = 7;
      assertThat(Hkdf.derive(JcaHash.SHA_256, ikm, s32, info, 32))
          .isEqualTo(Hkdf.derive(JcaHash.SHA_256, ikm, s33, info, 32));
    }
  }
}
