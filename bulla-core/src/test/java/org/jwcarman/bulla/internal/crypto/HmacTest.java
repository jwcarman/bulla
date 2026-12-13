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
import org.jwcarman.bulla.internal.format.Utf8;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class HmacTest {

  @Nested
  class Rfc_4231 {

    @Test
    void test_case_1_matches() {
      byte[] key = Hex.decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
      byte[] data = Utf8.encode("Hi There");

      assertThat(Hex.encode(Hmac.mac(SuiteHash.SHA_256, key, data)))
          .isEqualTo("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    }

    @Test
    void test_case_2_matches() {
      byte[] key = Utf8.encode("Jefe");
      byte[] data = Utf8.encode("what do ya want for nothing?");

      assertThat(Hex.encode(Hmac.mac(SuiteHash.SHA_256, key, data)))
          .isEqualTo("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    @Test
    void test_case_2_matches_for_sha_384() {
      byte[] key = Utf8.encode("Jefe");
      byte[] data = Utf8.encode("what do ya want for nothing?");

      assertThat(Hex.encode(Hmac.mac(SuiteHash.SHA_384, key, data)))
          .isEqualTo(
              "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47"
                  + "e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649");
    }
  }

  @Nested
  class Parts {

    @Test
    void several_parts_equal_their_concatenation() {
      byte[] key = Utf8.encode("Jefe");

      assertThat(
              Hmac.mac(
                  SuiteHash.SHA_256,
                  key,
                  Utf8.encode("what do ya "),
                  Utf8.encode("want for nothing?")))
          .isEqualTo(Hmac.mac(SuiteHash.SHA_256, key, Utf8.encode("what do ya want for nothing?")));
    }

    @Test
    void no_parts_is_the_mac_of_empty_input() {
      byte[] key = Utf8.encode("Jefe");

      assertThat(Hmac.mac(SuiteHash.SHA_256, key))
          .isEqualTo(Hmac.mac(SuiteHash.SHA_256, key, new byte[0]))
          .hasSize(32);
    }
  }
}
