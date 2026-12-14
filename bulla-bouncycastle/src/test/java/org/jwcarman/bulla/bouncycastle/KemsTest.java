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
package org.jwcarman.bulla.bouncycastle;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.function.Supplier;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.BullaConfigurationException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class KemsTest {

  /** SHA-256 of the three bytes {@code abc}. */
  private static final String ABC_SHA256 =
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

  @Nested
  class Bouncy_castle_check {

    @Test
    void passes_when_the_known_answer_matches() {
      assertThatCode(() -> Kems.requireBouncyCastle(() -> new byte[] {'a', 'b', 'c'}, ABC_SHA256))
          .doesNotThrowAnyException();
    }

    @Test
    void names_the_bouncy_castle_it_needs_when_the_known_answer_differs() {
      assertThatThrownBy(() -> Kems.requireBouncyCastle(() -> new byte[] {'a', 'b'}, ABC_SHA256))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("needs bcprov-jdk18on 1.87 or later");
    }

    @Test
    void names_the_bouncy_castle_it_needs_when_a_method_is_missing() {
      Supplier<byte[]> olderBouncyCastle =
          () -> {
            throw new NoSuchMethodError("getPublicKeyParameters");
          };

      assertThatThrownBy(() -> Kems.requireBouncyCastle(olderBouncyCastle, ABC_SHA256))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("needs bcprov-jdk18on 1.87 or later");
    }

    @Test
    void names_the_bouncy_castle_it_needs_when_the_seed_is_refused() {
      Supplier<byte[]> olderBouncyCastle =
          () -> {
            throw new IllegalArgumentException("'sk' has invalid length");
          };

      assertThatThrownBy(() -> Kems.requireBouncyCastle(olderBouncyCastle, ABC_SHA256))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("needs bcprov-jdk18on 1.87 or later");
    }
  }
}
