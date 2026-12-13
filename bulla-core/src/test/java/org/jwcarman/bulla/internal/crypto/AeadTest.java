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
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.jwcarman.bulla.Cipher;
import org.jwcarman.bulla.EnvelopeOpenException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class AeadTest {

  private final byte[] key = new byte[32];
  private final byte[] nonce = new byte[12];
  private final byte[] plain = {1, 2, 3, 4, 5};
  private final byte[] aad = {9, 9};

  @Nested
  class Round_trip {

    @ParameterizedTest
    @EnumSource(Cipher.class)
    void opens_what_was_sealed(Cipher cipher) {
      byte[] sealed = Aead.seal(cipher, key, nonce, plain, aad);
      assertThat(sealed).hasSize(plain.length + 16);
      assertThat(Aead.open(cipher, key, nonce, sealed, aad)).isEqualTo(plain);
    }
  }

  @Nested
  class Tampering {

    @Test
    void aes_gcm_detects_aad_change() {
      byte[] sealed = Aead.seal(Cipher.AES_256_GCM, key, nonce, plain, aad);
      assertThatThrownBy(() -> Aead.open(Cipher.AES_256_GCM, key, nonce, sealed, new byte[] {9}))
          .isInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void chacha_detects_tag_flip() {
      byte[] sealed = Aead.seal(Cipher.CHACHA20_POLY1305, key, nonce, plain, aad);
      sealed[sealed.length - 1] ^= 1;
      assertThatThrownBy(() -> Aead.open(Cipher.CHACHA20_POLY1305, key, nonce, sealed, aad))
          .isInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void open_failure_has_fixed_message_and_no_cause() {
      byte[] sealed = Aead.seal(Cipher.AES_256_GCM, key, nonce, plain, aad);
      sealed[0] ^= 1;
      assertThatThrownBy(() -> Aead.open(Cipher.AES_256_GCM, key, nonce, sealed, aad))
          .isInstanceOf(EnvelopeOpenException.class)
          .hasMessage("envelope could not be opened")
          .hasNoCause();
    }
  }

  @Nested
  class Argument_checks {

    @Test
    void rejects_short_key() {
      assertThatIllegalArgumentException()
          .isThrownBy(() -> Aead.seal(Cipher.AES_256_GCM, new byte[16], nonce, plain, aad));
    }

    @Test
    void rejects_wrong_nonce_length() {
      assertThatIllegalArgumentException()
          .isThrownBy(() -> Aead.seal(Cipher.AES_256_GCM, key, new byte[8], plain, aad));
    }
  }
}
