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

import java.security.SecureRandom;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.spi.AuthenticationException;
import org.jwcarman.bulla.spi.DataCipher;
import org.jwcarman.bulla.spi.SuiteHash;

/** The DataCipher contract, checked against the built-in ciphers, and the key-layer AEAD. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class DataCipherContractTest {

  private static final byte[] KEY = new byte[32];

  /** A random nonce, as the engine always uses: never a fixed one, even in a test. */
  private static final byte[] NONCE = randomNonce();

  private static final byte[] PLAIN = {1, 2, 3, 4, 5};
  private static final byte[] AAD = {9, 9};

  private static byte[] randomNonce() {
    byte[] nonce = new byte[12];
    new SecureRandom().nextBytes(nonce);
    return nonce;
  }

  private static Stream<DataCipher> ciphers() {
    return Stream.of(new Aes256GcmCipher(), Aes256GcmCipher.sha384(), new ChaCha20Poly1305Cipher());
  }

  private static byte[] flip(byte[] bytes, int index) {
    byte[] copy = bytes.clone();
    copy[index] ^= 1;
    return copy;
  }

  @Nested
  class Built_ins {

    static Stream<DataCipher> builtins() {
      return ciphers();
    }

    @Test
    void have_the_reserved_ids() {
      assertThat(ciphers().map(DataCipher::id))
          .containsExactly("AES-256-GCM-SHA256", "AES-256-GCM-SHA384", "ChaCha20-Poly1305-SHA256");
    }

    @Test
    void declare_the_hash_their_ids_name() {
      assertThat(ciphers().map(DataCipher::hash))
          .containsExactly(SuiteHash.SHA_256, SuiteHash.SHA_384, SuiteHash.SHA_256);
    }

    @ParameterizedTest
    @MethodSource("builtins")
    void have_a_32_byte_key_12_byte_nonce_and_16_byte_tag(DataCipher cipher) {
      assertThat(cipher.keyLength()).isEqualTo(32);
      assertThat(cipher.nonceLength()).isEqualTo(12);
      assertThat(cipher.tagLength()).isEqualTo(16);
    }

    @ParameterizedTest
    @MethodSource("builtins")
    void open_returns_what_seal_sealed(DataCipher cipher) throws AuthenticationException {
      byte[] sealed = cipher.seal(KEY, NONCE, PLAIN, AAD);

      assertThat(sealed).hasSize(PLAIN.length + 16);
      assertThat(cipher.open(KEY, NONCE, sealed, AAD)).isEqualTo(PLAIN);
    }

    @ParameterizedTest
    @MethodSource("builtins")
    void empty_plaintext_with_aad_round_trips(DataCipher cipher) throws AuthenticationException {
      byte[] sealed = cipher.seal(KEY, NONCE, new byte[0], AAD);

      assertThat(sealed).hasSize(16);
      assertThat(cipher.open(KEY, NONCE, sealed, AAD)).isEmpty();
    }

    @ParameterizedTest
    @MethodSource("builtins")
    void to_string_is_the_id(DataCipher cipher) {
      assertThat(cipher).hasToString(cipher.id());
    }
  }

  @Nested
  class Authentication_failures {

    static Stream<Arguments> tamperings() {
      return ciphers()
          .flatMap(cipher -> {
            byte[] sealed = seal(cipher);
            return Stream.of(
                Arguments.of(cipher, NONCE, flip(sealed, 0), AAD),
                Arguments.of(cipher, NONCE, flip(sealed, sealed.length - 1), AAD),
                Arguments.of(cipher, NONCE, sealed, flip(AAD, 0)),
                Arguments.of(cipher, flip(NONCE, 11), sealed, AAD),
                Arguments.of(cipher, NONCE, new byte[15], AAD),
                Arguments.of(cipher, NONCE, new byte[0], AAD));
          });
    }

    private static byte[] seal(DataCipher cipher) {
      return cipher.seal(KEY, NONCE, PLAIN, AAD);
    }

    @ParameterizedTest
    @MethodSource("tamperings")
    void throw_a_bare_authentication_exception(
        DataCipher cipher, byte[] nonce, byte[] ciphertext, byte[] aad) {
      assertThatThrownBy(() -> cipher.open(KEY, nonce, ciphertext, aad))
          .isExactlyInstanceOf(AuthenticationException.class)
          .hasNoCause()
          .message()
          .isNull();
    }

    @Test
    void the_exception_has_no_stack_trace() {
      assertThat(new AuthenticationException().getStackTrace()).isEmpty();
    }
  }

  @Nested
  class Argument_checks {

    static Stream<Arguments> wrongSizes() {
      return ciphers()
          .flatMap(cipher ->
              Stream.of(
                  Arguments.of(cipher, new byte[16], NONCE),
                  Arguments.of(cipher, KEY, new byte[8])));
    }

    @ParameterizedTest
    @MethodSource("wrongSizes")
    void seal_refuses_a_wrong_key_or_nonce_length(DataCipher cipher, byte[] key, byte[] nonce) {
      assertThatIllegalArgumentException().isThrownBy(() -> cipher.seal(key, nonce, PLAIN, AAD));
    }

    @ParameterizedTest
    @MethodSource("wrongSizes")
    void open_refuses_a_wrong_key_or_nonce_length(DataCipher cipher, byte[] key, byte[] nonce) {
      assertThatIllegalArgumentException().isThrownBy(() -> cipher.open(key, nonce, PLAIN, AAD));
    }
  }

  @Nested
  class Key_layer {

    @Test
    void is_aes_256_gcm() throws AuthenticationException {
      byte[] sealed = KeyLayerAead.seal(KEY, NONCE, PLAIN, AAD);

      assertThat(new Aes256GcmCipher().open(KEY, NONCE, sealed, AAD)).isEqualTo(PLAIN);
      assertThat(KeyLayerAead.open(KEY, NONCE, sealed, AAD)).isEqualTo(PLAIN);
    }

    @Test
    void an_authentication_failure_is_the_generic_open_failure() {
      byte[] sealed = flip(KeyLayerAead.seal(KEY, NONCE, PLAIN, AAD), 0);

      assertThatThrownBy(() -> KeyLayerAead.open(KEY, NONCE, sealed, AAD))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage("envelope could not be opened")
          .hasNoCause();
    }
  }
}
