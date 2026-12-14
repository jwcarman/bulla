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
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.HiddenAlgorithm;
import org.jwcarman.bulla.spi.AuthenticationException;

/**
 * A primitive whose JCA service the provider lacks reports a configuration error naming the
 * service, never an authentication failure (spec section 8, startup validation; section 10,
 * exceptions).
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
@Isolated("HiddenAlgorithm changes the JVM-wide security provider list")
class MissingServiceTest {

  // Random, not zero-filled: a zero nonce constant reaching the cipher is what CodeQL's
  // java/static-initialization-vector query flags, even in a test.
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final byte[] KEY = random(32);
  private static final byte[] NONCE = random(12);
  private static final byte[] PLAIN = {1, 2, 3};
  private static final byte[] AAD = {4, 5};
  private static final String MISSING = " is not available from any installed security provider";
  private static final String CIPHER = "Cipher";
  private static final String CHACHA = "ChaCha20-Poly1305";
  private static final String AES_GCM = "AES/GCM/NoPadding";
  private static final String ML_KEM_768 = "ML-KEM-768";

  private static final ChaCha20Poly1305Cipher CHACHA20 = new ChaCha20Poly1305Cipher();
  private static final Aes256GcmCipher AES = new Aes256GcmCipher();
  private static final byte[] CHACHA_SEALED = CHACHA20.seal(KEY, NONCE, PLAIN, AAD);
  private static final byte[] AES_SEALED = AES.seal(KEY, NONCE, PLAIN, AAD);
  private static final PublicKey KEM_PUBLIC = kemPublicKey();
  private static final byte[] KEM_SPKI = KEM_PUBLIC.getEncoded();
  private static final Entropy ENTROPY = Entropy.secure();

  private static byte[] random(int length) {
    byte[] bytes = new byte[length];
    RANDOM.nextBytes(bytes);
    return bytes;
  }

  private static PublicKey kemPublicKey() {
    try {
      return KeyPairGenerator.getInstance(ML_KEM_768).generateKeyPair().getPublic();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static void assertMissing(String type, String algorithm, ThrowingCallable call) {
    try (var _ = HiddenAlgorithm.hide(type, algorithm)) {
      assertThatThrownBy(call)
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(type + " " + algorithm + MISSING)
          .hasCauseExactlyInstanceOf(NoSuchAlgorithmException.class);
    }
  }

  static Stream<Arguments> availabilityChecks() {
    return Stream.of(
        Arguments.of(CIPHER, AES_GCM, (ThrowingCallable) AES::checkAvailable),
        Arguments.of(CIPHER, CHACHA, (ThrowingCallable) CHACHA20::checkAvailable),
        Arguments.of(CIPHER, AES_GCM, (ThrowingCallable) KeyLayerAead::checkAvailable),
        Arguments.of(
            "KDF", "HKDF-SHA256", (ThrowingCallable) () -> Hkdf.checkAvailable(JcaHash.SHA_256)),
        Arguments.of(
            "Mac", "HmacSHA256", (ThrowingCallable) () -> Hmac.checkAvailable(JcaHash.SHA_256)),
        Arguments.of("MessageDigest", "SHA-256", (ThrowingCallable) Sha256::checkAvailable),
        Arguments.of("KEM", ML_KEM_768, (ThrowingCallable) () -> MlKem.checkAvailable(ML_KEM_768)),
        Arguments.of(
            "KeyFactory", ML_KEM_768, (ThrowingCallable) () -> MlKem.checkAvailable(ML_KEM_768)));
  }

  static Stream<Arguments> operations() {
    return Stream.of(
        Arguments.of(
            CIPHER, CHACHA, (ThrowingCallable) () -> CHACHA20.seal(KEY, NONCE, PLAIN, AAD)),
        Arguments.of(
            CIPHER, CHACHA, (ThrowingCallable) () -> CHACHA20.open(KEY, NONCE, CHACHA_SEALED, AAD)),
        Arguments.of(
            CIPHER, AES_GCM, (ThrowingCallable) () -> AES.open(KEY, NONCE, AES_SEALED, AAD)),
        Arguments.of(
            CIPHER,
            AES_GCM,
            (ThrowingCallable) () -> KeyLayerAead.open(KEY, NONCE, AES_SEALED, AAD)),
        Arguments.of(
            "KDF",
            "HKDF-SHA256",
            (ThrowingCallable) () -> Hkdf.derive(JcaHash.SHA_256, KEY, null, AAD, 32)),
        Arguments.of(
            "Mac", "HmacSHA256", (ThrowingCallable) () -> Hmac.mac(JcaHash.SHA_256, KEY, AAD)),
        Arguments.of("MessageDigest", "SHA-256", (ThrowingCallable) () -> Sha256.digest(AAD)),
        Arguments.of(
            "KeyFactory",
            ML_KEM_768,
            (ThrowingCallable) () -> MlKem.publicKey(ML_KEM_768, KEM_SPKI)),
        Arguments.of(
            "KEM",
            ML_KEM_768,
            (ThrowingCallable) () -> MlKem.encapsulate(ML_KEM_768, KEM_PUBLIC, ENTROPY)));
  }

  @Nested
  class Startup_checks {

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("org.jwcarman.bulla.internal.crypto.MissingServiceTest#availabilityChecks")
    void name_the_missing_service(String type, String algorithm, ThrowingCallable check) {
      assertMissing(type, algorithm, check);
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("org.jwcarman.bulla.internal.crypto.MissingServiceTest#availabilityChecks")
    void pass_when_the_service_is_present(String type, String algorithm, ThrowingCallable check) {
      assertThatCode(check).as(type + " " + algorithm).doesNotThrowAnyException();
    }

    @Test
    void another_cipher_missing_does_not_affect_aes_gcm() {
      try (var _ = HiddenAlgorithm.hide(CIPHER, CHACHA)) {
        assertThatCode(AES::checkAvailable).doesNotThrowAnyException();
      }
    }
  }

  @Nested
  class Operations {

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("org.jwcarman.bulla.internal.crypto.MissingServiceTest#operations")
    void report_a_missing_service_as_a_configuration_error(
        String type, String algorithm, ThrowingCallable operation) {
      assertMissing(type, algorithm, operation);
    }

    @Test
    void a_real_tag_mismatch_is_still_an_authentication_failure() {
      byte[] tampered = CHACHA_SEALED.clone();
      tampered[tampered.length - 1] ^= 1;

      assertThatThrownBy(() -> CHACHA20.open(KEY, NONCE, tampered, AAD))
          .isExactlyInstanceOf(AuthenticationException.class);
    }

    @Test
    void the_service_coming_back_opens_again() throws AuthenticationException {
      assertMissing(CIPHER, CHACHA, () -> CHACHA20.open(KEY, NONCE, CHACHA_SEALED, AAD));

      assertThat(CHACHA20.open(KEY, NONCE, CHACHA_SEALED, AAD)).isEqualTo(PLAIN);
    }
  }
}
