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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.spi.AuthenticationException;
import org.jwcarman.bulla.spi.DataCipher;
import org.jwcarman.bulla.spi.SuiteHash;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class CheckedCipherTest {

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

  /** A cipher whose seal and open results are scripted, and which records what it was passed. */
  private static final class Scripted implements DataCipher {

    private final UnaryOperator<byte[]> seal;
    private final UnaryOperator<byte[]> open;
    private final List<byte[]> keysSeen = new ArrayList<>();
    private Runnable availability = () -> {};

    Scripted(UnaryOperator<byte[]> seal, UnaryOperator<byte[]> open) {
      this.seal = seal;
      this.open = open;
    }

    @Override
    public void checkAvailable() {
      availability.run();
    }

    @Override
    public String id() {
      return "SCRIPTED";
    }

    @Override
    public SuiteHash hash() {

      return SuiteHash.SHA_256;
    }

    @Override
    public int keyLength() {
      return 32;
    }

    @Override
    public int nonceLength() {
      return 12;
    }

    @Override
    public int tagLength() {
      return 16;
    }

    @Override
    public byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
      keysSeen.add(key);
      byte[] result = seal.apply(plaintext);
      key[0] = 1;
      nonce[0] = 1;
      plaintext[0] = 0;
      aad[0] = 0;
      return result;
    }

    @Override
    public byte[] open(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad)
        throws AuthenticationException {
      keysSeen.add(key);
      if (ciphertext.length == 0) {
        throw new AuthenticationException();
      }
      return open.apply(ciphertext);
    }
  }

  private static byte[] padded(byte[] plain) {
    return new byte[plain.length + 16];
  }

  private static byte[] unpadded(byte[] sealed) {
    return new byte[sealed.length - 16];
  }

  private static UnaryOperator<byte[]> constant(byte[] value) {
    return _ -> value;
  }

  private static UnaryOperator<byte[]> throwing() {
    return _ -> {
      throw new IllegalStateException("boom");
    };
  }

  @Nested
  class Lengths {

    @Test
    void are_read_once_and_reported() {
      var checked =
          new CheckedCipher(new Scripted(UnaryOperator.identity(), UnaryOperator.identity()));

      assertThat(checked.id()).isEqualTo("SCRIPTED");
      assertThat(checked.keyLength()).isEqualTo(32);
      assertThat(checked.nonceLength()).isEqualTo(12);
      assertThat(checked.tagLength()).isEqualTo(16);
      assertThat(checked).hasToString("CheckedCipher[SCRIPTED]");
    }
  }

  @Nested
  class Seal {

    @Test
    void passes_copies_and_wipes_its_key_copy() {
      var cipher = new Scripted(CheckedCipherTest::padded, UnaryOperator.identity());
      var checked = new CheckedCipher(cipher);
      byte[] key = {7, 7, 7};
      byte[] nonce = NONCE.clone();
      byte[] plain = PLAIN.clone();
      byte[] aad = AAD.clone();

      checked.seal(key, nonce, plain, aad);

      assertThat(key).containsExactly(7, 7, 7);
      assertThat(nonce).isEqualTo(NONCE);
      assertThat(plain).isEqualTo(PLAIN);
      assertThat(aad).isEqualTo(AAD);
      assertThat(cipher.keysSeen).singleElement().isEqualTo(new byte[3]);
    }

    static Stream<Arguments> badResults() {
      return Stream.of(
          Arguments.of(constant(null)),
          Arguments.of(constant(new byte[20])),
          Arguments.of(constant(new byte[22])));
    }

    @ParameterizedTest
    @MethodSource("badResults")
    void a_null_or_wrong_length_result_is_an_illegal_state(UnaryOperator<byte[]> result) {
      var checked = new CheckedCipher(new Scripted(result, UnaryOperator.identity()));

      assertThatThrownBy(() -> checked.seal(KEY, NONCE, PLAIN, AAD))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("data cipher SCRIPTED returned the wrong length")
          .hasNoCause();
    }
  }

  @Nested
  class Open {

    @Test
    void returns_a_right_length_result_and_wipes_its_key_copy() {
      var cipher = new Scripted(UnaryOperator.identity(), CheckedCipherTest::unpadded);
      var checked = new CheckedCipher(cipher);

      assertThat(checked.open(new byte[] {5, 5}, NONCE, new byte[21], AAD)).hasSize(5);
      assertThat(cipher.keysSeen).singleElement().isEqualTo(new byte[2]);
    }

    static Stream<Arguments> failures() {
      return Stream.of(
          Arguments.of(constant(null), new byte[21]),
          Arguments.of(constant(new byte[4]), new byte[21]),
          Arguments.of(constant(new byte[6]), new byte[21]),
          Arguments.of(throwing(), new byte[21]),
          Arguments.of(UnaryOperator.identity(), new byte[0]));
    }

    @ParameterizedTest
    @MethodSource("failures")
    void any_failure_is_the_generic_open_failure(UnaryOperator<byte[]> result, byte[] input) {
      var checked = new CheckedCipher(new Scripted(UnaryOperator.identity(), result));

      assertThatThrownBy(() -> checked.open(KEY, NONCE, input, AAD))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage("envelope could not be opened")
          .hasNoCause();
    }

    private static Scripted missingOnOpen() {
      return new Scripted(
          UnaryOperator.identity(),
          _ -> {
            throw new ConfigurationException("open says: missing");
          });
    }

    @Test
    void a_missing_algorithm_that_its_check_confirms_is_the_check_s_configuration_error() {
      var confirmed = new ConfigurationException("Cipher TOY is not available");
      var cipher = missingOnOpen();
      cipher.availability =
          () -> {
            throw confirmed;
          };
      var checked = new CheckedCipher(cipher);
      byte[] input = new byte[21];

      assertThatThrownBy(() -> checked.open(KEY, NONCE, input, AAD)).isSameAs(confirmed);
    }

    @ParameterizedTest
    @MethodSource("checks")
    void a_configuration_error_its_check_does_not_confirm_is_the_generic_failure(Runnable check) {
      var cipher = missingOnOpen();
      cipher.availability = check;
      var checked = new CheckedCipher(cipher);
      byte[] input = new byte[21];

      assertThatThrownBy(() -> checked.open(KEY, NONCE, input, AAD))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage("envelope could not be opened")
          .hasNoCause();
    }

    static Stream<Runnable> checks() {
      return Stream.of(
          () -> {},
          () -> {
            throw new IllegalStateException("not a configuration error");
          });
    }
  }
}
