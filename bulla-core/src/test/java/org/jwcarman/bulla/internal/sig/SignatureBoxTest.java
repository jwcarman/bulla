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
package org.jwcarman.bulla.internal.sig;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.params.provider.Arguments.argumentSet;

import java.util.Arrays;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.internal.crypto.Hkdf;
import org.jwcarman.bulla.internal.crypto.SuiteHash;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Hex;
import org.jwcarman.bulla.internal.format.Labels;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SignatureBoxTest {

  private static final String SIG_ALG = "ML-DSA-65";
  private static final String SID = "signer-1";
  private static final String KNOWN_BOX =
      "ef4d655dcc0eb6e059e2ef8fbb9f4cef8464ff657011f2232c6eb7ba603e95d0"
          + "2676aeed5378ba699669e41fd37a02fd059f401940509342953351f15bd7495b";

  private static byte[] seq(int start, int length) {
    byte[] bytes = new byte[length];
    for (int i = 0; i < length; i++) {
      bytes[i] = (byte) (start + i);
    }
    return bytes;
  }

  private final byte[] dek = seq(0x40, 32);
  private final byte[] salt = seq(0x80, 32);
  private final byte[] sig = seq(0, 48);

  private static void assertOpenFails(SignatureBox box, byte[] encSig) {
    assertThatThrownBy(() -> box.open(encSig))
        .isExactlyInstanceOf(EnvelopeOpenException.class)
        .hasMessage("envelope could not be opened")
        .hasNoCause();
  }

  private SignatureBox box() {
    return new SignatureBox(SuiteHash.SHA_256, dek, salt, SIG_ALG, SID);
  }

  @Nested
  class Known_answers {

    @Test
    void sig_key_matches_the_independently_computed_value() {
      assertThat(Hex.encode(SignatureBox.sigKey(SuiteHash.SHA_256, dek, salt)))
          .isEqualTo("15b99e2d8a78d6993607819c59f74e5c720249a259ffbdb90d003854615d7775");
    }

    @Test
    void sig_nonce_matches_the_independently_computed_value() {
      assertThat(Hex.encode(SignatureBox.sigNonce(SuiteHash.SHA_256, dek, salt)))
          .isEqualTo("5d4f51904a733845bad481e8");
    }

    @Test
    void sig_key_and_nonce_are_bytes_0_to_32_and_32_to_44_of_one_44_byte_hkdf_output() {
      byte[] info = new ByteWriter().raw(Labels.label("sig1/enc")).raw(salt).toByteArray();
      byte[] okm = Hkdf.derive(dek, null, info, 44);

      assertThat(SignatureBox.sigKey(SuiteHash.SHA_256, dek, salt))
          .isEqualTo(Arrays.copyOfRange(okm, 0, 32));
      assertThat(SignatureBox.sigNonce(SuiteHash.SHA_256, dek, salt))
          .isEqualTo(Arrays.copyOfRange(okm, 32, 44));
    }

    @Test
    void seal_matches_the_independently_computed_value() {
      try (var box = box()) {
        assertThat(Hex.encode(box.seal(sig))).isEqualTo(KNOWN_BOX);
      }
    }

    @Test
    void open_reads_the_independently_computed_box() {
      try (var box = box()) {
        assertThat(box.open(Hex.decode(KNOWN_BOX))).isEqualTo(sig);
      }
    }
  }

  @Nested
  class Round_trip {

    @ParameterizedTest
    @ValueSource(ints = {2422, 3311, 4629})
    void opens_to_the_sealed_plaintext_at_every_padded_ml_dsa_size(int length) {
      var plain = seq(7, length);
      try (var box = box()) {
        assertThat(box.open(box.seal(plain))).isEqualTo(plain);
      }
    }

    @Test
    void leaves_the_callers_data_key_and_salt_untouched() {
      var dekBefore = dek.clone();
      var saltBefore = salt.clone();
      try (var box = box()) {
        box.open(box.seal(sig));
      }

      assertThat(dek).isEqualTo(dekBefore);
      assertThat(salt).isEqualTo(saltBefore);
    }

    @Test
    void outlives_the_data_key_it_came_from() {
      byte[] key = dek.clone();
      try (var box = new SignatureBox(SuiteHash.SHA_256, key, salt, SIG_ALG, SID)) {
        Arrays.fill(key, (byte) 0);

        assertThat(Hex.encode(box.seal(sig))).isEqualTo(KNOWN_BOX);
      }
    }
  }

  @Nested
  class Hides_the_signature {

    @Test
    void the_ciphertext_is_the_plaintext_length_plus_a_16_byte_tag_and_differs_from_it() {
      try (var box = box()) {
        byte[] encSig = box.seal(sig);

        assertThat(encSig).hasSize(sig.length + 16).isNotEqualTo(sig);
        assertThat(Arrays.equals(encSig, 0, sig.length, sig, 0, sig.length)).isFalse();
      }
    }

    @Test
    void two_salts_under_the_same_dek_give_different_keys_and_ciphertexts() {
      byte[] other = seq(0x81, 32);
      try (var first = box();
          var second = new SignatureBox(SuiteHash.SHA_256, dek, other, SIG_ALG, SID)) {
        assertThat(SignatureBox.sigKey(SuiteHash.SHA_256, dek, salt))
            .isNotEqualTo(SignatureBox.sigKey(SuiteHash.SHA_256, dek, other));
        assertThat(first.seal(sig)).isNotEqualTo(second.seal(sig));
      }
    }
  }

  @Nested
  class Open_fails_with_the_bare_exception {

    @Test
    void under_another_data_key() {
      try (var box = new SignatureBox(SuiteHash.SHA_256, seq(0x41, 32), salt, SIG_ALG, SID)) {
        assertOpenFails(box, Hex.decode(KNOWN_BOX));
      }
    }

    static Stream<Arguments> edited_boxes() {
      var salt = seq(0x80, 32);
      var flippedSalt = salt.clone();
      flippedSalt[0] ^= 1;
      return Stream.of(
          argumentSet("sigAlg", "ML-DSA-87", SID, salt),
          argumentSet("sid", SIG_ALG, "signer-2", salt),
          argumentSet("sigSalt", SIG_ALG, SID, flippedSalt));
    }

    @ParameterizedTest
    @MethodSource("edited_boxes")
    void when_what_it_binds_is_edited(String sigAlg, String sid, byte[] edited) {
      try (var box = new SignatureBox(SuiteHash.SHA_256, dek, edited, sigAlg, sid)) {
        assertOpenFails(box, Hex.decode(KNOWN_BOX));
      }
    }

    static Stream<Arguments> edited_ciphertexts() {
      byte[] known = Hex.decode(KNOWN_BOX);
      var flippedCiphertext = known.clone();
      flippedCiphertext[0] ^= 1;
      var flippedTag = known.clone();
      flippedTag[flippedTag.length - 1] ^= 1;
      return Stream.of(
          argumentSet("ciphertext", (Object) flippedCiphertext),
          argumentSet("tag", (Object) flippedTag),
          argumentSet("truncated", (Object) seq(0, 15)),
          argumentSet("empty", (Object) new byte[0]));
    }

    @ParameterizedTest
    @MethodSource("edited_ciphertexts")
    void when_the_ciphertext_is_edited(byte[] edited) {
      try (var box = box()) {
        assertOpenFails(box, edited);
      }
    }
  }

  @Nested
  class Closing {

    @Test
    void every_use_after_close_throws() {
      var box = box();
      box.close();
      box.close();
      byte[] known = Hex.decode(KNOWN_BOX);

      assertThatThrownBy(() -> box.seal(sig))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("SignatureBox is closed");
      assertThatThrownBy(() -> box.open(known))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("SignatureBox is closed");
    }

    @Test
    void to_string_shows_no_key_material() {
      var box = box();

      assertThat(box).hasToString("SignatureBox[closed=false]");
      box.close();
      assertThat(box).hasToString("SignatureBox[closed=true]");
    }
  }
}
