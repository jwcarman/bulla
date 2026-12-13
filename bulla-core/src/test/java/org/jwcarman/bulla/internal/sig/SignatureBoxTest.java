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
import org.jwcarman.bulla.internal.crypto.Entropy;
import org.jwcarman.bulla.internal.crypto.Hkdf;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Hex;
import org.jwcarman.bulla.internal.format.Labels;
import org.jwcarman.bulla.internal.header.SignatureSection;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SignatureBoxTest {

  private static final String SIG_ALG = "ML-DSA-65";
  private static final String SID = "signer-1";

  private static byte[] seq(int start, int length) {
    byte[] bytes = new byte[length];
    for (int i = 0; i < length; i++) {
      bytes[i] = (byte) (start + i);
    }
    return bytes;
  }

  private static Entropy fixed(byte[] value) {
    return out -> System.arraycopy(value, 0, out, 0, out.length);
  }

  private final byte[] dek = seq(0x40, 32);
  private final byte[] salt = seq(0x80, 32);
  private final byte[] sig = seq(0, 48);

  private static void assertOpenFails(byte[] key, SignatureSection.Present box) {
    assertThatThrownBy(() -> SignatureBox.open(key, box))
        .isExactlyInstanceOf(EnvelopeOpenException.class)
        .hasMessage("envelope could not be opened")
        .hasNoCause();
  }

  @Nested
  class Known_answers {

    @Test
    void sig_key_matches_the_independently_computed_value() {
      assertThat(Hex.encode(SignatureBox.sigKey(dek, salt)))
          .isEqualTo("15b99e2d8a78d6993607819c59f74e5c720249a259ffbdb90d003854615d7775");
    }

    @Test
    void sig_nonce_matches_the_independently_computed_value() {
      assertThat(Hex.encode(SignatureBox.sigNonce(dek, salt)))
          .isEqualTo("5d4f51904a733845bad481e8");
    }

    @Test
    void sig_key_and_nonce_are_bytes_0_to_32_and_32_to_44_of_one_44_byte_hkdf_output() {
      byte[] info = new ByteWriter().raw(Labels.label("sig1/enc")).raw(salt).toByteArray();
      byte[] okm = Hkdf.derive(dek, null, info, 44);

      assertThat(SignatureBox.sigKey(dek, salt)).isEqualTo(Arrays.copyOfRange(okm, 0, 32));
      assertThat(SignatureBox.sigNonce(dek, salt)).isEqualTo(Arrays.copyOfRange(okm, 32, 44));
    }

    @Test
    void seal_matches_the_independently_computed_value() {
      var box = SignatureBox.seal(dek, SIG_ALG, SID, sig, fixed(salt));

      assertThat(box.sigAlg()).isEqualTo(SIG_ALG);
      assertThat(box.sid()).isEqualTo(SID);
      assertThat(box.sigSalt()).isEqualTo(salt);
      assertThat(Hex.encode(box.encSig()))
          .isEqualTo(
              "ef4d655dcc0eb6e059e2ef8fbb9f4cef8464ff657011f2232c6eb7ba603e95d0"
                  + "2676aeed5378ba699669e41fd37a02fd059f401940509342953351f15bd7495b");
    }

    @Test
    void open_reads_the_independently_computed_box() {
      var box =
          new SignatureSection.Present(
              SIG_ALG,
              SID,
              salt,
              Hex.decode(
                  "ef4d655dcc0eb6e059e2ef8fbb9f4cef8464ff657011f2232c6eb7ba603e95d0"
                      + "2676aeed5378ba699669e41fd37a02fd059f401940509342953351f15bd7495b"));

      assertThat(SignatureBox.open(dek, box)).isEqualTo(sig);
    }
  }

  @Nested
  class Round_trip {

    @ParameterizedTest
    @ValueSource(ints = {2420, 3309, 4627})
    void opens_to_the_sealed_signature_at_every_ml_dsa_size(int length) {
      var signature = seq(7, length);
      var box = SignatureBox.seal(dek, SIG_ALG, SID, signature, Entropy.secure());

      assertThat(SignatureBox.open(dek, box)).isEqualTo(signature);
    }

    @Test
    void leaves_the_callers_data_key_untouched() {
      var before = dek.clone();
      var box = SignatureBox.seal(dek, SIG_ALG, SID, sig, Entropy.secure());
      SignatureBox.open(dek, box);

      assertThat(dek).isEqualTo(before);
    }

    @Test
    void draws_a_32_byte_salt_from_the_entropy_source() {
      var requested = new int[1];
      Entropy counting =
          out -> {
            requested[0] += out.length;
            Arrays.fill(out, (byte) 5);
          };

      SignatureBox.seal(dek, SIG_ALG, SID, sig, counting);

      assertThat(requested[0]).isEqualTo(32);
    }
  }

  @Nested
  class Hides_the_signature {

    @Test
    void the_ciphertext_is_the_signature_length_plus_a_16_byte_tag_and_differs_from_it() {
      var box = SignatureBox.seal(dek, SIG_ALG, SID, sig, Entropy.secure());

      assertThat(box.encSig()).hasSize(sig.length + 16).isNotEqualTo(sig);
      assertThat(Arrays.equals(box.encSig(), 0, sig.length, sig, 0, sig.length)).isFalse();
    }

    @Test
    void two_boxes_under_the_same_dek_use_different_salts_and_ciphertexts() {
      var first = SignatureBox.seal(dek, SIG_ALG, SID, sig, Entropy.secure());
      var second = SignatureBox.seal(dek, SIG_ALG, SID, sig, Entropy.secure());

      assertThat(first.sigSalt()).isNotEqualTo(second.sigSalt());
      assertThat(SignatureBox.sigKey(dek, first.sigSalt()))
          .isNotEqualTo(SignatureBox.sigKey(dek, second.sigSalt()));
      assertThat(first.encSig()).isNotEqualTo(second.encSig());
    }
  }

  @Nested
  class Open_fails_with_the_bare_exception {

    private final SignatureSection.Present box =
        SignatureBox.seal(dek, SIG_ALG, SID, sig, fixed(salt));

    @Test
    void under_another_data_key() {
      assertOpenFails(seq(0x41, 32), box);
    }

    static Stream<Arguments> edited_boxes() {
      var salt = seq(0x80, 32);
      var box = SignatureBox.seal(seq(0x40, 32), SIG_ALG, SID, seq(0, 48), fixed(salt));
      var flippedSalt = box.sigSalt();
      flippedSalt[0] ^= 1;
      var flippedCiphertext = box.encSig();
      flippedCiphertext[0] ^= 1;
      var flippedTag = box.encSig();
      flippedTag[flippedTag.length - 1] ^= 1;
      return Stream.of(
          argumentSet("sigAlg", new SignatureSection.Present("ML-DSA-87", SID, salt, box.encSig())),
          argumentSet("sid", new SignatureSection.Present(SIG_ALG, "signer-2", salt, box.encSig())),
          argumentSet(
              "sigSalt", new SignatureSection.Present(SIG_ALG, SID, flippedSalt, box.encSig())),
          argumentSet(
              "ciphertext", new SignatureSection.Present(SIG_ALG, SID, salt, flippedCiphertext)),
          argumentSet("tag", new SignatureSection.Present(SIG_ALG, SID, salt, flippedTag)),
          argumentSet("truncated", new SignatureSection.Present(SIG_ALG, SID, salt, seq(0, 15))),
          argumentSet("empty", new SignatureSection.Present(SIG_ALG, SID, salt, new byte[0])));
    }

    @ParameterizedTest
    @MethodSource("edited_boxes")
    void when_the_box_is_edited(SignatureSection.Present edited) {
      assertThat(edited).isNotEqualTo(box);
      assertOpenFails(dek, edited);
    }
  }
}
