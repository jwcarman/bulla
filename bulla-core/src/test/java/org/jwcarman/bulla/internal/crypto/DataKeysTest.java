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

import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Labels;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class DataKeysTest {

  private final byte[] dek = new byte[32];

  private static byte[] cat(byte[] a, byte[] b) {
    return new ByteWriter().raw(a).raw(b).toByteArray();
  }

  @Nested
  class Derivations {

    @Test
    void match_the_spec_formulas() {
      byte[] enc = new ByteWriter().str8("AES-256-GCM-SHA256").toByteArray();
      try (DataKeys keys = DataKeys.derive(dek, JcaHash.SHA_256, "AES-256-GCM-SHA256", 32)) {
        assertThat(keys.encKey())
            .isEqualTo(
                Hkdf.derive(JcaHash.SHA_256, dek, null, cat(Labels.label("data1/enc"), enc), 32));
        assertThat(keys.commit())
            .isEqualTo(
                Hkdf.derive(
                    JcaHash.SHA_256, dek, null, cat(Labels.label("data1/commit"), enc), 32));
        assertThat(keys.hdrKey())
            .isEqualTo(Hkdf.derive(JcaHash.SHA_256, dek, null, Labels.label("key1/header"), 32));
      }
    }

    @Test
    void commit_differs_per_cipher_for_same_dek() {
      try (DataKeys aes = DataKeys.derive(dek, JcaHash.SHA_256, "AES-256-GCM-SHA256", 32);
          DataKeys chacha = DataKeys.derive(dek, JcaHash.SHA_256, "ChaCha20-Poly1305-SHA256", 32)) {
        assertThat(aes.commit()).isNotEqualTo(chacha.commit());
        assertThat(aes.encKey()).isNotEqualTo(chacha.encKey());
        assertThat(aes.hdrKey()).isEqualTo(chacha.hdrKey());
      }
    }
  }

  @Nested
  class Lending {

    @Test
    void with_enc_key_lends_the_enc_key_and_returns_the_result() {
      try (DataKeys keys = DataKeys.derive(dek, JcaHash.SHA_256, "AES-256-GCM-SHA256", 32)) {
        byte[] expected = keys.encKey();

        assertThat(keys.withEncKey(byte[]::clone)).isEqualTo(expected);
      }
    }
  }

  @Nested
  class Key_length {

    @Test
    void enc_key_has_the_cipher_key_length_and_extends_the_32_byte_key() {
      try (DataKeys short32 = DataKeys.derive(dek, JcaHash.SHA_256, "X", 32);
          DataKeys long64 = DataKeys.derive(dek, JcaHash.SHA_256, "X", 64)) {
        assertThat(long64.encKey()).hasSize(64).startsWith(short32.encKey());
        assertThat(long64.commit()).isEqualTo(short32.commit());
      }
    }
  }

  @Nested
  class Close {

    @Test
    void zeroes_keys() {
      DataKeys keys = DataKeys.derive(dek, JcaHash.SHA_256, "AES-256-GCM-SHA256", 32);
      assertThat(keys.zeroed()).isFalse();
      keys.close();
      assertThat(keys.zeroed()).isTrue();
    }

    static Stream<Arguments> uses() {
      return Stream.of(
          Arguments.of("encKey", (Consumer<DataKeys>) DataKeys::encKey),
          Arguments.of("commit", (Consumer<DataKeys>) DataKeys::commit),
          Arguments.of("hdrKey", (Consumer<DataKeys>) DataKeys::hdrKey),
          Arguments.of(
              "withEncKey", (Consumer<DataKeys>) keys -> keys.withEncKey(Function.identity())));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("uses")
    void every_use_after_close_throws_rather_than_hand_out_zeros(
        String name, Consumer<DataKeys> use) {
      DataKeys keys = DataKeys.derive(dek, JcaHash.SHA_256, "AES-256-GCM-SHA256", 32);
      keys.close();

      assertThatThrownBy(() -> use.accept(keys))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("DataKeys is closed");
    }

    @Test
    void closing_twice_is_harmless() {
      DataKeys keys = DataKeys.derive(dek, JcaHash.SHA_256, "AES-256-GCM-SHA256", 32);
      keys.close();
      keys.close();

      assertThat(keys.zeroed()).isTrue();
    }
  }
}
