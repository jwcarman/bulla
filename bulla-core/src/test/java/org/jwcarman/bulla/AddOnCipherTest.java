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
package org.jwcarman.bulla;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.assertOpenFails;
import static org.jwcarman.bulla.EngineFixtures.builder;

import java.util.Arrays;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.internal.format.ByteWriter;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class AddOnCipherTest {

  private static final String TOY = "TOY-AEAD";
  private static final KeyConfig LOCAL = ConfigFixtures.local("a");

  private static byte[] plaintext(int size) {
    byte[] bytes = new byte[size];
    for (int i = 0; i < size; i++) {
      bytes[i] = (byte) (i * 13 + 1);
    }
    return bytes;
  }

  private static byte[] toyEnvelope() {
    return Ops.seal(
            builder()
                .key(LOCAL)
                .dataCipher(ToyCipher.wide(TOY))
                .allowCipher(TOY)
                .sealCipher(TOY)
                .build(),
            plaintext(100),
            CTX)
        .bytes();
  }

  private static void assertRefused(BullaBuilder builder, String message) {
    assertThatThrownBy(builder::build)
        .isExactlyInstanceOf(ConfigurationException.class)
        .hasMessage(message)
        .hasNoCause();
  }

  @Nested
  class Framing {

    @Test
    void add_on_cipher_with_24_byte_nonce_and_32_byte_tag_round_trips() {
      var toy = ToyCipher.wide(TOY);
      var bulla = builder().key(LOCAL).dataCipher(toy).allowCipher(TOY).sealCipher(TOY).build();
      int before = toy.calls();

      byte[] envelope = Ops.seal(bulla, plaintext(140_000), CTX).bytes();

      var data = Envelopes.header(envelope).data();
      assertThat(data.enc()).isEqualTo(TOY);
      assertThat(Envelopes.body(envelope)).hasSize(140_000 + 3 * 32);
      var nonces = toy.nonces().subList(before, toy.nonces().size());
      assertThat(nonces).hasSize(3);
      for (int i = 0; i < 3; i++) {
        byte[] expected =
            new ByteWriter()
                .raw(data.noncePrefix())
                .u32(i)
                .u8(i == 2 ? 1 : 0)
                .raw(new byte[12])
                .toByteArray();
        assertThat(nonces.get(i)).isEqualTo(expected);
      }
      assertThat(toy.keyLengths()).containsOnly(48);
      assertThat(Ops.open(bulla, Envelope.fromBytes(envelope), CTX).value())
          .isEqualTo(plaintext(140_000));
    }

    @Test
    void an_empty_plaintext_is_one_tag_long_frame() {
      var bulla =
          builder()
              .key(LOCAL)
              .dataCipher(ToyCipher.wide(TOY))
              .allowCipher(TOY)
              .sealCipher(TOY)
              .build();

      byte[] envelope = Ops.seal(bulla, new byte[0], CTX).bytes();

      assertThat(Envelopes.body(envelope)).hasSize(32);
      assertThat(Ops.open(bulla, Envelope.fromBytes(envelope), CTX).value()).isEmpty();
    }

    @Test
    void a_truncated_body_fails_generically() {
      var bulla =
          builder()
              .key(LOCAL)
              .dataCipher(ToyCipher.wide(TOY))
              .allowCipher(TOY)
              .sealCipher(TOY)
              .build();
      byte[] envelope = Ops.seal(bulla, plaintext(10), CTX).bytes();
      byte[] truncated = Arrays.copyOf(envelope, envelope.length - 11);

      assertOpenFails(bulla, truncated, CTX);
    }
  }

  @Nested
  class Enablement {

    @Test
    void add_on_cipher_unusable_until_allowed() {
      byte[] envelope = toyEnvelope();
      var registeredOnly = builder().key(LOCAL).dataCipher(ToyCipher.wide(TOY)).build();
      var allowed =
          builder()
              .key(LOCAL)
              .dataCipher(ToyCipher.wide(TOY))
              .allowCipher(TOY)
              .sealCipher(TOY)
              .build();

      assertOpenFails(registeredOnly, envelope, CTX);
      assertThat(Ops.open(allowed, Envelope.fromBytes(envelope), CTX).value())
          .isEqualTo(plaintext(100));
    }

    @Test
    void a_registered_cipher_that_is_not_allowed_is_never_called() {
      var toy = ToyCipher.wide(TOY);
      var bulla = builder().key(LOCAL).dataCipher(toy).build();

      byte[] envelope = Ops.seal(bulla, plaintext(10), CTX).bytes();

      assertThat(Envelopes.header(envelope).data().enc()).isEqualTo(Ciphers.AES_256_GCM);
      assertThat(toy.calls()).isZero();
    }

    @Test
    void allowing_an_unknown_cipher_fails_at_startup() {
      assertRefused(
          builder().key(LOCAL).allowCipher("NOPE"), "allow.ciphers: cipher NOPE is unknown");
    }

    @Test
    void sealing_with_an_unknown_cipher_fails_at_startup() {
      assertRefused(builder().key(LOCAL).sealCipher("NOPE"), "seal.cipher: cipher NOPE is unknown");
    }

    @Test
    void allowing_a_built_in_cipher_allows_only_it() {
      byte[] envelope = Ops.seal(builder().key(LOCAL).build(), plaintext(5), CTX).bytes();
      var bulla =
          builder()
              .key(LOCAL)
              .allowCipher(Ciphers.CHACHA20_POLY1305)
              .sealCipher(Ciphers.CHACHA20_POLY1305)
              .build();

      assertOpenFails(bulla, envelope, CTX);
    }
  }

  @Nested
  class Self_test {

    @Test
    void aad_ignoring_cipher_fails_the_self_test() {
      var builder =
          builder().key(LOCAL).dataCipher(ToyCipher.ignoringAad("LAX")).allowCipher("LAX");

      assertRefused(builder, "data cipher LAX failed its startup self-test");
    }

    @Test
    void an_enabled_add_on_is_self_tested_at_startup() {
      var toy = ToyCipher.wide(TOY);

      builder().key(LOCAL).dataCipher(toy).allowCipher(TOY).sealCipher(TOY).build();

      assertThat(toy.calls()).isPositive();
    }

    @Test
    void an_add_on_that_is_not_allowed_is_not_self_tested() {
      var lax = ToyCipher.ignoringAad("LAX");
      var builder = builder().key(LOCAL).dataCipher(lax);

      assertThatCode(builder::build).doesNotThrowAnyException();
      assertThat(lax.calls()).isZero();
    }
  }
}
