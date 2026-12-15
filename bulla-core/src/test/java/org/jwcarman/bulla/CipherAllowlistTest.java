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
import static org.jwcarman.bulla.EngineFixtures.plaintext;

import java.util.Optional;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.error.ConfigurationException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class CipherAllowlistTest {

  private static final String TOY = "TOY-AEAD";
  private static final KeyConfig LOCAL = ConfigFixtures.local("a");

  private static byte[] sealedWith(String cipher) {
    return Ops.seal(
            builder().key(LOCAL).allowCipher(cipher).sealCipher(cipher).build(), plaintext(10), CTX)
        .bytes();
  }

  private static void assertRefused(BullaBuilder builder, String message) {
    assertThatThrownBy(builder::build)
        .isExactlyInstanceOf(ConfigurationException.class)
        .hasMessage(message)
        .hasNoCause();
  }

  @Nested
  class Unset {

    @ParameterizedTest
    @ValueSource(
        strings = {Ciphers.AES_256_GCM, Ciphers.AES_256_GCM_SHA384, Ciphers.CHACHA20_POLY1305})
    void every_built_in_seals_and_opens(String cipher) {
      var bulla = builder().key(LOCAL).sealCipher(cipher).build();

      byte[] envelope = Ops.seal(bulla, plaintext(10), CTX).bytes();

      assertThat(Envelopes.header(envelope).data().enc()).isEqualTo(cipher);
      assertThat(Ops.open(builder().key(LOCAL).build(), Envelope.fromBytes(envelope), CTX).value())
          .isEqualTo(plaintext(10));
    }

    @Test
    void an_add_on_cipher_does_not_open() {
      byte[] envelope =
          Ops.seal(
                  builder()
                      .key(LOCAL)
                      .dataCipher(ToyCipher.wide(TOY))
                      .allowCipher(TOY)
                      .sealCipher(TOY)
                      .build(),
                  plaintext(10),
                  CTX)
              .bytes();
      var bulla = builder().key(LOCAL).dataCipher(ToyCipher.wide(TOY)).build();

      assertOpenFails(bulla, envelope, CTX);
    }

    @Test
    void an_add_on_seal_cipher_is_refused() {
      var builder = builder().key(LOCAL).dataCipher(ToyCipher.wide(TOY)).sealCipher(TOY);

      assertRefused(builder, "seal.cipher TOY-AEAD is not in allow.ciphers");
    }
  }

  @Nested
  class Set_to_one_built_in {

    @Test
    void it_seals_and_opens() {
      var bulla =
          builder()
              .key(LOCAL)
              .allowCipher(Ciphers.AES_256_GCM_SHA384)
              .sealCipher(Ciphers.AES_256_GCM_SHA384)
              .build();

      assertThat(
              Ops.open(bulla, Envelope.fromBytes(Ops.seal(bulla, plaintext(10), CTX).bytes()), CTX)
                  .value())
          .isEqualTo(plaintext(10));
    }

    @Test
    void another_built_in_is_refused_on_open_before_any_backend_call() {
      byte[] envelope =
          Ops.seal(
                  builder()
                      .key(ScriptedKeyWrapper.key("s"))
                      .keyWrapper(new ScriptedKeyWrapper())
                      .build(),
                  plaintext(5),
                  CTX)
              .bytes();
      var scripted = new ScriptedKeyWrapper();
      var opener =
          builder()
              .key(ScriptedKeyWrapper.key("s"))
              .keyWrapper(scripted)
              .allowCipher(Ciphers.AES_256_GCM_SHA384)
              .sealCipher(Ciphers.AES_256_GCM_SHA384)
              .build();

      assertOpenFails(opener, envelope, CTX);
      assertThat(scripted.recoveries()).isEmpty();
    }

    @Test
    void a_seal_cipher_outside_it_is_refused() {
      var builder =
          builder()
              .key(LOCAL)
              .allowCipher(Ciphers.AES_256_GCM_SHA384)
              .sealCipher(Ciphers.CHACHA20_POLY1305);

      assertRefused(builder, "seal.cipher ChaCha20-Poly1305-SHA256 is not in allow.ciphers");
    }

    @Test
    void the_default_seal_cipher_is_not_allowed_implicitly() {
      var builder = builder().key(LOCAL).allowCipher(Ciphers.AES_256_GCM_SHA384);

      assertRefused(builder, "seal.cipher AES-256-GCM-SHA256 is not in allow.ciphers");
    }

    @Test
    void an_open_only_instance_needs_no_seal_cipher_in_it() {
      var builder = builder().openOnly().key(LOCAL).allowCipher(Ciphers.AES_256_GCM_SHA384);

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void forbid_algs_still_wins_over_a_key_for_an_allowed_cipher() {
      byte[] envelope = sealedWith(Ciphers.AES_256_GCM_SHA384);
      var opener =
          builder()
              .openOnly()
              .key(LOCAL)
              .key(
                  ConfigFixtures.key(
                      "b", KeyAlgs.LOCAL_HKDF_SHA384, "b-kid", KeyState.ACTIVE, Optional.empty()))
              .allowCipher(Ciphers.AES_256_GCM_SHA384)
              .forbidAlg(ConfigFixtures.LOCAL_ALG)
              .build();

      assertOpenFails(opener, envelope, CTX);
    }
  }

  @Nested
  class Set_to_an_add_on {

    @Test
    void only_it_seals_and_opens() {
      var toy = ToyCipher.wide(TOY);
      var bulla = builder().key(LOCAL).dataCipher(toy).allowCipher(TOY).sealCipher(TOY).build();

      byte[] envelope = Ops.seal(bulla, plaintext(10), CTX).bytes();

      assertThat(Envelopes.header(envelope).data().enc()).isEqualTo(TOY);
      assertThat(Ops.open(bulla, Envelope.fromBytes(envelope), CTX).value())
          .isEqualTo(plaintext(10));
      assertOpenFails(bulla, sealedWith(Ciphers.AES_256_GCM), CTX);
    }
  }
}
