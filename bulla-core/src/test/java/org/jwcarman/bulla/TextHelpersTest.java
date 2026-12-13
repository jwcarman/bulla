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
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.OPEN_FAILURE;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.plaintext;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class TextHelpersTest {

  private final Bulla bulla = builder().key(ConfigFixtures.local("a")).build();

  @Nested
  class Round_trip {

    @Test
    void text_round_trip_and_strictness() {
      byte[] envelope = bulla.seal(plaintext(100), CTX);

      String text = Envelope.toText(envelope);

      assertThat(text).startsWith("bulla1.").doesNotContain("=", "+", "/");
      assertThat(Envelope.fromText(text)).isEqualTo(envelope);
      assertThat(bulla.open(Envelope.fromText(text), CTX).bytes()).isEqualTo(plaintext(100));
    }

    @Test
    void detached_parts_round_trip_too() {
      Detached detached = bulla.sealDetached(plaintext(10), CTX);

      byte[] header = Envelope.fromText(Envelope.toText(detached.header()));
      byte[] body = Envelope.fromText(Envelope.toText(detached.body()));

      assertThat(bulla.openDetached(header, body, CTX).bytes()).isEqualTo(plaintext(10));
    }

    @Test
    void the_text_of_known_bytes_is_unpadded_base64url() {
      assertThat(Envelope.toText(new byte[] {(byte) 0xFB, (byte) 0xFF})).isEqualTo("bulla1.-_8");
    }
  }

  @Nested
  class Strictness {

    @ParameterizedTest(name = "\"{0}\"")
    @ValueSource(
        strings = {
          "bulla1.-_8=",
          "bulla1.-_9",
          "bulla1. -_8",
          "bulla1.-_8\n",
          "bulla1.+/8",
          "bulla2.-_8",
          "BULLA1.-_8",
          "-_8",
          "bulla1.!"
        })
    void non_canonical_text_is_refused(String text) {
      assertThatThrownBy(() -> Envelope.fromText(text))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }

    @Test
    void null_is_refused() {
      assertThatThrownBy(() -> Envelope.toText(null)).isInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> Envelope.fromText(null)).isInstanceOf(NullPointerException.class);
    }
  }
}
