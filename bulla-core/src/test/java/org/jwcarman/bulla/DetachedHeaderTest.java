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

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class DetachedHeaderTest {

  private final Bulla bulla = builder().key(ConfigFixtures.local("a")).build();

  private static void assertRefused(ThrowingCallable call) {
    assertThatThrownBy(call)
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage(OPEN_FAILURE)
        .hasNoCause();
  }

  @Nested
  class Round_trip {

    @Test
    void text_and_bytes_round_trip_and_open() {
      DetachedEnvelope sealed = Ops.sealDetached(bulla, plaintext(40), CTX);
      DetachedHeader header = sealed.header();

      assertThat(header.text()).startsWith("bulla1.").doesNotContain("=", "+", "/");
      assertThat(DetachedHeader.fromText(header.text())).isEqualTo(header);
      assertThat(DetachedHeader.fromBytes(header.bytes()))
          .isEqualTo(header)
          .hasSameHashCodeAs(header);
      assertThat(
              Ops.openDetached(bulla, DetachedHeader.fromText(header.text()), sealed.body(), CTX)
                  .value())
          .isEqualTo(plaintext(40));
    }

    @Test
    void header_is_the_key_less_view() {
      DetachedHeader header = Ops.sealDetached(bulla, plaintext(10), CTX).header();

      assertThat(header.header().slots().getFirst().kid()).isEqualTo("a-kid");
    }
  }

  @Nested
  class Copying {

    @Test
    void bytes_are_copied_in_and_out() {
      byte[] original = Ops.sealDetached(bulla, plaintext(10), CTX).header().bytes();
      byte[] input = original.clone();

      DetachedHeader header = DetachedHeader.fromBytes(input);
      input[10] ^= 1;
      byte[] out = header.bytes();
      out[10] ^= 1;

      assertThat(header.bytes()).isEqualTo(original);
    }

    @Test
    void to_string_hides_the_bytes() {
      byte[] bytes = Ops.sealDetached(bulla, plaintext(10), CTX).header().bytes();

      assertThat(DetachedHeader.fromBytes(bytes))
          .hasToString("DetachedHeader[" + bytes.length + " bytes]");
    }
  }

  @Nested
  class Refusals {

    @Test
    void an_attached_envelope_is_refused() {
      Envelope envelope = Ops.seal(bulla, plaintext(10), CTX);

      assertRefused(() -> DetachedHeader.fromBytes(envelope.bytes()));
      assertRefused(() -> DetachedHeader.fromText(envelope.text()));
    }

    @Test
    void a_detached_body_is_refused() {
      byte[] body = Ops.sealDetached(bulla, plaintext(10), CTX).body();

      assertRefused(() -> DetachedHeader.fromBytes(body));
    }

    @Test
    void garbage_and_bad_text_are_refused() {
      assertRefused(() -> DetachedHeader.fromBytes(new byte[] {1, 2, 3}));
      assertRefused(() -> DetachedHeader.fromText("bulla1.-_8"));
      assertRefused(() -> DetachedHeader.fromText("nonsense"));
    }

    @Test
    void null_is_a_null_pointer_exception() {
      assertThatThrownBy(() -> DetachedHeader.fromText(null))
          .isInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> DetachedHeader.fromBytes(null))
          .isInstanceOf(NullPointerException.class);
    }
  }
}
