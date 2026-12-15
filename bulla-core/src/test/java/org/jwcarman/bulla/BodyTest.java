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
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.plaintext;

import java.util.Base64;
import java.util.HexFormat;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.header.Containers;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class BodyTest {

  private static Envelope sealed() {
    return Ops.seal(builder().key(ConfigFixtures.local("a")).build(), plaintext(10_000), CTX);
  }

  @Nested
  class Round_trips {

    @Test
    void round_trips_through_bytes_and_text() {
      Body body = sealed().body();

      assertThat(Body.fromBytes(body.bytes())).isEqualTo(body).hasSameHashCodeAs(body);
      assertThat(Body.fromText(body.text())).isEqualTo(body);
      assertThat(body.text()).startsWith("bulla1.");
    }

    @Test
    void different_bodies_are_not_equal() {
      assertThat(sealed().body()).isNotEqualTo(sealed().body());
    }

    @Test
    void a_body_never_equals_its_bytes_or_its_text() {
      Body body = sealed().body();

      assertThat(body).isNotEqualTo(body.bytes()).isNotEqualTo(body.text());
    }

    @Test
    void bytes_are_the_stored_body_container() {
      Envelope env = sealed();

      assertThat(env.body().bytes())
          .isEqualTo(Containers.detachedBody(1, Envelopes.body(env.bytes())));
    }

    @Test
    void bytes_are_copied_in_and_out() {
      byte[] original = sealed().body().bytes();
      byte[] input = original.clone();

      Body body = Body.fromBytes(input);
      input[10] ^= 1;
      byte[] out = body.bytes();
      out[10] ^= 1;

      assertThat(body.bytes()).isEqualTo(original);
    }

    @Test
    void to_string_never_prints_bytes() {
      Body body = sealed().body();
      byte[] bytes = body.bytes();

      String text = body.toString();

      assertThat(text)
          .isEqualTo("Body[" + bytes.length + " bytes]")
          .doesNotContain(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes))
          .doesNotContain(HexFormat.of().formatHex(bytes))
          .doesNotContain(body.text());
    }
  }

  @Nested
  class Refusals {

    @Test
    void a_header_is_refused_with_a_message_naming_the_part() {
      byte[] header = sealed().header().bytes();

      assertThatThrownBy(() -> Body.fromBytes(header))
          .isInstanceOf(RefusedException.class)
          .hasMessageContaining("header");
    }

    @Test
    void a_whole_envelope_is_refused_with_a_message_naming_the_part() {
      byte[] envelope = sealed().bytes();

      assertThatThrownBy(() -> Body.fromBytes(envelope))
          .isInstanceOf(RefusedException.class)
          .hasMessageContaining("envelope");
    }

    @Test
    void text_of_a_header_is_refused_with_a_message_naming_the_part() {
      String text = sealed().header().text();

      assertThatThrownBy(() -> Body.fromText(text))
          .isInstanceOf(RefusedException.class)
          .hasMessageContaining("header");
    }

    @Test
    void garbage_is_refused() {
      byte[] garbage = {1, 2, 3};

      assertThatThrownBy(() -> Body.fromBytes(garbage)).isInstanceOf(RefusedException.class);
    }

    @Test
    void null_is_a_null_pointer_exception() {
      assertThatThrownBy(() -> Body.fromBytes(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("bytes");
      assertThatThrownBy(() -> Body.fromText(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("text");
    }
  }
}
