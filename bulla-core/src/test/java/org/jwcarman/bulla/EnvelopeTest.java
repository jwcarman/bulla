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

import java.util.Arrays;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.header.Containers;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class EnvelopeTest {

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
    void text_round_trip_is_unpadded_base64url_and_opens() {
      Envelope envelope = Ops.seal(bulla, plaintext(100), CTX);

      String text = envelope.text();

      assertThat(text).startsWith("bulla1.").doesNotContain("=", "+", "/");
      assertThat(Envelope.fromText(text)).isEqualTo(envelope);
      assertThat(Ops.open(bulla, Envelope.fromText(text), CTX).value()).isEqualTo(plaintext(100));
    }

    @Test
    void bytes_round_trip_and_open() {
      Envelope envelope = Ops.seal(bulla, plaintext(100), CTX);

      Envelope rebuilt = Envelope.fromBytes(envelope.bytes());

      assertThat(rebuilt).isEqualTo(envelope).hasSameHashCodeAs(envelope);
      assertThat(Ops.open(bulla, rebuilt, CTX).value()).isEqualTo(plaintext(100));
    }

    @Test
    void header_is_the_key_less_view() {
      Envelope envelope = Ops.seal(bulla, plaintext(10), CTX);

      Header header = envelope.header();

      assertThat(header.slots()).hasSize(1);
      assertThat(header.slots().getFirst().kid()).isEqualTo("a-kid");
    }

    @Test
    void rebuilt_from_its_header_and_body_it_equals_itself_and_opens() {
      Envelope envelope = Ops.seal(bulla, plaintext(100), CTX);

      Envelope rebuilt = Envelope.of(envelope.header(), envelope.body());

      assertThat(rebuilt).isEqualTo(envelope);
      assertThat(Ops.open(bulla, rebuilt, CTX).value()).isEqualTo(plaintext(100));
    }

    @Test
    void rebuilt_from_stored_parts_it_opens() {
      Envelope envelope = Ops.seal(bulla, plaintext(100), CTX);

      Envelope rebuilt =
          Envelope.of(
              Header.fromText(envelope.header().text()), Body.fromBytes(envelope.body().bytes()));

      assertThat(Ops.open(bulla, rebuilt, CTX).value()).isEqualTo(plaintext(100));
    }

    @Test
    void the_body_is_the_frames_after_the_header() {
      Envelope envelope = Ops.seal(bulla, plaintext(100), CTX);

      assertThat(envelope.body().bytes())
          .endsWith(Envelopes.body(envelope.bytes()))
          .hasSize(Envelopes.body(envelope.bytes()).length + 6);
    }

    @Test
    void a_body_of_another_data_version_is_refused() {
      Envelope envelope = Ops.seal(bulla, plaintext(100), CTX);
      Header header = envelope.header();
      Body body = Body.fromBytes(Containers.detachedBody(2, Envelopes.body(envelope.bytes())));

      assertThatThrownBy(() -> Envelope.of(header, body))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessageContaining("data version");
    }

    @Test
    void null_parts_are_null_pointer_exceptions() {
      Envelope envelope = Ops.seal(bulla, plaintext(100), CTX);
      Header header = envelope.header();
      Body body = envelope.body();

      assertThatThrownBy(() -> Envelope.of(null, body))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("header");
      assertThatThrownBy(() -> Envelope.of(header, null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("body");
    }

    @Test
    void different_envelopes_are_not_equal() {
      assertThat(Ops.seal(bulla, plaintext(10), CTX))
          .isNotEqualTo(Ops.seal(bulla, plaintext(10), CTX));
    }

    @Test
    void an_envelope_never_equals_its_bytes_or_its_parts() {
      Envelope envelope = Ops.seal(bulla, plaintext(10), CTX);

      assertThat(envelope)
          .isNotEqualTo(envelope.bytes())
          .isNotEqualTo(envelope.header())
          .isNotEqualTo(envelope.body());
    }
  }

  @Nested
  class Copying {

    @Test
    void bytes_are_copied_in_and_out() {
      byte[] original = Ops.seal(bulla, plaintext(10), CTX).bytes();
      byte[] input = original.clone();

      Envelope envelope = Envelope.fromBytes(input);
      input[10] ^= 1;
      byte[] out = envelope.bytes();
      out[10] ^= 1;

      assertThat(envelope.bytes()).isEqualTo(original);
    }

    @Test
    void to_string_hides_the_bytes() {
      byte[] bytes = Ops.seal(bulla, plaintext(10), CTX).bytes();

      String text = Envelope.fromBytes(bytes).toString();

      assertThat(text).isEqualTo("Envelope[" + bytes.length + " bytes]");
    }
  }

  @Nested
  class Refusals {

    @Test
    void a_stored_header_is_refused_with_a_message_naming_the_fix() {
      Ops.Stored stored = Ops.sealBody(bulla, plaintext(10), CTX);
      byte[] headerBytes = stored.header().bytes();
      String headerText = stored.header().text();

      assertRefusedAsHeader(() -> Envelope.fromBytes(headerBytes));
      assertRefusedAsHeader(() -> Envelope.fromText(headerText));
    }

    @Test
    void a_stored_body_is_refused_with_a_message_naming_the_fix() {
      Envelope envelope = Ops.seal(bulla, plaintext(10), CTX);
      byte[] bodyBytes = envelope.body().bytes();
      String bodyText = envelope.body().text();

      assertRefusedAsBody(() -> Envelope.fromBytes(bodyBytes));
      assertRefusedAsBody(() -> Envelope.fromText(bodyText));
    }

    private static void assertRefusedAsHeader(ThrowingCallable call) {
      assertThatThrownBy(call)
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(
              "this is a header, not a whole envelope: use Header.fromBytes or Header.fromText"
                  + " for it, or Envelope.of(header, body) to join it with its body")
          .hasNoCause();
    }

    private static void assertRefusedAsBody(ThrowingCallable call) {
      assertThatThrownBy(call)
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(
              "this is a body, not a whole envelope: use Body.fromBytes or Body.fromText for it,"
                  + " or Envelope.of(header, body) to join it with its header")
          .hasNoCause();
    }

    @Test
    void garbage_and_truncation_are_refused() {
      byte[] bytes = Ops.seal(bulla, plaintext(10), CTX).bytes();

      assertRefused(() -> Envelope.fromBytes(new byte[0]));
      assertRefused(() -> Envelope.fromBytes(new byte[] {1, 2, 3}));
      assertRefused(() -> Envelope.fromBytes(Arrays.copyOf(bytes, 12)));
    }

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
          "bulla1.!",
          "bulla1.-_8"
        })
    void non_canonical_or_malformed_text_is_refused(String text) {
      assertRefused(() -> Envelope.fromText(text));
    }

    @Test
    void null_is_a_null_pointer_exception() {
      assertThatThrownBy(() -> Envelope.fromText(null)).isInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> Envelope.fromBytes(null)).isInstanceOf(NullPointerException.class);
    }
  }
}
