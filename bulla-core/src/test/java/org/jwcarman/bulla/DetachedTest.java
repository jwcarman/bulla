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
import static org.junit.jupiter.api.Named.named;
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.FRAME_SIZE;
import static org.jwcarman.bulla.EngineFixtures.OPEN_FAILURE;
import static org.jwcarman.bulla.EngineFixtures.OTHER_CTX;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.plaintext;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.internal.header.Containers;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class DetachedTest {

  private static final int TAG = 16;
  private static final int BODY_PREFIX = 6;

  private final Bulla bulla = builder().key(ConfigFixtures.local("a")).build();

  private static void assertGeneric(ThrowingCallable call) {
    assertThatThrownBy(call)
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage(OPEN_FAILURE)
        .hasNoCause();
  }

  /** Replaces the detached body's dataVersion byte. */
  private static byte[] withDataVersion(byte[] body, int dataVersion) {
    byte[] copy = body.clone();
    copy[4] = (byte) dataVersion;
    return copy;
  }

  private Detached streamed(byte[] plaintext) throws IOException {
    var sink = new ByteArrayOutputStream();
    DetachedSealing sealing = bulla.sealingDetached(sink, CTX);
    byte[] header = sealing.header();
    try (SealingStream body = sealing.body()) {
      body.write(plaintext);
      body.finish();
    }
    return new Detached(header, sink.toByteArray());
  }

  private byte[] readAll(byte[] header, InputStream body, Context ctx) throws IOException {
    try (InputStream in = bulla.openingDetached(header, body, ctx)) {
      return in.readAllBytes();
    }
  }

  @Nested
  class In_memory {

    @ParameterizedTest(name = "{0} bytes")
    @ValueSource(ints = {0, 1, FRAME_SIZE, FRAME_SIZE + 1, 3 * FRAME_SIZE})
    void detached_round_trip(int size) {
      byte[] plaintext = plaintext(size);

      Detached detached = bulla.sealDetached(plaintext, CTX);

      assertThat(bulla.openDetached(detached.header(), detached.body(), CTX).value())
          .isEqualTo(plaintext);
    }

    @Test
    void header_and_body_are_the_detached_container_forms() {
      Detached detached = bulla.sealDetached(plaintext(10), CTX);

      assertThat(Arrays.copyOf(detached.header(), 6)).containsExactly(0x89, 0x42, 0x55, 0x4C, 1, 1);
      assertThat(detached.body())
          .hasSize(BODY_PREFIX + 10 + TAG)
          .startsWith(0x89, 0x42, 0x55, 0x4C, 1, 2);
    }

    @Test
    void opened_reports_the_key_that_opened_it() {
      Detached detached = bulla.sealDetached(plaintext(10), CTX);

      Opened<byte[]> opened = bulla.openDetached(detached.header(), detached.body(), CTX);

      assertThat(opened.openedBy().keyName()).isEqualTo("a");
      assertThat(opened.writer()).isEqualTo(new Writer.Unsigned());
    }

    @Test
    void detached_body_from_other_envelope_fails() {
      Detached first = bulla.sealDetached(plaintext(10), CTX);
      Detached second = bulla.sealDetached(plaintext(10), CTX);
      byte[] header = first.header();
      byte[] body = second.body();

      assertGeneric(() -> bulla.openDetached(header, body, CTX));
    }

    @ParameterizedTest(name = "dataVersion {0}")
    @ValueSource(ints = {0, 2, 255})
    void detached_body_with_other_dataVersion_refused(int dataVersion) {
      Detached detached = bulla.sealDetached(plaintext(10), CTX);
      byte[] header = detached.header();
      byte[] body = withDataVersion(detached.body(), dataVersion);

      assertGeneric(() -> bulla.openDetached(header, body, CTX));
    }

    @Test
    void a_wrong_context_fails() {
      Detached detached = bulla.sealDetached(plaintext(10), CTX);
      byte[] header = detached.header();
      byte[] body = detached.body();

      assertGeneric(() -> bulla.openDetached(header, body, OTHER_CTX));
    }

    @Test
    void an_attached_envelope_split_by_hand_opens_detached() {
      byte[] envelope = bulla.seal(plaintext(10), CTX);
      byte[] header = Containers.detachedHeader(Containers.parse(envelope).headerBytes());
      byte[] body = Containers.detachedBody(1, Envelopes.body(envelope));

      assertThat(bulla.openDetached(header, body, CTX).value()).isEqualTo(plaintext(10));
    }

    static Stream<Named<Swap>> swaps() {
      return Stream.of(
          named("attached envelope as the header", Swap.ATTACHED_AS_HEADER),
          named("body as the header", Swap.BODY_AS_HEADER),
          named("header as the body", Swap.HEADER_AS_BODY),
          named("attached envelope as the body", Swap.ATTACHED_AS_BODY));
    }

    @ParameterizedTest
    @MethodSource("swaps")
    void each_part_must_be_its_own_container_form(Swap swap) {
      byte[] attached = bulla.seal(plaintext(10), CTX);
      Detached detached = bulla.sealDetached(plaintext(10), CTX);
      byte[] header = swap.header(attached, detached);
      byte[] body = swap.body(attached, detached);

      assertGeneric(() -> bulla.openDetached(header, body, CTX));
    }
  }

  /** Which part of a detached pair is replaced by the wrong container form. */
  enum Swap {
    ATTACHED_AS_HEADER,
    BODY_AS_HEADER,
    HEADER_AS_BODY,
    ATTACHED_AS_BODY;

    byte[] header(byte[] attached, Detached detached) {
      return switch (this) {
        case ATTACHED_AS_HEADER -> attached;
        case BODY_AS_HEADER -> detached.body();
        case HEADER_AS_BODY, ATTACHED_AS_BODY -> detached.header();
      };
    }

    byte[] body(byte[] attached, Detached detached) {
      return switch (this) {
        case HEADER_AS_BODY -> detached.header();
        case ATTACHED_AS_BODY -> attached;
        case ATTACHED_AS_HEADER, BODY_AS_HEADER -> detached.body();
      };
    }
  }

  @Nested
  class Streaming {

    @Test
    void the_header_is_available_before_any_body_byte_is_written() {
      var sink = new ByteArrayOutputStream();

      DetachedSealing sealing = bulla.sealingDetached(sink, CTX);

      assertThat(Arrays.copyOf(sealing.header(), 6)).containsExactly(0x89, 0x42, 0x55, 0x4C, 1, 1);
      assertThat(sink.size()).isZero();
    }

    @ParameterizedTest(name = "{0} bytes")
    @ValueSource(ints = {0, 1, FRAME_SIZE, 2 * FRAME_SIZE, 2 * FRAME_SIZE + 1})
    void a_streamed_detached_envelope_opens_like_an_in_memory_one(int size) throws IOException {
      byte[] plaintext = plaintext(size);

      Detached streamed = streamed(plaintext);
      Detached sealed = bulla.sealDetached(plaintext, CTX);

      assertThat(streamed.body()).hasSameSizeAs(sealed.body());
      assertThat(bulla.openDetached(streamed.header(), streamed.body(), CTX).value())
          .isEqualTo(plaintext);
    }

    @ParameterizedTest(name = "{0} bytes")
    @ValueSource(ints = {0, 1, FRAME_SIZE, 2 * FRAME_SIZE + 1})
    void opening_detached_with_one_byte_reads(int size) throws IOException {
      byte[] plaintext = plaintext(size);
      Detached detached = bulla.sealDetached(plaintext, CTX);

      byte[] opened = readAll(detached.header(), new OneByteInputStream(detached.body()), CTX);

      assertThat(opened).isEqualTo(plaintext);
    }

    @Test
    void the_header_is_verified_before_opening_returns() {
      Detached detached = bulla.sealDetached(plaintext(10), CTX);
      byte[] header = detached.header();
      var body = new ByteArrayInputStream(detached.body());

      assertGeneric(() -> bulla.openingDetached(header, body, OTHER_CTX));
    }

    @Test
    void a_truncated_body_throws_at_end() throws IOException {
      Detached detached = bulla.sealDetached(plaintext(2 * FRAME_SIZE), CTX);
      byte[] body = detached.body();
      var truncated = new ByteArrayInputStream(Arrays.copyOf(body, body.length - FRAME_SIZE - TAG));

      try (InputStream in = bulla.openingDetached(detached.header(), truncated, CTX)) {
        assertGeneric(in::readAllBytes);
      }
    }

    @Test
    void a_body_with_another_data_version_is_refused() {
      Detached detached = bulla.sealDetached(plaintext(10), CTX);
      byte[] header = detached.header();
      var body = new ByteArrayInputStream(withDataVersion(detached.body(), 2));

      assertGeneric(() -> bulla.openingDetached(header, body, CTX));
    }

    @Test
    void an_attached_envelope_is_not_a_body() {
      byte[] header = bulla.sealDetached(plaintext(10), CTX).header();
      var body = new ByteArrayInputStream(bulla.seal(plaintext(10), CTX));

      assertGeneric(() -> bulla.openingDetached(header, body, CTX));
    }

    @Test
    void an_attached_envelope_is_not_a_header() {
      byte[] attached = bulla.seal(plaintext(10), CTX);
      var body = new ByteArrayInputStream(bulla.sealDetached(plaintext(10), CTX).body());

      assertGeneric(() -> bulla.openingDetached(attached, body, CTX));
    }

    @Test
    void closing_the_body_stream_closes_the_target() throws IOException {
      var target = new ClosableSink();

      bulla.sealingDetached(target, CTX).body().close();

      assertThat(target.closed()).isTrue();
    }

    @Test
    void finishing_the_body_completes_it() throws IOException {
      var target = new ClosableSink();
      byte[] header;
      try (DetachedSealing sealing = bulla.sealingDetached(target, CTX)) {
        header = sealing.header();
        sealing.body().write(plaintext(10));
        sealing.body().finish();
      }

      assertThat(target.closed()).isTrue();
      assertThat(bulla.openDetached(header, target.toByteArray(), CTX).value())
          .isEqualTo(plaintext(10));
    }

    @Test
    void closing_the_sealing_without_finishing_leaves_a_body_that_never_opens() throws IOException {
      var target = new ClosableSink();
      byte[] header;
      try (DetachedSealing sealing = bulla.sealingDetached(target, CTX)) {
        header = sealing.header();
        sealing.body().write(plaintext(2 * FRAME_SIZE + 1));
      }
      byte[] body = target.toByteArray();

      assertThat(target.closed()).isTrue();
      assertGeneric(() -> bulla.openDetached(header, body, CTX));
      assertGeneric(() -> readAll(header, new ByteArrayInputStream(body), CTX));
    }

    @Test
    void the_body_source_is_closed_when_the_header_is_refused() {
      Detached detached = bulla.sealDetached(plaintext(10), CTX);
      byte[] header = detached.header();
      var body = new OneByteInputStream(detached.body());

      assertGeneric(() -> bulla.openingDetached(header, body, OTHER_CTX));
      assertThat(body.closed()).isTrue();
    }

    @Test
    void the_body_target_is_closed_when_a_key_service_fails_on_seal() {
      var failing =
          builder()
              .key(ScriptedKeyWrapper.key("s"))
              .keyWrapper(new ScriptedKeyWrapper().unavailableOnSeal())
              .build();
      var target = new ClosableSink();

      assertThatThrownBy(() -> failing.sealingDetached(target, CTX))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
      assertThat(target.closed()).isTrue();
    }
  }

  @Nested
  class Detached_values {

    private final byte[] header = {1, 2, 3};
    private final byte[] body = {4, 5};

    @Test
    void parts_are_copied_in_and_out() {
      var detached = new Detached(header, body);
      header[0] = 9;
      detached.body()[0] = 9;

      assertThat(detached.header()).containsExactly(1, 2, 3);
      assertThat(detached.body()).containsExactly(4, 5);
    }

    @Test
    void equality_and_hash_code_are_by_content() {
      var detached = new Detached(header, body);

      assertThat(detached)
          .isEqualTo(new Detached(header.clone(), body.clone()))
          .hasSameHashCodeAs(new Detached(header.clone(), body.clone()))
          .isNotEqualTo(new Detached(body, body))
          .isNotEqualTo(new Detached(header, header))
          .isNotEqualTo("Detached");
    }

    @Test
    void to_string_prints_lengths_only() {
      assertThat(new Detached(new byte[] {0x5A}, new byte[] {0x5B, 0x5C}))
          .hasToString("Detached[header=1 bytes, body=2 bytes]");
    }

    @Test
    void nulls_are_refused() {
      assertThatThrownBy(() -> new Detached(null, body)).isInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> new Detached(header, null)).isInstanceOf(NullPointerException.class);
    }
  }

  @Nested
  class Detached_sealing_values {

    private final byte[] header = {1, 2, 3};
    private final SealingStream body = bulla.sealing(new ByteArrayOutputStream(), CTX);

    @Test
    void the_header_is_copied_in_and_out() {
      var sealing = new DetachedSealing(header, body);
      header[0] = 9;
      sealing.header()[1] = 9;

      assertThat(sealing.header()).containsExactly(1, 2, 3);
      assertThat(sealing.body()).isSameAs(body);
    }

    @Test
    void equality_compares_header_content_and_body_identity() {
      var sealing = new DetachedSealing(header, body);

      assertThat(sealing)
          .isEqualTo(new DetachedSealing(header.clone(), body))
          .hasSameHashCodeAs(new DetachedSealing(header.clone(), body))
          .isNotEqualTo(new DetachedSealing(new byte[] {1}, body))
          .isNotEqualTo(
              new DetachedSealing(header, bulla.sealing(new ByteArrayOutputStream(), CTX)))
          .isNotEqualTo("DetachedSealing");
    }

    @Test
    void to_string_prints_the_header_length_only() {
      assertThat(new DetachedSealing(new byte[] {0x5A, 0x5B}, body))
          .hasToString("DetachedSealing[header=2 bytes]");
    }

    @Test
    void nulls_are_refused() {
      assertThatThrownBy(() -> new DetachedSealing(null, body))
          .isInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> new DetachedSealing(header, null))
          .isInstanceOf(NullPointerException.class);
    }
  }

  @Nested
  class Argument_checks {

    static Stream<Named<Consumer<Bulla>>> nullArguments() {
      byte[] bytes = new byte[1];
      var source = new ByteArrayInputStream(bytes);
      var target = new ByteArrayOutputStream();
      return Stream.of(
          named("sealDetached without plaintext", bulla -> bulla.sealDetached(null, CTX)),
          named("sealDetached without context", bulla -> bulla.sealDetached(bytes, null)),
          named("sealingDetached without target", bulla -> bulla.sealingDetached(null, CTX)),
          named("sealingDetached without context", bulla -> bulla.sealingDetached(target, null)),
          named("openDetached without header", bulla -> bulla.openDetached(null, bytes, CTX)),
          named("openDetached without body", bulla -> bulla.openDetached(bytes, null, CTX)),
          named("openDetached without context", bulla -> bulla.openDetached(bytes, bytes, null)),
          named("openingDetached without header", b -> b.openingDetached(null, source, CTX)),
          named("openingDetached without body", b -> b.openingDetached(bytes, null, CTX)),
          named("openingDetached without context", b -> b.openingDetached(bytes, source, null)));
    }

    @ParameterizedTest
    @MethodSource("nullArguments")
    void null_arguments_are_refused(Consumer<Bulla> call) {
      assertThatThrownBy(() -> call.accept(bulla)).isInstanceOf(NullPointerException.class);
    }
  }
}
