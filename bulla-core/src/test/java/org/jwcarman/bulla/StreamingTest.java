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
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.FRAME_SIZE;
import static org.jwcarman.bulla.EngineFixtures.OPEN_FAILURE;
import static org.jwcarman.bulla.EngineFixtures.OTHER_CTX;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.plaintext;

import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.SequenceInputStream;
import java.io.UncheckedIOException;
import java.util.Arrays;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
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
class StreamingTest {

  private static final int TAG = 16;
  private static final int FULL = FRAME_SIZE + TAG;

  private final Bulla bulla = builder().key(ConfigFixtures.local("a")).build();

  private byte[] streamed(byte[] plaintext, int chunk) throws IOException {
    var sink = new ByteArrayOutputStream();
    try (SealingStream out = bulla.sealing(sink, CTX)) {
      for (int i = 0; i < plaintext.length; i += chunk) {
        out.write(plaintext, i, Math.min(chunk, plaintext.length - i));
      }
      out.finish();
    }
    return sink.toByteArray();
  }

  /** The documented pattern: copy the value in, finishing only if the copy succeeds. */
  private void sealFrom(InputStream source, OutputStream target) throws IOException {
    try (SealingStream out = bulla.sealing(target, CTX)) {
      source.transferTo(out);
      out.finish();
    }
  }

  /** A source that fails on every read, as a dropped upload would. */
  private static final class FailingInputStream extends InputStream {
    @Override
    public int read() throws IOException {
      throw new IOException("source failed");
    }
  }

  private byte[] readAll(InputStream source, Context ctx) throws IOException {
    try (InputStream in = bulla.opening(source, ctx)) {
      return in.readAllBytes();
    }
  }

  private static void assertGeneric(ThrowingCallable call) {
    assertThatThrownBy(call)
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage(OPEN_FAILURE)
        .hasNoCause();
  }

  private static int bodyStart(byte[] envelope) {
    return Containers.parse(envelope).bodyOffset();
  }

  /** Drops the final frame of a body whose frames are all full. */
  private static byte[] withoutFinalFrame(byte[] envelope) {
    return Arrays.copyOf(envelope, envelope.length - FRAME_SIZE - TAG);
  }

  @Nested
  class Sealing {

    @ParameterizedTest(name = "{0} bytes")
    @ValueSource(
        ints = {0, 1, FRAME_SIZE - 1, FRAME_SIZE, FRAME_SIZE + 1, 2 * FRAME_SIZE, 3 * FRAME_SIZE})
    void streamed_envelope_equals_seal_for_sizes_0_and_exact_multiples(int size)
        throws IOException {
      byte[] plaintext = plaintext(size);

      byte[] streamed = streamed(plaintext, 1000);
      byte[] sealed = bulla.seal(plaintext, CTX).bytes();

      assertThat(streamed).hasSameSizeAs(sealed);
      assertThat(bulla.open(Envelope.fromBytes(streamed), CTX).value()).isEqualTo(plaintext);
      assertThat(bulla.open(Envelope.fromBytes(sealed), CTX).value()).isEqualTo(plaintext);
    }

    @Test
    void single_byte_writes_give_an_envelope_that_opens() throws IOException {
      byte[] plaintext = plaintext(FRAME_SIZE + 3);

      byte[] streamed = streamed(plaintext, 1);

      assertThat(bulla.open(Envelope.fromBytes(streamed), CTX).value()).isEqualTo(plaintext);
    }

    @Test
    void the_streamed_envelope_is_an_attached_container() throws IOException {
      byte[] streamed = streamed(plaintext(10), 10);

      assertThat(Arrays.copyOf(streamed, 6)).containsExactly(0x89, 0x42, 0x55, 0x4C, 1, 0);
    }

    @Test
    void nothing_reaches_the_target_before_the_first_frame_is_sealed() throws IOException {
      var sink = new ByteArrayOutputStream();
      try (SealingStream out = bulla.sealing(sink, CTX)) {
        out.write(plaintext(FRAME_SIZE));

        assertThat(sink.size()).isZero();
        out.finish();
      }
      assertThat(bulla.open(Envelope.fromBytes(sink.toByteArray()), CTX).value())
          .isEqualTo(plaintext(FRAME_SIZE));
    }

    @Test
    void a_source_that_fails_midway_leaves_bytes_that_never_open() {
      var sink = new ByteArrayOutputStream();
      InputStream source =
          new SequenceInputStream(
              new ByteArrayInputStream(plaintext(2 * FRAME_SIZE + 5)), new FailingInputStream());

      assertThatThrownBy(() -> sealFrom(source, sink))
          .isExactlyInstanceOf(IOException.class)
          .hasMessage("source failed");
      byte[] partial = sink.toByteArray();

      Envelope partialEnv = Envelope.fromBytes(partial);
      assertGeneric(() -> bulla.open(partialEnv, CTX));
      assertGeneric(() -> readAll(new ByteArrayInputStream(partial), CTX));
    }

    @Test
    void closing_closes_the_target() throws IOException {
      var target = new ClosableSink();

      bulla.sealing(target, CTX).close();

      assertThat(target.closed()).isTrue();
    }

    @Test
    void a_flushing_wrapper_closed_after_finish_does_not_fail() throws IOException {
      var sink = new ByteArrayOutputStream();
      byte[] plaintext = plaintext(FRAME_SIZE + 3);
      try (SealingStream out = bulla.sealing(sink, CTX);
          var wrapper = new BufferedOutputStream(out)) {
        wrapper.write(plaintext);
        wrapper.flush();
        out.finish();
      }
      assertThat(bulla.open(Envelope.fromBytes(sink.toByteArray()), CTX).value())
          .isEqualTo(plaintext);
    }

    @Test
    void a_stream_that_is_never_written_still_seals_an_empty_value() throws IOException {
      var sink = new ByteArrayOutputStream();

      bulla.sealing(sink, CTX).finish();

      assertThat(bulla.open(Envelope.fromBytes(sink.toByteArray()), CTX).value()).isEmpty();
    }
  }

  @Nested
  class Taking_over_the_callers_stream {

    @Test
    void the_source_is_closed_when_the_header_is_refused() {
      var source = new OneByteInputStream(bulla.seal(plaintext(10), CTX).bytes());

      assertGeneric(() -> bulla.opening(source, OTHER_CTX));
      assertThat(source.closed()).isTrue();
    }

    @Test
    void the_source_is_closed_when_the_input_is_not_an_envelope() {
      var source = new OneByteInputStream(new byte[] {1, 2, 3});

      assertGeneric(() -> bulla.opening(source, CTX));
      assertThat(source.closed()).isTrue();
    }

    @Test
    void the_target_is_closed_when_a_key_service_fails_on_seal() {
      var failing =
          builder()
              .key(ScriptedKeyWrapper.key("s"))
              .keyWrapper(new ScriptedKeyWrapper().unavailableOnSeal())
              .build();
      var target = new ClosableSink();

      assertThatThrownBy(() -> failing.sealing(target, CTX))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
      assertThat(target.closed()).isTrue();
      assertThat(target.size()).isZero();
    }

    @Test
    void the_source_is_still_open_after_a_successful_call() throws IOException {
      var source = new OneByteInputStream(bulla.seal(plaintext(10), CTX).bytes());

      try (var _ = bulla.opening(source, CTX)) {
        assertThat(source.closed()).isFalse();
      }
      assertThat(source.closed()).isTrue();
    }
  }

  @Nested
  class Opening {

    @ParameterizedTest(name = "{0} bytes")
    @ValueSource(ints = {0, 1, FRAME_SIZE, FRAME_SIZE + 1, 3 * FRAME_SIZE})
    void opening_with_one_byte_reads(int size) throws IOException {
      byte[] plaintext = plaintext(size);
      byte[] envelope = bulla.seal(plaintext, CTX).bytes();

      assertThat(readAll(new OneByteInputStream(envelope), CTX)).isEqualTo(plaintext);
    }

    @Test
    void a_streamed_envelope_opens_as_a_stream() throws IOException {
      byte[] plaintext = plaintext(2 * FRAME_SIZE + 5);

      byte[] streamed = streamed(plaintext, 777);

      assertThat(readAll(new ByteArrayInputStream(streamed), CTX)).isEqualTo(plaintext);
    }

    @Test
    void the_header_is_verified_before_opening_returns() {
      byte[] envelope = bulla.seal(plaintext(10), CTX).bytes();
      var source = new ByteArrayInputStream(envelope);

      assertGeneric(() -> bulla.opening(source, OTHER_CTX));
    }

    @Test
    void opening_reads_no_body_byte_before_the_first_read() throws IOException {
      byte[] envelope = bulla.seal(plaintext(10), CTX).bytes();
      var source = new OneByteInputStream(envelope);

      try (var _ = bulla.opening(source, CTX)) {
        assertThat(source.remaining()).isEqualTo(10 + TAG);
      }
    }

    @Test
    void truncated_stream_throws_at_end() throws IOException {
      byte[] envelope = bulla.seal(plaintext(3 * FRAME_SIZE), CTX).bytes();
      var source = new ByteArrayInputStream(withoutFinalFrame(envelope));

      try (InputStream in = bulla.opening(source, CTX)) {
        assertThat(in.readNBytes(FRAME_SIZE - 1)).isEqualTo(plaintext(FRAME_SIZE - 1));
        assertGeneric(in::readAllBytes);
      }
    }

    @Test
    void trailing_data_throws_at_end() throws IOException {
      byte[] envelope = bulla.seal(plaintext(10), CTX).bytes();
      var source = new ByteArrayInputStream(Arrays.copyOf(envelope, envelope.length + 1));

      try (InputStream in = bulla.opening(source, CTX)) {
        assertGeneric(in::readAllBytes);
      }
    }

    @Test
    void a_tampered_frame_fails_on_read_and_keeps_failing() throws IOException {
      byte[] sealed = bulla.seal(plaintext(10), CTX).bytes();
      var source = new ByteArrayInputStream(Envelopes.flip(sealed, bodyStart(sealed) + 3));

      try (InputStream in = bulla.opening(source, CTX)) {
        assertGeneric(in::read);
        assertGeneric(in::read);
      }
    }

    @Test
    void closing_early_closes_the_source() throws IOException {
      byte[] envelope = bulla.seal(plaintext(3 * FRAME_SIZE), CTX).bytes();
      var source = new OneByteInputStream(envelope);
      try (InputStream in = bulla.opening(source, CTX)) {
        assertThat(in.readNBytes(10)).isEqualTo(plaintext(10));
      }

      assertThat(source.closed()).isTrue();
    }

    @Test
    void reordered_frames_fail_on_the_first_read() throws IOException {
      byte[] envelope = bulla.seal(plaintext(3 * FRAME_SIZE), CTX).bytes();
      int body = bodyStart(envelope);
      byte[] swapped = envelope.clone();
      System.arraycopy(envelope, body + FULL, swapped, body, FULL);
      System.arraycopy(envelope, body, swapped, body + FULL, FULL);

      try (InputStream in = bulla.opening(new ByteArrayInputStream(swapped), CTX)) {
        assertGeneric(in::read);
      }
    }

    @Test
    void a_duplicated_frame_fails_after_the_genuine_one() throws IOException {
      byte[] envelope = bulla.seal(plaintext(2 * FRAME_SIZE), CTX).bytes();
      int body = bodyStart(envelope);
      byte[] duplicated = Arrays.copyOf(envelope, envelope.length + FULL);
      System.arraycopy(envelope, body, duplicated, body + FULL, envelope.length - body);

      try (InputStream in = bulla.opening(new ByteArrayInputStream(duplicated), CTX)) {
        assertThat(in.readNBytes(FRAME_SIZE)).isEqualTo(plaintext(FRAME_SIZE));
        assertGeneric(in::read);
      }
    }

    static Stream<Named<UnaryOperator<byte[]>>> otherForms() {
      return Stream.of(
          named(
              "detached header",
              envelope -> Containers.detachedHeader(Containers.parse(envelope).headerBytes())),
          named("detached body", envelope -> Containers.detachedBody(1, Envelopes.body(envelope))));
    }

    @ParameterizedTest
    @MethodSource("otherForms")
    void only_the_attached_form_opens(UnaryOperator<byte[]> convert) {
      byte[] other = convert.apply(bulla.seal(plaintext(10), CTX).bytes());
      var source = new ByteArrayInputStream(other);

      assertGeneric(() -> bulla.opening(source, CTX));
    }
  }

  @Nested
  class Open_verified {

    @ParameterizedTest(name = "{0} bytes")
    @ValueSource(ints = {0, 1, FRAME_SIZE, 2 * FRAME_SIZE + 1})
    void returns_the_plaintext(int size) {
      byte[] plaintext = plaintext(size);
      byte[] envelope = bulla.seal(plaintext, CTX).bytes();

      Opened<byte[]> opened = bulla.openVerified(new OneByteInputStream(envelope), CTX, size);

      assertThat(opened.value()).isEqualTo(bulla.open(Envelope.fromBytes(envelope), CTX).value());
      assertThat(opened.writer()).isEqualTo(bulla.open(Envelope.fromBytes(envelope), CTX).writer());
      assertThat(opened.value()).isEqualTo(plaintext);
    }

    @ParameterizedTest(name = "{0} bytes")
    @ValueSource(ints = {1, FRAME_SIZE, FRAME_SIZE + 1, 3 * FRAME_SIZE})
    void openVerified_refuses_over_max(int size) {
      var source = new ByteArrayInputStream(bulla.seal(plaintext(size), CTX).bytes());
      long max = size - 1L;

      assertThatIllegalStateException()
          .isThrownBy(() -> bulla.openVerified(source, CTX, max))
          .withMessage("envelope exceeds maxBytes");
    }

    @Test
    void a_huge_maximum_is_accepted() {
      byte[] envelope = bulla.seal(plaintext(10), CTX).bytes();
      var source = new ByteArrayInputStream(envelope);

      assertThat(bulla.openVerified(source, CTX, Long.MAX_VALUE).value()).isEqualTo(plaintext(10));
    }

    @Test
    void a_negative_maximum_is_refused() {
      var source = new ByteArrayInputStream(bulla.seal(plaintext(10), CTX).bytes());

      assertThatIllegalArgumentException()
          .isThrownBy(() -> bulla.openVerified(source, CTX, -1))
          .withMessage("maxBytes must not be negative");
    }

    @Test
    void a_truncated_envelope_returns_nothing() {
      byte[] envelope = bulla.seal(plaintext(2 * FRAME_SIZE), CTX).bytes();
      var source = new ByteArrayInputStream(withoutFinalFrame(envelope));

      assertGeneric(() -> bulla.openVerified(source, CTX, Long.MAX_VALUE));
    }

    @Test
    void trailing_data_is_refused() {
      byte[] envelope = bulla.seal(plaintext(10), CTX).bytes();
      var source = new ByteArrayInputStream(Arrays.copyOf(envelope, envelope.length + 1));

      assertGeneric(() -> bulla.openVerified(source, CTX, Long.MAX_VALUE));
    }

    @Test
    void a_wrong_context_is_refused() {
      var source = new ByteArrayInputStream(bulla.seal(plaintext(10), CTX).bytes());

      assertGeneric(() -> bulla.openVerified(source, OTHER_CTX, 100));
    }

    @Test
    void a_detached_header_is_refused() {
      byte[] header = bulla.sealDetached(plaintext(10), CTX).header().bytes();
      var source = new ByteArrayInputStream(header);

      assertGeneric(() -> bulla.openVerified(source, CTX, 100));
    }

    @Test
    void reading_stops_once_the_body_is_certainly_too_long() {
      byte[] envelope = bulla.seal(plaintext(3 * FRAME_SIZE), CTX).bytes();
      var source = new OneByteInputStream(envelope);
      int max = 10;

      assertThatIllegalStateException().isThrownBy(() -> bulla.openVerified(source, CTX, max));
      int pulled = envelope.length - source.remaining();
      assertThat(pulled).isEqualTo(bodyStart(envelope) + max + TAG + 1);
    }

    @Test
    void the_source_is_left_open() {
      var source = new OneByteInputStream(bulla.seal(plaintext(10), CTX).bytes());

      bulla.openVerified(source, CTX, 100);

      assertThat(source.closed()).isFalse();
    }

    @Test
    void a_body_read_failure_surfaces_as_an_unchecked_io_exception() {
      byte[] envelope = bulla.seal(plaintext(10), CTX).bytes();
      byte[] header = Arrays.copyOf(envelope, Containers.parse(envelope).bodyOffset());
      InputStream failing =
          new InputStream() {
            @Override
            public int read() throws IOException {
              throw new IOException("disk on fire");
            }
          };
      var source = new SequenceInputStream(new ByteArrayInputStream(header), failing);

      assertThatThrownBy(() -> bulla.openVerified(source, CTX, 100))
          .isExactlyInstanceOf(UncheckedIOException.class)
          .hasRootCauseMessage("disk on fire");
    }
  }

  @Nested
  class Argument_checks {

    static Stream<Named<Consumer<Bulla>>> nullArguments() {
      var source = new ByteArrayInputStream(new byte[0]);
      var target = new ByteArrayOutputStream();
      return Stream.of(
          named("sealing without target", bulla -> bulla.sealing(null, CTX)),
          named("sealing without context", bulla -> bulla.sealing(target, null)),
          named("opening without source", bulla -> bulla.opening(null, CTX)),
          named("opening without context", bulla -> bulla.opening(source, null)),
          named("openVerified without source", bulla -> bulla.openVerified(null, CTX, 1)),
          named("openVerified without context", bulla -> bulla.openVerified(source, null, 1)));
    }

    @ParameterizedTest
    @MethodSource("nullArguments")
    void null_arguments_are_refused(Consumer<Bulla> call) {
      assertThatThrownBy(() -> call.accept(bulla)).isInstanceOf(NullPointerException.class);
    }
  }
}
