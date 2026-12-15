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
import static org.junit.jupiter.api.Named.named;
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.FRAME_SIZE;
import static org.jwcarman.bulla.EngineFixtures.OPEN_FAILURE;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.writer;
import static org.jwcarman.bulla.EngineFixtures.writerVerifier;

import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.SequenceInputStream;
import java.io.UncheckedIOException;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.UnaryOperator;
import java.util.logging.Level;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.internal.header.Containers;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class StreamTest {

  record Account(UUID id) {}

  private static final String WARNINGS = Bulla.class.getName();
  private static final int TAG = 16;
  private static final UUID ID = UUID.fromString("0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0");
  private static final Account ACCOUNT = new Account(ID);
  private static final Account OTHER_ACCOUNT =
      new Account(UUID.fromString("10000000-0000-0000-0000-000000000001"));
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final KeyConfig SCRIPTED = ScriptedKeyWrapper.key("s");
  private static final Context RAW_CTX = Context.of("table", "accounts", "id", "42");
  private static final Staleness.Stale SLOT_SET = new Staleness.Stale(Set.of(Reason.SLOT_SET));
  private static final Provenance.Signed SIGNED_BY_WRITER =
      new Provenance.Signed("writer", "writer-sid", "ML-DSA-65");

  private static final Kind<Account, byte[]> BLOB =
      Kind.ofBytes("blob", Account.class).contextUuid("id", Account::id);

  private final Bulla bulla = builder().key(A).build();
  private final List<StaleRead> reads = new CopyOnWriteArrayList<>();

  private static Identity partner() {
    return ConfigFixtures.signer("partner", "partner-sid", "ML-DSA-65", DSA_65_OTHER);
  }

  private static Identity partnerVerifier() {
    return ConfigFixtures.verifyOnly("partner", "partner-sid", "ML-DSA-65", DSA_65_OTHER);
  }

  private static Bulla signing() {
    return builder().key(A).signer(writer()).sealSigner("writer").build();
  }

  /** Seals with key {@code b}, so values with only a slot for {@code a} are stale. */
  private Bulla rotated() {
    return builder().key(A).key(B).sealKeys("b").staleListener(reads::add).build();
  }

  private static void assertRefused(ThrowingCallable call) {
    assertThatThrownBy(call)
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage(OPEN_FAILURE)
        .hasNoCause();
  }

  private static <R> byte[] streamed(StreamSealer<R> sealer, R ref, byte[] value, int chunk)
      throws IOException {
    var sink = new ByteArrayOutputStream();
    try (SealingStream out = sealer.sealing(ref, sink)) {
      for (int i = 0; i < value.length; i += chunk) {
        out.write(value, i, Math.min(chunk, value.length - i));
      }
      out.finish();
    }
    return sink.toByteArray();
  }

  private static <R> byte[] readAll(StreamOpener<R> opener, R ref, byte[] envelope)
      throws IOException {
    try (OpeningStream in = opener.opening(ref, new ByteArrayInputStream(envelope))) {
      return in.readAllBytes();
    }
  }

  /** Writes part of a value, then fails inside try-with-resources, as a dropped upload would. */
  private static void sealPartly(StreamSealer<Account> sealer, OutputStream sink, int size)
      throws IOException {
    try (SealingStream out = sealer.sealing(ACCOUNT, sink)) {
      out.write(plaintext(size));
      throw new IOException("source failed");
    }
  }

  @Nested
  class Creating_a_stream_sealer_or_opener {

    private final Kind<Account, byte[]> custom =
        Kind.of("custom-bytes", Account.class, ValueCodec.<byte[]>of(b -> b, b -> b))
            .contextUuid("id", Account::id);

    @Test
    void works_for_a_byte_kind_and_a_raw_kind() {
      assertThat(bulla.streamSealer(BLOB)).hasToString("StreamSealer[blob]");
      assertThat(bulla.streamOpener(BLOB)).hasToString("StreamOpener[blob]");
      assertThat(bulla.streamSealer(Kind.raw())).hasToString("StreamSealer[raw]");
      assertThat(bulla.streamOpener(Kind.raw())).hasToString("StreamOpener[raw]");
    }

    @Test
    void a_stream_sealer_is_refused_for_any_codec_but_bytes_naming_the_purpose() {
      assertThatThrownBy(() -> bulla.streamSealer(custom))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'custom-bytes'")
          .hasMessageContaining("ValueCodec.bytes()");
    }

    @Test
    void a_stream_opener_is_refused_for_any_codec_but_bytes_naming_the_purpose() {
      assertThatThrownBy(() -> bulla.streamOpener(custom))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'custom-bytes'")
          .hasMessageContaining("ValueCodec.bytes()");
    }

    @Test
    void a_refused_codec_is_not_recorded_as_the_purpose() {
      assertThatThrownBy(() -> bulla.streamSealer(custom))
          .isExactlyInstanceOf(ConfigurationException.class);

      assertThat(bulla.streamSealer(Kind.ofBytes("custom-bytes", Account.class))).isNotNull();
    }

    @Test
    void a_stream_sealer_is_refused_on_an_open_only_bulla() {
      var reader = builder().key(A).openOnly().build();

      assertThatThrownBy(() -> reader.streamSealer(BLOB))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'blob'")
          .hasMessageContaining("open-only");
    }

    @Test
    void a_raw_stream_sealer_is_refused_on_an_open_only_bulla() {
      var reader = builder().key(A).openOnly().build();
      var raw = Kind.raw();

      assertThatThrownBy(() -> reader.streamSealer(raw))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'raw'");
    }

    @Test
    void a_stream_opener_works_on_an_open_only_bulla() {
      var reader = builder().key(A).openOnly().build();

      assertThat(reader.streamOpener(BLOB)).isNotNull();
    }

    @Test
    void a_stream_sealer_is_refused_when_no_written_by_identity_is_a_signer_here() {
      var signer = builder().key(A).signer(writer()).verifier(partnerVerifier()).build();
      var kind = BLOB.writtenBy("partner");

      assertThatThrownBy(() -> signer.streamSealer(kind))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'blob'")
          .hasMessageContaining("'partner'");
    }

    @Test
    void a_stream_opener_is_refused_when_no_written_by_identity_is_configured() {
      var kind = BLOB.writtenBy("partner");

      assertThatThrownBy(() -> bulla.streamOpener(kind))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'blob'")
          .hasMessageContaining("'partner'");
    }

    @Test
    void a_stream_opener_logs_each_written_by_name_not_configured() {
      var reader = builder().key(A).signer(writer()).build();
      var kind = BLOB.writtenBy("writer", "billing");

      try (var log = LogCapture.of(WARNINGS)) {
        reader.streamOpener(kind);

        assertThat(log.messages(Level.WARNING))
            .singleElement()
            .asString()
            .contains("'blob'")
            .contains("'billing'");
      }
    }

    @Test
    void the_purpose_registry_is_shared_with_sealers_and_openers() {
      bulla.sealer(BLOB);
      var other = Kind.ofBytes("blob", Account.class);

      assertThat(bulla.streamSealer(BLOB)).isNotNull();
      assertThatThrownBy(() -> bulla.streamOpener(other))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'blob'");
    }

    @Test
    void a_kind_with_previous_contexts_warns_once_per_purpose() {
      var migrated = BLOB.previously(account -> RAW_CTX);
      try (var log = LogCapture.of(WARNINGS)) {
        bulla.streamSealer(migrated);
        bulla.streamOpener(migrated);
        bulla.opener(migrated);

        assertThat(log.messages(Level.WARNING))
            .singleElement()
            .asString()
            .contains("'blob'")
            .contains("previous context");
      }
    }
  }

  @Nested
  class Sealing {

    @ParameterizedTest(name = "{0} bytes")
    @ValueSource(ints = {0, 1, FRAME_SIZE - 1, FRAME_SIZE, FRAME_SIZE + 1, 3 * FRAME_SIZE})
    void a_streamed_value_opens_like_a_sealed_one(int size) throws IOException {
      byte[] value = plaintext(size);

      byte[] streamed = streamed(bulla.streamSealer(BLOB), ACCOUNT, value, 1000);
      Envelope sealed = bulla.sealer(BLOB).seal(ACCOUNT, value);

      assertThat(streamed).hasSameSizeAs(sealed.bytes());
      assertThat(bulla.opener(BLOB).open(ACCOUNT, Envelope.fromBytes(streamed)).value())
          .isEqualTo(value);
    }

    @Test
    void a_raw_kind_seals_under_the_context_given() throws IOException {
      byte[] streamed = streamed(bulla.streamSealer(Kind.raw()), RAW_CTX, plaintext(10), 3);

      assertThat(bulla.opener(Kind.raw()).open(RAW_CTX, Envelope.fromBytes(streamed)).value())
          .isEqualTo(plaintext(10));
    }

    @Test
    void signs_as_the_kinds_writer() throws IOException {
      var signers =
          builder().key(A).signer(writer()).signer(partner()).sealSigner("partner").build();
      var kind = BLOB.writtenBy("writer");

      byte[] streamed = streamed(signers.streamSealer(kind), ACCOUNT, plaintext(10), 10);

      assertThat(signers.opener(kind).open(ACCOUNT, Envelope.fromBytes(streamed)).provenance())
          .isEqualTo(SIGNED_BY_WRITER);
    }

    @Test
    void an_unsigned_kind_never_signs() throws IOException {
      var kind = BLOB.unsigned();
      var signer = signing();

      byte[] streamed = streamed(signer.streamSealer(kind), ACCOUNT, plaintext(10), 10);

      assertThat(signer.opener(kind).open(ACCOUNT, Envelope.fromBytes(streamed)).provenance())
          .isEqualTo(new Provenance.Unsigned());
    }

    @Test
    void nothing_reaches_the_target_before_the_first_frame_is_sealed() throws IOException {
      var sink = new ByteArrayOutputStream();
      try (SealingStream out = bulla.streamSealer(BLOB).sealing(ACCOUNT, sink)) {
        out.write(plaintext(FRAME_SIZE));

        assertThat(sink.size()).isZero();
        out.finish();
      }
      assertThat(sink.size()).isPositive();
    }

    @Test
    void finish_closes_the_target() throws IOException {
      var target = new ClosableSink();

      bulla.streamSealer(BLOB).sealing(ACCOUNT, target).finish();

      assertThat(target.closed()).isTrue();
      assertThat(bulla.opener(BLOB).open(ACCOUNT, Envelope.fromBytes(target.toByteArray())).value())
          .isEmpty();
    }

    @Test
    void closing_after_finish_changes_nothing() throws IOException {
      var sink = new ByteArrayOutputStream();
      SealingStream out = bulla.streamSealer(BLOB).sealing(ACCOUNT, sink);
      out.write(plaintext(10));
      out.finish();
      byte[] finished = sink.toByteArray();

      assertThatCode(out::close).doesNotThrowAnyException();
      assertThat(sink.toByteArray()).isEqualTo(finished);
      assertThat(bulla.opener(BLOB).open(ACCOUNT, Envelope.fromBytes(finished)).value())
          .isEqualTo(plaintext(10));
    }

    @Test
    void writing_after_finish_is_an_illegal_state() throws IOException {
      SealingStream out = bulla.streamSealer(BLOB).sealing(ACCOUNT, new ByteArrayOutputStream());
      out.finish();

      assertThatThrownBy(() -> out.write(1)).isExactlyInstanceOf(IllegalStateException.class);
    }

    @Test
    void finishing_twice_is_an_illegal_state() throws IOException {
      SealingStream out = bulla.streamSealer(BLOB).sealing(ACCOUNT, new ByteArrayOutputStream());
      out.finish();

      assertThatThrownBy(out::finish).isExactlyInstanceOf(IllegalStateException.class);
    }

    @Test
    void the_target_is_closed_when_the_context_cannot_be_built() {
      var broken =
          Kind.ofBytes("broken", Account.class).context("id", (Function<Account, String>) _ -> "");
      var sealer = bulla.streamSealer(broken);
      var target = new ClosableSink();

      assertThatThrownBy(() -> sealer.sealing(ACCOUNT, target))
          .isExactlyInstanceOf(IllegalArgumentException.class);
      assertThat(target.closed()).isTrue();
    }

    @Test
    void the_target_is_closed_when_a_key_service_fails() {
      var failing =
          builder()
              .key(SCRIPTED)
              .keyWrapper(new ScriptedKeyWrapper().unavailableOnSeal())
              .build()
              .streamSealer(BLOB);
      var target = new ClosableSink();

      assertThatThrownBy(() -> failing.sealing(ACCOUNT, target))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
      assertThat(target.closed()).isTrue();
      assertThat(target.size()).isZero();
    }
  }

  @Nested
  class Closing_without_finish {

    static Stream<Arguments> cases() {
      return Stream.of(false, true)
          .flatMap(signed ->
              Stream.of(0, 1, FRAME_SIZE, 2 * FRAME_SIZE, 2 * FRAME_SIZE + 5)
                  .map(size -> Arguments.of(signed ? "signed" : "unsigned", size)));
    }

    @ParameterizedTest(name = "{0}, {1} bytes")
    @MethodSource("cases")
    void after_an_exception_in_try_with_resources_leaves_nothing_that_opens(
        String signing, int size) {
      Bulla sealer = signing.equals("signed") ? signing() : bulla;
      var sink = new ClosableSink();
      var streamSealer = sealer.streamSealer(BLOB);

      assertThatThrownBy(() -> sealPartly(streamSealer, sink, size))
          .isExactlyInstanceOf(IOException.class)
          .hasMessage("source failed");

      assertThat(sink.closed()).isTrue();
      byte[] partial = sink.toByteArray();
      var opener = sealer.streamOpener(BLOB);
      var source = new ByteArrayInputStream(partial);
      assertRefused(() -> readAll(opener, ACCOUNT, partial));
      assertRefused(() -> opener.openVerified(ACCOUNT, source, Long.MAX_VALUE));
    }

    @Test
    void close_does_not_throw_and_writes_no_final_frame() throws IOException {
      var sink = new ByteArrayOutputStream();
      SealingStream out = bulla.streamSealer(BLOB).sealing(ACCOUNT, sink);
      out.write(plaintext(FRAME_SIZE + 1));

      assertThatCode(out::close).doesNotThrowAnyException();

      byte[] partial = sink.toByteArray();
      assertThat(partial.length - Containers.parse(partial).bodyOffset())
          .isEqualTo(FRAME_SIZE + TAG);
    }
  }

  @Nested
  class Opening {

    private byte[] sealed(Bulla by, byte[] value) {
      return by.sealer(BLOB).seal(ACCOUNT, value).bytes();
    }

    @ParameterizedTest(name = "{0} bytes")
    @ValueSource(ints = {0, 1, FRAME_SIZE, FRAME_SIZE + 1, 3 * FRAME_SIZE})
    void opens_with_one_byte_reads(int size) throws IOException {
      byte[] value = plaintext(size);
      byte[] envelope = sealed(bulla, value);

      try (OpeningStream in =
          bulla.streamOpener(BLOB).opening(ACCOUNT, new OneByteInputStream(envelope))) {
        assertThat(in.readAllBytes()).isEqualTo(value);
      }
    }

    @Test
    void the_result_is_unfinished_until_a_read_reaches_the_end() throws IOException {
      byte[] envelope = sealed(bulla, plaintext(10));

      try (OpeningStream in =
          bulla.streamOpener(BLOB).opening(ACCOUNT, new ByteArrayInputStream(envelope))) {
        assertThat(in.result()).isEqualTo(new StreamResult.Unfinished());
        assertThat(in.readNBytes(10)).isEqualTo(plaintext(10));
        assertThat(in.result()).isEqualTo(new StreamResult.Unfinished());

        assertThat(in.read()).isEqualTo(-1);

        assertThat(in.result())
            .isEqualTo(
                new StreamResult.Finished(
                    new Provenance.Unsigned(),
                    new Staleness.Current(),
                    new OpenedBy("a", Optional.empty())));
      }
    }

    @Test
    void a_finished_result_names_the_verified_writer() throws IOException {
      var signer = signing();
      byte[] envelope = sealed(signer, plaintext(10));

      try (OpeningStream in =
          signer.streamOpener(BLOB).opening(ACCOUNT, new ByteArrayInputStream(envelope))) {
        in.readAllBytes();

        assertThat(in.result())
            .isInstanceOfSatisfying(
                StreamResult.Finished.class,
                finished -> assertThat(finished.provenance()).isEqualTo(SIGNED_BY_WRITER));
      }
    }

    @Test
    void the_listener_is_called_once_at_the_end_of_a_stale_value() throws IOException {
      byte[] envelope = sealed(bulla, plaintext(10));
      var reader = rotated();

      try (OpeningStream in =
          reader.streamOpener(BLOB).opening(ACCOUNT, new ByteArrayInputStream(envelope))) {
        in.readNBytes(10);
        assertThat(reads).isEmpty();

        assertThat(in.read()).isEqualTo(-1);
        assertThat(in.read()).isEqualTo(-1);

        assertThat(reads)
            .containsExactly(new StaleRead("blob", SLOT_SET, new Provenance.Unsigned()));
        assertThat(in.result())
            .isInstanceOfSatisfying(
                StreamResult.Finished.class,
                finished -> assertThat(finished.staleness()).isEqualTo(SLOT_SET));
      }
    }

    @Test
    void the_listener_is_not_called_for_a_current_value() throws IOException {
      var reader = rotated();
      byte[] envelope = sealed(reader, plaintext(10));

      readAll(reader.streamOpener(BLOB), ACCOUNT, envelope);

      assertThat(reads).isEmpty();
    }

    @Test
    void the_listener_is_not_called_for_a_stream_closed_early() throws IOException {
      byte[] envelope = sealed(bulla, plaintext(3 * FRAME_SIZE));
      var reader = rotated();

      try (OpeningStream in =
          reader.streamOpener(BLOB).opening(ACCOUNT, new ByteArrayInputStream(envelope))) {
        in.readNBytes(10);
      }

      assertThat(reads).isEmpty();
    }

    @Test
    void a_raw_kind_reports_stale_reads_as_raw() throws IOException {
      byte[] envelope = bulla.sealer(Kind.raw()).seal(RAW_CTX, plaintext(10)).bytes();

      readAll(rotated().streamOpener(Kind.raw()), RAW_CTX, envelope);

      assertThat(reads).containsExactly(new StaleRead("raw", SLOT_SET, new Provenance.Unsigned()));
    }

    @Test
    void an_open_only_reader_finishes_unmeasured_and_never_reports() throws IOException {
      byte[] envelope = sealed(bulla, plaintext(10));
      var reader = builder().key(A).openOnly().staleListener(reads::add).build();

      try (OpeningStream in =
          reader.streamOpener(BLOB).opening(ACCOUNT, new ByteArrayInputStream(envelope))) {
        in.readAllBytes();

        assertThat(in.result())
            .isInstanceOfSatisfying(
                StreamResult.Finished.class,
                finished -> assertThat(finished.staleness()).isEqualTo(new Staleness.Unmeasured()));
      }
      assertThat(reads).isEmpty();
    }

    @Test
    void a_truncated_stream_fails_at_the_end_and_stays_unfinished() throws IOException {
      byte[] envelope = sealed(rotated(), plaintext(3 * FRAME_SIZE));
      byte[] truncated = Arrays.copyOf(envelope, envelope.length - FRAME_SIZE - TAG);
      var reader = rotated();

      try (OpeningStream in =
          reader.streamOpener(BLOB).opening(ACCOUNT, new ByteArrayInputStream(truncated))) {
        assertThat(in.readNBytes(FRAME_SIZE)).isEqualTo(plaintext(FRAME_SIZE));
        assertRefused(in::readAllBytes);

        assertThat(in.result()).isEqualTo(new StreamResult.Unfinished());
      }
      assertThat(reads).isEmpty();
    }

    @Test
    void trailing_data_fails_at_the_end() throws IOException {
      byte[] envelope = sealed(bulla, plaintext(10));
      byte[] trailing = Arrays.copyOf(envelope, envelope.length + 1);

      try (OpeningStream in =
          bulla.streamOpener(BLOB).opening(ACCOUNT, new ByteArrayInputStream(trailing))) {
        assertRefused(in::readAllBytes);
        assertThat(in.result()).isEqualTo(new StreamResult.Unfinished());
      }
    }

    @Test
    void a_closed_stream_still_answers_its_result() throws IOException {
      byte[] envelope = sealed(bulla, plaintext(10));
      OpeningStream in =
          bulla.streamOpener(BLOB).opening(ACCOUNT, new ByteArrayInputStream(envelope));
      in.close();

      assertThat(in.result()).isEqualTo(new StreamResult.Unfinished());
    }

    @Test
    void another_reference_is_refused_and_the_source_closed() {
      byte[] envelope = sealed(bulla, plaintext(10));
      var source = new OneByteInputStream(envelope);
      var opener = bulla.streamOpener(BLOB);

      assertRefused(() -> opener.opening(OTHER_ACCOUNT, source));
      assertThat(source.closed()).isTrue();
    }

    @Test
    void the_source_is_closed_when_the_context_cannot_be_built() {
      var broken =
          Kind.ofBytes("broken", Account.class).context("id", (Function<Account, String>) _ -> "");
      var opener = bulla.streamOpener(broken);
      var source = new OneByteInputStream(new byte[] {1});

      assertThatThrownBy(() -> opener.opening(ACCOUNT, source))
          .isExactlyInstanceOf(IllegalArgumentException.class);
      assertThat(source.closed()).isTrue();
    }

    @Test
    void the_source_is_closed_with_the_stream() throws IOException {
      var source = new OneByteInputStream(sealed(bulla, plaintext(10)));

      try (var _ = bulla.streamOpener(BLOB).opening(ACCOUNT, source)) {
        assertThat(source.closed()).isFalse();
      }
      assertThat(source.closed()).isTrue();
    }
  }

  @Nested
  class Accepting_writers {

    private final ScriptedKeyWrapper sealing = new ScriptedKeyWrapper();
    private final Bulla signedBy =
        builder().key(SCRIPTED).keyWrapper(sealing).signer(writer()).sealSigner("writer").build();
    private final Bulla unsignedBy = builder().key(SCRIPTED).keyWrapper(sealing).build();
    private final ScriptedKeyWrapper backend = new ScriptedKeyWrapper();

    private Bulla reader() {
      return builder()
          .key(SCRIPTED)
          .keyWrapper(backend)
          .verifier(writerVerifier())
          .verifier(partnerVerifier())
          .openOnly()
          .build();
    }

    @Test
    void written_by_accepts_a_listed_writer() throws IOException {
      byte[] envelope = signedBy.sealer(BLOB).seal(ACCOUNT, plaintext(10)).bytes();
      var opener = reader().streamOpener(BLOB.writtenBy("partner", "writer"));

      try (OpeningStream in = opener.opening(ACCOUNT, new ByteArrayInputStream(envelope))) {
        assertThat(in.readAllBytes()).isEqualTo(plaintext(10));
        assertThat(in.result())
            .isInstanceOfSatisfying(
                StreamResult.Finished.class,
                finished -> assertThat(finished.provenance()).isEqualTo(SIGNED_BY_WRITER));
      }
    }

    @Test
    void written_by_refuses_another_writer_before_any_slot() {
      byte[] envelope = signedBy.sealer(BLOB).seal(ACCOUNT, plaintext(10)).bytes();
      var opener = reader().streamOpener(BLOB.writtenBy("partner"));
      var source = new OneByteInputStream(envelope);

      assertRefused(() -> opener.opening(ACCOUNT, source));
      assertThat(backend.recoveries()).isEmpty();
      assertThat(source.closed()).isTrue();
    }

    @Test
    void written_by_refuses_an_unsigned_value_before_any_slot() {
      byte[] envelope = unsignedBy.sealer(BLOB).seal(ACCOUNT, plaintext(10)).bytes();
      var opener = reader().streamOpener(BLOB.writtenBy("writer"));
      var source = new ByteArrayInputStream(envelope);

      assertRefused(() -> opener.opening(ACCOUNT, source));
      assertThat(backend.recoveries()).isEmpty();
    }

    @Test
    void written_by_refuses_a_detached_stream_from_another_writer_before_any_slot() {
      DetachedEnvelope detached = signedBy.streamSealer(BLOB).sealDetached(ACCOUNT, plaintext(10));
      var opener = reader().streamOpener(BLOB.writtenBy("partner"));
      DetachedHeader header = detached.header();
      var body = new ByteArrayInputStream(detached.body());

      assertRefused(() -> opener.openingDetached(ACCOUNT, header, body));
      assertThat(backend.recoveries()).isEmpty();
    }

    @Test
    void written_by_rejects_a_detached_value_from_another_writer_once_it_authenticates() {
      DetachedEnvelope detached = signedBy.streamSealer(BLOB).sealDetached(ACCOUNT, plaintext(10));
      var opener = reader().streamOpener(BLOB.writtenBy("partner"));

      assertThatThrownBy(() -> opener.openDetached(ACCOUNT, detached))
          .isInstanceOfSatisfying(
              RejectedWriterException.class,
              e ->
                  assertThat(e.provenance())
                      .isEqualTo(new Provenance.Signed("writer", "writer-sid", "ML-DSA-65")));
    }

    @Test
    void written_by_rejects_another_writer_on_open_verified_once_it_authenticates() {
      byte[] envelope = signedBy.sealer(BLOB).seal(ACCOUNT, plaintext(10)).bytes();
      var opener = reader().streamOpener(BLOB.writtenBy("partner"));
      var source = new ByteArrayInputStream(envelope);

      assertThatThrownBy(() -> opener.openVerified(ACCOUNT, source, 100))
          .isInstanceOf(RejectedWriterException.class);
    }
  }

  @Nested
  class Previous_contexts {

    private static final Function<Account, Context> LEDGER =
        account -> Context.of("table", "blobs", "id", account.id().toString());
    private static final Kind<Account, byte[]> MIGRATED =
        Kind.ofBytes("migrated-blob", Account.class)
            .contextUuid("id", Account::id)
            .previously(LEDGER);

    private final ScriptedKeyWrapper backend = new ScriptedKeyWrapper();
    private final Bulla scripted = builder().key(SCRIPTED).keyWrapper(backend).build();

    private byte[] sealedUnder(Context context) {
      return scripted.sealer(Kind.raw()).seal(context, plaintext(10)).bytes();
    }

    private StreamResult resultOf(StreamOpener<Account> opener, byte[] envelope)
        throws IOException {
      try (OpeningStream in = opener.opening(ACCOUNT, new ByteArrayInputStream(envelope))) {
        assertThat(in.readAllBytes()).isEqualTo(plaintext(10));
        return in.result();
      }
    }

    @Test
    void a_value_under_a_previous_context_finishes_stale_with_context_after_one_call()
        throws IOException {
      byte[] envelope = sealedUnder(LEDGER.apply(ACCOUNT));

      StreamResult result = resultOf(scripted.streamOpener(MIGRATED), envelope);

      assertThat(result)
          .isInstanceOfSatisfying(
              StreamResult.Finished.class,
              finished ->
                  assertThat(finished.staleness())
                      .isEqualTo(new Staleness.Stale(Set.of(Reason.CONTEXT))));
      assertThat(backend.recoveries()).containsExactly("s");
    }

    @Test
    void a_previous_context_equal_to_the_current_one_is_skipped() throws IOException {
      var opener = scripted.streamOpener(Kind.raw().previously(ctx -> ctx));
      byte[] envelope = sealedUnder(RAW_CTX);

      try (OpeningStream in = opener.opening(RAW_CTX, new ByteArrayInputStream(envelope))) {
        in.readAllBytes();

        assertThat(in.result())
            .isInstanceOfSatisfying(
                StreamResult.Finished.class,
                finished -> assertThat(finished.staleness()).isEqualTo(new Staleness.Current()));
      }
    }

    @Test
    void a_value_under_none_of_them_is_refused() {
      byte[] envelope = sealedUnder(LEDGER.apply(OTHER_ACCOUNT));
      var opener = scripted.streamOpener(MIGRATED);
      var source = new ByteArrayInputStream(envelope);

      assertRefused(() -> opener.opening(ACCOUNT, source));
    }

    @Test
    void a_key_service_failure_is_not_a_reason_to_try_the_next_context() {
      byte[] envelope = sealedUnder(LEDGER.apply(ACCOUNT));
      backend.script("s", ScriptedKeyWrapper.Outcome.UNAVAILABLE);
      var opener = scripted.streamOpener(MIGRATED);
      var source = new OneByteInputStream(envelope);

      assertThatThrownBy(() -> opener.opening(ACCOUNT, source))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
      assertThat(backend.recoveries()).containsExactly("s");
      assertThat(source.closed()).isTrue();
    }

    @Test
    void open_verified_and_open_detached_try_previous_contexts_too() {
      var opener = scripted.streamOpener(MIGRATED);
      byte[] envelope = sealedUnder(LEDGER.apply(ACCOUNT));
      DetachedEnvelope detached =
          scripted.streamSealer(Kind.raw()).sealDetached(LEDGER.apply(ACCOUNT), plaintext(10));
      var stale = new Staleness.Stale(Set.of(Reason.CONTEXT));

      assertThat(
              opener
                  .openVerified(ACCOUNT, new ByteArrayInputStream(envelope), Long.MAX_VALUE)
                  .staleness())
          .isEqualTo(stale);
      assertThat(opener.openDetached(ACCOUNT, detached).staleness()).isEqualTo(stale);
    }
  }

  @Nested
  class In_memory_forms {

    @Test
    void open_verified_returns_the_value_and_reports_a_stale_one() {
      byte[] envelope = bulla.sealer(BLOB).seal(ACCOUNT, plaintext(10)).bytes();
      var reader = rotated();

      Opened<byte[]> opened =
          reader
              .streamOpener(BLOB)
              .openVerified(ACCOUNT, new OneByteInputStream(envelope), Long.MAX_VALUE);

      assertThat(opened.value()).isEqualTo(plaintext(10));
      assertThat(opened.staleness()).isEqualTo(SLOT_SET);
      assertThat(reads).containsExactly(new StaleRead("blob", SLOT_SET, new Provenance.Unsigned()));
    }

    @Test
    void open_verified_refuses_a_value_over_the_maximum() {
      byte[] envelope = bulla.sealer(BLOB).seal(ACCOUNT, plaintext(10)).bytes();
      var opener = bulla.streamOpener(BLOB);
      var source = new ByteArrayInputStream(envelope);

      assertThatThrownBy(() -> opener.openVerified(ACCOUNT, source, 9))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("envelope exceeds maxBytes");
    }

    @Test
    void open_verified_refuses_a_negative_maximum() {
      var opener = bulla.streamOpener(BLOB);
      var source = new ByteArrayInputStream(new byte[0]);

      assertThatThrownBy(() -> opener.openVerified(ACCOUNT, source, -1))
          .isExactlyInstanceOf(IllegalArgumentException.class)
          .hasMessage("maxBytes must not be negative");
    }

    @ParameterizedTest(name = "{0} bytes")
    @ValueSource(ints = {0, 1, FRAME_SIZE, FRAME_SIZE + 1, 3 * FRAME_SIZE})
    void seal_detached_round_trips(int size) {
      DetachedEnvelope detached = bulla.streamSealer(BLOB).sealDetached(ACCOUNT, plaintext(size));

      Opened<byte[]> opened = bulla.streamOpener(BLOB).openDetached(ACCOUNT, detached);

      assertThat(opened.value()).isEqualTo(plaintext(size));
      assertThat(opened.openedBy().keyName()).isEqualTo("a");
    }

    @Test
    void open_detached_reports_a_stale_value() {
      DetachedEnvelope detached = bulla.streamSealer(BLOB).sealDetached(ACCOUNT, plaintext(10));

      assertThat(rotated().streamOpener(BLOB).openDetached(ACCOUNT, detached).staleness())
          .isEqualTo(SLOT_SET);
      assertThat(reads).containsExactly(new StaleRead("blob", SLOT_SET, new Provenance.Unsigned()));
    }

    @Test
    void a_body_from_another_envelope_is_refused() {
      var sealer = bulla.streamSealer(BLOB);
      DetachedEnvelope first = sealer.sealDetached(ACCOUNT, plaintext(10));
      DetachedEnvelope second = sealer.sealDetached(ACCOUNT, plaintext(10));
      var mixed = new DetachedEnvelope(first.header(), second.body());
      var opener = bulla.streamOpener(BLOB);

      assertRefused(() -> opener.openDetached(ACCOUNT, mixed));
    }
  }

  @Nested
  class Detached_streams {

    private final StreamSealer<Account> sealer = bulla.streamSealer(BLOB);
    private final StreamOpener<Account> opener = bulla.streamOpener(BLOB);

    @ParameterizedTest(name = "{0} bytes")
    @ValueSource(ints = {0, 1, FRAME_SIZE, 2 * FRAME_SIZE, 2 * FRAME_SIZE + 1})
    void a_finished_body_opens_against_its_header(int size) throws IOException {
      var target = new ClosableSink();
      DetachedHeader header;
      try (DetachedSealing sealing = sealer.sealingDetached(ACCOUNT, target)) {
        header = sealing.header();
        sealing.body().write(plaintext(size));
        sealing.body().finish();
      }

      assertThat(target.closed()).isTrue();
      try (OpeningStream in =
          opener.openingDetached(ACCOUNT, header, new OneByteInputStream(target.toByteArray()))) {
        assertThat(in.readAllBytes()).isEqualTo(plaintext(size));
        assertThat(in.result()).isInstanceOf(StreamResult.Finished.class);
      }
    }

    @Test
    void the_header_comes_before_any_body_byte_is_written() {
      var sink = new ByteArrayOutputStream();

      DetachedSealing sealing = sealer.sealingDetached(ACCOUNT, sink);

      assertThat(Arrays.copyOf(sealing.header().bytes(), 6))
          .containsExactly(0x89, 0x42, 0x55, 0x4C, 1, 1);
      assertThat(sink.size()).isZero();
    }

    @Test
    void a_body_closed_without_finish_never_opens() throws IOException {
      var target = new ClosableSink();
      DetachedHeader header;
      try (DetachedSealing sealing = sealer.sealingDetached(ACCOUNT, target)) {
        header = sealing.header();
        sealing.body().write(plaintext(2 * FRAME_SIZE + 1));
      }
      byte[] body = target.toByteArray();
      var partial = new DetachedEnvelope(header, body);

      assertThat(target.closed()).isTrue();
      assertRefused(() -> opener.openDetached(ACCOUNT, partial));
      try (OpeningStream in =
          opener.openingDetached(ACCOUNT, header, new ByteArrayInputStream(body))) {
        assertRefused(in::readAllBytes);
        assertThat(in.result()).isEqualTo(new StreamResult.Unfinished());
      }
    }

    @Test
    void a_body_with_another_data_version_is_refused() {
      DetachedEnvelope detached = sealer.sealDetached(ACCOUNT, plaintext(10));
      byte[] body = detached.body();
      body[4] = 2;
      DetachedHeader header = detached.header();
      var source = new OneByteInputStream(body);

      assertRefused(() -> opener.openingDetached(ACCOUNT, header, source));
      assertThat(source.closed()).isTrue();
    }

    @Test
    void the_header_is_checked_against_the_reference_before_returning() {
      DetachedEnvelope detached = sealer.sealDetached(ACCOUNT, plaintext(10));
      DetachedHeader header = detached.header();
      var source = new OneByteInputStream(detached.body());

      assertRefused(() -> opener.openingDetached(OTHER_ACCOUNT, header, source));
      assertThat(source.closed()).isTrue();
    }

    @Test
    void the_body_target_is_closed_when_the_context_cannot_be_built() {
      var broken =
          Kind.ofBytes("broken", Account.class).context("id", (Function<Account, String>) _ -> "");
      var brokenSealer = bulla.streamSealer(broken);
      var target = new ClosableSink();

      assertThatThrownBy(() -> brokenSealer.sealingDetached(ACCOUNT, target))
          .isExactlyInstanceOf(IllegalArgumentException.class);
      assertThat(target.closed()).isTrue();
    }

    @Test
    void the_listener_is_called_at_the_end_of_a_stale_detached_body() throws IOException {
      DetachedEnvelope detached = sealer.sealDetached(ACCOUNT, plaintext(10));
      var reader = rotated();

      try (OpeningStream in =
          reader
              .streamOpener(BLOB)
              .openingDetached(
                  ACCOUNT, detached.header(), new ByteArrayInputStream(detached.body()))) {
        in.readAllBytes();
      }

      assertThat(reads).containsExactly(new StaleRead("blob", SLOT_SET, new Provenance.Unsigned()));
    }
  }

  /** Framing mechanics, through the raw kind: how frames are written, read and checked. */
  @Nested
  class Frames {

    private static final int FULL = FRAME_SIZE + TAG;

    private final StreamSealer<Context> sealer = bulla.streamSealer(Kind.raw());
    private final StreamOpener<Context> opener = bulla.streamOpener(Kind.raw());

    private static int bodyStart(byte[] envelope) {
      return Containers.parse(envelope).bodyOffset();
    }

    @Test
    void single_byte_writes_give_an_envelope_that_opens() throws IOException {
      byte[] value = plaintext(FRAME_SIZE + 3);

      byte[] envelope = streamed(sealer, RAW_CTX, value, 1);

      assertThat(Ops.open(bulla, Envelope.fromBytes(envelope), RAW_CTX).value()).isEqualTo(value);
    }

    @Test
    void the_streamed_envelope_is_an_attached_container() throws IOException {
      byte[] envelope = streamed(sealer, RAW_CTX, plaintext(10), 10);

      assertThat(Arrays.copyOf(envelope, 6)).containsExactly(0x89, 0x42, 0x55, 0x4C, 1, 0);
    }

    @Test
    void a_flushing_wrapper_closed_after_finish_does_not_fail() throws IOException {
      var sink = new ByteArrayOutputStream();
      byte[] value = plaintext(FRAME_SIZE + 3);
      try (SealingStream out = sealer.sealing(RAW_CTX, sink);
          var wrapper = new BufferedOutputStream(out)) {
        wrapper.write(value);
        wrapper.flush();
        out.finish();
      }

      assertThat(Ops.open(bulla, Envelope.fromBytes(sink.toByteArray()), RAW_CTX).value())
          .isEqualTo(value);
    }

    @Test
    void a_stream_that_is_never_written_still_seals_an_empty_value() throws IOException {
      var sink = new ByteArrayOutputStream();

      sealer.sealing(RAW_CTX, sink).finish();

      assertThat(Ops.open(bulla, Envelope.fromBytes(sink.toByteArray()), RAW_CTX).value())
          .isEmpty();
    }

    @Test
    void the_source_is_closed_when_the_input_is_not_an_envelope() {
      var source = new OneByteInputStream(new byte[] {1, 2, 3});

      assertRefused(() -> opener.opening(RAW_CTX, source));
      assertThat(source.closed()).isTrue();
    }

    @Test
    void opening_reads_no_body_byte_before_the_first_read() throws IOException {
      byte[] envelope = Ops.seal(bulla, plaintext(10), RAW_CTX).bytes();
      var source = new OneByteInputStream(envelope);

      try (var _ = opener.opening(RAW_CTX, source)) {
        assertThat(source.remaining()).isEqualTo(10 + TAG);
      }
    }

    @Test
    void a_tampered_frame_fails_on_read_and_keeps_failing() throws IOException {
      byte[] sealed = Ops.seal(bulla, plaintext(10), RAW_CTX).bytes();
      var source = new ByteArrayInputStream(Envelopes.flip(sealed, bodyStart(sealed) + 3));

      try (OpeningStream in = opener.opening(RAW_CTX, source)) {
        assertRefused(in::read);
        assertRefused(in::read);
      }
    }

    @Test
    void reordered_frames_fail_on_the_first_read() throws IOException {
      byte[] envelope = Ops.seal(bulla, plaintext(3 * FRAME_SIZE), RAW_CTX).bytes();
      int body = bodyStart(envelope);
      byte[] swapped = envelope.clone();
      System.arraycopy(envelope, body + FULL, swapped, body, FULL);
      System.arraycopy(envelope, body, swapped, body + FULL, FULL);

      try (OpeningStream in = opener.opening(RAW_CTX, new ByteArrayInputStream(swapped))) {
        assertRefused(in::read);
      }
    }

    @Test
    void a_duplicated_frame_fails_after_the_genuine_one() throws IOException {
      byte[] envelope = Ops.seal(bulla, plaintext(2 * FRAME_SIZE), RAW_CTX).bytes();
      int body = bodyStart(envelope);
      byte[] duplicated = Arrays.copyOf(envelope, envelope.length + FULL);
      System.arraycopy(envelope, body, duplicated, body + FULL, envelope.length - body);

      try (OpeningStream in = opener.opening(RAW_CTX, new ByteArrayInputStream(duplicated))) {
        assertThat(in.readNBytes(FRAME_SIZE)).isEqualTo(plaintext(FRAME_SIZE));
        assertRefused(in::read);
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
      byte[] other = convert.apply(Ops.seal(bulla, plaintext(10), RAW_CTX).bytes());
      var source = new ByteArrayInputStream(other);

      assertRefused(() -> opener.opening(RAW_CTX, source));
    }
  }

  /** The edges of reading a whole envelope from a stream before returning it. */
  @Nested
  class Open_verified_edges {

    private final StreamOpener<Context> opener = bulla.streamOpener(Kind.raw());

    @Test
    void a_huge_maximum_is_accepted() {
      var source = new ByteArrayInputStream(Ops.seal(bulla, plaintext(10), RAW_CTX).bytes());

      assertThat(opener.openVerified(RAW_CTX, source, Long.MAX_VALUE).value())
          .isEqualTo(plaintext(10));
    }

    @Test
    void a_truncated_envelope_returns_nothing() {
      byte[] envelope = Ops.seal(bulla, plaintext(2 * FRAME_SIZE), RAW_CTX).bytes();
      var source =
          new ByteArrayInputStream(Arrays.copyOf(envelope, envelope.length - FRAME_SIZE - TAG));

      assertRefused(() -> opener.openVerified(RAW_CTX, source, Long.MAX_VALUE));
    }

    @Test
    void trailing_data_is_refused() {
      byte[] envelope = Ops.seal(bulla, plaintext(10), RAW_CTX).bytes();
      var source = new ByteArrayInputStream(Arrays.copyOf(envelope, envelope.length + 1));

      assertRefused(() -> opener.openVerified(RAW_CTX, source, Long.MAX_VALUE));
    }

    @Test
    void a_detached_header_is_refused() {
      byte[] header = Ops.sealDetached(bulla, plaintext(10), RAW_CTX).header().bytes();
      var source = new ByteArrayInputStream(header);

      assertRefused(() -> opener.openVerified(RAW_CTX, source, 100));
    }

    @Test
    void reading_stops_once_the_body_is_certainly_too_long() {
      byte[] envelope = Ops.seal(bulla, plaintext(3 * FRAME_SIZE), RAW_CTX).bytes();
      var source = new OneByteInputStream(envelope);
      int max = 10;

      assertThatThrownBy(() -> opener.openVerified(RAW_CTX, source, max))
          .isExactlyInstanceOf(IllegalStateException.class);
      int pulled = envelope.length - source.remaining();
      assertThat(pulled).isEqualTo(Containers.parse(envelope).bodyOffset() + max + TAG + 1);
    }

    @Test
    void the_source_is_left_open() {
      var source = new OneByteInputStream(Ops.seal(bulla, plaintext(10), RAW_CTX).bytes());

      opener.openVerified(RAW_CTX, source, 100);

      assertThat(source.closed()).isFalse();
    }

    @Test
    void a_body_read_failure_surfaces_as_an_unchecked_io_exception() {
      byte[] envelope = Ops.seal(bulla, plaintext(10), RAW_CTX).bytes();
      byte[] header = Arrays.copyOf(envelope, Containers.parse(envelope).bodyOffset());
      InputStream failing =
          new InputStream() {
            @Override
            public int read() throws IOException {
              throw new IOException("disk on fire");
            }
          };
      var source = new SequenceInputStream(new ByteArrayInputStream(header), failing);

      assertThatThrownBy(() -> opener.openVerified(RAW_CTX, source, 100))
          .isExactlyInstanceOf(UncheckedIOException.class)
          .hasRootCauseMessage("disk on fire");
    }
  }

  /** The detached container forms, through the raw kind. */
  @Nested
  class Detached_forms {

    private static final int BODY_PREFIX = 6;

    private final StreamSealer<Context> sealer = bulla.streamSealer(Kind.raw());
    private final StreamOpener<Context> opener = bulla.streamOpener(Kind.raw());

    private static byte[] withDataVersion(byte[] body, int dataVersion) {
      byte[] copy = body.clone();
      copy[4] = (byte) dataVersion;
      return copy;
    }

    @Test
    void header_and_body_are_the_detached_container_forms() {
      DetachedEnvelope detached = sealer.sealDetached(RAW_CTX, plaintext(10));

      assertThat(Arrays.copyOf(detached.header().bytes(), 6))
          .containsExactly(0x89, 0x42, 0x55, 0x4C, 1, 1);
      assertThat(detached.body())
          .hasSize(BODY_PREFIX + 10 + TAG)
          .startsWith(0x89, 0x42, 0x55, 0x4C, 1, 2);
    }

    @Test
    void an_attached_envelope_split_by_hand_opens_detached() {
      byte[] envelope = Ops.seal(bulla, plaintext(10), RAW_CTX).bytes();
      byte[] header = Containers.detachedHeader(Containers.parse(envelope).headerBytes());
      byte[] body = Containers.detachedBody(1, Envelopes.body(envelope));

      assertThat(Ops.openDetached(bulla, DetachedHeader.fromBytes(header), body, RAW_CTX).value())
          .isEqualTo(plaintext(10));
    }

    @ParameterizedTest(name = "dataVersion {0}")
    @ValueSource(ints = {0, 2, 255})
    void a_body_with_another_data_version_is_refused(int dataVersion) {
      DetachedEnvelope detached = sealer.sealDetached(RAW_CTX, plaintext(10));
      var other =
          new DetachedEnvelope(detached.header(), withDataVersion(detached.body(), dataVersion));

      assertRefused(() -> opener.openDetached(RAW_CTX, other));
    }

    static Stream<Named<Swap>> swaps() {
      return Stream.of(
          named("header as the body", Swap.HEADER_AS_BODY),
          named("attached envelope as the body", Swap.ATTACHED_AS_BODY));
    }

    @ParameterizedTest
    @MethodSource("swaps")
    void the_body_must_be_a_detached_body(Swap swap) {
      byte[] attached = Ops.seal(bulla, plaintext(10), RAW_CTX).bytes();
      DetachedEnvelope detached = sealer.sealDetached(RAW_CTX, plaintext(10));
      byte[] body = swap.body(attached, detached);
      var swapped = new DetachedEnvelope(detached.header(), body);
      DetachedHeader header = detached.header();
      var source = new ByteArrayInputStream(body);

      assertRefused(() -> opener.openDetached(RAW_CTX, swapped));
      assertRefused(() -> opener.openingDetached(RAW_CTX, header, source));
    }

    @ParameterizedTest(name = "{0} bytes")
    @ValueSource(ints = {0, 1, FRAME_SIZE, 2 * FRAME_SIZE + 1})
    void opening_detached_with_one_byte_reads(int size) throws IOException {
      DetachedEnvelope detached = sealer.sealDetached(RAW_CTX, plaintext(size));

      try (OpeningStream in =
          opener.openingDetached(
              RAW_CTX, detached.header(), new OneByteInputStream(detached.body()))) {
        assertThat(in.readAllBytes()).isEqualTo(plaintext(size));
      }
    }

    @Test
    void a_truncated_body_throws_at_end() throws IOException {
      DetachedEnvelope detached = sealer.sealDetached(RAW_CTX, plaintext(2 * FRAME_SIZE));
      byte[] body = detached.body();
      var truncated = new ByteArrayInputStream(Arrays.copyOf(body, body.length - FRAME_SIZE - TAG));

      try (OpeningStream in = opener.openingDetached(RAW_CTX, detached.header(), truncated)) {
        assertRefused(in::readAllBytes);
      }
    }

    @Test
    void closing_the_body_stream_closes_the_target() throws IOException {
      var target = new ClosableSink();

      sealer.sealingDetached(RAW_CTX, target).body().close();

      assertThat(target.closed()).isTrue();
    }

    @Test
    void the_body_target_is_closed_when_a_key_service_fails_on_seal() {
      var failing =
          builder()
              .key(SCRIPTED)
              .keyWrapper(new ScriptedKeyWrapper().unavailableOnSeal())
              .build()
              .streamSealer(Kind.raw());
      var target = new ClosableSink();

      assertThatThrownBy(() -> failing.sealingDetached(RAW_CTX, target))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
      assertThat(target.closed()).isTrue();
    }
  }

  /** What replaces a detached envelope's body: the wrong container form. */
  enum Swap {
    HEADER_AS_BODY,
    ATTACHED_AS_BODY;

    byte[] body(byte[] attached, DetachedEnvelope detached) {
      return switch (this) {
        case HEADER_AS_BODY -> detached.header().bytes();
        case ATTACHED_AS_BODY -> attached;
      };
    }
  }

  @Nested
  class Detached_sealing_values {

    private final DetachedHeader header = Ops.sealDetached(bulla, plaintext(10), RAW_CTX).header();
    private final SealingStream body = Ops.sealing(bulla, new ByteArrayOutputStream(), RAW_CTX);

    @Test
    void it_carries_the_header_and_the_body_stream() {
      var sealing = new DetachedSealing(header, body);

      assertThat(sealing.header()).isSameAs(header);
      assertThat(sealing.body()).isSameAs(body);
    }

    @Test
    void equality_compares_header_content_and_body_identity() {
      var sealing = new DetachedSealing(header, body);
      var otherBody = Ops.sealing(bulla, new ByteArrayOutputStream(), RAW_CTX);

      assertThat(sealing)
          .isEqualTo(new DetachedSealing(DetachedHeader.fromBytes(header.bytes()), body))
          .hasSameHashCodeAs(new DetachedSealing(DetachedHeader.fromBytes(header.bytes()), body))
          .isNotEqualTo(new DetachedSealing(header, otherBody))
          .isNotEqualTo("DetachedSealing");
    }

    @Test
    void to_string_prints_the_header_length_only() {
      assertThat(new DetachedSealing(header, body))
          .hasToString("DetachedSealing[header=" + header + "]");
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
  class Stream_results {

    @Test
    void a_finished_result_refuses_nulls() {
      var writer = new Provenance.Unsigned();
      var current = new Staleness.Current();
      var openedBy = new OpenedBy("a", Optional.empty());

      assertThatThrownBy(() -> new StreamResult.Finished(null, current, openedBy))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> new StreamResult.Finished(writer, null, openedBy))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> new StreamResult.Finished(writer, current, null))
          .isExactlyInstanceOf(NullPointerException.class);
    }
  }

  @Nested
  class Argument_checks {

    static Stream<Named<Consumer<Bulla>>> nullArguments() {
      var source = new ByteArrayInputStream(new byte[0]);
      var target = new ByteArrayOutputStream();
      byte[] bytes = new byte[1];
      DetachedEnvelope detached =
          builder().key(A).build().streamSealer(BLOB).sealDetached(ACCOUNT, bytes);
      DetachedHeader header = detached.header();
      return Stream.of(
          named("streamSealer without kind", b -> b.streamSealer((Kind<Account, byte[]>) null)),
          named("streamSealer without raw kind", b -> b.streamSealer((RawKind) null)),
          named("streamOpener without kind", b -> b.streamOpener((Kind<Account, byte[]>) null)),
          named("streamOpener without raw kind", b -> b.streamOpener((RawKind) null)),
          named("sealing without ref", b -> b.streamSealer(BLOB).sealing(null, target)),
          named("sealing without target", b -> b.streamSealer(BLOB).sealing(ACCOUNT, null)),
          named("sealDetached without ref", b -> b.streamSealer(BLOB).sealDetached(null, bytes)),
          named("sealDetached without body", b -> b.streamSealer(BLOB).sealDetached(ACCOUNT, null)),
          named(
              "sealingDetached without ref",
              b -> b.streamSealer(BLOB).sealingDetached(null, target)),
          named(
              "sealingDetached without target",
              b -> b.streamSealer(BLOB).sealingDetached(ACCOUNT, null)),
          named("opening without ref", b -> b.streamOpener(BLOB).opening(null, source)),
          named("opening without source", b -> b.streamOpener(BLOB).opening(ACCOUNT, null)),
          named(
              "openingDetached without ref",
              b -> b.streamOpener(BLOB).openingDetached(null, header, source)),
          named(
              "openingDetached without header",
              b -> b.streamOpener(BLOB).openingDetached(ACCOUNT, null, source)),
          named(
              "openingDetached without body",
              b -> b.streamOpener(BLOB).openingDetached(ACCOUNT, header, null)),
          named("openDetached without ref", b -> b.streamOpener(BLOB).openDetached(null, detached)),
          named(
              "openDetached without envelope",
              b -> b.streamOpener(BLOB).openDetached(ACCOUNT, null)),
          named(
              "openVerified without ref", b -> b.streamOpener(BLOB).openVerified(null, source, 1)),
          named(
              "openVerified without source",
              b -> b.streamOpener(BLOB).openVerified(ACCOUNT, null, 1)));
    }

    @ParameterizedTest
    @MethodSource("nullArguments")
    void null_arguments_are_refused(Consumer<Bulla> call) {
      var fresh = builder().key(A).build();

      assertThatThrownBy(() -> call.accept(fresh)).isInstanceOf(NullPointerException.class);
    }
  }
}
