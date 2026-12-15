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
import static org.jwcarman.bulla.EngineFixtures.DSA_44;
import static org.jwcarman.bulla.EngineFixtures.DSA_65;
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.FRAME_SIZE;
import static org.jwcarman.bulla.EngineFixtures.KEM_768;
import static org.jwcarman.bulla.EngineFixtures.OPEN_FAILURE;
import static org.jwcarman.bulla.EngineFixtures.OTHER_CTX;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.kem;
import static org.jwcarman.bulla.EngineFixtures.kemWriterOnly;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.writer;

import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.error.RejectedWriterException;
import org.jwcarman.bulla.refresh.Obstacle;
import org.jwcarman.bulla.refresh.RefreshLeftover;
import org.jwcarman.bulla.refresh.RefreshOption;
import org.jwcarman.bulla.refresh.RefreshOutcome;
import org.jwcarman.bulla.refresh.Remaining;
import org.jwcarman.bulla.refresh.StaleListener;
import org.jwcarman.bulla.refresh.StaleRead;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class StreamedRefreshTest {

  record Ref(String id) {}

  private static final byte[] PLAINTEXT = plaintext(2 * FRAME_SIZE + 7);
  private static final String NOTE_TEXT = "a note that is not bytes";
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final KeyConfig X = ConfigFixtures.local("x");
  private static final KeyConfig SCRIPTED = ScriptedKeyWrapper.key("s");
  private static final Provenance WRITER =
      new Provenance.Signed("writer", "writer-sid", "ML-DSA-65");
  private static final Provenance PARTNER =
      new Provenance.Signed("partner", "partner-sid", "ML-DSA-65");
  private static final Obstacle NEEDS_BODY = new Obstacle.NeedsBody();
  private static final Obstacle NEEDS_IN_MEMORY_REFRESH = new Obstacle.NeedsInMemoryRefresh();
  private static final Obstacle OUTSIDE = new Obstacle.OutsideIdentity();
  private static final Kind<Ref, String> NOTE =
      Kind.ofString("note", Ref.class).context("id", Ref::id);
  private static final Ref REF = new Ref("42");

  private final List<RefreshLeftover> leftovers = new CopyOnWriteArrayList<>();

  private final StaleListener recording =
      new StaleListener() {
        @Override
        public void staleRead(StaleRead read) {
          // Only leftovers matter here.
        }

        @Override
        public void refreshLeftover(RefreshLeftover leftover) {
          leftovers.add(leftover);
        }
      };

  private static void assertRefused(ThrowingCallable call) {
    assertThatThrownBy(call)
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage(OPEN_FAILURE)
        .hasNoCause();
  }

  private static Refresher<Context> raw(Bulla bulla) {
    return bulla.refresher(Kind.raw());
  }

  private static Bulla signedLocal() {
    return builder().key(A).signer(writer()).sealSigner("writer").build();
  }

  /** Seals with key {@code b}, so values with only a slot for {@code a} are stale. */
  private static Bulla rotatedTo(KeyConfig... extra) {
    var b = builder().key(A).key(B);
    for (KeyConfig key : extra) {
      b.key(key);
    }
    return b.sealKeys("b").build();
  }

  private static Identity partner() {
    return ConfigFixtures.signer("partner", "partner-sid", "ML-DSA-65", DSA_65_OTHER);
  }

  private static Identity partnerVerifier() {
    return ConfigFixtures.verifyOnly("partner", "partner-sid", "ML-DSA-65", DSA_65_OTHER);
  }

  private static <E> E replaced(RefreshOutcome<E> outcome) {
    return Ops.replaced(outcome);
  }

  /** What a refresh of a whole envelope gives: the outcome and what reached {@code out}. */
  private record Streamed(RefreshOutcome<Header> outcome, byte[] out) {}

  private static Streamed refresh(Refresher<Context> refresher, byte[] envelope, Context ctx)
      throws IOException {
    var out = new ByteArrayOutputStream();
    RefreshOutcome<Header> outcome =
        refresher.refresh(ctx, new ByteArrayInputStream(envelope), out);
    return new Streamed(outcome, out.toByteArray());
  }

  private static Streamed refreshBody(
      Refresher<Context> refresher, Ops.Stored stored, Context ctx, RefreshOption... options)
      throws IOException {
    var bodyOut = new ByteArrayOutputStream();
    RefreshOutcome<Header> outcome =
        refresher.refreshBody(
            ctx, stored.header(), new ByteArrayInputStream(stored.body()), bodyOut, options);
    return new Streamed(outcome, bodyOut.toByteArray());
  }

  @Nested
  class Whole_envelopes {

    private final byte[] onA = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX).bytes();

    @Test
    void a_replaced_envelope_is_written_and_opens() throws IOException {
      Bulla rotated = rotatedTo();

      Streamed streamed = refresh(raw(rotated), onA, CTX);

      Header header = replaced(streamed.outcome());
      Envelope written = Envelope.fromBytes(streamed.out());
      assertThat(written.header()).isEqualTo(header);
      assertThat(header.slots()).extracting(Header.Slot::kid).containsExactly("b-kid");
      Opened<byte[]> opened = Ops.open(rotated, written, CTX);
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.staleness()).isEqualTo(new Staleness.Current());
    }

    @Test
    void a_current_envelope_writes_nothing_and_is_read_to_its_end() throws IOException {
      var source = new OneByteInputStream(onA);
      var out = new ClosableSink();

      RefreshOutcome<Header> outcome = raw(builder().key(A).build()).refresh(CTX, source, out);

      assertThat(outcome).isEqualTo(new RefreshOutcome.Current<>());
      assertThat(out.size()).isZero();
      assertThat(source.remaining()).isZero();
      assertThat(source.closed()).isFalse();
      assertThat(out.closed()).isFalse();
    }

    @Test
    void a_blocked_envelope_writes_nothing_and_reports_the_leftover() throws IOException {
      byte[] signed =
          Ops.seal(
                  builder()
                      .key(A)
                      .sealCipher(Ciphers.CHACHA20_POLY1305)
                      .signer(writer())
                      .sealSigner("writer")
                      .build(),
                  PLAINTEXT,
                  CTX)
              .bytes();
      var reader =
          builder()
              .key(A)
              .verifier(EngineFixtures.writerVerifier())
              .signer(ConfigFixtures.signer("reader", "reader-sid", "ML-DSA-65", DSA_65_OTHER))
              .sealSigner("reader")
              .staleListener(recording)
              .build();

      Streamed streamed = refresh(raw(reader), signed, CTX);

      var expected = List.of(new Remaining(Reason.CIPHER, OUTSIDE));
      assertThat(streamed.outcome()).isEqualTo(new RefreshOutcome.Blocked<>(expected));
      assertThat(streamed.out()).isEmpty();
      assertThat(leftovers).containsExactly(new RefreshLeftover("raw", expected));
    }

    @Test
    void a_writer_the_kind_does_not_accept_is_rejected() {
      var refresher =
          builder().key(A).signer(writer()).build().refresher(Kind.raw().writtenBy("writer"));
      var source = new ByteArrayInputStream(onA);
      var out = new ByteArrayOutputStream();

      assertThatThrownBy(() -> refresher.refresh(CTX, source, out))
          .isInstanceOfSatisfying(
              RejectedWriterException.class,
              e -> assertThat(e.provenance()).isEqualTo(new Provenance.Unsigned()));
      assertThat(out.size()).isZero();
    }

    @Test
    void any_kind_refreshes_since_the_codec_is_never_called() throws IOException {
      byte[] note = builder().key(A).build().sealer(NOTE).seal(REF, NOTE_TEXT).bytes();
      Bulla rotated = rotatedTo();
      var out = new ByteArrayOutputStream();

      RefreshOutcome<Header> outcome =
          rotated.refresher(NOTE).refresh(REF, new ByteArrayInputStream(note), out);

      replaced(outcome);
      assertThat(rotated.opener(NOTE).open(REF, Envelope.fromBytes(out.toByteArray())).value())
          .isEqualTo(NOTE_TEXT);
    }

    @Test
    void a_read_failure_passes_through_untouched() {
      var failure = new IOException("disk on fire");
      InputStream failing =
          new InputStream() {
            @Override
            public int read() throws IOException {
              throw failure;
            }
          };
      var refresher = raw(rotatedTo());
      var out = new ByteArrayOutputStream();

      assertThatThrownBy(() -> refresher.refresh(CTX, failing, out)).isSameAs(failure);
    }

    @Test
    void a_forged_body_is_refused() {
      byte[] signed = Ops.seal(signedLocal(), PLAINTEXT, CTX).bytes();
      byte[] forged = Envelopes.flip(signed, signed.length - 1);
      var refresher = raw(signedLocal());
      var source = new ByteArrayInputStream(forged);
      var out = new ByteArrayOutputStream();

      assertRefused(() -> refresher.refresh(CTX, source, out));
      assertThat(out.size()).isZero();
    }
  }

  @Nested
  class A_header_stored_apart {

    private Ops.Stored sealedWith(String cipher, Context ctx) {
      return Ops.sealBody(
          builder().key(A).sealCipher(cipher).signer(writer()).sealSigner("writer").build(),
          PLAINTEXT,
          ctx);
    }

    @Test
    void refresh_header_reports_a_cipher_change_as_needing_the_body_and_refresh_body_applies_it()
        throws IOException {
      Ops.Stored stored = sealedWith(Ciphers.CHACHA20_POLY1305, CTX);
      Bulla bulla = signedLocal();

      assertThat(raw(bulla).refreshHeader(CTX, stored.header()))
          .isEqualTo(
              new RefreshOutcome.Blocked<>(List.of(new Remaining(Reason.CIPHER, NEEDS_BODY))));

      Streamed streamed = refreshBody(raw(bulla), stored, CTX);

      Header fresh = replaced(streamed.outcome());
      assertThat(fresh.cipher()).isEqualTo(Ciphers.AES_256_GCM);
      Opened<byte[]> opened = Ops.openBody(bulla, fresh, streamed.out(), CTX);
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.provenance()).isEqualTo(WRITER);
      assertThat(opened.staleness()).isEqualTo(new Staleness.Current());
    }

    @Test
    void refresh_body_re_signs() throws IOException {
      Ops.Stored stored = sealedWith(Ciphers.AES_256_GCM, CTX);
      var bulla =
          builder()
              .key(A)
              .signer(
                  Identity.of(
                      "writer",
                      ConfigFixtures.signingKey("writer-44", "ML-DSA-44", DSA_44),
                      ConfigFixtures.verifyingKey("writer-sid", "ML-DSA-65", DSA_65)))
              .sealSigner("writer")
              .build();

      Streamed streamed = refreshBody(raw(bulla), stored, CTX);

      Header fresh = replaced(streamed.outcome());
      assertThat(fresh.sid()).hasValue("writer-44");
      assertThat(Ops.openBody(bulla, fresh, streamed.out(), CTX).value()).isEqualTo(PLAINTEXT);
    }

    @Test
    void refresh_body_moves_a_signed_value() throws IOException {
      Ops.Stored stored = sealedWith(Ciphers.AES_256_GCM, OTHER_CTX);
      Bulla bulla = signedLocal();

      Streamed streamed =
          refreshBody(bulla.refresher(Kind.raw().previously(_ -> OTHER_CTX)), stored, CTX);

      Header fresh = replaced(streamed.outcome());
      assertThat(Ops.openBody(bulla, fresh, streamed.out(), CTX).provenance()).isEqualTo(WRITER);
    }

    @Test
    void refresh_body_rewraps_reading_all_of_the_body_and_leaving_it_open() throws IOException {
      Ops.Stored stored = Ops.sealBody(signedLocal(), PLAINTEXT, CTX);
      Bulla bulla = builder().key(A).key(B).sealKeys("b").signer(writer()).build();
      var bodyIn = new OneByteInputStream(stored.body());
      var bodyOut = new ClosableSink();

      Header fresh = replaced(raw(bulla).refreshBody(CTX, stored.header(), bodyIn, bodyOut));

      assertThat(bodyIn.remaining()).isZero();
      assertThat(bodyIn.closed()).isFalse();
      assertThat(bodyOut.closed()).isFalse();
      assertThat(fresh.slots()).extracting(Header.Slot::kid).containsExactly("b-kid");
      assertThat(Ops.openBody(bulla, fresh, bodyOut.toByteArray(), CTX).value())
          .isEqualTo(PLAINTEXT);
    }

    @Test
    void a_current_value_writes_no_body() throws IOException {
      Ops.Stored stored = Ops.sealBody(builder().key(A).build(), PLAINTEXT, CTX);

      Streamed streamed = refreshBody(raw(builder().key(A).build()), stored, CTX);

      assertThat(streamed.outcome()).isEqualTo(new RefreshOutcome.Current<>());
      assertThat(streamed.out()).isEmpty();
    }

    @Test
    void a_header_read_off_a_whole_envelope_writes_a_stored_body() throws IOException {
      byte[] envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX).bytes();
      var in = new ByteArrayInputStream(envelope);
      Header header = Header.fromStream(in);
      Bulla rotated = rotatedTo();
      var bodyOut = new ByteArrayOutputStream();

      Header fresh = replaced(raw(rotated).refreshBody(CTX, header, in, bodyOut));

      Body body = Body.fromBytes(bodyOut.toByteArray());
      assertThat(Ops.open(rotated, Envelope.of(fresh, body), CTX).value()).isEqualTo(PLAINTEXT);
    }

    @Test
    void foreign_slots_are_kept_unless_dropped() throws IOException {
      Ops.Stored twoSlots =
          Ops.sealBody(builder().key(A).key(X).sealKeys("a", "x").build(), PLAINTEXT, CTX);
      var refresher = raw(rotatedTo());

      Header kept = replaced(refreshBody(refresher, twoSlots, CTX).outcome());
      Header dropped =
          replaced(
              refreshBody(refresher, twoSlots, CTX, RefreshOption.DROP_FOREIGN_SLOTS).outcome());

      assertThat(kept.slots()).extracting(Header.Slot::kid).containsExactly("b-kid", "x-kid");
      assertThat(dropped.slots()).extracting(Header.Slot::kid).containsExactly("b-kid");
    }

    @Test
    void the_body_is_read_through_a_single_unwrap() throws IOException {
      var backend = new ScriptedKeyWrapper();
      Ops.Stored onScripted =
          Ops.sealBody(
              builder()
                  .key(SCRIPTED)
                  .sealKeys("s")
                  .keyWrapper(new ScriptedKeyWrapper())
                  .signer(writer())
                  .sealSigner("writer")
                  .build(),
              PLAINTEXT,
              CTX);
      var counting =
          builder().key(SCRIPTED).key(B).sealKeys("b").keyWrapper(backend).signer(writer()).build();

      replaced(refreshBody(raw(counting), onScripted, CTX).outcome());

      assertThat(backend.recoveries()).containsExactly("s");
    }
  }

  @Nested
  class Needs_in_memory_refresh {

    private final KeyConfig intake = kem("intake", "ML-KEM-768-SHA256", KEM_768);
    private final Bulla service =
        builder().key(A).key(intake).sealKeys("a").signer(writer()).build();

    private Ops.Stored sealedBy(Identity signer) {
      return Ops.sealBody(
          builder()
              .key(kemWriterOnly("intake", "ML-KEM-768-SHA256", KEM_768))
              .signer(signer)
              .sealSigner("writer")
              .build(),
          PLAINTEXT,
          CTX);
    }

    @Test
    void a_streamed_rewrap_that_must_verify_the_body_first_is_left_to_the_in_memory_refresh()
        throws IOException {
      Ops.Stored genuine = sealedBy(writer());

      Streamed streamed = refreshBody(raw(service), genuine, CTX);

      assertThat(streamed.outcome())
          .isEqualTo(
              new RefreshOutcome.Blocked<>(
                  List.of(new Remaining(Reason.SLOT_SET, NEEDS_IN_MEMORY_REFRESH))));
      assertThat(streamed.out()).isEmpty();
      Envelope whole = Envelope.of(genuine.header(), Body.fromBytes(genuine.body()));
      Envelope moved = replaced(raw(service).refresh(CTX, whole));
      assertThat(moved.header().slots()).extracting(Header.Slot::kid).containsExactly("a-kid");
    }

    @Test
    void a_forged_signature_is_refused() {
      var impostor = ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-65", DSA_65_OTHER);
      Ops.Stored forged = sealedBy(impostor);
      var refresher = raw(service);

      assertRefused(() -> refreshBody(refresher, forged, CTX));
    }

    private byte[] forgedWhole(String cipher, Context ctx) {
      var impostor = ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-65", DSA_65_OTHER);
      return Ops.seal(
              builder()
                  .key(kemWriterOnly("intake", "ML-KEM-768-SHA256", KEM_768))
                  .sealCipher(cipher)
                  .signer(impostor)
                  .sealSigner("writer")
                  .build(),
              PLAINTEXT,
              ctx)
          .bytes();
    }

    private Opened<byte[]> openWritten(byte[] written) {
      return Ops.open(service, Envelope.fromBytes(written), CTX);
    }

    @Test
    void a_forged_signature_is_refused_by_a_streamed_re_encrypt_and_what_it_wrote_never_opens() {
      byte[] forged = forgedWhole(Ciphers.CHACHA20_POLY1305, CTX);
      var refresher = raw(service);
      var source = new ByteArrayInputStream(forged);
      var out = new ByteArrayOutputStream();

      assertRefused(() -> refresher.refresh(CTX, source, out));
      byte[] written = out.toByteArray();
      assertThat(written).isNotEmpty();
      assertThatThrownBy(() -> openWritten(written)).isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void a_forged_signature_is_refused_by_a_streamed_move_and_what_it_wrote_never_opens() {
      byte[] forged = forgedWhole(Ciphers.AES_256_GCM, OTHER_CTX);
      var refresher = service.refresher(Kind.raw().previously(_ -> OTHER_CTX));
      var source = new ByteArrayInputStream(forged);
      var out = new ByteArrayOutputStream();

      assertRefused(() -> refresher.refresh(CTX, source, out));
      byte[] written = out.toByteArray();
      assertThat(written).isNotEmpty();
      assertThatThrownBy(() -> openWritten(written)).isExactlyInstanceOf(RefusedException.class);
    }
  }

  @Nested
  class Writer_rules {

    private final Bulla bulla =
        builder()
            .key(A)
            .key(SCRIPTED)
            .sealKeys("s")
            .keyWrapper(new ScriptedKeyWrapper())
            .signer(writer())
            .verifier(partnerVerifier())
            .build();
    private final Refresher<Context> writtenByWriter =
        bulla.refresher(Kind.raw().writtenBy("writer"));

    @Test
    void an_unsigned_value_is_rejected_once_the_body_is_verified() {
      Ops.Stored unsigned = Ops.sealBody(builder().key(A).build(), PLAINTEXT, CTX);

      assertThatThrownBy(() -> refreshBody(writtenByWriter, unsigned, CTX))
          .isInstanceOfSatisfying(
              RejectedWriterException.class,
              e -> assertThat(e.provenance()).isEqualTo(new Provenance.Unsigned()));
    }

    @Test
    void a_trusted_writer_the_kind_does_not_accept_is_rejected_once_the_body_is_verified() {
      Ops.Stored partners =
          Ops.sealBody(
              builder().key(A).signer(partner()).sealSigner("partner").build(), PLAINTEXT, CTX);

      assertThatThrownBy(() -> refreshBody(writtenByWriter, partners, CTX))
          .isInstanceOfSatisfying(
              RejectedWriterException.class, e -> assertThat(e.provenance()).isEqualTo(PARTNER));
    }

    @Test
    void a_forged_body_is_refused_rather_than_rejected() {
      Ops.Stored partners =
          Ops.sealBody(
              builder().key(A).signer(partner()).sealSigner("partner").build(), PLAINTEXT, CTX);
      byte[] body = partners.body();
      var forged = new Ops.Stored(partners.header(), Envelopes.flip(body, body.length - 1));

      assertRefused(() -> refreshBody(writtenByWriter, forged, CTX));
    }

    @Test
    void an_accepted_writer_is_refreshed() throws IOException {
      Ops.Stored stored = Ops.sealBody(signedLocal(), PLAINTEXT, CTX);

      Streamed streamed = refreshBody(writtenByWriter, stored, CTX);

      assertThat(
              Ops.openBody(bulla, replaced(streamed.outcome()), streamed.out(), CTX).provenance())
          .isEqualTo(WRITER);
    }
  }

  @Nested
  class Bodies_that_are_not_the_headers {

    private final Bulla bulla = rotatedTo();
    private final Ops.Stored stored = Ops.sealBody(builder().key(A).build(), PLAINTEXT, CTX);

    static Stream<Named<byte[]>> wrongBodies() {
      Bulla sealer = builder().key(A).build();
      Ops.Stored stored = Ops.sealBody(sealer, PLAINTEXT, CTX);
      return Stream.of(
          named("a body from another envelope", Ops.sealBody(sealer, PLAINTEXT, CTX).body()),
          named("a whole envelope", Ops.seal(sealer, PLAINTEXT, CTX).bytes()),
          named("an empty body", new byte[0]),
          named("a tampered body", Envelopes.flip(stored.body(), stored.body().length - 1)));
    }

    @ParameterizedTest
    @MethodSource("wrongBodies")
    void are_refused(byte[] wrong) {
      var refresher = raw(bulla);
      var header = stored.header();
      var body = new ByteArrayInputStream(wrong);
      var bodyOut = new ByteArrayOutputStream();

      assertRefused(() -> refresher.refreshBody(CTX, header, body, bodyOut));
    }

    @Test
    void a_failing_read_passes_through_untouched() {
      var refresher = raw(bulla);
      var header = stored.header();
      var failure = new IOException("disk on fire");
      InputStream failing =
          new InputStream() {
            @Override
            public int read() throws IOException {
              throw failure;
            }
          };
      var bodyOut = new ByteArrayOutputStream();

      assertThatThrownBy(() -> refresher.refreshBody(CTX, header, failing, bodyOut))
          .isSameAs(failure);
    }

    @Test
    void a_wrong_reference_is_refused() {
      var refresher = raw(bulla);
      var header = stored.header();
      var body = new ByteArrayInputStream(stored.body());
      var bodyOut = new ByteArrayOutputStream();

      assertRefused(() -> refresher.refreshBody(OTHER_CTX, header, body, bodyOut));
    }
  }

  @Nested
  class Endorsing {

    @Test
    void a_streamed_endorse_of_an_unsigned_value_opens_as_signed() throws IOException {
      byte[] unsigned = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX).bytes();
      Bulla bulla = signedLocal();
      var in = new OneByteInputStream(unsigned);
      var out = new ClosableSink();

      Header endorsed = bulla.sealer(Kind.raw()).endorse(CTX, in, out, "checked by hand");

      Envelope written = Envelope.fromBytes(out.toByteArray());
      assertThat(written.header()).isEqualTo(endorsed);
      assertThat(Ops.open(bulla, written, CTX).provenance()).isEqualTo(WRITER);
      assertThat(in.closed()).isFalse();
      assertThat(out.closed()).isFalse();
    }

    @Test
    void any_kind_endorses_since_the_codec_is_never_called() throws IOException {
      byte[] note = builder().key(A).build().sealer(NOTE).seal(REF, NOTE_TEXT).bytes();
      Bulla bulla = signedLocal();
      var out = new ByteArrayOutputStream();

      bulla.sealer(NOTE).endorse(REF, new ByteArrayInputStream(note), out, "checked by hand");

      Opened<String> opened = bulla.opener(NOTE).open(REF, Envelope.fromBytes(out.toByteArray()));
      assertThat(opened.value()).isEqualTo(NOTE_TEXT);
      assertThat(opened.provenance()).isEqualTo(WRITER);
    }

    @Test
    void a_blank_reason_is_refused_before_anything_is_read() {
      var sealer = signedLocal().sealer(Kind.raw());
      var in = new OneByteInputStream(Ops.seal(builder().key(A).build(), PLAINTEXT, CTX).bytes());
      int length = in.remaining();
      var out = new ByteArrayOutputStream();

      assertThatThrownBy(() -> sealer.endorse(CTX, in, out, " "))
          .isExactlyInstanceOf(IllegalArgumentException.class);
      assertThat(in.remaining()).isEqualTo(length);
      assertThat(out.size()).isZero();
    }

    @Test
    void an_unsigned_kind_is_an_illegal_state() {
      var sealer = signedLocal().sealer(Kind.raw().unsigned());
      var in = new ByteArrayInputStream(new byte[0]);
      var out = new ByteArrayOutputStream();

      assertThatThrownBy(() -> sealer.endorse(CTX, in, out, "checked by hand"))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessageContaining("writtenBy(...)");
    }
  }

  @Nested
  class Flushing {

    private static final int BUFFER = 1 << 20;

    @Test
    void a_streamed_refresh_flushes_its_output_and_never_closes_it() throws IOException {
      byte[] onA = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX).bytes();
      Bulla rotated = rotatedTo();
      var target = new ClosableSink();
      var buffered = new BufferedOutputStream(target, BUFFER);

      replaced(raw(rotated).refresh(CTX, new ByteArrayInputStream(onA), buffered));

      assertThat(target.closed()).isFalse();
      assertThat(Ops.open(rotated, Envelope.fromBytes(target.toByteArray()), CTX).value())
          .isEqualTo(PLAINTEXT);
    }

    @Test
    void a_streamed_refresh_body_flushes_its_output_and_never_closes_it() throws IOException {
      Ops.Stored stored = Ops.sealBody(builder().key(A).build(), PLAINTEXT, CTX);
      Bulla rotated = rotatedTo();
      var target = new ClosableSink();
      var buffered = new BufferedOutputStream(target, BUFFER);

      Header fresh =
          replaced(
              raw(rotated)
                  .refreshBody(
                      CTX, stored.header(), new ByteArrayInputStream(stored.body()), buffered));

      assertThat(target.closed()).isFalse();
      assertThat(Ops.openBody(rotated, fresh, target.toByteArray(), CTX).value())
          .isEqualTo(PLAINTEXT);
    }

    @Test
    void a_streamed_endorse_flushes_its_output_and_never_closes_it() throws IOException {
      byte[] unsigned = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX).bytes();
      Bulla bulla = signedLocal();
      var target = new ClosableSink();
      var buffered = new BufferedOutputStream(target, BUFFER);

      bulla
          .sealer(Kind.raw())
          .endorse(CTX, new ByteArrayInputStream(unsigned), buffered, "checked by hand");

      assertThat(target.closed()).isFalse();
      assertThat(Ops.open(bulla, Envelope.fromBytes(target.toByteArray()), CTX).provenance())
          .isEqualTo(WRITER);
    }
  }

  @Nested
  class Argument_checks {

    static Stream<Named<ThrowingCallable>> nullArguments() {
      var bulla = signedLocal();
      var refresher = raw(bulla);
      var sealer = bulla.sealer(Kind.raw());
      Header header = Ops.sealBody(bulla, new byte[1], CTX).header();
      InputStream in = new ByteArrayInputStream(new byte[0]);
      OutputStream out = new ByteArrayOutputStream();
      RefreshOption[] none = null;
      return Stream.of(
          named("refresh without ref", () -> refresher.refresh(null, in, out)),
          named("refresh without in", () -> refresher.refresh(CTX, (InputStream) null, out)),
          named("refresh without out", () -> refresher.refresh(CTX, in, null)),
          named("refresh without options", () -> refresher.refresh(CTX, in, out, none)),
          named("refreshBody without ref", () -> refresher.refreshBody(null, header, in, out)),
          named("refreshBody without header", () -> refresher.refreshBody(CTX, null, in, out)),
          named("refreshBody without bodyIn", () -> refresher.refreshBody(CTX, header, null, out)),
          named("refreshBody without bodyOut", () -> refresher.refreshBody(CTX, header, in, null)),
          named(
              "refreshBody without options",
              () -> refresher.refreshBody(CTX, header, in, out, none)),
          named("endorse without ref", () -> sealer.endorse(null, in, out, "r")),
          named("endorse without in", () -> sealer.endorse(CTX, (InputStream) null, out, "r")),
          named("endorse without out", () -> sealer.endorse(CTX, in, null, "r")),
          named("endorse without reason", () -> sealer.endorse(CTX, in, out, null)));
    }

    @ParameterizedTest
    @MethodSource("nullArguments")
    void null_arguments_are_refused(ThrowingCallable call) {
      assertThatThrownBy(call).isInstanceOf(NullPointerException.class);
    }
  }
}
