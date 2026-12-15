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
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.KEM_768;
import static org.jwcarman.bulla.EngineFixtures.OPEN_FAILURE;
import static org.jwcarman.bulla.EngineFixtures.assertOpenFails;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.kem;
import static org.jwcarman.bulla.EngineFixtures.kemWriterOnly;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.withSignatures;
import static org.jwcarman.bulla.EngineFixtures.writer;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.SequenceInputStream;
import java.io.UncheckedIOException;
import java.util.Arrays;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.refresh.RefreshOption;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * The writer signature covers the body (design 2026-12-13, footer signature): a reader, who knows
 * the data key, cannot put a body of its own under a writer's signature.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class BodySignatureTest {

  private static final KeyConfig KEY = ConfigFixtures.local("key");
  private static final KeyConfig OTHER_KEY = ConfigFixtures.local("other");
  private static final int ONE_FRAME = 100;
  private static final int THREE_FRAMES = 140_000;
  private static final int FRAME_SIZE = 65_536;
  private static final String TOY = "PADDED-TOY";
  private static final byte[] TOY_KEY = new byte[32];

  /**
   * A scheme whose signatures (64 bytes) are shorter than its maximum (100), so they are padded.
   */
  private record PaddedToy(SignatureScheme inner) implements SignatureScheme {

    PaddedToy() {
      this(new ToyScheme(TOY, 64));
    }

    @Override
    public String alg() {
      return TOY;
    }

    @Override
    public int maxSignatureLength() {
      return 100;
    }

    @Override
    public Signer signer(byte[] encodedPrivateKey) {
      return inner.signer(encodedPrivateKey);
    }

    @Override
    public Verifier verifier(byte[] encodedPublicKey) {
      return inner.verifier(encodedPublicKey);
    }
  }

  private static Bulla paddedToy() {
    return builder()
        .key(KEY)
        .signatureScheme(new PaddedToy())
        .signer(
            Identity.of(
                "toy",
                new IdentityKey("toy-sid", TOY, TOY_KEY, Optional.of(TOY_KEY), Optional.empty())))
        .sealSigner("toy")
        .build();
  }

  private static void assertGeneric(ThrowingCallable call) {
    assertThatThrownBy(call)
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage(OPEN_FAILURE)
        .hasNoCause();
  }

  /** What a stream released before it failed, and whether it ever reported the end. */
  private record Drained(int released, boolean sawEnd, RuntimeException failure) {}

  private static Drained streamed(Bulla bulla, byte[] envelope) {
    return drain(bulla, new ByteArrayInputStream(envelope));
  }

  /** Opens {@code source} with a streamed open whose reader counts what it is released. */
  private static Drained drain(Bulla bulla, InputStream source) {
    int[] released = {0};
    boolean[] sawEnd = {false};
    BodyReader<Integer> counting =
        body -> {
          byte[] chunk = new byte[1000];
          int n;
          while ((n = body.read(chunk)) >= 0) {
            released[0] += n;
          }
          sawEnd[0] = true;
          return released[0];
        };
    try {
      bulla.opener(Kind.raw()).open(CTX, source, counting);
      return new Drained(released[0], sawEnd[0], null);
    } catch (RefusedException e) {
      return new Drained(released[0], sawEnd[0], e);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static Bulla signed(String cipher) {
    return builder().sealCipher(cipher).key(KEY).signer(writer()).sealSigner("writer").build();
  }

  private static Bulla unsigned(String cipher) {
    return builder().sealCipher(cipher).key(KEY).signer(writer()).build();
  }

  private static byte[] other(int size) {
    byte[] bytes = plaintext(size);
    for (int i = 0; i < size; i++) {
      bytes[i] ^= 0x5A;
    }
    return bytes;
  }

  @Nested
  class Reader_forgery {

    @ParameterizedTest
    @ValueSource(strings = {BodyForgery.AES_GCM, BodyForgery.CHACHA})
    void a_new_body_under_the_writers_header_is_refused(String cipher) {
      var bulla = signed(cipher);
      byte[] envelope = Ops.seal(bulla, plaintext(THREE_FRAMES), CTX).bytes();

      byte[] forged = BodyForgery.reBody(envelope, CTX, KEY, other(THREE_FRAMES));

      assertOpenFails(bulla, forged, CTX);
    }

    @ParameterizedTest
    @ValueSource(strings = {BodyForgery.AES_GCM, BodyForgery.CHACHA})
    void the_same_forgery_of_an_unsigned_envelope_opens(String cipher) {
      var bulla = unsigned(cipher);
      byte[] envelope = Ops.seal(bulla, plaintext(THREE_FRAMES), CTX).bytes();

      byte[] forged = BodyForgery.reBody(envelope, CTX, KEY, other(THREE_FRAMES));

      assertThat(Ops.open(bulla, Envelope.fromBytes(forged), CTX).value())
          .isEqualTo(other(THREE_FRAMES));
    }
  }

  @Nested
  class Tag_preserving_forgery {

    @ParameterizedTest
    @ValueSource(strings = {BodyForgery.AES_GCM, BodyForgery.CHACHA})
    void changed_ciphertext_blocks_under_kept_tags_are_refused(String cipher) {
      var bulla = signed(cipher);
      byte[] envelope = Ops.seal(bulla, plaintext(ONE_FRAME), CTX).bytes();

      byte[] forged = BodyForgery.keepTags(envelope, KEY, true);

      assertOpenFails(bulla, forged, CTX);
    }

    @ParameterizedTest
    @ValueSource(strings = {BodyForgery.AES_GCM, BodyForgery.CHACHA})
    void changed_blocks_of_a_non_final_frame_are_refused(String cipher) {
      var bulla = signed(cipher);
      byte[] envelope = Ops.seal(bulla, plaintext(THREE_FRAMES), CTX).bytes();

      byte[] forged = BodyForgery.keepTags(envelope, KEY, false);

      assertOpenFails(bulla, forged, CTX);
    }

    @ParameterizedTest
    @ValueSource(strings = {BodyForgery.AES_GCM, BodyForgery.CHACHA})
    void the_kept_tags_still_authenticate_every_frame(String cipher) {
      var bulla = unsigned(cipher);
      byte[] envelope = Ops.seal(bulla, plaintext(ONE_FRAME), CTX).bytes();

      byte[] opened =
          Ops.open(bulla, Envelope.fromBytes(BodyForgery.keepTags(envelope, KEY, true)), CTX)
              .value();

      assertThat(opened).hasSize(ONE_FRAME).isNotEqualTo(plaintext(ONE_FRAME));
    }
  }

  @Nested
  class Trailer_tampering {

    private final Bulla bulla = signed(BodyForgery.AES_GCM);
    private final byte[] envelope = Ops.seal(bulla, plaintext(THREE_FRAMES), CTX).bytes();
    private final byte[] trailer = Envelopes.trailer(envelope);

    private void assertRefused(byte[] tampered) {
      assertOpenFails(bulla, tampered, CTX);
      Drained drained = streamed(bulla, tampered);
      assertThat(drained.sawEnd()).isFalse();
      assertThat(drained.failure())
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }

    @Test
    void the_untouched_envelope_opens_as_signed() {
      assertThat(Ops.open(bulla, Envelope.fromBytes(envelope), CTX).provenance())
          .isEqualTo(new Provenance.Signed("writer", "writer-sid", "ML-DSA-65"));
      assertThat(trailer).hasSize(2 + 3309 + 16);
    }

    @Test
    void a_truncated_trailer_is_refused() {
      assertRefused(Envelopes.withTrailer(envelope, Arrays.copyOf(trailer, trailer.length - 1)));
    }

    @Test
    void an_extended_trailer_is_refused() {
      assertRefused(Envelopes.withTrailer(envelope, Envelopes.concat(trailer, new byte[1])));
    }

    @Test
    void a_dropped_trailer_is_refused() {
      assertRefused(Envelopes.withBody(envelope, Envelopes.frames(envelope)));
    }

    @Test
    void a_flipped_trailer_bit_is_refused() {
      assertRefused(Envelopes.withTrailer(envelope, Envelopes.flip(trailer, trailer.length / 2)));
    }

    @Test
    void a_trailer_swapped_in_from_another_envelope_is_refused() {
      byte[] other = Ops.seal(bulla, plaintext(THREE_FRAMES), CTX).bytes();

      assertRefused(Envelopes.withTrailer(envelope, Envelopes.trailer(other)));
    }

    @Test
    void a_signature_re_boxed_into_a_sibling_under_the_same_data_key_is_refused() {
      Context next = Context.of("table", "patients", "id", "43");
      byte[] sibling =
          Ops.replaced(
                  bulla
                      .refresher(Kind.raw().previously(_ -> CTX))
                      .refresh(next, Envelope.fromBytes(envelope)))
              .bytes();
      byte[] plain = Envelopes.sigPlain(envelope, KEY);
      byte[] siblingPlain = Envelopes.sigPlain(sibling, KEY);
      byte[] graftedOntoSibling = Envelopes.withSealedTrailer(sibling, KEY, plain);
      byte[] graftedBack = Envelopes.withSealedTrailer(envelope, KEY, siblingPlain);

      assertThat(plain).isNotEqualTo(siblingPlain);
      assertThat(Ops.open(bulla, Envelope.fromBytes(sibling), next).value())
          .isEqualTo(plaintext(THREE_FRAMES));
      assertOpenFails(bulla, graftedOntoSibling, next);
      assertOpenFails(bulla, graftedBack, CTX);
    }

    @Test
    void the_boundary_shifted_between_the_frames_and_the_trailer_is_refused() {
      byte[] sealed = envelope;
      // Swapping two equal bytes changes nothing, so seal again in the 1-in-256 case.
      while (lastFrameByte(sealed) == Envelopes.trailer(sealed)[0]) {
        sealed = Ops.seal(bulla, plaintext(THREE_FRAMES), CTX).bytes();
      }
      byte[] body = Envelopes.body(sealed);
      byte[] own = Envelopes.trailer(sealed);
      byte[] shifted =
          Envelopes.concat(
              Arrays.copyOf(body, body.length - own.length - 1),
              new byte[] {own[0]},
              Arrays.copyOfRange(body, body.length - own.length - 1, body.length - own.length),
              Arrays.copyOfRange(own, 1, own.length));

      assertThat(shifted).hasSameSizeAs(body).isNotEqualTo(body);
      assertRefused(Envelopes.withBody(sealed, shifted));
    }

    private static byte lastFrameByte(byte[] sealed) {
      byte[] frames = Envelopes.frames(sealed);
      return frames[frames.length - 1];
    }

    @Test
    void a_changed_enc_sig_length_is_refused_even_with_a_valid_header_mac() {
      var present = (SignatureSection.Present) Envelopes.header(envelope).signature();
      for (int length : new int[] {present.encSigLength() - 1, present.encSigLength() + 1}) {
        var edited =
            new SignatureSection.Present(
                present.sigAlg(), present.sid(), present.sigSalt(), length);
        byte[] forged =
            Envelopes.forge(envelope, CTX, KEY, Envelopes.header(envelope).data(), edited);

        assertRefused(forged);
      }
    }

    @Test
    void a_sig_length_beyond_the_maximum_is_refused() {
      byte[] plain = Envelopes.sigPlain(envelope, KEY);
      plain[1] = (byte) (plain[1] + 1);

      assertRefused(Envelopes.withSealedTrailer(envelope, KEY, plain));
    }

    @Test
    void the_resealed_untouched_sig_plain_still_opens() {
      byte[] plain = Envelopes.sigPlain(envelope, KEY);

      assertThat(
              Ops.open(
                      bulla,
                      Envelope.fromBytes(Envelopes.withSealedTrailer(envelope, KEY, plain)),
                      CTX)
                  .provenance())
          .isEqualTo(new Provenance.Signed("writer", "writer-sid", "ML-DSA-65"));
    }
  }

  @Nested
  class Padding {

    private final Bulla bulla = paddedToy();
    private final byte[] envelope = Ops.seal(bulla, plaintext(ONE_FRAME), CTX).bytes();

    @Test
    void a_short_signature_is_padded_with_zeros_to_the_maximum_and_opens() {
      byte[] plain = Envelopes.sigPlain(envelope, KEY);

      assertThat(plain).hasSize(2 + 100);
      assertThat(Arrays.copyOf(plain, 2)).containsExactly(0, 64);
      assertThat(Arrays.copyOfRange(plain, 66, 102)).containsOnly(0);
      assertThat(Ops.open(bulla, Envelope.fromBytes(envelope), CTX).provenance())
          .isEqualTo(new Provenance.Signed("toy", "toy-sid", TOY));
    }

    @ParameterizedTest
    @ValueSource(ints = {66, 80, 101})
    void a_non_zero_padding_byte_is_refused(int index) {
      byte[] plain = Envelopes.sigPlain(envelope, KEY);
      plain[index] = 1;

      assertOpenFails(bulla, Envelopes.withSealedTrailer(envelope, KEY, plain), CTX);
    }

    @Test
    void a_sig_length_that_moves_signature_bytes_into_the_padding_is_refused() {
      byte[] plain = Envelopes.sigPlain(envelope, KEY);
      plain[1] = 63;

      assertOpenFails(bulla, Envelopes.withSealedTrailer(envelope, KEY, plain), CTX);
    }
  }

  @Nested
  class Recipient_substitution {

    private final Bulla writer = signed(BodyForgery.AES_GCM);
    private final Bulla forwarder =
        builder().key(KEY).key(OTHER_KEY).sealKeys("other").signer(writer()).build();
    private final Bulla otherReader = builder().key(OTHER_KEY).signer(writer()).build();

    @Test
    void the_writers_exact_content_forwarded_onto_another_key_opens_as_signed() {
      byte[] envelope = Ops.seal(writer, plaintext(ONE_FRAME), CTX).bytes();

      Envelope forwarded =
          Ops.replaced(forwarder.refresher(Kind.raw()).refresh(CTX, Envelope.fromBytes(envelope)));

      Opened<byte[]> opened = Ops.open(otherReader, forwarded, CTX);

      assertThat(opened.value()).isEqualTo(plaintext(ONE_FRAME));
      assertThat(opened.provenance())
          .isEqualTo(new Provenance.Signed("writer", "writer-sid", "ML-DSA-65"));
    }

    @Test
    void any_body_change_while_forwarding_is_refused() {
      byte[] envelope = Ops.seal(writer, plaintext(ONE_FRAME), CTX).bytes();
      byte[] forwarded =
          Ops.replaced(forwarder.refresher(Kind.raw()).refresh(CTX, Envelope.fromBytes(envelope)))
              .bytes();

      byte[] forged = BodyForgery.reBody(forwarded, CTX, OTHER_KEY, other(ONE_FRAME));

      assertOpenFails(otherReader, forged, CTX);
    }

    @Test
    void a_tenant_entry_in_the_context_stops_the_forwarding() {
      Context tenantA = Context.of("tenant", "a", "id", "42");
      Context tenantB = Context.of("tenant", "b", "id", "42");
      byte[] envelope = Ops.seal(writer, plaintext(ONE_FRAME), tenantA).bytes();
      byte[] forwarded =
          Ops.replaced(
                  forwarder.refresher(Kind.raw()).refresh(tenantA, Envelope.fromBytes(envelope)))
              .bytes();
      var present = Envelopes.header(forwarded).signature();
      byte[] recontexted =
          Envelopes.forge(
              forwarded, tenantB, OTHER_KEY, Envelopes.header(forwarded).data(), present);

      assertOpenFails(otherReader, forwarded, tenantB);
      assertOpenFails(otherReader, recontexted, tenantB);
    }
  }

  @Nested
  class Rewrap {

    private final Bulla writer = signed(BodyForgery.AES_GCM);
    private final Bulla rewrapper =
        builder().key(KEY).key(OTHER_KEY).sealKeys("other").signer(writer()).build();
    private final Bulla otherReader = builder().key(OTHER_KEY).signer(writer()).build();
    private final byte[] envelope = Ops.seal(writer, plaintext(THREE_FRAMES), CTX).bytes();
    private final byte[] forged = BodyForgery.reBody(envelope, CTX, KEY, other(THREE_FRAMES));

    @Test
    void the_signature_still_verifies_afterwards() {
      byte[] rewrapped =
          Ops.replaced(rewrapper.refresher(Kind.raw()).refresh(CTX, Envelope.fromBytes(envelope)))
              .bytes();

      assertThat(Envelopes.body(rewrapped)).isEqualTo(Envelopes.body(envelope));
      assertThat(Ops.open(otherReader, Envelope.fromBytes(rewrapped), CTX).provenance())
          .isEqualTo(new Provenance.Signed("writer", "writer-sid", "ML-DSA-65"));
    }

    @Test
    void a_refresh_catches_a_forged_body() {
      Refresher<Context> refresher = rewrapper.refresher(Kind.raw());
      Envelope forgedEnv = Envelope.fromBytes(forged);

      assertGeneric(() -> refresher.refresh(CTX, forgedEnv));
    }

    @Test
    void a_header_refresh_without_the_body_carries_the_forgery_and_it_still_never_opens() {
      Header header =
          Header.fromBytes(Containers.detachedHeader(Containers.parse(forged).headerBytes()));
      byte[] body = Containers.detachedBody(1, Envelopes.body(forged));

      Header rewrapped = Ops.replaced(rewrapper.refresher(Kind.raw()).refreshHeader(CTX, header));

      assertGeneric(() -> Ops.openBody(otherReader, rewrapped, body, CTX));
    }

    @Test
    void a_body_refresh_catches_a_forged_body() throws IOException {
      Ops.Stored stored = Ops.sealBody(writer, plaintext(THREE_FRAMES), CTX);
      byte[] body = stored.body().clone();
      body[6] ^= 1;
      Refresher<Context> refresher = rewrapper.refresher(Kind.raw());
      Header header = stored.header();
      var honest = new ByteArrayInputStream(stored.body());
      var tampered = new ByteArrayInputStream(body);
      var out = new ByteArrayOutputStream();

      assertThat(Ops.replaced(refresher.refreshBody(CTX, header, honest, out)).bytes())
          .isNotEmpty();
      assertGeneric(() -> refresher.refreshBody(CTX, header, tampered, out));
    }
  }

  @Nested
  class Streaming {

    @Test
    void no_byte_of_a_single_frame_value_is_released_before_the_signature_verifies() {
      var bulla = signed(BodyForgery.AES_GCM);
      byte[] envelope = Ops.seal(bulla, plaintext(ONE_FRAME), CTX).bytes();
      byte[] forged = BodyForgery.keepTags(envelope, KEY, true);

      Drained drained = drain(bulla, new ByteArrayInputStream(forged));

      assertThat(drained.released()).isZero();
      assertThat(drained.sawEnd()).isFalse();
      assertThat(drained.failure()).hasMessage(OPEN_FAILURE).hasNoCause();
    }

    @Test
    void no_byte_of_the_final_frame_and_no_end_before_the_signature_verifies() {
      var bulla = signed(BodyForgery.AES_GCM);
      byte[] envelope = Ops.seal(bulla, plaintext(THREE_FRAMES), CTX).bytes();
      byte[] badTrailer =
          Envelopes.withTrailer(envelope, Envelopes.flip(Envelopes.trailer(envelope), 3));

      Drained drained = drain(bulla, new ByteArrayInputStream(badTrailer));

      assertThat(drained.released()).isEqualTo(2 * FRAME_SIZE);
      assertThat(drained.sawEnd()).isFalse();
      assertThat(drained.failure()).isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void a_valid_stream_releases_every_byte_and_ends() {
      var bulla = signed(BodyForgery.AES_GCM);
      byte[] envelope = Ops.seal(bulla, plaintext(THREE_FRAMES), CTX).bytes();

      Drained drained = drain(bulla, new OneByteInputStream(envelope));

      assertThat(drained.released()).isEqualTo(THREE_FRAMES);
      assertThat(drained.sawEnd()).isTrue();
    }

    @Test
    void a_forger_with_only_the_public_key_never_reaches_the_end() {
      KeyConfig reader =
          withSignatures(kem("kem", "ML-KEM-768-SHA256", KEM_768), SignaturePolicy.REQUIRED);
      var impostor = ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-65", DSA_65_OTHER);
      var forger =
          builder()
              .key(kemWriterOnly("kem", "ML-KEM-768-SHA256", KEM_768))
              .signer(impostor)
              .sealSigner("writer")
              .build();
      var bulla = builder().key(reader).signer(writer()).sealSigner("writer").build();
      byte[] forged = Ops.seal(forger, plaintext(THREE_FRAMES), CTX).bytes();

      Drained drained = drain(bulla, new ByteArrayInputStream(forged));
      var verified = new ByteArrayInputStream(forged);

      assertThat(drained.sawEnd()).isFalse();
      assertThat(drained.released()).isEqualTo(2 * FRAME_SIZE);
      assertOpenFails(bulla, forged, CTX);
      assertGeneric(() -> Ops.openStreamed(bulla, verified, CTX));
    }

    /** Something a reader does with the plaintext of a body. */
    @FunctionalInterface
    private interface BodyOperation {
      void apply(InputStream body) throws IOException;
    }

    /**
     * Opens a single-frame forgery whose tags still authenticate, so only the signature catches it,
     * with a reader that runs {@code operation}: it fails generically, and nothing is released or
     * readable afterwards; then the open itself fails generically.
     */
    private void assertForgeryReleasesNothing(BodyOperation operation) {
      var bulla = signed(BodyForgery.AES_GCM);
      byte[] envelope = Ops.seal(bulla, plaintext(ONE_FRAME), CTX).bytes();
      var forged = new ByteArrayInputStream(BodyForgery.keepTags(envelope, KEY, true));
      var checked = new AtomicBoolean();
      BodyReader<Boolean> reader =
          body -> {
            assertGeneric(() -> operation.apply(body));
            assertThat(body.available()).isZero();
            assertGeneric(body::read);
            checked.set(true);
            return true;
          };
      var opener = bulla.opener(Kind.raw());

      assertGeneric(() -> opener.open(CTX, forged, reader));
      assertThat(checked).isTrue();
    }

    @Test
    void a_single_byte_read_releases_nothing_of_a_forgery() {
      assertForgeryReleasesNothing(InputStream::read);
    }

    @Test
    void skipping_releases_nothing_of_a_forgery() {
      assertForgeryReleasesNothing(body -> body.skip(50));
    }

    @Test
    void transferring_releases_nothing_of_a_forgery() {
      var sink = new ByteArrayOutputStream();

      assertForgeryReleasesNothing(body -> body.transferTo(sink));
      assertThat(sink.size()).isZero();
    }

    @Test
    void reading_everything_releases_nothing_of_a_forgery() {
      assertForgeryReleasesNothing(InputStream::readAllBytes);
    }

    @Test
    void reading_a_number_of_bytes_releases_nothing_of_a_forgery() {
      assertForgeryReleasesNothing(body -> body.readNBytes(10));
    }

    @Test
    void available_is_zero_before_the_signature_verifies() {
      assertForgeryReleasesNothing(body -> {
        assertThat(body.available()).isZero();
        body.read();
      });
    }

    /** A scheme whose signer can be made to fail, as an HSM that goes away mid-stream would. */
    private record Flaky(SignatureScheme inner, AtomicBoolean fail) implements SignatureScheme {

      @Override
      public String alg() {
        return inner.alg();
      }

      @Override
      public int maxSignatureLength() {
        return inner.maxSignatureLength();
      }

      @Override
      public Signer signer(byte[] encodedPrivateKey) {
        Signer real = inner.signer(encodedPrivateKey);
        return message -> {
          if (fail.get()) {
            throw new IllegalStateException("hsm down");
          }
          return real.sign(message);
        };
      }

      @Override
      public Verifier verifier(byte[] encodedPublicKey) {
        return inner.verifier(encodedPublicKey);
      }
    }

    /** A target that remembers it was closed. */
    private static final class Tracking extends FilterOutputStream {

      private boolean closed;

      Tracking(OutputStream target) {
        super(target);
      }

      @Override
      public void close() throws IOException {
        closed = true;
        super.close();
      }
    }

    @Test
    void a_signing_failure_on_finish_leaves_bytes_that_never_open() throws IOException {
      var fail = new AtomicBoolean();
      var bulla =
          builder()
              .key(KEY)
              .signatureScheme(new Flaky(new ToyScheme("FLAKY", 64), fail))
              .signer(
                  Identity.of(
                      "toy",
                      new IdentityKey(
                          "toy-sid", "FLAKY", TOY_KEY, Optional.of(TOY_KEY), Optional.empty())))
              .sealSigner("toy")
              .build();
      var out = new ByteArrayOutputStream();
      var target = new Tracking(out);
      var sealer = bulla.sealer(Kind.raw());
      BodyWriter writer =
          body -> {
            body.write(plaintext(THREE_FRAMES));
            fail.set(true);
          };

      assertThatThrownBy(() -> sealer.seal(CTX, target, writer))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("hsm down");
      fail.set(false);

      assertThat(target.closed).isFalse();
      byte[] emitted = out.toByteArray();
      assertThat(emitted).isNotEmpty();
      assertOpenFails(bulla, emitted, CTX);
      Drained drained = streamed(bulla, emitted);
      assertThat(drained.sawEnd()).isFalse();
      assertThat(drained.failure()).isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void an_aborted_write_never_signs_and_leaves_bytes_that_never_open() {
      var fail = new AtomicBoolean();
      var bulla =
          builder()
              .key(KEY)
              .signatureScheme(new Flaky(new ToyScheme("FLAKY", 64), fail))
              .signer(
                  Identity.of(
                      "toy",
                      new IdentityKey(
                          "toy-sid", "FLAKY", TOY_KEY, Optional.of(TOY_KEY), Optional.empty())))
              .sealSigner("toy")
              .build();
      var out = new ByteArrayOutputStream();
      InputStream source = failingAfter(plaintext(THREE_FRAMES));
      fail.set(true);

      assertThatThrownBy(() -> sealFrom(bulla, source, out))
          .isExactlyInstanceOf(IOException.class)
          .hasMessage("source failed")
          .hasNoSuppressedExceptions();
      byte[] emitted = out.toByteArray();
      fail.set(false);

      assertOpenFails(bulla, emitted, CTX);
      Drained drained = streamed(bulla, emitted);
      assertThat(drained.sawEnd()).isFalse();
    }

    /** The documented pattern: copy the value in; Bulla finishes only if the copy succeeds. */
    private static void sealFrom(Bulla bulla, InputStream source, OutputStream target)
        throws IOException {
      bulla.sealer(Kind.raw()).seal(CTX, target, source::transferTo);
    }

    /** A source that yields {@code bytes} and then fails, as a dropped upload would. */
    private static InputStream failingAfter(byte[] bytes) {
      return new SequenceInputStream(
          new ByteArrayInputStream(bytes),
          new InputStream() {
            @Override
            public int read() throws IOException {
              throw new IOException("source failed");
            }
          });
    }

    @Test
    void sealing_streamed_writes_the_trailer_after_the_final_frame() throws IOException {
      var bulla = signed(BodyForgery.CHACHA);
      byte[] envelope = Ops.sealStreamed(bulla, plaintext(THREE_FRAMES), CTX);

      assertThat(Envelopes.trailer(envelope)).hasSize(2 + 3309 + 16);
      assertThat(Ops.open(bulla, Envelope.fromBytes(envelope), CTX).value())
          .isEqualTo(plaintext(THREE_FRAMES));
    }
  }

  @Nested
  class Re_signing {

    private final Bulla bulla = signed(BodyForgery.AES_GCM);
    private final byte[] envelope = Ops.seal(bulla, plaintext(THREE_FRAMES), CTX).bytes();
    private final byte[] forged = BodyForgery.reBody(envelope, CTX, KEY, other(THREE_FRAMES));

    @Test
    void a_refresh_refuses_a_forged_body() {
      Refresher<Context> refresher = bulla.refresher(Kind.raw());
      Envelope forgedEnv = Envelope.fromBytes(forged);

      assertGeneric(() -> refresher.refresh(CTX, forgedEnv, RefreshOption.ALWAYS_REWRAP));
    }

    @Test
    void a_move_off_a_previous_context_refuses_a_forged_body() {
      Context next = Context.of("table", "patients", "id", "43");
      Refresher<Context> refresher = bulla.refresher(Kind.raw().previously(_ -> CTX));
      Envelope forgedEnv = Envelope.fromBytes(forged);

      assertGeneric(() -> refresher.refresh(next, forgedEnv));
    }

    @Test
    void each_refresh_of_a_genuine_body_opens() {
      Context next = Context.of("table", "patients", "id", "43");
      Envelope genuine = Envelope.fromBytes(envelope);

      Envelope rewrapped =
          Ops.replaced(
              bulla.refresher(Kind.raw()).refresh(CTX, genuine, RefreshOption.ALWAYS_REWRAP));
      Envelope moved =
          Ops.replaced(bulla.refresher(Kind.raw().previously(_ -> CTX)).refresh(next, genuine));

      assertThat(Ops.open(bulla, rewrapped, CTX).value()).isEqualTo(plaintext(THREE_FRAMES));
      assertThat(Ops.open(bulla, moved, next).value()).isEqualTo(plaintext(THREE_FRAMES));
    }
  }
}
