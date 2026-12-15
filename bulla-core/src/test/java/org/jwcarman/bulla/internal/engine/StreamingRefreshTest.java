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
package org.jwcarman.bulla.internal.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.jwcarman.bulla.ConfigFixtures;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Opened;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.config.WriterRule;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.crypto.TestCiphers;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.Form;
import org.jwcarman.bulla.internal.header.Parsed;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.Slot;
import org.jwcarman.bulla.refresh.Obstacle;
import org.jwcarman.bulla.refresh.RefreshOption;
import org.jwcarman.bulla.refresh.RefreshOutcome;
import org.jwcarman.bulla.refresh.Remaining;
import org.jwcarman.bulla.spi.SignatureScheme;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class StreamingRefreshTest {

  private static final Context CTX = Context.of("table", "patients", "id", "42");
  private static final Context OLD_CTX = Context.of("table", "patients", "id", "41");
  private static final List<Context> CANDIDATES = List.of(CTX);
  private static final List<Context> MOVING = List.of(CTX, OLD_CTX);
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final KeyPair WRITER_PAIR = ConfigFixtures.pair("ML-DSA-65");
  private static final Identity WRITER =
      ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-65", WRITER_PAIR);
  private static final Identity WRITER_VERIFIER =
      ConfigFixtures.verifyOnly("writer", "writer-sid", "ML-DSA-65", WRITER_PAIR);
  private static final Provenance SIGNED =
      new Provenance.Signed("writer", "writer-sid", "ML-DSA-65");
  private static final SignAs AS_WRITER = new SignAs.Identity("writer");
  private static final WriterRule ANY = new WriterRule.AnyTrusted();
  private static final WriterRule SOMEONE_ELSE = new WriterRule.WrittenBy(Set.of("someone-else"));
  private static final int FRAME_SIZE = 4096;
  private static final int BIG_FRAME_SIZE = 65_536;
  private static final int BIG = 64 << 20;
  private static final int SLACK = 8192;
  private static final byte[] PLAINTEXT = pattern(10_000);

  /** Writes under key {@code a}, signed by {@code writer}. */
  private final Engine original = engine(List.of(A), List.of(A), TestCiphers.AES, WRITER);

  /** Seals onto key {@code b}, still opening {@code a}: a value on {@code a} is rewrapped. */
  private final Engine rotating = engine(List.of(A, B), List.of(B), TestCiphers.AES, WRITER);

  /** Seals with ChaCha20-Poly1305: a value under AES is re-encrypted. */
  private final Engine reencrypting = engine(List.of(A), List.of(A), TestCiphers.CHACHA, WRITER);

  private static byte[] pattern(int size) {
    byte[] bytes = new byte[size];
    for (int i = 0; i < size; i++) {
      bytes[i] = patternByte(i);
    }
    return bytes;
  }

  private static byte patternByte(long i) {
    return (byte) (i * 31 + 7);
  }

  private static Engine engine(
      List<KeyConfig> keys, List<KeyConfig> sealKeys, CheckedCipher cipher, Identity signer) {
    return engine(keys, sealKeys, cipher, FRAME_SIZE, List.of(signer), Optional.of(signer));
  }

  private static Engine engine(
      List<KeyConfig> keys,
      List<KeyConfig> sealKeys,
      CheckedCipher cipher,
      int frameSize,
      List<Identity> identities,
      Optional<Identity> sealSigner) {
    var algorithms = algorithms();
    return new Engine(
        policy(keys, sealKeys, cipher, frameSize, identities, sealSigner, algorithms), algorithms);
  }

  private static Algorithms algorithms() {
    return Algorithms.load(
        new Algorithms.Catalog(List.of(), List.of(), List.of()),
        new Algorithms.Names(Set.of(), Set.of(), Set.of()));
  }

  private static Policy policy(
      List<KeyConfig> keys,
      List<KeyConfig> sealKeys,
      CheckedCipher cipher,
      int frameSize,
      List<Identity> identities,
      Optional<Identity> sealSigner,
      Algorithms algorithms) {
    List<TrustedSigner> trusted =
        identities.stream().map(identity -> trusted(identity, algorithms)).toList();
    Optional<TrustedSigner> signer =
        sealSigner.flatMap(identity ->
            trusted.stream().filter(t -> t.identity().equals(identity.name())).findFirst());
    return new Policy(
        "test",
        SeededEngines.refs(keys),
        trusted,
        new Seal(cipher, frameSize, sealKeys, signer),
        new Forbidden(Set.of(), Set.of()),
        List.of(TestCiphers.AES, TestCiphers.AES_SHA384, TestCiphers.CHACHA),
        algorithms::wrapper);
  }

  private static TrustedSigner trusted(Identity identity, Algorithms algorithms) {
    var key = identity.keys().getFirst();
    SignatureScheme scheme = algorithms.scheme(key.alg()).orElseThrow();
    Optional<SignatureScheme.Signer> signing = key.privateKey().map(scheme::signer);
    return new TrustedSigner(
        identity.name(),
        signing.isPresent(),
        signing.isPresent(),
        key,
        scheme.maxSignatureLength(),
        scheme.verifier(key.publicKey()),
        signing);
  }

  private static InputStream in(byte[] bytes) {
    return new ByteArrayInputStream(bytes);
  }

  private static Parsed parsed(byte[] envelope) {
    return Containers.parse(envelope);
  }

  private static int encSigLength(Parsed parsed) {
    return parsed.header().signature() instanceof SignatureSection.Present present
        ? present.encSigLength()
        : 0;
  }

  /** The frames of an envelope: its body without the sealed signature after them. */
  private static byte[] framesOf(byte[] envelope) {
    Parsed parsed = parsed(envelope);
    return Arrays.copyOfRange(
        envelope, parsed.bodyOffset(), envelope.length - encSigLength(parsed));
  }

  /** The sealed signature at the end of an envelope's body. */
  private static byte[] signatureOf(byte[] envelope) {
    return Arrays.copyOfRange(
        envelope, envelope.length - encSigLength(parsed(envelope)), envelope.length);
  }

  /** The stored-header form of an envelope's header. */
  private static byte[] storedHeader(byte[] envelope) {
    return Containers.detachedHeader(parsed(envelope).headerBytes());
  }

  private static byte[] flip(byte[] bytes, int index) {
    byte[] copy = bytes.clone();
    copy[index] ^= 1;
    return copy;
  }

  private static byte[] replacement(RefreshOutcome<byte[]> outcome) {
    assertThat(outcome).isInstanceOf(RefreshOutcome.Replaced.class);
    var replaced = (RefreshOutcome.Replaced<byte[]>) outcome;
    assertThat(replaced.remaining()).isEmpty();
    return replaced.replacement();
  }

  private static void assertOpens(Engine engine, byte[] envelope, Provenance provenance) {
    OpenResult opened = engine.open(envelope, CANDIDATES, ANY);
    assertThat(opened.plaintext()).isEqualTo(PLAINTEXT);
    assertThat(opened.provenance()).isEqualTo(provenance);
    assertThat(opened.staleness()).isEqualTo(new Staleness.Current());
  }

  /** Counts the bytes read through it. */
  private static final class Counting extends FilterInputStream {

    private long read;

    Counting(InputStream in) {
      super(in);
    }

    @Override
    public int read() throws IOException {
      int b = in.read();
      if (b >= 0) {
        read++;
      }
      return b;
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
      int n = in.read(b, off, len);
      if (n > 0) {
        read += n;
      }
      return n;
    }

    long count() {
      return read;
    }
  }

  /**
   * Checks, after every write, that what has been read but not yet written stays within {@code
   * bound}, and that no single write is longer than {@code maxWrite}, so output that was buffered
   * and written in bulk fails too: what a pipeline holds in memory is at most that.
   */
  private static final class Bounded extends FilterOutputStream {

    private final Counting source;
    private final long bound;
    private final long maxWrite;
    private long written;
    private long worst;

    Bounded(OutputStream out, Counting source, long bound, long maxWrite) {
      super(out);
      this.source = source;
      this.bound = bound;
      this.maxWrite = maxWrite;
    }

    @Override
    public void write(int b) throws IOException {
      out.write(b);
      account(1);
    }

    @Override
    public void write(byte[] b, int off, int len) throws IOException {
      out.write(b, off, len);
      account(len);
    }

    private void account(int length) {
      assertThat((long) length).as("one write").isLessThanOrEqualTo(maxWrite);
      written += length;
      long held = source.count() - written;
      worst = Math.max(worst, held);
      assertThat(held).as("bytes read but not yet written").isLessThanOrEqualTo(bound);
    }

    long worst() {
      return worst;
    }
  }

  /** A header and the body stored apart from it, as {@link Engine#sealBody} writes them. */
  private record Stored(byte[] header, byte[] body) {}

  private static Stored sealBody(Engine engine) throws IOException {
    var body = new ByteArrayOutputStream();
    byte[] header = engine.sealBody(CTX, body, AS_WRITER, out -> out.write(PLAINTEXT));
    return new Stored(header, body.toByteArray());
  }

  private static Opened<byte[]> openBody(Engine engine, byte[] header, byte[] body)
      throws IOException {
    return engine.openBody(
        header, new ByteArrayInputStream(body), false, CANDIDATES, ANY, InputStream::readAllBytes);
  }

  @Nested
  class A_rewrap {

    @Test
    void a_rewrap_streams_the_frames_through_unchanged_and_keeps_the_signature()
        throws IOException {
      byte[] onRetiringKey = original.seal(PLAINTEXT, CTX, AS_WRITER);
      var out = new ByteArrayOutputStream();

      var outcome = rotating.refresh(in(onRetiringKey), out, CANDIDATES, ANY, Set.of());

      assertThat(outcome).isInstanceOf(RefreshOutcome.Replaced.class);
      byte[] rewrapped = out.toByteArray();
      assertThat(framesOf(rewrapped)).isEqualTo(framesOf(onRetiringKey));
      assertThat(signatureOf(rewrapped)).isEqualTo(signatureOf(onRetiringKey));
      assertThat(parsed(rewrapped).header().slots()).extracting("kid").containsExactly("b-kid");
      assertOpens(rotating, rewrapped, SIGNED);
    }

    @Test
    void the_replacement_is_the_stored_form_of_the_header_written() throws IOException {
      byte[] onRetiringKey = original.seal(PLAINTEXT, CTX, AS_WRITER);
      var out = new ByteArrayOutputStream();

      byte[] header =
          replacement(rotating.refresh(in(onRetiringKey), out, CANDIDATES, ANY, Set.of()));

      assertThat(Containers.parse(header).form()).isEqualTo(Form.DETACHED_HEADER);
      assertThat(header).isEqualTo(storedHeader(out.toByteArray()));
    }

    @Test
    void the_streams_are_never_closed() throws IOException {
      byte[] onRetiringKey = original.seal(PLAINTEXT, CTX, AS_WRITER);
      var source = new Closing(in(onRetiringKey));
      var target = new ClosingOut();

      rotating.refresh(source, target, CANDIDATES, ANY, Set.of());

      assertThat(source.closed).isFalse();
      assertThat(target.closed).isFalse();
    }
  }

  @Nested
  class A_move {

    @Test
    void a_move_re_signs_the_same_frames_under_the_current_context() throws IOException {
      byte[] underOldContext = original.seal(PLAINTEXT, OLD_CTX, AS_WRITER);
      var out = new ByteArrayOutputStream();

      replacement(original.refresh(in(underOldContext), out, MOVING, ANY, Set.of()));

      byte[] moved = out.toByteArray();
      assertThat(framesOf(moved)).isEqualTo(framesOf(underOldContext));
      assertThat(signatureOf(moved)).isNotEqualTo(signatureOf(underOldContext));
      assertOpens(original, moved, SIGNED);
    }
  }

  @Nested
  class A_re_encrypt {

    @Test
    void a_re_encrypt_writes_new_frames_that_open_to_the_same_value() throws IOException {
      byte[] underAes = original.seal(PLAINTEXT, CTX, AS_WRITER);
      var out = new ByteArrayOutputStream();

      replacement(reencrypting.refresh(in(underAes), out, CANDIDATES, ANY, Set.of()));

      byte[] reencrypted = out.toByteArray();
      assertThat(parsed(reencrypted).header().data().enc()).isEqualTo(TestCiphers.CHACHA.id());
      assertOpens(reencrypting, reencrypted, SIGNED);
    }

    @Test
    void a_re_encrypt_of_an_unsigned_value_stays_unsigned() throws IOException {
      Engine unsignedAes =
          engine(List.of(A), List.of(A), TestCiphers.AES, FRAME_SIZE, List.of(), Optional.empty());
      Engine unsignedChacha =
          engine(
              List.of(A), List.of(A), TestCiphers.CHACHA, FRAME_SIZE, List.of(), Optional.empty());
      byte[] unsigned = unsignedAes.seal(PLAINTEXT, CTX, new SignAs.None());
      var out = new ByteArrayOutputStream();

      replacement(unsignedChacha.refresh(in(unsigned), out, CANDIDATES, ANY, Set.of()));

      assertOpens(unsignedChacha, out.toByteArray(), new Provenance.Unsigned());
    }
  }

  @Nested
  class Bounded_memory {

    @TempDir Path dir;

    @Test
    void a_re_encrypt_streams_a_large_body_in_bounded_memory() throws IOException {
      Engine aes =
          engine(
              List.of(A),
              List.of(A),
              TestCiphers.AES,
              BIG_FRAME_SIZE,
              List.of(WRITER),
              Optional.of(WRITER));
      Engine chacha =
          engine(
              List.of(A),
              List.of(A),
              TestCiphers.CHACHA,
              BIG_FRAME_SIZE,
              List.of(WRITER),
              Optional.of(WRITER));

      assertStreamsInBoundedMemory(aes, chacha);
    }

    @Test
    void a_rewrap_streams_a_large_body_in_bounded_memory() throws IOException {
      Engine onA =
          engine(
              List.of(A),
              List.of(A),
              TestCiphers.AES,
              BIG_FRAME_SIZE,
              List.of(WRITER),
              Optional.of(WRITER));
      Engine ontoB =
          engine(
              List.of(A, B),
              List.of(B),
              TestCiphers.AES,
              BIG_FRAME_SIZE,
              List.of(WRITER),
              Optional.of(WRITER));

      assertStreamsInBoundedMemory(onA, ontoB);
    }

    private void assertStreamsInBoundedMemory(Engine from, Engine to) throws IOException {
      Path sealed = dir.resolve("sealed");
      Path refreshed = dir.resolve("refreshed");
      try (OutputStream out = Files.newOutputStream(sealed)) {
        from.seal(
            CTX,
            out,
            AS_WRITER,
            body -> {
              byte[] chunk = new byte[BIG_FRAME_SIZE];
              for (long written = 0; written < BIG; written += chunk.length) {
                for (int i = 0; i < chunk.length; i++) {
                  chunk[i] = patternByte(written + i);
                }
                body.write(chunk);
              }
            });
      }
      byte[] sample = from.seal(new byte[0], CTX, AS_WRITER);
      Parsed header = parsed(sample);
      long maxWrite = BIG_FRAME_SIZE + 16L + encSigLength(header) + SLACK;
      long bound = header.bodyOffset() + maxWrite;

      RefreshOutcome<byte[]> outcome;
      try (var source = new Counting(Files.newInputStream(sealed));
          var target = new Bounded(Files.newOutputStream(refreshed), source, bound, maxWrite)) {
        outcome = to.refresh(source, target, CANDIDATES, ANY, Set.of());
        assertThat(target.worst()).isLessThanOrEqualTo(bound);
      }

      replacement(outcome);
      long opened;
      try (InputStream in = Files.newInputStream(refreshed)) {
        opened =
            to.open(
                    in,
                    CANDIDATES,
                    ANY,
                    plaintext -> {
                      long read = 0;
                      byte[] chunk = new byte[BIG_FRAME_SIZE];
                      for (int n = plaintext.read(chunk); n >= 0; n = plaintext.read(chunk)) {
                        for (int i = 0; i < n; i++) {
                          assertThat(chunk[i]).isEqualTo(patternByte(read + i));
                        }
                        read += n;
                      }
                      return read;
                    })
                .value();
      }
      assertThat(opened).isEqualTo(BIG);
    }
  }

  @Nested
  class Nothing_to_do {

    private Engine reader() {
      return engine(
          List.of(A),
          List.of(A),
          TestCiphers.CHACHA,
          FRAME_SIZE,
          List.of(WRITER_VERIFIER),
          Optional.empty());
    }

    @Test
    void a_current_value_writes_nothing_and_reads_the_whole_body() throws IOException {
      byte[] current = original.seal(PLAINTEXT, CTX, AS_WRITER);
      var source = new Counting(in(current));
      var out = new ByteArrayOutputStream();

      var outcome = original.refresh(source, out, CANDIDATES, ANY, Set.of());

      assertThat(outcome).isEqualTo(new RefreshOutcome.Current<byte[]>());
      assertThat(out.size()).isZero();
      assertThat(source.count()).isEqualTo(current.length);
    }

    @Test
    void a_blocked_value_writes_nothing_and_reads_the_whole_body() throws IOException {
      byte[] writers = original.seal(PLAINTEXT, CTX, AS_WRITER);
      var source = new Counting(in(writers));
      var out = new ByteArrayOutputStream();

      var outcome = reader().refresh(source, out, CANDIDATES, ANY, Set.of());

      assertThat(outcome)
          .isEqualTo(
              new RefreshOutcome.Blocked<byte[]>(
                  List.of(new Remaining(Reason.CIPHER, new Obstacle.OutsideIdentity()))));
      assertThat(out.size()).isZero();
      assertThat(source.count()).isEqualTo(writers.length);
    }

    @Test
    void a_forged_body_on_a_current_value_is_refused_with_nothing_written() {
      byte[] current = original.seal(PLAINTEXT, CTX, AS_WRITER);
      var forged = in(flip(current, current.length - 1));
      var out = new ByteArrayOutputStream();

      assertThatThrownBy(() -> original.refresh(forged, out, CANDIDATES, ANY, Set.of()))
          .isExactlyInstanceOf(RefusedException.class);
      assertThat(out.size()).isZero();
    }

    @Test
    void a_writer_the_kind_does_not_accept_on_a_current_value_throws_with_nothing_written() {
      byte[] current = original.seal(PLAINTEXT, CTX, AS_WRITER);
      var source = in(current);
      var out = new ByteArrayOutputStream();

      assertThatThrownBy(() -> original.refresh(source, out, CANDIDATES, SOMEONE_ELSE, Set.of()))
          .isInstanceOfSatisfying(
              WriterNotAccepted.class, e -> assertThat(e.provenance()).isEqualTo(SIGNED));
      assertThat(out.size()).isZero();
    }

    @Test
    void a_writer_the_kind_does_not_accept_on_a_blocked_value_throws_with_nothing_written() {
      byte[] writers = original.seal(PLAINTEXT, CTX, AS_WRITER);
      Engine reader = reader();
      var source = in(writers);
      var out = new ByteArrayOutputStream();

      assertThatThrownBy(() -> reader.refresh(source, out, CANDIDATES, SOMEONE_ELSE, Set.of()))
          .isInstanceOfSatisfying(
              WriterNotAccepted.class, e -> assertThat(e.provenance()).isEqualTo(SIGNED));
      assertThat(out.size()).isZero();
    }

    @Test
    void a_stored_body_that_is_not_the_headers_is_refused_even_when_current() throws IOException {
      Stored stored = sealBody(original);
      byte[] header = stored.header();
      var notABody = in(header);
      var bodyOut = new ByteArrayOutputStream();

      assertThatThrownBy(() ->
              original.refreshBody(header, notABody, false, bodyOut, CANDIDATES, ANY, Set.of()))
          .isExactlyInstanceOf(RefusedException.class);
      assertThat(bodyOut.size()).isZero();
    }
  }

  @Nested
  class A_signature_a_rewrap_must_prove {

    /** Requires signatures, as an ML-KEM key does: anyone with its public key can make a slot. */
    private static final KeyConfig REQUIRING =
        ConfigFixtures.key(
            "r",
            ConfigFixtures.LOCAL_ALG,
            "r-kid",
            KeyState.ACTIVE,
            Optional.of(SignaturePolicy.REQUIRED));

    private final Engine underRequiring =
        engine(List.of(REQUIRING), List.of(REQUIRING), TestCiphers.AES, WRITER);

    /** Rotates onto {@code b}, which accepts unsigned values. */
    private final Engine ontoOptional =
        engine(List.of(REQUIRING, B), List.of(B), TestCiphers.AES, WRITER);

    private List<String> kidsWritten(byte[] written) {
      if (written.length == 0) {
        return List.of();
      }
      return Containers.parseHeaderPrefix(in(written), false).header().slots().stream()
          .map(Slot::kid)
          .toList();
    }

    @Test
    void a_forged_signature_never_gets_a_slot_for_a_key_that_accepts_unsigned_values() {
      byte[] genuine = underRequiring.seal(PLAINTEXT, CTX, AS_WRITER);
      var forged = in(flip(genuine, genuine.length - 1));
      var out = new ByteArrayOutputStream();

      Throwable thrown =
          catchThrowable(() -> ontoOptional.refresh(forged, out, CANDIDATES, ANY, Set.of()));

      assertThat(thrown).isExactlyInstanceOf(RefusedException.class);
      assertThat(out.toByteArray()).isEmpty();
    }

    @Test
    void a_rewrap_left_for_the_in_memory_refresh_still_lets_a_move_through() throws IOException {
      Engine onBoth = engine(List.of(REQUIRING, B), List.of(REQUIRING, B), TestCiphers.AES, WRITER);
      byte[] underOldContext = onBoth.seal(PLAINTEXT, OLD_CTX, AS_WRITER);
      var out = new ByteArrayOutputStream();

      var outcome =
          onBoth.refresh(
              in(underOldContext), out, MOVING, ANY, Set.of(RefreshOption.ALWAYS_REWRAP));

      assertThat(outcome).isInstanceOf(RefreshOutcome.Replaced.class);
      assertThat(((RefreshOutcome.Replaced<byte[]>) outcome).remaining())
          .containsExactly(new Remaining(Reason.SLOT_SET, new Obstacle.NeedsInMemoryRefresh()));
      byte[] moved = out.toByteArray();
      assertThat(parsed(moved).header().slots())
          .isEqualTo(parsed(underOldContext).header().slots());
      assertThat(framesOf(moved)).isEqualTo(framesOf(underOldContext));
      assertOpens(onBoth, moved, SIGNED);
    }

    @Test
    void a_genuine_value_needs_the_in_memory_refresh() throws IOException {
      byte[] genuine = underRequiring.seal(PLAINTEXT, CTX, AS_WRITER);
      var out = new ByteArrayOutputStream();

      var streamed = ontoOptional.refresh(in(genuine), out, CANDIDATES, ANY, Set.of());
      byte[] inMemory = replacement(ontoOptional.refresh(genuine, CANDIDATES, ANY, Set.of()));

      assertThat(streamed)
          .isEqualTo(
              new RefreshOutcome.Blocked<byte[]>(
                  List.of(new Remaining(Reason.SLOT_SET, new Obstacle.NeedsInMemoryRefresh()))));
      assertThat(out.size()).isZero();
      assertThat(parsed(inMemory).header().slots()).extracting("kid").containsExactly("b-kid");
    }
  }

  @Nested
  class An_unsigned_value {

    private final Engine unsignedOnA =
        engine(List.of(A), List.of(A), TestCiphers.AES, FRAME_SIZE, List.of(), Optional.empty());
    private final Engine unsignedOntoB =
        engine(List.of(A, B), List.of(B), TestCiphers.AES, FRAME_SIZE, List.of(), Optional.empty());

    @Test
    void is_rewrapped_with_its_frames_unchanged() throws IOException {
      byte[] unsigned = unsignedOnA.seal(PLAINTEXT, CTX, new SignAs.None());
      var out = new ByteArrayOutputStream();

      replacement(unsignedOntoB.refresh(in(unsigned), out, CANDIDATES, ANY, Set.of()));

      byte[] rewrapped = out.toByteArray();
      assertThat(framesOf(rewrapped)).isEqualTo(framesOf(unsigned));
      assertOpens(unsignedOntoB, rewrapped, new Provenance.Unsigned());
    }

    @Test
    void whose_writer_the_kind_does_not_accept_never_gets_its_final_frame_written() {
      byte[] unsigned = unsignedOnA.seal(PLAINTEXT, CTX, new SignAs.None());
      var source = in(unsigned);
      var out = new ByteArrayOutputStream();
      var writtenBy = new WriterRule.WrittenBy(Set.of("writer"));

      assertThatThrownBy(() -> unsignedOntoB.refresh(source, out, CANDIDATES, writtenBy, Set.of()))
          .isInstanceOf(WriterNotAccepted.class);
      byte[] written = out.toByteArray();
      assertThat(written).hasSize(parsed(written).bodyOffset() + 2 * (FRAME_SIZE + 16));
      assertThatThrownBy(() -> unsignedOntoB.open(written, CANDIDATES, ANY))
          .isInstanceOf(RefusedException.class);
    }

    @Test
    void truncated_at_a_frame_boundary_is_refused_and_never_ends_in_a_final_frame() {
      byte[] unsigned = unsignedOnA.seal(PLAINTEXT, CTX, new SignAs.None());
      int boundary = parsed(unsigned).bodyOffset() + 2 * (FRAME_SIZE + 16);
      var truncated = in(Arrays.copyOf(unsigned, boundary));
      var out = new ByteArrayOutputStream();

      assertThatThrownBy(() -> unsignedOntoB.refresh(truncated, out, CANDIDATES, ANY, Set.of()))
          .isExactlyInstanceOf(RefusedException.class);
      byte[] written = out.toByteArray();
      assertThat(written).hasSize(parsed(written).bodyOffset() + FRAME_SIZE + 16);
      assertThatThrownBy(() -> unsignedOntoB.open(written, CANDIDATES, ANY))
          .isInstanceOf(RefusedException.class);
    }
  }

  @Nested
  class A_failure {

    @Test
    void a_forged_signature_throws_after_output_was_written() {
      byte[] onRetiringKey = original.seal(PLAINTEXT, CTX, AS_WRITER);
      var badSignature = in(flip(onRetiringKey, onRetiringKey.length - 1));
      var out = new ByteArrayOutputStream();

      assertThatThrownBy(() -> rotating.refresh(badSignature, out, CANDIDATES, ANY, Set.of()))
          .isExactlyInstanceOf(RefusedException.class);
      assertThat(out.size()).isGreaterThan(parsed(onRetiringKey).bodyOffset());
    }

    @Test
    void a_forged_signature_on_a_re_encrypt_throws_before_the_new_signature() {
      byte[] underAes = original.seal(PLAINTEXT, CTX, AS_WRITER);
      var badSignature = in(flip(underAes, underAes.length - 1));
      var out = new ByteArrayOutputStream();

      assertThatThrownBy(() -> reencrypting.refresh(badSignature, out, CANDIDATES, ANY, Set.of()))
          .isExactlyInstanceOf(RefusedException.class);
      assertThat(out.size()).isPositive();
      byte[] written = out.toByteArray();
      assertThatThrownBy(() -> reencrypting.open(written, CANDIDATES, ANY))
          .isInstanceOf(RefusedException.class);
    }

    @Test
    void a_body_shorter_than_its_signature_is_refused_with_no_frame_written() {
      byte[] onRetiringKey = original.seal(PLAINTEXT, CTX, AS_WRITER);
      int bodyOffset = parsed(onRetiringKey).bodyOffset();
      var tooShort = in(Arrays.copyOf(onRetiringKey, bodyOffset + 10));
      var out = new ByteArrayOutputStream();

      assertThatThrownBy(() -> rotating.refresh(tooShort, out, CANDIDATES, ANY, Set.of()))
          .isExactlyInstanceOf(RefusedException.class);
      byte[] written = out.toByteArray();
      assertThat(written).hasSize(parsed(written).bodyOffset());
    }

    @Test
    void a_forged_frame_is_never_written() {
      byte[] onRetiringKey = original.seal(PLAINTEXT, CTX, AS_WRITER);
      int frameOne = parsed(onRetiringKey).bodyOffset() + FRAME_SIZE + 16;
      var forged = in(flip(onRetiringKey, frameOne + 5));
      var out = new ByteArrayOutputStream();

      assertThatThrownBy(() -> rotating.refresh(forged, out, CANDIDATES, ANY, Set.of()))
          .isExactlyInstanceOf(RefusedException.class);
      byte[] written = out.toByteArray();
      int headerLength = parsed(written).bodyOffset();
      assertThat(written).hasSize(headerLength + FRAME_SIZE + 16);
      assertThat(Arrays.copyOfRange(written, headerLength, written.length))
          .isEqualTo(Arrays.copyOfRange(framesOf(onRetiringKey), 0, FRAME_SIZE + 16));
    }

    @Test
    void a_writer_the_kind_does_not_accept_throws_rejected_writer_at_the_end() {
      byte[] onRetiringKey = original.seal(PLAINTEXT, CTX, AS_WRITER);
      var source = in(onRetiringKey);
      var out = new ByteArrayOutputStream();

      assertThatThrownBy(() -> rotating.refresh(source, out, CANDIDATES, SOMEONE_ELSE, Set.of()))
          .isInstanceOfSatisfying(
              WriterNotAccepted.class, e -> assertThat(e.provenance()).isEqualTo(SIGNED));
      assertThat(out.size()).isGreaterThan(parsed(onRetiringKey).bodyOffset());
      assertThat(out.toByteArray()).hasSizeLessThan(onRetiringKey.length);
    }

    @Test
    void a_failing_source_passes_its_io_exception_through() {
      byte[] onRetiringKey = original.seal(PLAINTEXT, CTX, AS_WRITER);
      var source = new Failing(onRetiringKey, parsed(onRetiringKey).bodyOffset() + 100);
      var out = new ByteArrayOutputStream();

      assertThatThrownBy(() -> rotating.refresh(source, out, CANDIDATES, ANY, Set.of()))
          .isExactlyInstanceOf(IOException.class)
          .hasMessage("source failed");
    }
  }

  @Nested
  class In_memory {

    @Test
    void in_memory_and_streamed_refresh_produce_envelopes_that_open_identically()
        throws IOException {
      for (Engine to : List.of(rotating, reencrypting)) {
        byte[] stale = original.seal(PLAINTEXT, CTX, AS_WRITER);
        var out = new ByteArrayOutputStream();

        byte[] inMemory = replacement(to.refresh(stale, CANDIDATES, ANY, Set.of()));
        replacement(to.refresh(in(stale), out, CANDIDATES, ANY, Set.of()));

        OpenResult fromMemory = to.open(inMemory, CANDIDATES, ANY);
        OpenResult streamed = to.open(out.toByteArray(), CANDIDATES, ANY);
        assertThat(streamed.plaintext()).isEqualTo(fromMemory.plaintext()).isEqualTo(PLAINTEXT);
        assertThat(streamed.provenance()).isEqualTo(fromMemory.provenance());
        assertThat(streamed.staleness()).isEqualTo(fromMemory.staleness());
        assertThat(parsed(out.toByteArray()).header().slots())
            .extracting("kid")
            .isEqualTo(parsed(inMemory).header().slots().stream().map(Slot::kid).toList());
      }
    }
  }

  @Nested
  class A_body {

    @Test
    void refresh_body_writes_a_new_body_for_a_stored_header() throws IOException {
      Stored stored = sealBody(original);
      var bodyOut = new ByteArrayOutputStream();

      byte[] header =
          replacement(
              reencrypting.refreshBody(
                  stored.header(), in(stored.body()), false, bodyOut, CANDIDATES, ANY, Set.of()));

      Opened<byte[]> opened = openBody(reencrypting, header, bodyOut.toByteArray());
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.provenance()).isEqualTo(SIGNED);
      assertThat(opened.staleness()).isEqualTo(new Staleness.Current());
    }

    @Test
    void refresh_body_takes_the_raw_body_after_a_header_read_off_a_whole_envelope()
        throws IOException {
      byte[] whole = original.seal(PLAINTEXT, CTX, AS_WRITER);
      InputStream source = in(whole);
      Parsed header = Containers.parseHeaderPrefix(source, false);
      var bodyOut = new ByteArrayOutputStream();

      byte[] newHeader =
          replacement(
              rotating.refreshBody(
                  Containers.detachedHeader(header.headerBytes()),
                  source,
                  true,
                  bodyOut,
                  CANDIDATES,
                  ANY,
                  Set.of()));

      Opened<byte[]> opened = openBody(rotating, newHeader, bodyOut.toByteArray());
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(Containers.parse(bodyOut.toByteArray()).form()).isEqualTo(Form.DETACHED_BODY);
    }

    @Test
    void a_body_that_is_not_a_stored_body_is_refused() throws IOException {
      Stored stored = sealBody(original);
      byte[] header = stored.header();
      var notABody = in(header);
      var bodyOut = new ByteArrayOutputStream();

      assertThatThrownBy(() ->
              rotating.refreshBody(header, notABody, false, bodyOut, CANDIDATES, ANY, Set.of()))
          .isExactlyInstanceOf(RefusedException.class);
      assertThat(bodyOut.size()).isZero();
    }
  }

  @Nested
  class Guards {

    private final Algorithms algorithms = algorithms();
    private final Policy policy =
        policy(
            List.of(A),
            List.of(A),
            TestCiphers.AES,
            FRAME_SIZE,
            List.of(WRITER),
            Optional.of(WRITER),
            algorithms);
    private final RefreshEngine refreshes =
        new RefreshEngine(new Engine(policy, algorithms), policy);

    @Test
    void a_signed_value_is_never_re_signed_without_the_identity_that_owns_its_writer() {
      Optional<TrustedSigner> none = Optional.empty();

      assertThatThrownBy(() -> refreshes.resigningAs(SIGNED, none))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("a value may only be re-signed by the signer identity that owns its writer");
    }

    @Test
    void a_signed_value_is_never_re_signed_by_another_identity() {
      Identity other =
          ConfigFixtures.signer(
              "other", "other-sid", "ML-DSA-65", ConfigFixtures.pair("ML-DSA-65"));
      Optional<TrustedSigner> otherKey = Optional.of(trusted(other, algorithms));

      assertThatThrownBy(() -> refreshes.resigningAs(SIGNED, otherKey))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("a value may only be re-signed by the signer identity that owns its writer");
    }

    @Test
    void a_result_stale_with_other_reasons_than_the_plan_left_is_a_bug() {
      Set<Reason> measured = Set.of(Reason.SLOT_SET);
      Set<Reason> left = Set.of(Reason.CONTEXT);

      assertThatThrownBy(() -> RefreshEngine.requireConverged(measured, left))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("refresh did not converge: [SLOT_SET] remain stale, but [CONTEXT] were left");
    }

    @Test
    void a_result_stale_with_exactly_the_reasons_left_converged() {
      Set<Reason> measured = Set.of(Reason.CONTEXT);
      Set<Reason> left = Set.of(Reason.CONTEXT);

      assertThatCode(() -> RefreshEngine.requireConverged(measured, left))
          .doesNotThrowAnyException();
    }

    @Test
    void a_seal_as_an_identity_that_is_not_a_signer_here_is_refused() {
      Engine engine = new Engine(policy, algorithms);
      var nobody = new SignAs.Identity("nobody");

      assertThatThrownBy(() -> engine.seal(PLAINTEXT, CTX, nobody))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("'nobody' is not a signer identity of this service");
    }
  }

  @Nested
  class Endorse {

    @Test
    void endorse_streams_the_same_frames_with_a_new_signature() throws IOException {
      Engine unsignedWriter =
          engine(List.of(A), List.of(A), TestCiphers.AES, FRAME_SIZE, List.of(), Optional.empty());
      byte[] unsigned = unsignedWriter.seal(PLAINTEXT, CTX, new SignAs.None());
      var out = new ByteArrayOutputStream();

      byte[] header =
          original.endorse(in(unsigned), out, CANDIDATES, "writer", "raw", "restored from backup");

      byte[] endorsed = out.toByteArray();
      assertThat(framesOf(endorsed)).isEqualTo(framesOf(unsigned));
      assertThat(header).isEqualTo(storedHeader(endorsed));
      assertThat(parsed(endorsed).header().slots()).isEqualTo(parsed(unsigned).header().slots());
      assertOpens(original, endorsed, SIGNED);
    }

    @Test
    void endorse_replaces_a_trusted_signature_after_verifying_it() throws IOException {
      byte[] signed = original.seal(PLAINTEXT, CTX, AS_WRITER);
      var out = new ByteArrayOutputStream();

      original.endorse(in(signed), out, CANDIDATES, "writer", "raw", "re-endorsed");

      byte[] endorsed = out.toByteArray();
      assertThat(framesOf(endorsed)).isEqualTo(framesOf(signed));
      assertThat(signatureOf(endorsed)).isNotEqualTo(signatureOf(signed));
      assertOpens(original, endorsed, SIGNED);
    }

    @Test
    void a_forged_trusted_signature_throws_after_output_was_written() {
      byte[] signed = original.seal(PLAINTEXT, CTX, AS_WRITER);
      var forged = in(flip(signed, signed.length - 1));
      var out = new ByteArrayOutputStream();

      assertThatThrownBy(
              () -> original.endorse(forged, out, CANDIDATES, "writer", "raw", "re-endorsed"))
          .isExactlyInstanceOf(RefusedException.class);
      assertThat(out.size()).isGreaterThan(parsed(signed).bodyOffset());
    }

    @Test
    void in_memory_endorse_matches_the_streamed_frames() throws IOException {
      byte[] signed = original.seal(PLAINTEXT, CTX, AS_WRITER);
      var out = new ByteArrayOutputStream();

      byte[] inMemory = original.endorse(signed, CANDIDATES, "writer", "raw", "re-endorsed");
      original.endorse(in(signed), out, CANDIDATES, "writer", "raw", "re-endorsed");

      assertThat(framesOf(inMemory)).isEqualTo(framesOf(out.toByteArray()));
      assertOpens(original, inMemory, SIGNED);
    }
  }

  /** Records whether it was closed. */
  private static final class Closing extends FilterInputStream {

    private boolean closed;

    Closing(InputStream in) {
      super(in);
    }

    @Override
    public void close() throws IOException {
      closed = true;
      super.close();
    }
  }

  /** Records whether it was closed. */
  private static final class ClosingOut extends ByteArrayOutputStream {

    private boolean closed;

    @Override
    public void close() throws IOException {
      closed = true;
      super.close();
    }
  }

  /** Serves {@code bytes}, then fails once {@code failAt} bytes have been read. */
  private static final class Failing extends InputStream {

    private final byte[] bytes;
    private final int failAt;
    private int pos;

    Failing(byte[] bytes, int failAt) {
      this.bytes = bytes;
      this.failAt = failAt;
    }

    @Override
    public int read() throws IOException {
      byte[] one = new byte[1];
      return read(one, 0, 1) < 0 ? -1 : one[0] & 0xFF;
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
      if (pos >= failAt) {
        throw new IOException("source failed");
      }
      int n = Math.min(len, failAt - pos);
      System.arraycopy(bytes, pos, b, off, n);
      pos += n;
      return n;
    }
  }
}
