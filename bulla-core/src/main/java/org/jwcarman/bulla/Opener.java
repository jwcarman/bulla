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

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Objects;
import org.jwcarman.bulla.internal.engine.Engine;
import org.jwcarman.bulla.internal.engine.OpenResult;

/**
 * Opens values of one kind. Create one with {@link Bulla#opener(Kind)} or {@link
 * Bulla#opener(RawKind)}. It is immutable and thread-safe.
 *
 * <p>An open builds the context from the reference, authenticates the header, every frame and any
 * signature, applies the kind's writer rule, computes staleness, reports a stale value to the
 * {@link StaleListener}, and only then decodes. A value that authenticates only under one of the
 * kind's previous contexts opens too, stale with {@code CONTEXT}. A refused value is never decoded
 * or reported.
 *
 * <pre>{@code
 * Opener<UserId, String> opener = bulla.opener(TOKEN);
 * Opened<String> opened = opener.open(userId, envelope);
 * String token = opened.value();
 * }</pre>
 *
 * <p>Values too large for memory stream through the same verb, for a byte kind ({@link RawKind}, or
 * a kind whose codec is {@link ValueCodec#bytes()}): {@link #open(Object, InputStream, BodyReader)}
 * reads a whole envelope, {@link #openBody(Object, Header, InputStream, BodyReader)} a body stored
 * apart from its header. Each frame is authenticated before the reader sees it, and nothing is
 * returned until the whole body, its end and its signature have verified, whatever the reader read.
 * The signature, which says who wrote the value, can only be checked at the end: if a streamed open
 * throws after the reader ran, discard whatever the reader produced.
 *
 * @param <R> the reference type
 * @param <V> the value type
 */
public final class Opener<R, V> {

  private final Binding<R, V> binding;
  private final Engine engine;
  private final StaleReporter reporter;

  Opener(Binding<R, V> binding, Engine engine, StaleReporter reporter) {
    this.binding = binding;
    this.engine = engine;
    this.reporter = reporter;
  }

  /**
   * Opens and fully verifies a value.
   *
   * @param ref what the value belongs to
   * @param envelope the envelope
   * @return the value, who wrote it and whether it is stale; for a byte kind, the value is a fresh
   *     array the caller owns
   * @throws RefusedException for any malformed, unauthentic or refused envelope or a wrong
   *     reference; it carries no detail
   * @throws RejectedWriterException if the envelope authenticated in full but its writer is one the
   *     kind does not accept; it names that writer
   * @throws CodecException if the codec fails or returns {@code null}
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   */
  public Opened<V> open(R ref, Envelope envelope) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(envelope, "envelope");
    OpenResult result =
        binding.opening(
            () -> engine.open(envelope.bytes(), binding.candidates(ref), binding.rule()));
    byte[] plaintext = result.plaintext();
    try {
      if (result.staleness() instanceof Staleness.Stale stale) {
        reporter.report(new StaleRead(binding.label(), stale, result.provenance()));
      }
      V value = binding.decode(plaintext);
      return new Opened<>(value, result.provenance(), result.staleness(), result.openedBy());
    } finally {
      Arrays.fill(plaintext, (byte) 0);
    }
  }

  /**
   * Opens a whole envelope read from {@code in}, handing its plaintext to {@code reader} as it
   * streams past; what {@code reader} returns becomes {@link Opened#value()}. Return what you
   * computed, or the byte count: {@code body -> body.transferTo(out)} gives an {@code
   * Opened<Long>}.
   *
   * <p>The header is authenticated before {@code reader} is called, and each frame before {@code
   * reader} sees it. When {@code reader} returns, read to the end or not, Bulla reads and discards
   * the rest, then verifies the end of the body and the signature, and only then reports a stale
   * value to the {@link StaleListener} and returns: if this returns, the whole envelope checked
   * out. The signature can only be checked at the end, so if this throws after {@code reader} ran,
   * discard what {@code reader} wrote or computed. A writer the kind doesn't accept is checked from
   * the header first and never reaches {@code reader}: the body is verified to its end, then {@link
   * RejectedWriterException} names it. If {@code reader} throws, its exception propagates and
   * nothing is reported. {@code in} is read to the end of the envelope and never closed; bytes
   * after the envelope are refused.
   *
   * <pre>{@code
   * try (InputStream in = Files.newInputStream(source);
   *     OutputStream out = Files.newOutputStream(target)) {
   *   Opened<Long> opened = opener.open(ref, in, body -> body.transferTo(out));
   * }
   * }</pre>
   *
   * @param ref what the value belongs to
   * @param in the whole envelope; never closed
   * @param reader reads the plaintext
   * @param <T> what {@code reader} computes
   * @return what {@code reader} returned, who wrote it and whether it is stale
   * @throws IllegalStateException if the kind's codec isn't {@link ValueCodec#bytes()}, before
   *     anything is read: stream with a {@link RawKind} or a kind built with {@link
   *     ValueCodec#bytes()}
   * @throws RefusedException for any malformed, unauthentic, truncated or refused envelope, bytes
   *     after its end, or a wrong reference; it carries no detail
   * @throws RejectedWriterException if the envelope authenticated in full but its writer is one the
   *     kind does not accept; {@code reader} was not called
   * @throws NullPointerException if {@code reader} returns {@code null}
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IOException if reading {@code in} fails, or {@code reader} throws it; passed through as
   *     it is
   */
  public <T> Opened<T> open(R ref, InputStream in, BodyReader<T> reader) throws IOException {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(in, "in");
    Objects.requireNonNull(reader, "reader");
    binding.requireBytes();
    return reported(
        binding.streaming(() -> engine.open(in, binding.candidates(ref), binding.rule(), reader)));
  }

  /**
   * Opens a value whose header is stored apart from its body, reading the body from {@code bodyIn};
   * otherwise as {@link #open(Object, InputStream, BodyReader)}. {@code bodyIn} holds the stored
   * body ({@link Body#bytes()}, or what {@link Sealer#sealBody} wrote), which must belong to the
   * header; or, when {@code header} was read off a whole envelope by {@link
   * Header#fromStream(InputStream)}, the rest of that same stream.
   *
   * <pre>{@code
   * Header header = Header.fromStream(in);  // a claim: decide whether to go on
   * Opened<Long> opened = opener.openBody(ref, header, in, body -> body.transferTo(out));
   * }</pre>
   *
   * @param ref what the value belongs to
   * @param header the header
   * @param bodyIn the body; never closed
   * @param reader reads the plaintext
   * @param <T> what {@code reader} computes
   * @return what {@code reader} returned, who wrote it and whether it is stale
   * @throws IllegalStateException as for {@link #open(Object, InputStream, BodyReader)}
   * @throws RefusedException as for {@link #open(Object, InputStream, BodyReader)}, and for a body
   *     that does not belong to the header
   * @throws RejectedWriterException as for {@link #open(Object, InputStream, BodyReader)}
   * @throws NullPointerException if {@code reader} returns {@code null}
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IOException if reading {@code bodyIn} fails, or {@code reader} throws it; passed
   *     through as it is
   */
  public <T> Opened<T> openBody(R ref, Header header, InputStream bodyIn, BodyReader<T> reader)
      throws IOException {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(header, "header");
    Objects.requireNonNull(bodyIn, "bodyIn");
    Objects.requireNonNull(reader, "reader");
    binding.requireBytes();
    return reported(
        binding.streaming(() ->
            engine.openBody(
                header.bytes(),
                bodyIn,
                header.followedByBody(),
                binding.candidates(ref),
                binding.rule(),
                reader)));
  }

  /** Reports a stale value, then returns it as it is. */
  private <T> Opened<T> reported(Opened<T> opened) {
    if (opened.staleness() instanceof Staleness.Stale stale) {
      reporter.report(new StaleRead(binding.label(), stale, opened.provenance()));
    }
    return opened;
  }

  /** Names the kind; never anything else. */
  @Override
  public String toString() {
    return "Opener[" + binding.label() + "]";
  }
}
