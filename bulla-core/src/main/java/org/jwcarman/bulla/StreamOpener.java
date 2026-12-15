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

import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.List;
import java.util.Objects;
import org.jwcarman.bulla.internal.engine.Engine;
import org.jwcarman.bulla.internal.engine.Handoff;
import org.jwcarman.bulla.internal.engine.OpenResult;
import org.jwcarman.bulla.internal.engine.StreamOpening;

/**
 * Opens values of one byte kind in the forms that don't fit a single value in memory: as a stream,
 * and detached. Create one with {@link Bulla#streamOpener(Kind)} or {@link
 * Bulla#streamOpener(RawKind)}. It follows exactly the rules of an {@link Opener}: the kind's
 * context or, failing that, each previous one; the kind's writer rule, refusing a writer it does
 * not accept before any key service call; staleness, reported to the {@link StaleListener}. It
 * bypasses the codec: the bytes are the value. It is immutable and thread-safe; the streams it
 * returns are not.
 *
 * @param <R> the reference type
 */
public final class StreamOpener<R> {

  private final Binding<R, byte[]> binding;
  private final Engine engine;
  private final StaleReporter reporter;

  StreamOpener(Binding<R, byte[]> binding, Engine engine, StaleReporter reporter) {
    this.binding = binding;
    this.engine = engine;
    this.reporter = reporter;
  }

  /**
   * Opens an attached envelope as it is read. The header is authenticated before this returns, so
   * no byte is released from an unauthentic header; see {@link OpeningStream} for what is checked
   * when, and for when the result is known.
   *
   * @param ref what the value belongs to
   * @param source the envelope; this method takes it over: it is closed when the returned stream is
   *     closed, or at once if this method throws
   * @return the plaintext stream, which must be closed
   * @throws RefusedException for any malformed, unauthentic or refused header, a wrong reference or
   *     a writer the kind does not accept; it carries no detail. Reads throw it for any bad frame,
   *     truncation, trailing bytes or bad signature
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws UncheckedIOException if reading the header fails
   */
  public OpeningStream opening(R ref, InputStream source) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(source, "source");
    List<Context> candidates = Handoff.closingOnFailure(source, () -> binding.candidates(ref));
    return stream(engine.opening(source, candidates, binding.rule()));
  }

  /**
   * As {@link #opening}, for a detached header and its body read as a stream. The body must belong
   * to the header.
   *
   * @param ref what the value belongs to
   * @param header the detached header
   * @param body the detached body; this method takes it over: it is closed when the returned stream
   *     is closed, or at once if this method throws
   * @return the plaintext stream, which must be closed
   * @throws RefusedException as for {@link #opening}, and for a body that does not belong to the
   *     header
   * @throws IllegalArgumentException as for {@link #opening}
   * @throws KeyServiceUnavailableException as for {@link #opening}
   * @throws KeyUnusableException as for {@link #opening}
   * @throws UncheckedIOException if reading the start of the body fails
   */
  public OpeningStream openingDetached(R ref, DetachedHeader header, InputStream body) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(header, "header");
    Objects.requireNonNull(body, "body");
    List<Context> candidates = Handoff.closingOnFailure(body, () -> binding.candidates(ref));
    return stream(engine.openingDetached(header.bytes(), body, candidates, binding.rule()));
  }

  /**
   * Opens and fully verifies a detached envelope in memory.
   *
   * @param ref what the value belongs to
   * @param detached the header and body
   * @return the value, a fresh array the caller owns, with its provenance, staleness and the key
   *     that opened it
   * @throws RefusedException as for {@link #openingDetached}
   * @throws RejectedWriterException if the envelope authenticated in full but its writer is one the
   *     kind does not accept
   * @throws IllegalArgumentException as for {@link #opening}
   * @throws KeyServiceUnavailableException as for {@link #opening}
   * @throws KeyUnusableException as for {@link #opening}
   */
  public Opened<byte[]> openDetached(R ref, DetachedEnvelope detached) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(detached, "detached");
    return opened(
        binding.opening(() ->
            engine.openDetached(
                detached.header().bytes(),
                detached.body(),
                binding.candidates(ref),
                binding.rule())));
  }

  /**
   * Reads an attached envelope from a stream, verifies all of it, and only then returns: the safe
   * default for anything that fits in memory. Reading stops as soon as the envelope is certainly
   * larger than {@code maxBytes}, or a read fails; otherwise it is read to the end of the envelope.
   * {@code source} is never closed: the caller owns it.
   *
   * @param ref what the value belongs to
   * @param source the envelope
   * @param maxBytes the largest value to accept; values beyond the largest array are capped there
   * @return the value, a fresh array the caller owns, with its provenance, staleness and the key
   *     that opened it
   * @throws RefusedException as for {@link #opening}, and for any bad frame, truncation, trailing
   *     bytes or bad signature
   * @throws RejectedWriterException if the envelope authenticated in full but its writer is one the
   *     kind does not accept
   * @throws IllegalStateException if the value is larger than {@code maxBytes}
   * @throws IllegalArgumentException if {@code maxBytes} is negative, or as for {@link #opening}
   * @throws KeyServiceUnavailableException as for {@link #opening}
   * @throws KeyUnusableException as for {@link #opening}
   * @throws UncheckedIOException if reading fails
   */
  public Opened<byte[]> openVerified(R ref, InputStream source, long maxBytes) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(source, "source");
    if (maxBytes < 0) {
      throw new IllegalArgumentException("maxBytes must not be negative");
    }
    return opened(
        binding.opening(
            () -> engine.openVerified(source, binding.candidates(ref), binding.rule(), maxBytes)));
  }

  /** Names the kind; never anything else. */
  @Override
  public String toString() {
    return "StreamOpener[" + binding.label() + "]";
  }

  private OpeningStream stream(StreamOpening opening) {
    var finished =
        new StreamResult.Finished(opening.provenance(), opening.staleness(), opening.openedBy());
    return new OpeningStream(
        opening.plaintext(), finished, () -> report(finished.staleness(), finished.provenance()));
  }

  /** Reports a stale value, then hands its plaintext over to the caller. */
  private Opened<byte[]> opened(OpenResult result) {
    report(result.staleness(), result.provenance());
    return new Opened<>(
        result.plaintext(), result.provenance(), result.staleness(), result.openedBy());
  }

  private void report(Staleness staleness, Provenance provenance) {
    if (staleness instanceof Staleness.Stale stale) {
      reporter.report(new StaleRead(binding.label(), stale, provenance));
    }
  }
}
