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
import java.util.Objects;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.error.RejectedWriterException;
import org.jwcarman.bulla.internal.engine.Engine;
import org.jwcarman.bulla.refresh.StaleListener;
import org.jwcarman.bulla.refresh.StaleRead;

/**
 * Opens raw bytes: an {@link Opener} that also streams. Create one with {@link
 * Bulla#opener(ByteKind)} or {@link Bulla#opener(RawKind)}. Everything in memory works as on any
 * opener; on top, {@link #open(Object, InputStream, BodyReader)} reads a whole envelope and {@link
 * #openBody(Object, Header, InputStream, BodyReader)} a body stored apart from its header. Only a
 * byte kind streams, because streaming hands bytes past the codec; a value kind's opener has no
 * streamed {@code open}, so that mistake doesn't compile. A streamed method never closes the
 * caller's streams. It is immutable and thread-safe.
 *
 * <p>Each frame is authenticated before the reader sees it, and nothing is returned until the whole
 * body, its end and its signature have verified, whatever the reader read. The signature, which
 * says who wrote the value, can only be checked at the end: if a streamed open throws after the
 * reader ran, discard whatever the reader produced.
 *
 * <pre>{@code
 * ByteOpener<UUID> scans = bulla.opener(SCANS);
 * Opened<Long> opened = scans.open(id, in, body -> body.transferTo(out));
 * }</pre>
 *
 * @param <R> the reference type
 */
public final class ByteOpener<R> extends Opener<R, byte[]> {

  ByteOpener(Binding<R, byte[]> binding, Engine engine, StaleReporter reporter) {
    super(binding, engine, reporter);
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
    return reported(
        binding()
            .streaming(
                () -> engine().open(in, binding().candidates(ref), binding().rule(), reader)));
  }

  /**
   * Opens a value whose header is stored apart from its body, reading the body from {@code bodyIn};
   * otherwise as {@link #open(Object, InputStream, BodyReader)}. {@code bodyIn} holds the stored
   * body ({@link Body#bytes()}, or what {@link ByteSealer#sealBody} wrote), which must belong to
   * the header; or, when {@code header} was read off a whole envelope by {@link
   * Header#fromStream(InputStream)}, the rest of that same stream. Don't mix the two: a header read
   * off a whole-envelope stream goes only with the rest of that stream, and a stored header (from
   * {@link Header#fromBytes}, {@link Header#fromText}, {@link ByteSealer#sealBody}, or {@code
   * fromStream} over a stream holding only a stored header) only with a stored body. A mismatch is
   * refused like any malformed body, without detail.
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
    return reported(
        binding()
            .streaming(() ->
                engine()
                    .openBody(
                        header.bytes(),
                        bodyIn,
                        header.followedByBody(),
                        binding().candidates(ref),
                        binding().rule(),
                        reader)));
  }

  /** Reports a stale value, then returns it as it is. */
  private <T> Opened<T> reported(Opened<T> opened) {
    if (opened.staleness() instanceof Staleness.Stale stale) {
      reporter().report(new StaleRead(binding().label(), stale, opened.provenance()));
    }
    return opened;
  }
}
