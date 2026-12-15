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
import java.io.OutputStream;
import java.util.Objects;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.internal.engine.Engine;
import org.jwcarman.bulla.internal.engine.SignAs;

/**
 * Seals raw bytes: a {@link Sealer} that also streams. Create one with {@link
 * Bulla#sealer(ByteKind)} or {@link Bulla#sealer(RawKind)}. Everything in memory works as on any
 * sealer; on top, {@link #seal(Object, OutputStream, BodyWriter)} streams a whole envelope and
 * {@link #sealBody(Object, OutputStream, BodyWriter)} a body to store apart from its header. Only a
 * byte kind streams, because streaming hands bytes past the codec; a value kind's sealer has no
 * streamed {@code seal}, so that mistake doesn't compile. A streamed method never closes the
 * caller's streams, and if it throws, what it wrote is incomplete and must be discarded. It is
 * immutable and thread-safe.
 *
 * <pre>{@code
 * ByteSealer<UUID> scans = bulla.sealer(SCANS);
 * Header header = scans.seal(id, out, body -> Files.copy(source, body));
 * }</pre>
 *
 * @param <R> the reference type
 */
public final class ByteSealer<R> extends Sealer<R, byte[]> {

  ByteSealer(Binding<R, byte[]> binding, Engine engine, SignAs signAs) {
    super(binding, engine, signAs);
  }

  /**
   * Seals a value as {@code writer} writes it, streaming the whole envelope to {@code out}. Every
   * key service call happens first; nothing reaches {@code out} until the first frame is sealed,
   * and the envelope is finished (its final frame, then the signature) only once {@code writer}
   * returns. If {@code writer} throws, its exception propagates and the envelope is never finished:
   * what reached {@code out} never opens, and must be discarded. {@code out} is flushed, never
   * closed.
   *
   * <pre>{@code
   * try (OutputStream out = Files.newOutputStream(target)) {
   *   Header header = sealer.seal(ref, out, body -> Files.copy(source, body));
   * }
   * }</pre>
   *
   * @param ref what the value belongs to; the same reference opens it
   * @param out where the envelope goes; never closed
   * @param writer writes the value's bytes
   * @return the envelope's header, as {@link Envelope#header()} would return it
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string,
   *     or the context is too large
   * @throws KeyServiceUnavailableException if a sealing key's service is unavailable (retryable)
   * @throws KeyUnusableException if a sealing key cannot be used
   * @throws IOException if {@code writer} or writing to {@code out} fails; passed through as it is
   */
  public Header seal(R ref, OutputStream out, BodyWriter writer) throws IOException {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(out, "out");
    Objects.requireNonNull(writer, "writer");
    Context context = binding().context().apply(ref);
    return Header.fromBytes(engine().seal(context, out, signAs(), writer));
  }

  /**
   * Seals a value as {@code writer} writes it, streaming only its body to {@code bodyOut}, and
   * returns the header to store apart: the large-object case, header in a database row, body in
   * object storage. Otherwise as {@link #seal(Object, OutputStream, BodyWriter)}. The body written
   * is what {@link Body#bytes()} gives, so {@code Envelope.of(header, Body.fromBytes(bodyBytes))}
   * is the envelope {@code seal} would have written; {@link ByteOpener#openBody} opens the two as
   * they are. {@code bodyOut} is flushed, never closed.
   *
   * <pre>{@code
   * try (OutputStream bodyOut = blobs.create(id)) {
   *   Header header = sealer.sealBody(ref, bodyOut, body -> Files.copy(source, body));
   *   rows.insert(id, header.text());
   * }
   * }</pre>
   *
   * @param ref what the value belongs to; the same reference opens it
   * @param bodyOut where the body goes, in its stored form; never closed
   * @param writer writes the value's bytes
   * @return the header, to store apart from the body
   * @throws IllegalArgumentException as for {@link #seal(Object, OutputStream, BodyWriter)}
   * @throws KeyServiceUnavailableException if a sealing key's service is unavailable (retryable)
   * @throws KeyUnusableException if a sealing key cannot be used
   * @throws IOException if {@code writer} or writing to {@code bodyOut} fails; passed through as it
   *     is
   */
  public Header sealBody(R ref, OutputStream bodyOut, BodyWriter writer) throws IOException {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(bodyOut, "bodyOut");
    Objects.requireNonNull(writer, "writer");
    Context context = binding().context().apply(ref);
    return Header.fromBytes(engine().sealBody(context, bodyOut, signAs(), writer));
  }
}
