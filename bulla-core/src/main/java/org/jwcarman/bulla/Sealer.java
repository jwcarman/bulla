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
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Objects;
import org.jwcarman.bulla.internal.engine.Engine;
import org.jwcarman.bulla.internal.engine.SignAs;

/**
 * Seals values of one kind. Create one with {@link Bulla#sealer(Kind)} or {@link
 * Bulla#sealer(RawKind)}; it signs as the kind's writer, resolved when it was created: the one
 * {@code writtenBy} identity that is a signer of this service, nobody for an {@code unsigned} kind,
 * and otherwise the service's default signer, if it has one. It is immutable and thread-safe.
 *
 * <pre>{@code
 * Sealer<UserId, String> sealer = bulla.sealer(TOKEN);
 * Envelope envelope = sealer.seal(userId, token);
 * }</pre>
 *
 * <p>Values too large for memory stream through the same verbs, for a byte kind ({@link RawKind},
 * or a kind whose codec is {@link ValueCodec#bytes()}): {@link #seal(Object, OutputStream,
 * BodyWriter)} writes a whole envelope, {@link #sealBody(Object, OutputStream, BodyWriter)} a body
 * to store apart from its header. A streamed method never closes the caller's streams, and if it
 * throws, what it wrote is incomplete and must be discarded.
 *
 * @param <R> the reference type
 * @param <V> the value type
 */
public final class Sealer<R, V> {

  private final Binding<R, V> binding;
  private final Engine engine;
  private final SignAs signAs;

  Sealer(Binding<R, V> binding, Engine engine, SignAs signAs) {
    this.binding = binding;
    this.engine = engine;
    this.signAs = signAs;
  }

  /**
   * Seals a value: encodes it with the kind's codec, builds the context from the reference, and
   * seals under the seal policy, signing as this sealer's writer. The encoded bytes are zeroed
   * afterwards.
   *
   * @param ref what the value belongs to; the same reference opens it
   * @param value the value
   * @return the envelope
   * @throws CodecException if the codec fails or returns {@code null}
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string,
   *     or the context is too large
   * @throws KeyServiceUnavailableException if a sealing key's service is unavailable (retryable)
   * @throws KeyUnusableException if a sealing key cannot be used
   */
  public Envelope seal(R ref, V value) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(value, "value");
    byte[] encoded = binding.encode(value);
    try {
      Context context = binding.context().apply(ref);
      return Envelope.fromBytes(engine.seal(encoded, context, signAs));
    } finally {
      Arrays.fill(encoded, (byte) 0);
    }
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
   * @throws IllegalStateException if the kind's codec isn't {@link ValueCodec#bytes()}, before
   *     anything is written: stream with a {@link RawKind} or a kind built with {@link
   *     ValueCodec#bytes()}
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
    binding.requireBytes();
    Context context = binding.context().apply(ref);
    return Header.fromBytes(engine.seal(context, out, signAs, writer));
  }

  /**
   * Seals a value as {@code writer} writes it, streaming only its body to {@code bodyOut}, and
   * returns the header to store apart: the large-object case, header in a database row, body in
   * object storage. Otherwise as {@link #seal(Object, OutputStream, BodyWriter)}. The body written
   * is what {@link Body#bytes()} gives, so {@code Envelope.of(header, Body.fromBytes(bodyBytes))}
   * is the envelope {@code seal} would have written; {@link Opener#openBody} opens the two as they
   * are.
   *
   * <pre>{@code
   * Header header = sealer.sealBody(ref, blobs.create(id), body -> Files.copy(source, body));
   * rows.insert(id, header.text());
   * }</pre>
   *
   * @param ref what the value belongs to; the same reference opens it
   * @param bodyOut where the body goes, in its stored form; never closed
   * @param writer writes the value's bytes
   * @return the header, to store apart from the body
   * @throws IllegalStateException as for {@link #seal(Object, OutputStream, BodyWriter)}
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
    binding.requireBytes();
    Context context = binding.context().apply(ref);
    return Header.fromBytes(engine.sealBody(context, bodyOut, signAs, writer));
  }

  /**
   * Endorses a value: signs it as this sealer's identity whoever wrote it, and returns the new
   * envelope under the context it was found under (the kind's, or a previous one). An existing
   * signature from a trusted, non-forbidden signer is checked over the body first; one from an
   * unknown or forbidden signer is dropped unread, so an endorse takes responsibility for the
   * content, including a forgery signed by a compromised key, a value from a writer the kind does
   * not accept, or an unsigned value. The kind's writer rule is not applied, and the opening key's
   * signature policy is bypassed. Nothing calls this automatically: a sweep must never endorse a
   * value that threw {@link RejectedWriterException} or came back {@link Obstacle.UnsignedValue}
   * without a person deciding to.
   *
   * <p>One audit record is logged on the {@code org.jwcarman.bulla.audit} logger at {@code INFO}:
   * the purpose (or {@code raw}), the endorsing sid, the previous writer, digests before and after,
   * and the reason; never a value or a context.
   *
   * <pre>{@code
   * Envelope endorsed = sealer.endorse(ref, stored, "checked against the partner's export");
   * }</pre>
   *
   * @param ref what the value belongs to
   * @param envelope the stored value
   * @param reason why the value is trusted; one non-blank line
   * @return the endorsed envelope
   * @throws IllegalArgumentException if the reason is blank or not a single line
   * @throws IllegalStateException if the kind is {@code unsigned}, so there is no identity to
   *     endorse as
   * @throws ConfigurationException if the settings give this sealer no signing key (set {@code
   *     bulla.seal.signer}, or name the kind's writer with {@code writtenBy(...)}), or the audit
   *     logger {@code org.jwcarman.bulla.audit} does not record {@code INFO}
   * @throws RefusedException if the value does not authenticate under the kind's context or a
   *     previous one, or its existing signature from a trusted signer does not verify
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   */
  public Envelope endorse(R ref, Envelope envelope, String reason) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(envelope, "envelope");
    Objects.requireNonNull(reason, "reason");
    String signer = endorser();
    return Envelope.fromBytes(
        engine.endorse(envelope.bytes(), binding.candidates(ref), signer, binding.label(), reason));
  }

  /**
   * As {@link #endorse(Object, Envelope, String)}, streamed: reads the whole envelope from {@code
   * in} and writes the endorsed envelope to {@code out}, for any kind, since the codec is never
   * called. The new header is written before the body is proven, then each frame once it
   * authenticates, and the new signature only once the old one, if any, has verified. A failure at
   * the end (a signature that does not verify) therefore throws after output was written: discard
   * it. Memory use is bounded by the format, whatever the size. Neither stream is closed. The audit
   * record is logged only on success.
   *
   * <pre>{@code
   * Header endorsed = sealer.endorse(ref, in, out, "checked against the partner's export");
   * }</pre>
   *
   * @param ref what the value belongs to
   * @param in the stored envelope; read to its end, never closed
   * @param out where the endorsed envelope goes; never closed
   * @param reason why the value is trusted; one non-blank line
   * @return the endorsed envelope's header
   * @throws IllegalArgumentException as for {@link #endorse(Object, Envelope, String)}
   * @throws IllegalStateException as for {@link #endorse(Object, Envelope, String)}
   * @throws ConfigurationException as for {@link #endorse(Object, Envelope, String)}
   * @throws RefusedException as for {@link #endorse(Object, Envelope, String)}; possibly after
   *     output was written
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IOException if reading {@code in} or writing {@code out} fails; passed through as it is
   */
  public Header endorse(R ref, InputStream in, OutputStream out, String reason) throws IOException {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(in, "in");
    Objects.requireNonNull(out, "out");
    Objects.requireNonNull(reason, "reason");
    String signer = endorser();
    return Header.fromBytes(
        engine.endorse(in, out, binding.candidates(ref), signer, binding.label(), reason));
  }

  /**
   * The signer identity an endorse signs as.
   *
   * @throws IllegalStateException if the kind is {@code unsigned}
   * @throws ConfigurationException if this sealer has no signing key
   */
  private String endorser() {
    if (binding.rule() instanceof WriterRule.Unsigned) {
      throw new IllegalStateException(
          "kind '"
              + binding.label()
              + "' is unsigned, so there is no identity to endorse as; endorse a kind that names"
              + " its writer with writtenBy(...)");
    }
    if (!(signAs instanceof SignAs.Identity(var signer))) {
      throw new ConfigurationException(
          "kind '"
              + binding.label()
              + "': this sealer has no signing key to endorse with; set bulla.seal.signer, or name"
              + " the kind's writer with writtenBy(...)");
    }
    return signer;
  }

  /** Names the kind; never anything else. */
  @Override
  public String toString() {
    return "Sealer[" + binding.label() + "]";
  }
}
