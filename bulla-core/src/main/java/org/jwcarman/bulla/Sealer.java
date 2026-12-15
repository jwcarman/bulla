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
    return Envelope.fromBytes(
        engine.endorse(envelope.bytes(), binding.candidates(ref), signer, binding.label(), reason));
  }

  /** Names the kind; never anything else. */
  @Override
  public String toString() {
    return "Sealer[" + binding.label() + "]";
  }
}
