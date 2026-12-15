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

  /** Names the kind; never anything else. */
  @Override
  public String toString() {
    return "Sealer[" + binding.label() + "]";
  }
}
