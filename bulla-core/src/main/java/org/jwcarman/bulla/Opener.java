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
import org.jwcarman.bulla.internal.engine.OpenResult;

/**
 * Opens values of one kind. Create one with {@link Bulla#opener(Kind)} or {@link
 * Bulla#opener(RawKind)}. It is immutable and thread-safe.
 *
 * <p>An open builds the context from the reference, authenticates under the kind's writer rule,
 * computes staleness, reports a stale value to the {@link StaleListener}, and only then decodes. A
 * value that authenticates only under one of the kind's previous contexts opens too, stale with
 * {@code CONTEXT}. A refused value is never decoded or reported.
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
   * @return the value
   * @throws RefusedException for any malformed, unauthentic or refused envelope, a wrong reference
   *     or a writer the kind does not accept; it carries no detail
   * @throws CodecException if the codec fails or returns {@code null}
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   */
  public V open(R ref, Envelope envelope) {
    return openDetailed(ref, envelope).value();
  }

  /**
   * Opens and fully verifies a value, reporting who wrote it, which key opened it and whether it is
   * stale. For a byte kind, the value is a fresh array the caller owns.
   *
   * @param ref what the value belongs to
   * @param envelope the envelope
   * @return the value with its writer, staleness and the key that opened it
   * @throws RefusedException as for {@link #open}
   * @throws CodecException as for {@link #open}
   * @throws IllegalArgumentException as for {@link #open}
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   */
  public Opened<V> openDetailed(R ref, Envelope envelope) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(envelope, "envelope");
    OpenResult result = engine.open(envelope.bytes(), binding.candidates(ref), binding.rule());
    byte[] plaintext = result.plaintext();
    try {
      if (result.staleness() instanceof Staleness.Stale stale) {
        reporter.report(new StaleRead(binding.label(), stale, result.writer()));
      }
      V value = binding.decode(plaintext);
      return new Opened<>(value, result.writer(), result.staleness(), result.openedBy());
    } finally {
      Arrays.fill(plaintext, (byte) 0);
    }
  }

  /** Names the kind; never anything else. */
  @Override
  public String toString() {
    return "Opener[" + binding.label() + "]";
  }
}
