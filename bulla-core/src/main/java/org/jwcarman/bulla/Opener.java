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
import org.jwcarman.bulla.error.CodecException;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.error.RejectedWriterException;
import org.jwcarman.bulla.internal.engine.Engine;
import org.jwcarman.bulla.internal.engine.OpenResult;
import org.jwcarman.bulla.refresh.StaleListener;
import org.jwcarman.bulla.refresh.StaleRead;

/**
 * Opens values of one kind. Create one with {@link Bulla#opener(Kind)} or {@link
 * Bulla#opener(RawKind)}. It is immutable and thread-safe.
 *
 * <p>An open builds the context from the reference, authenticates the header, every frame and any
 * signature, applies the kind's writer rule, computes staleness, decodes, and only then reports a
 * stale value to the {@link StaleListener}. A value that authenticates only under one of the kind's
 * previous contexts opens too, stale with {@code CONTEXT}. A refused value is never decoded or
 * reported, and a value the codec fails on is not reported.
 *
 * <pre>{@code
 * Opener<UserId, String> opener = bulla.opener(TOKEN);
 * Opened<String> opened = opener.open(userId, envelope);
 * String token = opened.value();
 * }</pre>
 *
 * <p>Values too large for memory stream: a {@link ByteOpener}, the opener of a {@link ByteKind} or
 * a {@link RawKind}, adds a streamed {@code open} and {@code openBody}.
 *
 * @param <R> the reference type
 * @param <V> the value type
 */
public sealed class Opener<R, V> permits ByteOpener {

  private final Binding<R, V> binding;
  private final Engine engine;
  private final StaleReporter reporter;

  Opener(Binding<R, V> binding, Engine engine, StaleReporter reporter) {
    this.binding = binding;
    this.engine = engine;
    this.reporter = reporter;
  }

  /** The kind's binding, for {@link ByteOpener}'s streamed methods. */
  Binding<R, V> binding() {
    return binding;
  }

  /** The engine, for {@link ByteOpener}'s streamed methods. */
  Engine engine() {
    return engine;
  }

  /** Where stale reads go, for {@link ByteOpener}'s streamed methods. */
  StaleReporter reporter() {
    return reporter;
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
      V value = binding.decode(plaintext);
      if (result.staleness() instanceof Staleness.Stale stale) {
        reporter.report(new StaleRead(binding.label(), stale, result.provenance()));
      }
      return new Opened<>(value, result.provenance(), result.staleness(), result.openedBy());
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
