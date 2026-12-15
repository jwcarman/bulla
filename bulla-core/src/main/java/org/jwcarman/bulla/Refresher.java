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

import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;
import org.jwcarman.bulla.internal.engine.Engine;

/**
 * Brings values of one kind up to this service's seal policy: its sealing keys and cipher. Create
 * one with {@link Bulla#refresher(Kind)} or, on a reader meant to refresh, {@link
 * Bulla#readerRefresher(Kind)}. It is immutable and thread-safe.
 *
 * <p>A refresh never calls the kind's codec, so a sweep survives codec or schema problems, and
 * never reports to the {@link StaleListener}.
 *
 * @param <R> the reference type
 */
public final class Refresher<R> {

  private final Binding<R, ?> binding;
  private final Engine engine;

  Refresher(Binding<R, ?> binding, Engine engine) {
    this.binding = binding;
    this.engine = engine;
  }

  /**
   * Refreshes a value, choosing the fixes itself, in one pass.
   *
   * <p>It authenticates the value under the kind's context or a previous one, accepting any trusted
   * writer and unsigned values the opening key's signature policy allows, and verifies the whole
   * body and its signature. Only then does it apply the kind's writer rule: a writer the kind
   * doesn't accept is {@link Refreshed.Rejected}, with nothing applied. It then applies every fix
   * this service can: a move off a previous context, a rewrap onto the current sealing keys, a
   * re-encrypt under the current cipher, a re-sign. A signed value is only ever re-signed by the
   * signer identity that owns its writer's key; an unsigned value stays unsigned. A rewrap keeps
   * slots for keys not configured here unless {@link RefreshOption#DROP_FOREIGN_SLOTS} is given,
   * and drops slots for every other configured key and every forbidden one.
   *
   * <p>The caller owns the write back and its concurrency: write {@code Updated} and {@code
   * Partial} values back only if the stored value hasn't changed meanwhile.
   *
   * @param ref what the value belongs to
   * @param envelope the envelope
   * @param options {@link RefreshOption}s, as wanted
   * @return what was done: {@code Unchanged}, {@code Updated}, {@code Partial}, {@code Blocked} or
   *     {@code Rejected}
   * @throws RefusedException for any malformed or unauthentic envelope, or a wrong reference; it
   *     carries no detail
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   */
  public Refreshed<Envelope> refresh(R ref, Envelope envelope, RefreshOption... options) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(envelope, "envelope");
    Objects.requireNonNull(options, "options");
    Set<RefreshOption> chosen = EnumSet.noneOf(RefreshOption.class);
    for (RefreshOption option : options) {
      chosen.add(Objects.requireNonNull(option, "option"));
    }
    return switch (engine.refresh(
        envelope.bytes(), binding.candidates(ref), binding.rule(), chosen)) {
      case Refreshed.Unchanged<byte[]> _ -> new Refreshed.Unchanged<>();
      case Refreshed.Updated<byte[]> updated ->
          new Refreshed.Updated<>(Envelope.fromBytes(updated.value()));
      case Refreshed.Partial<byte[]> partial ->
          new Refreshed.Partial<>(Envelope.fromBytes(partial.value()), partial.remaining());
      case Refreshed.Blocked<byte[]> blocked -> new Refreshed.Blocked<>(blocked.remaining());
      case Refreshed.Rejected<byte[]> rejected -> new Refreshed.Rejected<>(rejected.writer());
    };
  }

  /** Names the kind; never anything else. */
  @Override
  public String toString() {
    return "Refresher[" + binding.label() + "]";
  }
}
