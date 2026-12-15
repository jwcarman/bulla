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
import java.util.EnumSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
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
    Set<RefreshOption> chosen = chosen(options);
    return as(
        engine.refresh(envelope.bytes(), binding.candidates(ref), binding.rule(), chosen),
        Envelope::fromBytes);
  }

  /**
   * Refreshes a detached header without its body, in one pass. Only fixes confined to the header
   * apply: a rewrap onto the current sealing keys, carrying the signature over unchanged and
   * unverified (every reader still checks it on open), and moving an unsigned value off a previous
   * context. Without the body the writer can't be verified, so the kind's writer rule isn't checked
   * and the result is never {@link Refreshed.Rejected}, not even for an unsigned value on a {@code
   * writtenBy} kind (openers still refuse it).
   *
   * <p>A rewrap that must verify the signature over the body first (a signed value opened by a key
   * that requires signatures, moving onto a sealing key that doesn't) remains with {@link
   * Obstacle.BodyRequired}: pass the body to resolve it. A fix that changes the body (a cipher
   * change, a re-sign, moving a signed value) remains with {@link Obstacle.NeedsReseal}: open and
   * seal the value again. A signed value under a previous context is rewrapped under that context.
   *
   * @param ref what the value belongs to
   * @param header the detached header
   * @param options {@link RefreshOption}s, as wanted
   * @return what was done: {@code Unchanged}, {@code Updated}, {@code Partial} or {@code Blocked}
   * @throws RefusedException for any malformed or unauthentic header, or a wrong reference; it
   *     carries no detail
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   */
  public Refreshed<DetachedHeader> refreshHeader(
      R ref, DetachedHeader header, RefreshOption... options) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(header, "header");
    return refreshHeader(ref, header, Optional.empty(), chosen(options));
  }

  /**
   * Refreshes a detached header, reading its body, in one pass. The body is checked to belong to
   * the header and read to its end, every frame and the signature verified, before anything else;
   * it is never closed. Then, as for {@link #refresh}, a writer the kind doesn't accept is {@link
   * Refreshed.Rejected}, and every rewrap applies. A fix that changes the body (a cipher change, a
   * re-sign, moving a signed value) still remains with {@link Obstacle.NeedsReseal}, since a header
   * refresh never writes a new body: open and seal the value again. A signed value under a previous
   * context is rewrapped under that context.
   *
   * @param ref what the value belongs to
   * @param header the detached header
   * @param body the detached body; read but not closed
   * @param options {@link RefreshOption}s, as wanted
   * @return what was done: {@code Unchanged}, {@code Updated}, {@code Partial}, {@code Blocked} or
   *     {@code Rejected}
   * @throws RefusedException for any malformed or unauthentic header, a body that isn't the
   *     header's or doesn't verify, or a wrong reference; it carries no detail
   * @throws UncheckedIOException if reading the body fails
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   */
  public Refreshed<DetachedHeader> refreshHeader(
      R ref, DetachedHeader header, InputStream body, RefreshOption... options) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(header, "header");
    Objects.requireNonNull(body, "body");
    return refreshHeader(ref, header, Optional.of(body), chosen(options));
  }

  private Refreshed<DetachedHeader> refreshHeader(
      R ref, DetachedHeader header, Optional<InputStream> body, Set<RefreshOption> chosen) {
    return as(
        engine.refreshHeader(header.bytes(), body, binding.candidates(ref), binding.rule(), chosen),
        DetachedHeader::fromBytes);
  }

  private static Set<RefreshOption> chosen(RefreshOption... options) {
    Objects.requireNonNull(options, "options");
    Set<RefreshOption> chosen = EnumSet.noneOf(RefreshOption.class);
    for (RefreshOption option : options) {
      chosen.add(Objects.requireNonNull(option, "option"));
    }
    return chosen;
  }

  /** The same outcome, with its value in its stored form. */
  private static <E> Refreshed<E> as(Refreshed<byte[]> refreshed, Function<byte[], E> stored) {
    return switch (refreshed) {
      case Refreshed.Unchanged<byte[]> _ -> new Refreshed.Unchanged<>();
      case Refreshed.Updated<byte[]> updated ->
          new Refreshed.Updated<>(stored.apply(updated.value()));
      case Refreshed.Partial<byte[]> partial ->
          new Refreshed.Partial<>(stored.apply(partial.value()), partial.remaining());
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
