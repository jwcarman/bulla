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
import java.util.Set;
import java.util.function.Function;
import org.jwcarman.bulla.internal.engine.Engine;

/**
 * Brings values of one kind up to this service's seal policy: its sealing keys and cipher. Create
 * one with {@link Bulla#refresher(Kind)} or, on a reader meant to refresh, {@link
 * Bulla#readerRefresher(Kind)}. It is immutable and thread-safe.
 *
 * <p>A refresh never calls the kind's codec, so a sweep survives codec or schema problems. It
 * reports to the {@link StaleListener} only what it left unfixed, as a {@link RefreshLeftover}.
 *
 * @param <R> the reference type
 */
public final class Refresher<R> {

  private final Binding<R, ?> binding;
  private final Engine engine;
  private final StaleReporter reporter;

  Refresher(Binding<R, ?> binding, Engine engine, StaleReporter reporter) {
    this.binding = binding;
    this.engine = engine;
    this.reporter = reporter;
  }

  /**
   * Refreshes a value, choosing the fixes itself, in one pass.
   *
   * <p>It authenticates the value under the kind's context or a previous one, accepting any trusted
   * writer and unsigned values the opening key's signature policy allows, and verifies the whole
   * body and its signature. Only then does it apply the kind's writer rule: a writer the kind
   * doesn't accept throws {@link RejectedWriterException}, with nothing applied. It then applies
   * every fix this service can: a move off a previous context, a rewrap onto the current sealing
   * keys, a re-encrypt under the current cipher, a re-sign. A signed value is only ever re-signed
   * by the signer identity that owns its writer's key; an unsigned value stays unsigned. A rewrap
   * keeps slots for keys not configured here unless {@link RefreshOption#DROP_FOREIGN_SLOTS} is
   * given, and drops slots for every other configured key and every forbidden one.
   *
   * <p>The caller owns the write back and its concurrency: write a {@link RefreshOutcome.Replaced}
   * replacement back only if the stored value hasn't changed meanwhile. A {@code Replaced} with
   * reasons remaining, and every {@link RefreshOutcome.Blocked}, is also reported to the {@link
   * StaleListener} as a {@link RefreshLeftover}.
   *
   * <pre>{@code
   * if (refresher.refresh(ref, stored) instanceof RefreshOutcome.Replaced(var fresh, var left)) {
   *   store.replaceIfUnchanged(ref, stored, fresh);
   * }
   * }</pre>
   *
   * @param ref what the value belongs to
   * @param envelope the envelope
   * @param options {@link RefreshOption}s, as wanted
   * @return what was done: {@code Current}, {@code Replaced} or {@code Blocked}
   * @throws RejectedWriterException if the value authenticated in full but its writer is not one
   *     the kind accepts; nothing was applied
   * @throws RefusedException for any malformed or unauthentic envelope, or a wrong reference; it
   *     carries no detail
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   */
  public RefreshOutcome<Envelope> refresh(R ref, Envelope envelope, RefreshOption... options) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(envelope, "envelope");
    Set<RefreshOption> chosen = chosen(options);
    return reported(
        as(
            binding.opening(() ->
                engine.refresh(envelope.bytes(), binding.candidates(ref), binding.rule(), chosen)),
            Envelope::fromBytes));
  }

  /**
   * Refreshes a detached header without its body, in one pass. Only fixes confined to the header
   * apply: a rewrap onto the current sealing keys, carrying the signature over unchanged and
   * unverified (every reader still checks it on open), and moving an unsigned value off a previous
   * context. Without the body the writer can't be verified, so the kind's writer rule isn't checked
   * and it never throws {@link RejectedWriterException}, not even for an unsigned value on a {@code
   * writtenBy} kind (openers still refuse it).
   *
   * <p>A rewrap that must verify the signature over the body first (a signed value opened by a key
   * that requires signatures, moving onto a sealing key that doesn't) remains with {@link
   * Obstacle.NeedsBody}: pass the body to resolve it. A fix that changes the body (a cipher change,
   * a re-sign, moving a signed value) remains with {@link Obstacle.NeedsBody} too: open and seal
   * the value again. A signed value under a previous context is rewrapped under that context.
   *
   * @param ref what the value belongs to
   * @param header the detached header
   * @param options {@link RefreshOption}s, as wanted
   * @return what was done: {@code Current}, {@code Replaced} or {@code Blocked}
   * @throws RefusedException for any malformed or unauthentic header, or a wrong reference; it
   *     carries no detail
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   */
  public RefreshOutcome<DetachedHeader> refreshHeader(
      R ref, DetachedHeader header, RefreshOption... options) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(header, "header");
    Set<RefreshOption> chosen = chosen(options);
    return reported(
        as(
            engine.refreshHeader(header.bytes(), binding.candidates(ref), binding.rule(), chosen),
            DetachedHeader::fromBytes));
  }

  /**
   * Refreshes a detached header, reading its body, in one pass. The body is checked to belong to
   * the header and read to its end, every frame and the signature verified, before anything else;
   * it is never closed. Then, as for {@link #refresh}, a writer the kind doesn't accept throws
   * {@link RejectedWriterException}, and every rewrap applies. A fix that changes the body (a
   * cipher change, a re-sign, moving a signed value) still remains with {@link Obstacle.NeedsBody},
   * since a header refresh never writes a new body: open and seal the value again. A signed value
   * under a previous context is rewrapped under that context.
   *
   * @param ref what the value belongs to
   * @param header the detached header
   * @param body the detached body; read but not closed
   * @param options {@link RefreshOption}s, as wanted
   * @return what was done: {@code Current}, {@code Replaced} or {@code Blocked}
   * @throws RejectedWriterException if the body verified but the writer is not one the kind
   *     accepts; nothing was applied
   * @throws RefusedException for any malformed or unauthentic header, a body that isn't the
   *     header's or doesn't verify, or a wrong reference; it carries no detail
   * @throws UncheckedIOException if reading the body fails
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   */
  public RefreshOutcome<DetachedHeader> refreshHeader(
      R ref, DetachedHeader header, InputStream body, RefreshOption... options) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(header, "header");
    Objects.requireNonNull(body, "body");
    Set<RefreshOption> chosen = chosen(options);
    return reported(
        as(
            binding.opening(() ->
                engine.refreshHeader(
                    header.bytes(), body, binding.candidates(ref), binding.rule(), chosen)),
            DetachedHeader::fromBytes));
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
  private static <E> RefreshOutcome<E> as(
      RefreshOutcome<byte[]> outcome, Function<byte[], E> stored) {
    return switch (outcome) {
      case RefreshOutcome.Current<byte[]> _ -> new RefreshOutcome.Current<>();
      case RefreshOutcome.Replaced<byte[]>(var replacement, var remaining) ->
          new RefreshOutcome.Replaced<>(stored.apply(replacement), remaining);
      case RefreshOutcome.Blocked<byte[]>(var remaining) -> new RefreshOutcome.Blocked<>(remaining);
    };
  }

  /** Reports what the outcome left unfixed, if anything, and returns it as it is. */
  private <E> RefreshOutcome<E> reported(RefreshOutcome<E> outcome) {
    switch (outcome) {
      case RefreshOutcome.Replaced<E>(var _, var remaining) when !remaining.isEmpty() ->
          reporter.report(new RefreshLeftover(binding.label(), remaining));
      case RefreshOutcome.Blocked<E>(var remaining) ->
          reporter.report(new RefreshLeftover(binding.label(), remaining));
      case RefreshOutcome.Replaced<E> _, RefreshOutcome.Current<E> _ -> {}
    }
    return outcome;
  }

  /** Names the kind; never anything else. */
  @Override
  public String toString() {
    return "Refresher[" + binding.label() + "]";
  }
}
