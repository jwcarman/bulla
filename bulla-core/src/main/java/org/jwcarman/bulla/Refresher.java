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
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.error.RejectedWriterException;
import org.jwcarman.bulla.internal.engine.Engine;
import org.jwcarman.bulla.refresh.Obstacle;
import org.jwcarman.bulla.refresh.RefreshLeftover;
import org.jwcarman.bulla.refresh.RefreshOption;
import org.jwcarman.bulla.refresh.RefreshOutcome;
import org.jwcarman.bulla.refresh.Remaining;
import org.jwcarman.bulla.refresh.StaleListener;

/**
 * Brings values of one kind up to this service's seal policy: its sealing keys and cipher. Create
 * one with {@link Bulla#refresher(Kind)} or, on a reader meant to refresh, {@link
 * Bulla#readerRefresher(Kind)}. It is immutable and thread-safe.
 *
 * <p>A refresh never calls the kind's codec, so a sweep survives codec or schema problems. It
 * reports to the {@link StaleListener} only what it left unfixed, as a {@link RefreshLeftover}.
 *
 * <p>The streamed methods never close the caller's streams; they flush the output on success, and
 * if they throw after writing, what they wrote is incomplete and must be discarded.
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
   * As {@link #refresh(Object, Envelope, RefreshOption...)}, streamed: reads a whole envelope from
   * {@code in} and, only for {@link RefreshOutcome.Replaced}, writes the new envelope to {@code
   * out}. Every fix applies, as in memory, but one: a value signed under a key that requires
   * signatures is moved onto a key that accepts unsigned values only in memory; streamed, that
   * remains with {@link Obstacle.NeedsInMemoryRefresh}.
   *
   * <p>For {@code Current} and {@code Blocked} nothing is written, but the answer means what it
   * means in memory: the whole body is read and verified, and the writer rule applied, before it is
   * returned. When a fix applies, the new header is written first (the key service may be asked for
   * new keys before the body is proven), then the body as each frame authenticates; the old
   * signature is verified and the writer rule applied at the end. A failure there ({@link
   * RefusedException}, {@link RejectedWriterException}) throws after output was written: discard
   * it. Memory use is bounded by the format, whatever the size. {@code out} is flushed on success;
   * neither stream is closed. The codec is never called, so any kind refreshes.
   *
   * <pre>{@code
   * try (InputStream in = blobs.read(id); OutputStream out = blobs.create(tmp)) {
   *   if (refresher.refresh(ref, in, out) instanceof RefreshOutcome.Replaced<Header> r) {
   *     blobs.replaceIfUnchanged(id, tmp);
   *   }
   * }
   * }</pre>
   *
   * @param ref what the value belongs to
   * @param in the whole envelope; read to its end, never closed
   * @param out where the new envelope goes, for {@code Replaced} only; never closed
   * @param options {@link RefreshOption}s, as wanted
   * @return what was done: {@code Current}, {@code Replaced} with the new envelope's header, or
   *     {@code Blocked}
   * @throws RejectedWriterException if the value authenticated in full but its writer is not one
   *     the kind accepts; after output was written if a fix applied
   * @throws RefusedException for any malformed or unauthentic envelope, or a wrong reference; it
   *     carries no detail; after output was written if a fix applied
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IOException if reading {@code in} or writing {@code out} fails; passed through as it is
   */
  public RefreshOutcome<Header> refresh(
      R ref, InputStream in, OutputStream out, RefreshOption... options) throws IOException {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(in, "in");
    Objects.requireNonNull(out, "out");
    Set<RefreshOption> chosen = chosen(options);
    return reported(
        as(
            binding.streaming(
                () -> engine.refresh(in, out, binding.candidates(ref), binding.rule(), chosen)),
            Header::fromBytes));
  }

  /**
   * Refreshes a header stored apart from its body, without reading the body. Only fixes confined to
   * the header apply: a rewrap onto the current sealing keys, carrying the signature over unchanged
   * and unverified (every reader still checks it on open), and moving an unsigned value off a
   * previous context. Without the body the writer can't be verified, so the kind's writer rule
   * isn't checked and it never throws {@link RejectedWriterException}, not even for an unsigned
   * value on a {@code writtenBy} kind (openers still refuse it).
   *
   * <p>A fix that changes the body (a cipher change, a re-sign, moving a signed value) remains with
   * {@link Obstacle.NeedsBody}: {@link #refreshBody} applies those. A rewrap that must verify the
   * signature over the body first (a signed value opened by a key that requires signatures, moving
   * onto a sealing key that doesn't) remains with {@link Obstacle.NeedsInMemoryRefresh}: only
   * {@code refresh(ref, Envelope.of(header, body))} makes it. A signed value under a previous
   * context is rewrapped under that context.
   *
   * <pre>{@code
   * if (refresher.refreshHeader(ref, Header.fromText(row.header()))
   *     instanceof RefreshOutcome.Replaced<Header>(var fresh, var left)) {
   *   rows.replaceHeaderIfUnchanged(id, row.header(), fresh.text());
   * }
   * }</pre>
   *
   * @param ref what the value belongs to
   * @param header the stored header
   * @param options {@link RefreshOption}s, as wanted
   * @return what was done: {@code Current}, {@code Replaced} with the new header (the body is
   *     unchanged), or {@code Blocked}
   * @throws RefusedException for any malformed or unauthentic header, or a wrong reference; it
   *     carries no detail
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   */
  public RefreshOutcome<Header> refreshHeader(R ref, Header header, RefreshOption... options) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(header, "header");
    Set<RefreshOption> chosen = chosen(options);
    return reported(
        as(
            engine.refreshHeader(header.bytes(), binding.candidates(ref), chosen),
            Header::fromBytes));
  }

  /**
   * Refreshes a header stored apart from its body, reading the body from {@code bodyIn} and, only
   * for {@link RefreshOutcome.Replaced}, writing the new body to {@code bodyOut}; otherwise as
   * {@link #refresh(Object, InputStream, OutputStream, RefreshOption...)}: every fix the streamed
   * refresh applies, and {@link Obstacle.NeedsInMemoryRefresh} for the one it can't. A {@code
   * Replaced} holds the new header; store it with the new body, which is always written in its
   * stored form ({@link Body#bytes()}). {@code bodyIn} holds the stored body, which must belong to
   * the header; or, when {@code header} was read off a whole envelope by {@link
   * Header#fromStream(InputStream)}, the rest of that same stream. Don't mix the two: a header read
   * off a whole-envelope stream goes only with the rest of that stream, and a stored header only
   * with a stored body; a mismatch is refused like any malformed body, without detail. A failure at
   * the end throws after output was written: discard it. {@code bodyOut} is flushed on success.
   *
   * <pre>{@code
   * Header header = Header.fromText(row.header());
   * try (InputStream bodyIn = blobs.read(id); OutputStream bodyOut = blobs.create(tmp)) {
   *   if (refresher.refreshBody(ref, header, bodyIn, bodyOut)
   *       instanceof RefreshOutcome.Replaced<Header>(var fresh, var left)) {
   *     store.replaceIfUnchanged(id, header, fresh, tmp);
   *   }
   * }
   * }</pre>
   *
   * @param ref what the value belongs to
   * @param header the stored header
   * @param bodyIn the body; read to its end, never closed
   * @param bodyOut where the new body goes, in its stored form, for {@code Replaced} only; never
   *     closed
   * @param options {@link RefreshOption}s, as wanted
   * @return what was done: {@code Current}, {@code Replaced} with the new header, or {@code
   *     Blocked}
   * @throws RejectedWriterException as for {@link #refresh(Object, InputStream, OutputStream,
   *     RefreshOption...)}
   * @throws RefusedException as for {@link #refresh(Object, InputStream, OutputStream,
   *     RefreshOption...)}, and for a body that does not belong to the header
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IOException if reading {@code bodyIn} or writing {@code bodyOut} fails; passed through
   *     as it is
   */
  public RefreshOutcome<Header> refreshBody(
      R ref, Header header, InputStream bodyIn, OutputStream bodyOut, RefreshOption... options)
      throws IOException {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(header, "header");
    Objects.requireNonNull(bodyIn, "bodyIn");
    Objects.requireNonNull(bodyOut, "bodyOut");
    Set<RefreshOption> chosen = chosen(options);
    return reported(
        as(
            binding.streaming(() ->
                engine.refreshBody(
                    header.bytes(),
                    bodyIn,
                    header.followedByBody(),
                    bodyOut,
                    binding.candidates(ref),
                    binding.rule(),
                    chosen)),
            Header::fromBytes));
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
  private static <S, E> RefreshOutcome<E> as(RefreshOutcome<S> outcome, Function<S, E> stored) {
    // Generic in the source form: Sonar's analyzer can't build a record pattern over byte[].
    return switch (outcome) {
      case RefreshOutcome.Current<S> _ -> new RefreshOutcome.Current<>();
      case RefreshOutcome.Replaced<S>(var replacement, var remaining) ->
          new RefreshOutcome.Replaced<>(stored.apply(replacement), remaining);
      case RefreshOutcome.Blocked<S>(var remaining) -> new RefreshOutcome.Blocked<>(remaining);
    };
  }

  /** Reports what the outcome left unfixed, if anything, and returns it as it is. */
  private <E> RefreshOutcome<E> reported(RefreshOutcome<E> outcome) {
    List<Remaining> remaining =
        switch (outcome) {
          case RefreshOutcome.Current<E> _ -> List.of();
          case RefreshOutcome.Replaced<E>(_, var left) -> left;
          case RefreshOutcome.Blocked<E>(var left) -> left;
        };
    if (!remaining.isEmpty()) {
      reporter.report(new RefreshLeftover(binding.label(), remaining));
    }
    return outcome;
  }

  /** Names the kind; never anything else. */
  @Override
  public String toString() {
    return "Refresher[" + binding.label() + "]";
  }
}
