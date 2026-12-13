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
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.util.Objects;
import org.jwcarman.bulla.internal.engine.Algorithms;
import org.jwcarman.bulla.internal.engine.Engine;
import org.jwcarman.bulla.internal.engine.Policy;

/**
 * Envelope encryption under a configured policy. Create one with {@link #builder()}; an instance is
 * immutable and safe to share between threads.
 */
public final class Bulla {

  private final Policy policy;
  private final Algorithms algorithms;
  private final Engine engine;

  Bulla(Policy policy, Algorithms algorithms) {
    this.policy = policy;
    this.algorithms = algorithms;
    this.engine = new Engine(policy, algorithms);
  }

  /**
   * Starts configuring a new instance.
   *
   * @return a builder with the safe defaults: AES-256-GCM and 64 KiB frames
   */
  public static BullaBuilder builder() {
    return new BullaBuilder(System.getLogger(Bulla.class.getName()));
  }

  /**
   * Seals a value: a fresh data key, one slot per sealing key, a writer signature if a signer is
   * configured, and a header MAC that binds the whole header to {@code ctx}.
   *
   * @param plaintext the value
   * @param ctx what the value belongs to; it must be supplied again to open the envelope
   * @return the envelope
   * @throws KeyServiceUnavailableException if a sealing key's service is unavailable (retryable)
   * @throws KeyUnusableException if a sealing key cannot be used
   */
  public byte[] seal(byte[] plaintext, Context ctx) {
    Objects.requireNonNull(plaintext, "plaintext");
    Objects.requireNonNull(ctx, "ctx");
    return engine.seal(plaintext, ctx);
  }

  /**
   * Opens and fully verifies an envelope: header, context, commitment, signature policy and every
   * frame are checked before anything is returned.
   *
   * @param envelope the envelope
   * @param ctx the context it was sealed with
   * @return the plaintext with who wrote it, which key opened it and whether it is stale
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope, or a wrong
   *     context; it carries no detail
   * @throws KeyServiceUnavailableException if every usable slot failed and the last one tried was
   *     unavailable, with no slot failing for any other reason (retryable)
   * @throws KeyUnusableException if every usable slot failed and the last one tried was unusable,
   *     with no slot failing for any other reason
   */
  public Opened open(byte[] envelope, Context ctx) {
    Objects.requireNonNull(envelope, "envelope");
    Objects.requireNonNull(ctx, "ctx");
    return engine.open(envelope, ctx);
  }

  /**
   * Seals a value into a detached header and body, to be stored apart. Changing keys later rewrites
   * only the header.
   *
   * @param plaintext the value
   * @param ctx what the value belongs to; it must be supplied again to open the envelope
   * @return the detached header and body
   * @throws KeyServiceUnavailableException if a sealing key's service is unavailable (retryable)
   * @throws KeyUnusableException if a sealing key cannot be used
   */
  public Detached sealDetached(byte[] plaintext, Context ctx) {
    Objects.requireNonNull(plaintext, "plaintext");
    Objects.requireNonNull(ctx, "ctx");
    return engine.sealDetached(plaintext, ctx);
  }

  /**
   * Seals a value of any size as it is written. Every key service call happens here, before the
   * stream is returned; nothing reaches {@code target} until the first frame is sealed. The
   * envelope is the same as {@link #seal} would produce for the bytes written.
   *
   * <p>The returned stream holds the frame key and <strong>must be closed</strong>, even when
   * sealing is abandoned: closing writes the final frame, closes {@code target} and wipes the key.
   * An envelope whose stream was never closed has no final frame and will not open, and an
   * abandoned stream keeps the key in memory until it is garbage collected.
   *
   * <pre>{@code
   * try (OutputStream out = bulla.sealing(Files.newOutputStream(path), ctx)) {
   *   value.transferTo(out);
   * }
   * }</pre>
   *
   * @param target where the envelope goes; this method takes it over: it is closed when the
   *     returned stream is closed, or at once if this method throws
   * @param ctx what the value belongs to; it must be supplied again to open the envelope
   * @return the stream to write the value to
   * @throws KeyServiceUnavailableException if a sealing key's service is unavailable (retryable)
   * @throws KeyUnusableException if a sealing key cannot be used
   */
  public OutputStream sealing(OutputStream target, Context ctx) {
    Objects.requireNonNull(target, "target");
    Objects.requireNonNull(ctx, "ctx");
    return engine.sealing(target, ctx);
  }

  /**
   * Seals a value of any size into a detached envelope: the header is available at once, the body
   * is written to {@code bodyTarget} as the value is written. The body stream must be closed; see
   * {@link DetachedSealing}.
   *
   * @param bodyTarget where the detached body goes; this method takes it over: it is closed when
   *     the body stream is closed, or at once if this method throws
   * @param ctx what the value belongs to; it must be supplied again to open the envelope
   * @return the header and the body stream
   * @throws KeyServiceUnavailableException if a sealing key's service is unavailable (retryable)
   * @throws KeyUnusableException if a sealing key cannot be used
   */
  public DetachedSealing sealingDetached(OutputStream bodyTarget, Context ctx) {
    Objects.requireNonNull(bodyTarget, "bodyTarget");
    Objects.requireNonNull(ctx, "ctx");
    return engine.sealingDetached(bodyTarget, ctx);
  }

  /**
   * Opens and fully verifies a detached envelope, exactly as {@link #open} does an attached one.
   * The body must belong to the header: a body from another envelope, or with another {@code
   * dataVersion}, is refused.
   *
   * @param header the detached header
   * @param body the detached body
   * @param ctx the context it was sealed with
   * @return the plaintext with who wrote it, which key opened it and whether it is stale
   * @throws EnvelopeOpenException for any malformed, unauthentic, mismatched or refused envelope,
   *     or a wrong context; it carries no detail
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   */
  public Opened openDetached(byte[] header, byte[] body, Context ctx) {
    Objects.requireNonNull(header, "header");
    Objects.requireNonNull(body, "body");
    Objects.requireNonNull(ctx, "ctx");
    return engine.openDetached(header, body, ctx);
  }

  /**
   * Opens an envelope of any size as it is read. The header (context, key commitment, signature
   * policy) is verified before this returns, so no byte is released from an unauthentic header. The
   * plaintext is then released frame by frame, each frame only after it authenticates.
   *
   * <p><strong>Truncation is only detected at the end.</strong> A stream cut at a frame boundary,
   * or with bytes after the last frame, fails only on the read that reaches the end, with {@link
   * EnvelopeOpenException} thrown from {@code read}. Do not act on partial output; use {@link
   * #openVerified} for anything that fits in memory.
   *
   * <p>The returned stream holds the frame key and <strong>must be closed</strong>, also when
   * reading stops early; closing wipes the key and closes {@code source}. An abandoned stream keeps
   * the key in memory until it is garbage collected.
   *
   * <pre>{@code
   * try (InputStream in = bulla.opening(Files.newInputStream(path), ctx)) {
   *   in.transferTo(sink);
   * }
   * }</pre>
   *
   * @param source the envelope; this method takes it over: it is closed when the returned stream is
   *     closed, or at once if this method throws (for example on a refused header)
   * @param ctx the context it was sealed with
   * @return the plaintext stream
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused header, or a wrong
   *     context; it carries no detail. Reads throw it for any bad frame, truncation or trailing
   *     bytes
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   * @throws UncheckedIOException if reading the header fails
   */
  public InputStream opening(InputStream source, Context ctx) {
    Objects.requireNonNull(source, "source");
    Objects.requireNonNull(ctx, "ctx");
    return engine.opening(source, ctx);
  }

  /**
   * As {@link #opening}, for a detached header and a detached body read as a stream. The body must
   * belong to the header. The returned stream must be closed.
   *
   * @param header the detached header
   * @param body the detached body; this method takes it over: it is closed when the returned stream
   *     is closed, or at once if this method throws
   * @param ctx the context it was sealed with
   * @return the plaintext stream
   * @throws EnvelopeOpenException for any malformed, unauthentic, mismatched or refused envelope,
   *     or a wrong context; it carries no detail
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   * @throws UncheckedIOException if reading the start of the body fails
   */
  public InputStream openingDetached(byte[] header, InputStream body, Context ctx) {
    Objects.requireNonNull(header, "header");
    Objects.requireNonNull(body, "body");
    Objects.requireNonNull(ctx, "ctx");
    return engine.openingDetached(header, body, ctx);
  }

  /**
   * Reads an envelope from a stream, verifies all of it, and only then returns the plaintext: the
   * safe default for anything that fits in memory. Reading stops as soon as the envelope is
   * certainly larger than {@code maxBytes}, or a read fails; otherwise it is read to the end of the
   * envelope. {@code source} is never closed: the caller owns it.
   *
   * @param source the envelope
   * @param ctx the context it was sealed with
   * @param maxBytes the largest plaintext to accept; values beyond the largest array are capped
   *     there
   * @return the plaintext
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope, or a wrong
   *     context; it carries no detail
   * @throws IllegalStateException if the plaintext is larger than {@code maxBytes}
   * @throws IllegalArgumentException if {@code maxBytes} is negative
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   * @throws UncheckedIOException if reading fails
   */
  public byte[] openVerified(InputStream source, Context ctx, long maxBytes) {
    Objects.requireNonNull(source, "source");
    Objects.requireNonNull(ctx, "ctx");
    if (maxBytes < 0) {
      throw new IllegalArgumentException("maxBytes must not be negative");
    }
    return engine.openVerified(source, ctx, maxBytes);
  }

  Policy policy() {
    return policy;
  }

  Algorithms algorithms() {
    return algorithms;
  }
}
