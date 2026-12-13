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
import java.util.Set;
import java.util.function.Supplier;
import org.jwcarman.bulla.internal.engine.Algorithms;
import org.jwcarman.bulla.internal.engine.Engine;
import org.jwcarman.bulla.internal.engine.Policy;

/**
 * Envelope encryption under a configured policy. Create one with {@link #builder()}; an instance is
 * immutable and safe to share between threads.
 *
 * <p>An instance built {@linkplain BullaBuilder#openOnly() open-only} opens envelopes and never
 * produces one: every seal and maintenance operation throws {@link IllegalStateException}, and so
 * does {@link Opened#staleness()} on what it opens.
 */
public final class Bulla {

  private static final String ENVELOPE = "envelope";
  private static final String HEADER = "header";
  private static final String OPTIONS = "options";

  private final Policy policy;
  private final Algorithms algorithms;
  private final Engine engine;
  private final Supplier<ConfigurationSummary> summary;

  Bulla(Policy policy, Algorithms algorithms, Supplier<ConfigurationSummary> summary) {
    this.policy = policy;
    this.algorithms = algorithms;
    this.engine = new Engine(policy, algorithms);
    this.summary = summary;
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
   * Describes what this instance uses, already redacted: the same model the startup summary that
   * {@link BullaBuilder#build()} logs is rendered from. It never holds a secret or anything derived
   * from one (see {@link ConfigurationSummary}). It is computed once, on first use (or by the
   * startup summary), and the same instance is returned on every call, since the configuration
   * never changes.
   *
   * @return the summary
   */
  public ConfigurationSummary configurationSummary() {
    return summary.get();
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
   * @throws IllegalStateException if this instance is open-only
   */
  public byte[] seal(byte[] plaintext, Context ctx) {
    Objects.requireNonNull(plaintext, "plaintext");
    Objects.requireNonNull(ctx, "ctx");
    return engine.seal(plaintext, ctx);
  }

  /**
   * Opens and fully verifies an envelope: header, context, commitment, every frame, the writer
   * signature over them and signature policy are checked before anything is returned.
   *
   * @param envelope the envelope
   * @param ctx the context it was sealed with
   * @return the plaintext with its verified writer, which key opened it and whether it is stale
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope, or a wrong
   *     context; it carries no detail
   * @throws KeyServiceUnavailableException if every usable slot failed and the last one tried was
   *     unavailable, with no slot failing for any other reason (retryable)
   * @throws KeyUnusableException if every usable slot failed and the last one tried was unusable,
   *     with no slot failing for any other reason
   */
  public Opened open(byte[] envelope, Context ctx) {
    Objects.requireNonNull(envelope, ENVELOPE);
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
   * @throws IllegalStateException if this instance is open-only
   */
  public Detached sealDetached(byte[] plaintext, Context ctx) {
    Objects.requireNonNull(plaintext, "plaintext");
    Objects.requireNonNull(ctx, "ctx");
    return engine.sealDetached(plaintext, ctx);
  }

  /**
   * Seals a value of any size as it is written. Every key service call happens here, before the
   * stream is returned; nothing reaches {@code target} until the first frame is sealed. The
   * envelope is the same as {@link #seal} would produce for the bytes written. A writer signature
   * covers every frame, so it is made by {@link SealingStream#finish()} and written after the final
   * frame; a seal signer whose scheme misbehaves makes {@code finish()} throw {@link
   * IllegalStateException}.
   *
   * <p><strong>Only {@code finish()} completes the envelope.</strong> Call it once the whole value
   * is written. Closing the stream without it abandons the envelope: no final frame and no
   * signature are written, so a value whose source fails part-way never becomes a truncated
   * envelope that opens. The returned stream holds the frame key and must be closed (or finished):
   * either closes {@code target} and wipes the keys. An abandoned stream that is never closed keeps
   * the key in memory until it is garbage collected.
   *
   * <pre>{@code
   * try (SealingStream out = bulla.sealing(Files.newOutputStream(path), ctx)) {
   *   value.transferTo(out);
   *   out.finish();
   * }
   * }</pre>
   *
   * @param target where the envelope goes; this method takes it over: it is closed when the
   *     returned stream is finished or closed, or at once if this method throws
   * @param ctx what the value belongs to; it must be supplied again to open the envelope
   * @return the stream to write the value to
   * @throws KeyServiceUnavailableException if a sealing key's service is unavailable (retryable)
   * @throws KeyUnusableException if a sealing key cannot be used
   * @throws IllegalStateException if this instance is open-only
   */
  public SealingStream sealing(OutputStream target, Context ctx) {
    Objects.requireNonNull(target, "target");
    Objects.requireNonNull(ctx, "ctx");
    return engine.sealing(target, ctx);
  }

  /**
   * Seals a value of any size into a detached envelope: the header is available at once, the body
   * is written to {@code bodyTarget} as the value is written. As with {@link #sealing}, only {@link
   * SealingStream#finish()} completes the body, and the body stream must be closed; see {@link
   * DetachedSealing}.
   *
   * @param bodyTarget where the detached body goes; this method takes it over: it is closed when
   *     the body stream is finished or closed, or at once if this method throws
   * @param ctx what the value belongs to; it must be supplied again to open the envelope
   * @return the header and the body stream
   * @throws KeyServiceUnavailableException if a sealing key's service is unavailable (retryable)
   * @throws KeyUnusableException if a sealing key cannot be used
   * @throws IllegalStateException if this instance is open-only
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
   * @return the plaintext with its verified writer, which key opened it and whether it is stale
   * @throws EnvelopeOpenException for any malformed, unauthentic, mismatched or refused envelope,
   *     or a wrong context; it carries no detail
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   */
  public Opened openDetached(byte[] header, byte[] body, Context ctx) {
    Objects.requireNonNull(header, HEADER);
    Objects.requireNonNull(body, "body");
    Objects.requireNonNull(ctx, "ctx");
    return engine.openDetached(header, body, ctx);
  }

  /**
   * Opens an envelope of any size as it is read. The header (context, key commitment, the signer
   * allowlist, and the refusal of an unsigned envelope a key requires to be signed) is verified
   * before this returns, so no byte is released from an unauthentic header. The plaintext is then
   * released frame by frame, each frame only after it authenticates. In a signed envelope the
   * writer signature covers every frame and comes after the last one: the final frame's plaintext,
   * and the end of the stream, are released only after it verifies.
   *
   * <p><strong>Truncation and the signature are only checked at the end.</strong> A stream cut at a
   * frame boundary, with bytes after the last frame, or whose body the signature does not cover,
   * fails only on the read that reaches the end, with {@link EnvelopeOpenException} thrown from
   * {@code read}. Every frame but the last may be released before then. Do not act on partial
   * output; use {@link #openVerified} for anything that fits in memory.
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
   *     context; it carries no detail. Reads throw it for any bad frame, truncation, trailing bytes
   *     or bad signature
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
    Objects.requireNonNull(header, HEADER);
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

  /**
   * Moves an envelope onto the current sealing keys without touching the data; see {@link
   * #rewrap(byte[], Context, Set)}. Foreign slots are kept.
   *
   * @param envelope the envelope
   * @param ctx the context it was sealed with
   * @return the rewrapped envelope, with the same data section, body and signature
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope, or a wrong
   *     context; it carries no detail
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IllegalStateException if this instance is open-only; if the envelope is unsigned and a
   *     sealing key requires signatures, or the result would have more than 8 slots
   */
  public byte[] rewrap(byte[] envelope, Context ctx) {
    return rewrap(envelope, ctx, Set.of());
  }

  /**
   * Moves an envelope onto the current sealing keys without touching the data. The header is
   * authenticated first exactly as on open (slot unwrap, header MAC under {@code ctx}, key
   * commitment, the signer allowlist and signature policy), then the slots are rebuilt: a fresh
   * slot for every sealing key, in order, each with a new key-wrapping key; then, unless {@link
   * Slots#DROP_FOREIGN} is given, the slots for keys not configured here, unchanged and in their
   * original order. Slots for other configured keys, decrypt-only keys and forbidden keys are
   * dropped. The data key, the data section, the body and the signature section are kept byte for
   * byte, so a signature, which covers the body but not the slots, stays valid; only the header MAC
   * is recomputed.
   *
   * <p>With {@link Verify#BODY}, every frame, and the signature over them, is verified before
   * anything is rewrapped. The signature is also verified, whatever the options, when the key whose
   * slot opened the envelope requires signatures and a sealing key does not: a holder of an ML-KEM
   * public key could otherwise fake one, have it moved onto that key, then strip it and open the
   * forgery as unsigned. In every other case the body is not read and a signature is carried over
   * unverified; it is never recreated, so a body it does not cover still fails under a key that
   * requires signatures, and gains nothing under one that already accepts unsigned envelopes.
   *
   * @param envelope the envelope
   * @param ctx the context it was sealed with
   * @param options {@link Slots#DROP_FOREIGN} and {@link Verify#BODY}, as wanted
   * @return the rewrapped envelope
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope or body, or a
   *     wrong context; it carries no detail
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IllegalStateException if this instance is open-only; if the envelope is unsigned and a
   *     sealing key requires signatures (use attest or migrate), or the result would have more than
   *     8 slots
   */
  public byte[] rewrap(byte[] envelope, Context ctx, Set<? extends RewrapOption> options) {
    Objects.requireNonNull(envelope, ENVELOPE);
    Objects.requireNonNull(ctx, "ctx");
    Objects.requireNonNull(options, OPTIONS);
    return engine.rewrap(envelope, ctx, options);
  }

  /**
   * As {@link #rewrap(byte[], Context)}, for a detached header: only the header changes, and the
   * body, which this never reads, stays valid with the new header. See {@link #rewrapHeader(byte[],
   * Context, Set)} for when that is refused.
   *
   * @param header the detached header
   * @param ctx the context it was sealed with
   * @return the rewrapped detached header
   * @throws EnvelopeOpenException as for {@link #rewrap(byte[], Context, Set)}
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IllegalStateException as for {@link #rewrap(byte[], Context, Set)}, including on an
   *     open-only instance
   */
  public byte[] rewrapHeader(byte[] header, Context ctx) {
    return rewrapHeader(header, ctx, Set.of());
  }

  /**
   * As {@link #rewrap(byte[], Context, Set)}, for a detached header, without reading the body. So
   * it refuses an envelope whose signature a rewrap must verify (see there): pass the body instead.
   *
   * @param header the detached header
   * @param ctx the context it was sealed with
   * @param options {@link Slots#DROP_FOREIGN}, if wanted
   * @return the rewrapped detached header
   * @throws EnvelopeOpenException as for {@link #rewrap(byte[], Context, Set)}
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IllegalStateException as for {@link #rewrap(byte[], Context, Set)}, including on an
   *     open-only instance; if the signature must be verified over the body
   */
  public byte[] rewrapHeader(byte[] header, Context ctx, Set<Slots> options) {
    Objects.requireNonNull(header, HEADER);
    Objects.requireNonNull(ctx, "ctx");
    Objects.requireNonNull(options, OPTIONS);
    return engine.rewrapHeader(header, ctx, options);
  }

  /**
   * As {@link #rewrap(byte[], Context, Set)}, for a detached header whose body is available as a
   * stream. The body is read only when {@link Verify#BODY} is given or the signature must be
   * verified (see there): then it is read to the end and every frame is authenticated, frame by
   * frame and never buffered whole, before anything is rewrapped. It must belong to the header.
   *
   * @param header the detached header
   * @param body the detached body; never closed: the caller owns it
   * @param ctx the context it was sealed with
   * @param options {@link Slots#DROP_FOREIGN} and {@link Verify#BODY}, as wanted
   * @return the rewrapped detached header
   * @throws EnvelopeOpenException as for {@link #rewrap(byte[], Context, Set)}, and for a body that
   *     does not belong to the header
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IllegalStateException as for {@link #rewrap(byte[], Context, Set)}, including on an
   *     open-only instance
   * @throws UncheckedIOException if reading the body fails
   */
  public byte[] rewrapHeader(
      byte[] header, InputStream body, Context ctx, Set<? extends RewrapOption> options) {
    Objects.requireNonNull(header, HEADER);
    Objects.requireNonNull(body, "body");
    Objects.requireNonNull(ctx, "ctx");
    Objects.requireNonNull(options, OPTIONS);
    return engine.rewrapHeader(header, body, ctx, options);
  }

  /**
   * Re-contexts an envelope: binds it to {@code newCtx} instead of {@code oldCtx}, for example
   * after a record's id changes. The header is authenticated under {@code oldCtx} exactly as on
   * open (including signature policy). Every slot, the data key, the data section and the frames
   * are kept byte for byte; the header MAC is recomputed under {@code newCtx}. The context is
   * signed, so a signed envelope's body is read and its existing signature verified over it, then
   * it is re-signed over {@code newCtx} and the same frames by the current seal signer, with a
   * fresh signature salt; the new signature names this service's signer. An unsigned envelope stays
   * unsigned, and its body is not read.
   *
   * @param envelope the envelope
   * @param oldCtx the context it was sealed with
   * @param newCtx the context to bind it to
   * @return the re-contexted envelope; it no longer opens under {@code oldCtx}
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope, or a wrong
   *     {@code oldCtx}; it carries no detail
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   * @throws IllegalStateException if this instance is open-only; if the envelope is signed and no
   *     seal signer is configured
   */
  public byte[] recontext(byte[] envelope, Context oldCtx, Context newCtx) {
    Objects.requireNonNull(envelope, ENVELOPE);
    Objects.requireNonNull(oldCtx, "oldCtx");
    Objects.requireNonNull(newCtx, "newCtx");
    return engine.recontext(envelope, oldCtx, newCtx);
  }

  /**
   * Re-encrypts an envelope under the current policy; see {@link #reencrypt(byte[], Context, Set)}.
   * Refuses an envelope with slots for keys not configured here.
   *
   * @param envelope the envelope
   * @param ctx the context it was sealed with
   * @return the re-encrypted envelope
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope, or a wrong
   *     context; it carries no detail
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IllegalStateException as for {@link #reencrypt(byte[], Context, Set)}, including on an
   *     open-only instance
   */
  public byte[] reencrypt(byte[] envelope, Context ctx) {
    return reencrypt(envelope, ctx, Set.of());
  }

  /**
   * Re-encrypts an envelope under the current policy, for a stale data cipher: the envelope is
   * fully opened and verified first (every frame), then sealed again with a new data key, a new
   * nonce prefix, the current cipher and frame size, and a fresh slot for every sealing key. A
   * signed envelope, whose signature verified under a trusted signer, is re-signed by the current
   * seal signer; the new signature names this service's signer, not the original writer. An
   * unsigned envelope stays unsigned.
   *
   * <p>A new data key invalidates every old slot, including slots for keys not configured here,
   * which this service cannot recreate; so an envelope with such slots is refused unless {@link
   * Slots#DROP_FOREIGN} is given.
   *
   * @param envelope the envelope
   * @param ctx the context it was sealed with
   * @param options {@link Slots#DROP_FOREIGN}, if wanted
   * @return the re-encrypted envelope
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope, or a wrong
   *     context; it carries no detail
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IllegalStateException if this instance is open-only; if the envelope has foreign slots
   *     and {@link Slots#DROP_FOREIGN} is not given, if it is unsigned and a sealing key requires
   *     signatures (use attest or migrate), or if it is signed and no seal signer is configured
   */
  public byte[] reencrypt(byte[] envelope, Context ctx, Set<Slots> options) {
    Objects.requireNonNull(envelope, ENVELOPE);
    Objects.requireNonNull(ctx, "ctx");
    Objects.requireNonNull(options, OPTIONS);
    return engine.reencrypt(envelope, ctx, options);
  }

  /**
   * Re-signs an envelope with the current seal signer, for a <strong>planned</strong> rotation of
   * the signer or the signature algorithm. The header is authenticated first exactly as on open, so
   * the signer must be trusted and not forbidden; then the body is read and the existing signature
   * must verify over it. Every slot, the data section and the frames are kept byte for byte and no
   * key service is called: only the signature (with a fresh salt, over the same frames) and the
   * header MAC change.
   *
   * <p>This cannot recover from a compromised signer, whose forgeries it would re-sign too: forbid
   * that signer and {@link #attest} what you can vouch for instead.
   *
   * @param envelope the envelope
   * @param ctx the context it was sealed with
   * @return the re-signed envelope
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope, including an
   *     untrusted, forbidden or invalid signature, a body the signature does not cover, or a wrong
   *     context; it carries no detail
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   * @throws IllegalStateException if this instance is open-only; if the envelope is unsigned (use
   *     attest or migrate), or no seal signer is configured
   */
  public byte[] resign(byte[] envelope, Context ctx) {
    Objects.requireNonNull(envelope, ENVELOPE);
    Objects.requireNonNull(ctx, "ctx");
    return engine.resign(envelope, ctx);
  }

  /**
   * Signs an unsigned envelope, or one from a forbidden signer, with the current seal signer. This
   * asserts a provenance that <strong>you</strong> established out of band, so Bulla never calls it
   * on its own; run it deliberately, with a reason.
   *
   * <p><strong>Warning: attest signs any envelope whose header MAC verifies under {@code
   * ctx}.</strong> That includes content forged by anyone who can make such an envelope (a
   * public-key holder of an ML-KEM key, or a former reader who still knows a data key), envelopes
   * with an invalid or unknown signature, and envelopes sealed in another deployment. Bulla cannot
   * tell these from genuine data: the operator's reason and the audit record are the only control.
   * Attest only what you have vouched for some other way.
   *
   * <p>It runs an attest-open first: every check of an open (allowlist, slot unwrap, header MAC
   * under {@code ctx}, key commitment and every frame) except signature policy, the thing being
   * replaced. Every slot, the data section and the frames are kept byte for byte, and a new
   * signature over them replaces any old one. On success one {@code INFO} record is logged on the
   * {@code org.jwcarman.bulla.audit} logger:
   *
   * <pre>
   * attest sid=&lt;sid&gt; header=&lt;in&gt; out=&lt;out&gt; reason="&lt;reason&gt;"
   * </pre>
   *
   * <p>{@code header} and {@code out} are the hex SHA-256 of the attested and the returned
   * envelope's headers without their MACs; the reason comes last, quoted, with {@code \} and {@code
   * "} escaped. The record never holds the context or the content. If that logger does not record
   * {@code INFO}, attest refuses before reading anything.
   *
   * @param envelope the envelope
   * @param ctx the context it was sealed with
   * @param reason why its provenance is trusted, for the audit log; one non-blank line
   * @return the attested envelope
   * @throws EnvelopeOpenException for any malformed or unauthentic envelope or body, or a wrong
   *     context; it carries no detail
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   * @throws IllegalArgumentException if {@code reason} is blank or holds a control, format, line
   *     separator or paragraph separator character
   * @throws IllegalStateException if this instance is open-only; if no seal signer is configured,
   *     or the audit logger does not record {@code INFO}
   */
  public byte[] attest(byte[] envelope, Context ctx, String reason) {
    Objects.requireNonNull(envelope, ENVELOPE);
    Objects.requireNonNull(ctx, "ctx");
    Objects.requireNonNull(reason, "reason");
    return engine.attest(envelope, ctx, reason);
  }

  /**
   * Attests an envelope and rewraps it onto {@code targetKeyName} in one step: the way to move
   * unsigned legacy data onto a key that requires signatures, such as an ML-KEM key. Like {@link
   * #attest}, it is for an operator-run tool that records the reason, never for automation.
   *
   * <p>After the attest-open, the slots are rebuilt as {@link #rewrap(byte[], Context)} would, with
   * {@code targetKeyName} added to the sealing keys for this call: a fresh slot for each sealing
   * key and then the target, followed by the slots for keys not configured here, unchanged. The
   * envelope is signed by the current seal signer, the data section and the frames are kept byte
   * for byte, and one audit record is logged, as for {@link #attest}. The data cipher is not
   * changed: reencrypt the result if it is stale for its cipher.
   *
   * <p>The target should already be in the sealing keys. One that is not is reported stale and
   * dropped again by the next ordinary rewrap; add it to the sealing keys first, then migrate.
   *
   * <p>The warning on {@link #attest} applies in full: migrate signs any envelope whose header MAC
   * verifies under {@code ctx}. Its audit record is {@code migrate sid=<sid> target=<kid>
   * header=<in> out=<out> reason="<reason>"}.
   *
   * @param envelope the envelope
   * @param ctx the context it was sealed with
   * @param targetKeyName the configured key to move it onto
   * @param reason why its provenance is trusted, for the audit log; one non-blank line
   * @return the migrated envelope
   * @throws EnvelopeOpenException for any malformed or unauthentic envelope or body, or a wrong
   *     context; it carries no detail
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IllegalArgumentException if {@code reason} is blank or holds a control, format, line
   *     separator or paragraph separator character, or {@code targetKeyName} is not a configured,
   *     active, non-forbidden key
   * @throws IllegalStateException if this instance is open-only; if no seal signer is configured,
   *     the audit logger does not record {@code INFO}, or the result would have more than 8 slots
   *     (attest, then rewrap with {@link Slots#DROP_FOREIGN})
   */
  public byte[] migrate(byte[] envelope, Context ctx, String targetKeyName, String reason) {
    Objects.requireNonNull(envelope, ENVELOPE);
    Objects.requireNonNull(ctx, "ctx");
    Objects.requireNonNull(targetKeyName, "targetKeyName");
    Objects.requireNonNull(reason, "reason");
    return engine.migrate(envelope, ctx, targetKeyName, reason);
  }

  Policy policy() {
    return policy;
  }

  Algorithms algorithms() {
    return algorithms;
  }
}
