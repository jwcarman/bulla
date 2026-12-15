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
package org.jwcarman.bulla.internal.engine;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import org.jwcarman.bulla.BullaException;
import org.jwcarman.bulla.ConfigurationException;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.DetachedEnvelope;
import org.jwcarman.bulla.DetachedHeader;
import org.jwcarman.bulla.DetachedSealing;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.Opened;
import org.jwcarman.bulla.OpenedBy;
import org.jwcarman.bulla.RefreshOption;
import org.jwcarman.bulla.Refreshed;
import org.jwcarman.bulla.RefusedException;
import org.jwcarman.bulla.RewrapOption;
import org.jwcarman.bulla.SealingStream;
import org.jwcarman.bulla.SignaturePolicy;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.Writer;
import org.jwcarman.bulla.WriterRule;
import org.jwcarman.bulla.internal.crypto.AddOns;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.crypto.ConstantTime;
import org.jwcarman.bulla.internal.crypto.DataKeys;
import org.jwcarman.bulla.internal.crypto.Entropy;
import org.jwcarman.bulla.internal.crypto.JcaHash;
import org.jwcarman.bulla.internal.engine.Unwrapped.PendingSignature;
import org.jwcarman.bulla.internal.frame.FrameOpener;
import org.jwcarman.bulla.internal.frame.FrameParams;
import org.jwcarman.bulla.internal.frame.FrameSealer;
import org.jwcarman.bulla.internal.frame.FramingInputStream;
import org.jwcarman.bulla.internal.frame.FramingOutputStream;
import org.jwcarman.bulla.internal.frame.TrailerOpener;
import org.jwcarman.bulla.internal.frame.TrailerSealer;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.DataSection;
import org.jwcarman.bulla.internal.header.Field;
import org.jwcarman.bulla.internal.header.Form;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.HeaderCodec;
import org.jwcarman.bulla.internal.header.Parsed;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.Slot;
import org.jwcarman.bulla.internal.keylayer.HeaderMac;
import org.jwcarman.bulla.internal.keylayer.SlotCrypto;
import org.jwcarman.bulla.internal.sig.SigInput;
import org.jwcarman.bulla.internal.sig.SignatureBox;
import org.jwcarman.bulla.internal.sig.SignatureTrailer;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.Kwk;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * Seals and opens envelopes, attached or detached, in memory or streamed, owning the order of
 * operations of spec section 6.4.
 *
 * <p>Seal: generate the DEK and nonce prefix; derive {@code encKey} and {@code commit}; if a signer
 * is configured draw the signature salt (the header holds it and {@code encSigLength}); for each
 * sealing key build {@code slotId}, call {@code newKwk(bindHash)}, build {@code slotAAD} from the
 * returned key version and fields, wrap; serialize the header; compute {@code hdrMac}; seal the
 * frames, hashing each; then sign over the header data, the context and the body hash, and append
 * the encrypted signature as the trailer.
 *
 * <p>Open: parse with limits; look up the cipher among the enabled ones; select a slot ({@code
 * recoverKwk}, unwrap); verify {@code hdrMac} with the caller's context; check {@code commit};
 * refuse an unsigned envelope its key requires to be signed; open the frames, hashing each; at the
 * end of the body decrypt the trailer and verify the signature over the header data, the context
 * and the body hash. No data cipher or signature scheme code runs before the header MAC verifies:
 * the cipher's lengths were read at startup. Every failure is a bare {@link RefusedException},
 * except that slot selection may surface {@link KeyServiceUnavailableException} or {@link
 * KeyUnusableException} when no slot failed generically.
 *
 * <p>Every open path, streamed or not, authenticates the whole header before any frame is read: a
 * stream is returned only after the header MAC, commitment and the signer allowlist pass, and holds
 * no secret but the frame key and, for a signed envelope, the signature box key, which it owns and
 * wipes on close. It releases the final frame only after the signature over every frame verifies.
 *
 * <p>Rewrap, re-context, reencrypt and resign authenticate exactly as open does before they change
 * anything: no backend is asked for a new key-wrapping key, and nothing is signed, until the header
 * MAC, commitment and signature policy have passed. Re-signing (resign, the re-context of a signed
 * envelope) and reencrypt also verify the existing signature over the body first; rewrap carries it
 * over unread unless asked to verify the body, or unless the opening key requires signatures and a
 * sealing key does not. Attest runs an attest-open instead: every check of an open, every frame
 * included, except signature policy, which it replaces. Their own refusals (an operator error, not
 * an open failure) are {@link IllegalStateException}s, raised only after authentication when they
 * depend on the envelope. Attest also refuses a blank or multi-line reason with an {@link
 * IllegalArgumentException}, before anything is parsed or any backend is called.
 *
 * <p>Under an open-only policy every operation that produces an envelope (seal in each form,
 * rewrap, re-context, reencrypt, resign and attest) refuses with an {@link IllegalStateException}
 * before anything else happens, and an opened envelope has no staleness.
 *
 * <p>Stateless apart from immutable configuration, so one instance serves any number of threads.
 * Data keys and derived keys are wiped when no longer needed.
 */
public final class Engine {

  private static final int HEADER_VERSION = 1;
  private static final int DATA_VERSION = 1;
  private static final int DEK_LENGTH = 32;
  private static final int NONCE_PREFIX_LENGTH = 7;
  private static final int EK_LENGTH = 48;
  private static final int SIG_SALT_LENGTH = 32;
  private static final int MAX_SLOTS = 8;
  private static final int DRAIN_CHUNK = 8192;
  private static final byte[] NO_BYTES = new byte[0];
  private static final WriterRule ANY_TRUSTED = new WriterRule.AnyTrusted();

  private final Policy policy;
  private final Algorithms algorithms;
  private final Entropy entropy;
  private final SlotSelector selector;
  private final AuditLog audit;

  /**
   * Creates an engine that draws every DEK, nonce prefix and signature salt from the platform's
   * secure random source.
   *
   * @param policy the validated policy
   * @param algorithms the key wrappers, data ciphers and signature schemes
   */
  public Engine(Policy policy, Algorithms algorithms) {
    this(policy, algorithms, Entropy.secure());
  }

  /** Test seam only: a deterministic {@code entropy} must never reach production. */
  Engine(Policy policy, Algorithms algorithms, Entropy entropy) {
    this.policy = policy;
    this.algorithms = algorithms;
    this.entropy = entropy;
    this.selector = new SlotSelector(policy, algorithms);
    this.audit = AuditLog.system();
  }

  /**
   * Seals a value under the current policy.
   *
   * @param plaintext the value
   * @param ctx the context to bind
   * @return the attached envelope
   * @throws KeyServiceUnavailableException if a sealing key's backend is unavailable
   * @throws KeyUnusableException if a sealing key is unusable
   */
  public byte[] seal(byte[] plaintext, Context ctx) {
    return sealAttached(plaintext, ctx, this::sign);
  }

  /**
   * Seals a value under the current policy, signed as {@code signAs} says rather than by the seal
   * signer.
   *
   * @param plaintext the value
   * @param ctx the context to bind
   * @param signAs whether, and as which signer identity of this service, to sign
   * @return the attached envelope
   * @throws IllegalStateException if this engine is open-only, or {@code signAs} names no signer
   *     identity of this service
   * @throws KeyServiceUnavailableException if a sealing key's backend is unavailable
   * @throws KeyUnusableException if a sealing key is unusable
   */
  public byte[] seal(byte[] plaintext, Context ctx, SignAs signAs) {
    policy.requireSealing();
    return sealAttached(plaintext, ctx, signing(signAs));
  }

  /** As {@link #signing(SignAs)}, refusing first on an open-only engine, as a seal does. */
  private Signing signingChecked(SignAs signAs) {
    policy.requireSealing();
    return signing(signAs);
  }

  /** How a value is signed as {@code signAs} says. */
  private Signing signing(SignAs signAs) {
    return switch (signAs) {
      case SignAs.None _ -> (_, _, _, _) -> Footer.unsigned();
      case SignAs.Identity identity -> {
        TrustedSigner signer =
            policy
                .signingKeyOf(identity.name())
                .orElseThrow(() ->
                    new IllegalStateException(
                        "'" + identity.name() + "' is not a signer identity of this service"));
        yield (dek, hash, data, ctxBytes) -> signWith(signer, dek, hash, data, ctxBytes);
      }
    };
  }

  private byte[] sealAttached(byte[] plaintext, Context ctx, Signing signing) {
    return sealWith(
        ctx,
        signing,
        (headerBytes, params, trailer) -> {
          try (params;
              trailer) {
            return Containers.attached(
                headerBytes, FrameSealer.sealAll(params, plaintext, trailer));
          }
        });
  }

  /**
   * Seals a value into a detached header and body.
   *
   * @param plaintext the value
   * @param ctx the context to bind
   * @return the detached header and body
   * @throws KeyServiceUnavailableException if a sealing key's backend is unavailable
   * @throws KeyUnusableException if a sealing key is unusable
   */
  public DetachedEnvelope sealDetached(byte[] plaintext, Context ctx) {
    return sealDetached(plaintext, ctx, this::sign);
  }

  /**
   * As {@link #sealDetached(byte[], Context)}, signed as {@code signAs} says rather than by the
   * seal signer.
   *
   * @param plaintext the value
   * @param ctx the context to bind
   * @param signAs whether, and as which signer identity of this service, to sign
   * @return the detached header and body
   * @throws IllegalStateException if this engine is open-only, or {@code signAs} names no signer
   *     identity of this service
   */
  public DetachedEnvelope sealDetached(byte[] plaintext, Context ctx, SignAs signAs) {
    return sealDetached(plaintext, ctx, signingChecked(signAs));
  }

  private DetachedEnvelope sealDetached(byte[] plaintext, Context ctx, Signing signing) {
    return sealWith(
        ctx,
        signing,
        (headerBytes, params, trailer) -> {
          try (params;
              trailer) {
            return new DetachedEnvelope(
                DetachedHeader.fromBytes(Containers.detachedHeader(headerBytes)),
                Containers.detachedBody(
                    DATA_VERSION, FrameSealer.sealAll(params, plaintext, trailer)));
          }
        });
  }

  /**
   * Starts sealing an attached envelope to {@code target}. The header is built now (every backend
   * call happens here) and written just before the first frame; the returned stream owns the frame
   * key and wipes it on finish or close, and only finish completes the envelope.
   *
   * @param target where the envelope goes; closed when the returned stream is closed, or at once if
   *     this throws
   * @param ctx the context to bind
   * @return the stream to write the value to
   * @throws KeyServiceUnavailableException if a sealing key's backend is unavailable
   * @throws KeyUnusableException if a sealing key is unusable
   */
  public SealingStream sealing(OutputStream target, Context ctx) {
    return sealing(target, ctx, () -> this::sign);
  }

  /**
   * As {@link #sealing(OutputStream, Context)}, signed as {@code signAs} says rather than by the
   * seal signer.
   *
   * @param target where the envelope goes; closed when the returned stream is closed, or at once if
   *     this throws
   * @param ctx the context to bind
   * @param signAs whether, and as which signer identity of this service, to sign
   * @return the stream to write the value to
   * @throws IllegalStateException if this engine is open-only, or {@code signAs} names no signer
   *     identity of this service
   */
  public SealingStream sealing(OutputStream target, Context ctx, SignAs signAs) {
    return sealing(target, ctx, () -> signingChecked(signAs));
  }

  private SealingStream sealing(OutputStream target, Context ctx, Supplier<Signing> signing) {
    return Handoff.closingOnFailure(
        target,
        () ->
            sealWith(
                ctx,
                signing.get(),
                (headerBytes, params, trailer) ->
                    framing(target, params, Containers.attached(headerBytes, NO_BYTES), trailer)));
  }

  /**
   * Starts sealing a detached envelope: the header is returned at once, the body is streamed to
   * {@code bodyTarget}.
   *
   * @param bodyTarget where the detached body goes; closed when the body stream is closed, or at
   *     once if this throws
   * @param ctx the context to bind
   * @return the header and the stream to write the value to
   * @throws KeyServiceUnavailableException if a sealing key's backend is unavailable
   * @throws KeyUnusableException if a sealing key is unusable
   */
  public DetachedSealing sealingDetached(OutputStream bodyTarget, Context ctx) {
    return sealingDetached(bodyTarget, ctx, () -> this::sign);
  }

  /**
   * As {@link #sealingDetached(OutputStream, Context)}, signed as {@code signAs} says rather than
   * by the seal signer.
   *
   * @param bodyTarget where the detached body goes; closed when the body stream is closed, or at
   *     once if this throws
   * @param ctx the context to bind
   * @param signAs whether, and as which signer identity of this service, to sign
   * @return the header and the stream to write the value to
   * @throws IllegalStateException if this engine is open-only, or {@code signAs} names no signer
   *     identity of this service
   */
  public DetachedSealing sealingDetached(OutputStream bodyTarget, Context ctx, SignAs signAs) {
    return sealingDetached(bodyTarget, ctx, () -> signingChecked(signAs));
  }

  private DetachedSealing sealingDetached(
      OutputStream bodyTarget, Context ctx, Supplier<Signing> signing) {
    return Handoff.closingOnFailure(
        bodyTarget,
        () ->
            sealWith(
                ctx,
                signing.get(),
                (headerBytes, params, trailer) ->
                    new DetachedSealing(
                        DetachedHeader.fromBytes(Containers.detachedHeader(headerBytes)),
                        framing(
                            bodyTarget,
                            params,
                            Containers.detachedBodyPrefix(DATA_VERSION),
                            trailer))));
  }

  /**
   * Opens and fully verifies an attached envelope.
   *
   * @param envelope the envelope bytes
   * @param ctx the context it was sealed with
   * @return the verified result
   * @throws RefusedException for any malformed, unauthentic or refused envelope
   * @throws KeyServiceUnavailableException if no slot failed generically and the last slot tried
   *     was unavailable
   * @throws KeyUnusableException if no slot failed generically and the last slot tried was unusable
   */
  public Opened<byte[]> open(byte[] envelope, Context ctx) {
    return asOpened(open(envelope, List.of(ctx), ANY_TRUSTED));
  }

  /**
   * Opens and fully verifies an attached envelope that may have been sealed under any of {@code
   * candidates}, accepting only the writers {@code rule} accepts. The slot is unwrapped once and
   * the header MAC checked under each candidate in order, skipping one equal to an earlier one; a
   * value that authenticates only under a later candidate is stale with {@code CONTEXT}. A writer
   * {@code rule} refuses is refused before any slot is tried, as an unknown signer is.
   *
   * @param envelope the envelope bytes
   * @param candidates the contexts to try, the current one first
   * @param rule the writers to accept
   * @return the verified result, whose plaintext the caller owns
   * @throws RefusedException for any malformed, unauthentic or refused envelope, or one that
   *     authenticates under no candidate
   * @throws KeyServiceUnavailableException as for {@link #open(byte[], Context)}
   * @throws KeyUnusableException as for {@link #open(byte[], Context)}
   */
  public OpenResult open(byte[] envelope, List<Context> candidates, WriterRule rule) {
    Parsed parsed = Containers.parse(envelope);
    require(parsed, Form.ATTACHED);
    byte[] body = Arrays.copyOfRange(envelope, parsed.bodyOffset(), envelope.length);
    return opened(parsed, candidates, rule, Long.MAX_VALUE, _ -> body);
  }

  /**
   * Opens and fully verifies a detached envelope. Both parts are checked structurally, including
   * that the body's {@code dataVersion} is the header's, before any backend call.
   *
   * @param header the detached header
   * @param body the detached body
   * @param ctx the context it was sealed with
   * @return the verified result
   * @throws RefusedException for any malformed, unauthentic, mismatched or refused envelope
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   */
  public Opened<byte[]> openDetached(byte[] header, byte[] body, Context ctx) {
    return asOpened(openDetached(header, body, List.of(ctx), ANY_TRUSTED));
  }

  /**
   * As {@link #open(byte[], List, WriterRule)}, for a detached header and body.
   *
   * @param header the detached header
   * @param body the detached body
   * @param candidates the contexts to try, the current one first
   * @param rule the writers to accept
   * @return the verified result, whose plaintext the caller owns
   */
  public OpenResult openDetached(
      byte[] header, byte[] body, List<Context> candidates, WriterRule rule) {
    Parsed parsedHeader = Containers.parse(header);
    require(parsedHeader, Form.DETACHED_HEADER);
    Parsed parsedBody = Containers.parse(body);
    requireBodyOf(parsedHeader, parsedBody);
    byte[] frames = Arrays.copyOfRange(body, parsedBody.bodyOffset(), body.length);
    return opened(parsedHeader, candidates, rule, Long.MAX_VALUE, _ -> frames);
  }

  /**
   * Reads and authenticates an attached envelope's header from {@code source}, then returns a
   * stream of its plaintext, released frame by frame. Nothing is returned unless the header
   * authenticates; truncation and trailing bytes surface from the last read.
   *
   * @param source the envelope; closed when the returned stream is closed, or at once if this
   *     throws
   * @param ctx the context it was sealed with
   * @return the plaintext stream, which owns the frame key and wipes it on close
   * @throws RefusedException for any malformed, unauthentic or refused header
   * @throws UncheckedIOException if reading the header fails
   */
  public InputStream opening(InputStream source, Context ctx) {
    return opening(source, List.of(ctx), ANY_TRUSTED).plaintext();
  }

  /**
   * As {@link #opening(InputStream, Context)}, under candidate contexts and a writer rule exactly
   * as {@link #open(byte[], List, WriterRule)} does: a writer the rule refuses is refused from the
   * header before any slot is tried, the slot is unwrapped once, and the header MAC is checked
   * under each candidate in order, skipping one equal to an earlier one.
   *
   * @param source the envelope; closed when the returned stream is closed, or at once if this
   *     throws
   * @param candidates the contexts to try, the current one first
   * @param rule the writers to accept
   * @return the plaintext stream, which owns the frame key and wipes it on close, with what a read
   *     to its end reports
   * @throws RefusedException for any malformed, unauthentic or refused header, or one that
   *     authenticates under no candidate
   * @throws UncheckedIOException if reading the header fails
   */
  public StreamOpening opening(InputStream source, List<Context> candidates, WriterRule rule) {
    return Handoff.closingOnFailure(
        source,
        () -> {
          Parsed parsed = Containers.parseHeaderPrefix(source);
          require(parsed, Form.ATTACHED);
          return streamOpening(source, parsed, candidates, rule);
        });
  }

  /**
   * As {@link #opening}, for a detached header and a streamed detached body.
   *
   * @param header the detached header
   * @param body the detached body; closed when the returned stream is closed, or at once if this
   *     throws
   * @param ctx the context it was sealed with
   * @return the plaintext stream, which owns the frame key and wipes it on close
   * @throws RefusedException for any malformed, unauthentic, mismatched or refused envelope
   * @throws UncheckedIOException if reading the body's prefix fails
   */
  public InputStream openingDetached(byte[] header, InputStream body, Context ctx) {
    return openingDetached(header, body, List.of(ctx), ANY_TRUSTED).plaintext();
  }

  /**
   * As {@link #opening(InputStream, List, WriterRule)}, for a detached header and a streamed
   * detached body.
   *
   * @param header the detached header
   * @param body the detached body; closed when the returned stream is closed, or at once if this
   *     throws
   * @param candidates the contexts to try, the current one first
   * @param rule the writers to accept
   * @return the plaintext stream, with what a read to its end reports
   * @throws RefusedException for any malformed, unauthentic, mismatched or refused envelope
   * @throws UncheckedIOException if reading the body's prefix fails
   */
  public StreamOpening openingDetached(
      byte[] header, InputStream body, List<Context> candidates, WriterRule rule) {
    return Handoff.closingOnFailure(
        body,
        () -> {
          Parsed parsedHeader = Containers.parse(header);
          require(parsedHeader, Form.DETACHED_HEADER);
          requireBodyOf(parsedHeader, Containers.parseHeaderPrefix(body));
          return streamOpening(body, parsedHeader, candidates, rule);
        });
  }

  /**
   * Authenticates a header, then hands its body keys to a stream over {@code source}; the data key
   * is wiped before this returns.
   */
  private StreamOpening streamOpening(
      InputStream source, Parsed parsed, List<Context> candidates, WriterRule rule) {
    try (Authenticated authenticated = authenticate(parsed, candidates, rule)) {
      Unwrapped unwrapped = authenticated.unwrapped();
      Staleness staleness = staleness(unwrapped, authenticated.candidate());
      var openedBy = new OpenedBy(unwrapped.openedWith().name(), unwrapped.keyVersion());
      return new StreamOpening(
          framing(source, bodyKeys(unwrapped)), unwrapped.writer(), staleness, openedBy);
    }
  }

  /** Builds an opening stream that owns {@code keys}, wiping them if it cannot be built. */
  private static InputStream framing(InputStream source, BodyKeys keys) {
    return Handoff.closingOnFailure(
        keys, () -> new FramingInputStream(source, keys.params(), keys.trailer()));
  }

  /**
   * Builds a sealing stream that owns {@code params} and {@code trailer}, wiping {@code params} if
   * it cannot be built ({@link #sealWith} wipes the trailer).
   */
  private static SealingStream framing(
      OutputStream target, FrameParams params, byte[] preamble, TrailerSealer trailer) {
    return Handoff.closingOnFailure(
        params, () -> new FramingOutputStream(target, params, preamble, trailer));
  }

  /**
   * Reads a whole attached envelope from {@code source}, verifies all of it and only then returns
   * the result, as {@link #open} does. {@code source} is read up to the end of the envelope, or
   * less: reading stops as soon as the body is certainly too long or a read fails. It is never
   * closed.
   *
   * @param source the envelope
   * @param ctx the context it was sealed with
   * @param maxBytes the largest plaintext accepted, never more than the largest array
   * @return the verified result
   * @throws RefusedException for any malformed, unauthentic or refused envelope
   * @throws IllegalStateException if the plaintext would exceed {@code maxBytes}
   * @throws UncheckedIOException if reading fails
   */
  public Opened<byte[]> openVerified(InputStream source, Context ctx, long maxBytes) {
    return asOpened(openVerified(source, List.of(ctx), ANY_TRUSTED, maxBytes));
  }

  /**
   * As {@link #openVerified(InputStream, Context, long)}, under candidate contexts and a writer
   * rule as {@link #open(byte[], List, WriterRule)} does.
   *
   * @param source the envelope
   * @param candidates the contexts to try, the current one first
   * @param rule the writers to accept
   * @param maxBytes the largest plaintext accepted, never more than the largest array
   * @return the verified result, whose plaintext the caller owns
   */
  public OpenResult openVerified(
      InputStream source, List<Context> candidates, WriterRule rule, long maxBytes) {
    Parsed parsed = Containers.parseHeaderPrefix(source);
    require(parsed, Form.ATTACHED);
    return opened(
        parsed,
        candidates,
        rule,
        maxBytes,
        keys ->
            readBody(
                source,
                FrameOpener.maxBodyLength(keys.params(), maxBytes, keys.trailer().length())));
  }

  /**
   * Rewraps an attached envelope onto the current sealing keys (spec section 10). The header is
   * authenticated as on open, and with {@link RewrapOption#VERIFY_BODY} every frame too, before any
   * backend is asked for a new key-wrapping key. The new key section is a fresh slot for each
   * sealing key, in order, then the foreign slots (keys not configured here) unchanged and in
   * header order, unless {@link RewrapOption#DROP_FOREIGN}; slots for other configured keys,
   * decrypt-only and forbidden keys are dropped. The data key, data section, signature section and
   * body are kept byte for byte; only the header MAC is recomputed, under the same context.
   *
   * @param envelope the attached envelope
   * @param ctx the context it was sealed with
   * @param options the options
   * @return the rewrapped envelope
   * @throws RefusedException for any malformed, unauthentic or refused envelope
   * @throws IllegalStateException if an unsigned envelope would go onto a key that requires
   *     signatures, or the result would have more than eight slots
   */
  public byte[] rewrap(byte[] envelope, Context ctx, RewrapOption... options) {
    policy.requireSealing();
    Parsed parsed = Containers.parse(envelope);
    require(parsed, Form.ATTACHED);
    byte[] body = Arrays.copyOfRange(envelope, parsed.bodyOffset(), envelope.length);
    byte[] header =
        rewrapped(parsed, ctx, Choices.of(options), unwrapped -> verifyBody(unwrapped, body));
    return Containers.attached(header, body);
  }

  /**
   * As {@link #rewrap}, for a detached header; the body is not read, so an envelope whose signature
   * must be verified is refused.
   *
   * @param header the detached header
   * @param ctx the context it was sealed with
   * @param options the options, without {@link RewrapOption#VERIFY_BODY}
   * @return the rewrapped detached header
   * @throws IllegalArgumentException if {@link RewrapOption#VERIFY_BODY} is given
   */
  public byte[] rewrapHeader(byte[] header, Context ctx, RewrapOption... options) {
    Choices choices = Choices.of(options);
    if (choices.verifyBody()) {
      throw new IllegalArgumentException(
          "VERIFY_BODY needs the body; pass it to rewrapHeader with the body");
    }
    return rewrapDetached(
        header,
        ctx,
        choices,
        (_, _) -> {
          throw new IllegalStateException(
              "the envelope's key requires signatures and a sealing key does not, so its signature"
                  + " must be verified over the body first; pass the body to rewrapHeader");
        });
  }

  /**
   * As {@link #rewrap}, for a detached header. With {@link RewrapOption#VERIFY_BODY} the body is
   * checked to belong to the header and every frame is authenticated as it streams past, before
   * anything is rewrapped; otherwise it is never read. It is never closed.
   *
   * @param header the detached header
   * @param body the detached body
   * @param ctx the context it was sealed with
   * @param options the options
   * @return the rewrapped detached header
   * @throws UncheckedIOException if reading the body fails
   */
  public byte[] rewrapHeader(
      byte[] header, InputStream body, Context ctx, RewrapOption... options) {
    return rewrapDetached(
        header,
        ctx,
        Choices.of(options),
        (parsed, unwrapped) -> verifyBody(parsed, body, unwrapped));
  }

  private byte[] rewrapDetached(
      byte[] header, Context ctx, Choices choices, BiConsumer<Parsed, Unwrapped> bodyCheck) {
    policy.requireSealing();
    Parsed parsed = Containers.parse(header);
    require(parsed, Form.DETACHED_HEADER);
    return Containers.detachedHeader(
        rewrapped(parsed, ctx, choices, unwrapped -> bodyCheck.accept(parsed, unwrapped)));
  }

  /**
   * Re-contexts an attached envelope (spec sections 9 and 10): authenticates the header under
   * {@code oldCtx}, then reseals it under {@code newCtx}. Every slot, the data section and the body
   * are kept byte for byte, so no backend is called. A signed envelope is re-signed over {@code
   * newCtx} by the signing key of the signer identity that owns its writer's sid, with a fresh
   * salt; an unsigned one stays unsigned.
   *
   * @param envelope the attached envelope
   * @param oldCtx the context it was sealed with
   * @param newCtx the context to bind
   * @return the re-contexted envelope
   * @throws RefusedException for any malformed, unauthentic or refused envelope
   * @throws IllegalStateException if the envelope is signed by a key of no signer identity here
   */
  public byte[] recontext(byte[] envelope, Context oldCtx, Context newCtx) {
    policy.requireSealing();
    return resealed(envelope, oldCtx, newCtx, signature -> resigning(signature, "re-contexted"));
  }

  /**
   * Re-signs an attached envelope with the signing key of the signer identity that owns its
   * writer's sid (spec section 9), for planned key or algorithm rotation. The header is
   * authenticated exactly as on open, so the existing signature must verify under a trusted,
   * non-forbidden signer, over the body as it stands: every frame is read and the old signature
   * checked before anything is replaced. Every slot, the data section and the frames are kept byte
   * for byte, so no backend is called; the new signature, under a fresh salt, covers the same data
   * section, context and a hash of the frames, and the header MAC is recomputed.
   *
   * @param envelope the attached envelope
   * @param ctx the context it was sealed with
   * @return the re-signed envelope
   * @throws RefusedException for any malformed, unauthentic or refused envelope, including one
   *     whose signature does not verify under a trusted, non-forbidden signer
   * @throws IllegalStateException if the envelope is unsigned, or signed by a key of no signer
   *     identity here
   */
  public byte[] resign(byte[] envelope, Context ctx) {
    policy.requireSealing();
    return resealed(
        envelope,
        ctx,
        ctx,
        signature -> {
          if (signature instanceof SignatureSection.Absent) {
            throw new IllegalStateException("an unsigned envelope cannot be re-signed; use attest");
          }
          return resigning(signature, "re-signed");
        });
  }

  /**
   * Authenticates an attached envelope under {@code authCtx}, then reseals its header under {@code
   * newCtx} with every slot and the data section unchanged and the signature section that {@code
   * signingFor} decides, which may refuse. A signed envelope's whole body is verified first, its
   * signature over the frames included; then the frames are kept as they are and only the signature
   * after them is replaced.
   */
  private byte[] resealed(
      byte[] envelope,
      Context authCtx,
      Context newCtx,
      Function<SignatureSection, Signing> signingFor) {
    Parsed parsed = Containers.parse(envelope);
    require(parsed, Form.ATTACHED);
    byte[] body = Arrays.copyOfRange(envelope, parsed.bodyOffset(), envelope.length);
    byte[] ctxBytes = newCtx.encoded();
    try (Unwrapped unwrapped = authenticate(parsed, authCtx)) {
      Header header = unwrapped.header();
      Signing signing = signingFor.apply(header.signature());
      if (unwrapped.signature().isPresent()) {
        verifyBody(unwrapped, body);
      }
      byte[] frames = framesOf(header, body);
      return withDataKey(
          unwrapped,
          (dek, keys) ->
              sealed(
                  keys,
                  header.data(),
                  header.slots(),
                  signing.sign(dek, keys.hash(), header.data(), ctxBytes),
                  ctxBytes,
                  frames));
    }
  }

  /**
   * Builds an attached envelope from the parts of a header and the frames: the header with {@code
   * footer}'s signature section and a new MAC, then the frames and {@code footer}'s trailer over
   * them. Closes the footer.
   */
  private static byte[] sealed(
      DataKeys keys,
      DataSection data,
      List<Slot> slots,
      Footer footer,
      byte[] ctxBytes,
      byte[] frames) {
    try (TrailerSealer trailer = footer.trailer()) {
      byte[] headerBytes = sealHeader(keys, data, slots, footer.section(), ctxBytes);
      return Containers.attached(headerBytes, FrameSealer.withTrailer(frames, trailer));
    }
  }

  /**
   * Returns the frames of a body: all of it when unsigned, all but the {@code encSigLength} bytes
   * of the signature after them when signed.
   *
   * @throws RefusedException if the body is shorter than the signature
   */
  private static byte[] framesOf(Header header, byte[] body) {
    int trailer =
        header.signature() instanceof SignatureSection.Present present ? present.encSigLength() : 0;
    if (body.length < trailer) {
      throw new RefusedException();
    }
    return Arrays.copyOf(body, body.length - trailer);
  }

  /**
   * Attests an attached envelope (spec section 9): signs it with the current seal signer, asserting
   * a provenance the operator established out of band. It runs an attest-open first: every check of
   * an open (cipher, slot unwrap, header MAC under {@code ctx}, commitment, every frame) except
   * signature policy, the thing being replaced. An existing signature is checked before it is
   * replaced when its signer is configured here and neither the signer nor its algorithm is
   * forbidden: it must name that signer's configured scheme and length and verify over the body as
   * it stands, so a body a reader swapped in under a trusted writer's header is refused, not
   * re-signed. A signature from a retired signer, one that is unknown here or forbidden, is dropped
   * unread: that is the recovery path after a signer is compromised, and it means the operator
   * vouches for such an envelope unchecked. An unsigned envelope is signed as it is. Every slot,
   * the data section and the frames are kept byte for byte; the new signature has a fresh salt and
   * the header MAC is recomputed. One audit record is logged, only on success.
   *
   * @param envelope the attached envelope
   * @param ctx the context it was sealed with
   * @param reason why its provenance is trusted, recorded in the audit log
   * @return the attested envelope
   * @throws RefusedException for any malformed or unauthentic envelope, a wrong context, or a
   *     signature from a trusted, non-forbidden signer that is not of its configured scheme or does
   *     not verify over the body
   * @throws IllegalArgumentException if the reason is blank or not a single line
   * @throws IllegalStateException if no seal signer is configured, or the audit logger does not
   *     record {@code INFO}
   */
  public byte[] attest(byte[] envelope, Context ctx, String reason) {
    policy.requireSealing();
    AuditLog.requireReason(reason);
    audit.requireRecording();
    TrustedSigner signer =
        policy
            .sealSigner()
            .orElseThrow(() ->
                new IllegalStateException("an envelope cannot be attested without a seal signer"));
    byte[] attested = attested(envelope, List.of(ctx), signer);
    audit.attested(
        signer.sid(),
        beforeMac(Containers.parse(envelope)),
        beforeMac(Containers.parse(attested)),
        reason);
    return attested;
  }

  /**
   * Vouches for an attached envelope: the attest of {@link #attest}, under the first of {@code
   * candidates} the header MAC verifies under (the context it is then sealed under again, so a
   * value found under a previous context stays under it), signed as the signer identity {@code
   * identity}. The writer rule of the kind is not applied: vouching endorses whatever the value is.
   * One audit record is logged, only on success, holding {@code label}, the new signature's sid,
   * who the value was signed by before ({@code identity/sid}, {@code unsigned} or {@code dropped
   * unread}), digests before and after, and the reason.
   *
   * @param envelope the attached envelope
   * @param candidates the contexts it may have been sealed under, in order
   * @param identity the signer identity of this service to sign as
   * @param label the kind's purpose, or {@code raw}, for the audit record
   * @param reason why the value is vouched for, recorded in the audit log
   * @return the vouched envelope
   * @throws RefusedException as for {@link #attest}, if it authenticates under no candidate
   * @throws IllegalArgumentException if the reason is blank or not a single line
   * @throws IllegalStateException if this engine is open-only, {@code identity} is no signer
   *     identity here, or the audit logger does not record {@code INFO}
   */
  public byte[] vouch(
      byte[] envelope, List<Context> candidates, String identity, String label, String reason) {
    policy.requireSealing();
    AuditLog.requireReason(reason);
    audit.requireRecording("vouch");
    TrustedSigner signer =
        policy
            .signingKeyOf(identity)
            .orElseThrow(() ->
                new IllegalStateException(
                    "'" + identity + "' is not a signer identity of this service"));
    byte[] vouched = attested(envelope, candidates, signer);
    Header before = Containers.parse(envelope).header();
    audit.vouched(
        label,
        signer.sid(),
        previousWriter(before.signature()),
        beforeMac(Containers.parse(envelope)),
        beforeMac(Containers.parse(vouched)),
        reason);
    return vouched;
  }

  /** Who a vouched value was signed by: a trusted signer's {@code identity/sid}, or nobody. */
  private String previousWriter(SignatureSection signature) {
    return switch (signature) {
      case SignatureSection.Absent _ -> "unsigned";
      case SignatureSection.Present present ->
          policy
              .trustedSigner(present.sid())
              .map(signer -> signer.identity() + "/" + signer.sid())
              .orElse("dropped unread");
    };
  }

  /**
   * Attest-opens an attached envelope (checking an existing signature from a trusted, non-forbidden
   * signer over the body, and dropping any other unread), then builds the attested envelope: the
   * same slots, data section and frames, a new signature by {@code signer} and a new MAC, all under
   * the same data key and context.
   */
  private byte[] attested(byte[] envelope, List<Context> candidates, TrustedSigner signer) {
    Parsed parsed = Containers.parse(envelope);
    require(parsed, Form.ATTACHED);
    Header header = parsed.header();
    byte[] body = Arrays.copyOfRange(envelope, parsed.bodyOffset(), envelope.length);
    byte[] frames = framesOf(header, body);
    return unlock(
        parsed,
        candidates,
        (cipher, selection, ctxBytes, _) -> {
          DataSection data = header.data();
          Optional<PendingSignature> vouched =
              vouchedSignature(header, ctxBytes, cipher.suiteHash());
          verifyAttested(cipher, selection, data, vouched, vouched.isPresent() ? body : frames);
          return withDataKey(
              cipher,
              selection,
              (dek, keys) ->
                  sealed(
                      keys,
                      data,
                      header.slots(),
                      signWith(signer, dek, keys.hash(), data, ctxBytes),
                      ctxBytes,
                      frames));
        });
  }

  /**
   * Re-encrypts an attached envelope under the current policy (spec sections 9 and 10): a full,
   * verified open, then a seal of the same plaintext with a new data key and nonce prefix, the
   * current cipher, frame size and sealing keys. A signed envelope is re-signed by its writer's
   * signer identity; an unsigned one stays unsigned. Every refusal happens before the body is
   * decrypted.
   *
   * @param envelope the attached envelope
   * @param ctx the context it was sealed with
   * @param options the options; the body is always verified
   * @return the re-encrypted envelope
   * @throws RefusedException for any malformed, unauthentic or refused envelope
   * @throws IllegalStateException if foreign slots would be lost without {@link
   *     RewrapOption#DROP_FOREIGN}, an unsigned envelope would go onto a key that requires
   *     signatures, or a signed envelope's writer is no signer identity here
   */
  public byte[] reencrypt(byte[] envelope, Context ctx, RewrapOption... options) {
    policy.requireSealing();
    boolean dropForeign = Choices.of(options).dropForeign();
    Parsed parsed = Containers.parse(envelope);
    require(parsed, Form.ATTACHED);
    byte[] body = Arrays.copyOfRange(envelope, parsed.bodyOffset(), envelope.length);
    Signing signing;
    byte[] plaintext;
    try (Unwrapped unwrapped = authenticate(parsed, ctx)) {
      Header header = unwrapped.header();
      if (!dropForeign && !foreignSlots(header).isEmpty()) {
        throw new IllegalStateException(
            "the envelope has slots for keys not configured here, which a new data key would lose;"
                + " pass RewrapOption.DROP_FOREIGN to drop them");
      }
      requireSignedOnto(header.signature(), "reencrypted");
      signing = resigning(header.signature(), "reencrypted");
      try (BodyKeys keys = bodyKeys(unwrapped)) {
        plaintext = FrameOpener.openAll(keys.params(), body, Long.MAX_VALUE, keys.trailer());
      }
    }
    try {
      return sealAttached(plaintext, ctx, signing);
    } finally {
      Arrays.fill(plaintext, (byte) 0);
    }
  }

  /**
   * Brings an attached envelope up to the current seal policy as far as this service can, in one
   * pass (spec "Refreshing"):
   *
   * <ol>
   *   <li>authenticates under the first of {@code candidates} the header MAC verifies under,
   *       accepting any trusted writer, and unsigned values per the opening key's signature policy;
   *       then opens every frame and verifies the signature over them;
   *   <li>only then applies {@code rule}: a writer it doesn't accept is {@code Rejected}, and
   *       nothing is applied;
   *   <li>takes the stale reasons ({@code CONTEXT} when a previous candidate matched, {@code
   *       SLOT_SET} with {@link RefreshOption#ALWAYS_REWRAP}); none is {@code Unchanged};
   *   <li>plans the fixes ({@link RefreshPlan}) and builds one result: a re-encrypt of the
   *       plaintext already opened, under the first candidate; or one new header, with rewrapped
   *       slots if the rewrap applies, the first candidate's context if the move applies, and a new
   *       signature (frames kept, new trailer) if a re-sign applies;
   *   <li>rechecks the result's staleness against the reasons left unfixed.
   * </ol>
   *
   * <p>The slot is unwrapped once, by authentication, and every step works from that data key.
   * Re-signing uses only the signing key of the signer identity that owns the writer's sid; an
   * unsigned value stays unsigned. The codec is never called and nothing is reported.
   *
   * @param envelope the attached envelope
   * @param candidates the contexts to try, the current one first
   * @param rule the writers the kind accepts
   * @param options the refresh options
   * @return what the refresh did
   * @throws RefusedException for any malformed, unauthentic or refused envelope
   * @throws IllegalStateException if this engine is open-only, or (a bug) the result's staleness is
   *     not what the plan left
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   */
  public Refreshed<byte[]> refresh(
      byte[] envelope, List<Context> candidates, WriterRule rule, Set<RefreshOption> options) {
    policy.requireSealing();
    Parsed parsed = Containers.parse(envelope);
    require(parsed, Form.ATTACHED);
    byte[] body = Arrays.copyOfRange(envelope, parsed.bodyOffset(), envelope.length);
    try (Authenticated authenticated = authenticate(parsed, candidates, ANY_TRUSTED)) {
      Unwrapped unwrapped = authenticated.unwrapped();
      byte[] plaintext;
      try (BodyKeys keys = bodyKeys(unwrapped)) {
        plaintext = FrameOpener.openAll(keys.params(), body, Long.MAX_VALUE, keys.trailer());
      }
      try {
        if (!accepts(rule, unwrapped.writer())) {
          return new Refreshed.Rejected<>(unwrapped.writer());
        }
        return refreshed(
            new Opening(
                unwrapped,
                new Body.Attached(body, plaintext),
                candidates,
                authenticated.candidate()),
            options);
      } finally {
        Arrays.fill(plaintext, (byte) 0);
      }
    }
  }

  /**
   * As {@link #refresh}, for a detached header (spec "Refreshing a detached header"). The result is
   * always a detached header, and the body is never rewritten, so a fix that changes the body (a
   * re-encrypt, a re-sign, the move of a signed value) is {@code NeedsReseal}; a signed value under
   * a previous context is rewrapped under that context.
   *
   * <p>Without the body, the signature can't be verified, so {@code rule} isn't checked and nothing
   * is ever {@code Rejected}: a rewrap carries the signature section over unchanged and unverified,
   * for every reader to check on open, and a rewrap that must verify the body first ({@link
   * #mustVerifyBody}) is {@code BodyRequired}. An unsigned value's move changes only the header
   * MAC, so it applies.
   *
   * <p>With the body, it is checked to belong to the header and every frame and the signature after
   * them are verified as it streams past, before anything else; then {@code rule} is applied as for
   * attached envelopes, and every rewrap applies. The body is read to its end and never closed.
   *
   * @param header the detached header
   * @param body the detached body, or empty to refresh the header alone
   * @param candidates the contexts to try, the current one first
   * @param rule the writers the kind accepts, applied only with the body
   * @param options the refresh options
   * @return what the refresh did, the value a detached header
   * @throws RefusedException for any malformed, unauthentic or refused header, or a body that does
   *     not belong to it or does not verify
   * @throws IllegalStateException if this engine is open-only, or (a bug) the result's staleness is
   *     not what the plan left
   * @throws UncheckedIOException if reading the body fails
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   */
  public Refreshed<byte[]> refreshHeader(
      byte[] header,
      Optional<InputStream> body,
      List<Context> candidates,
      WriterRule rule,
      Set<RefreshOption> options) {
    policy.requireSealing();
    Parsed parsed = Containers.parse(header);
    require(parsed, Form.DETACHED_HEADER);
    try (Authenticated authenticated = authenticate(parsed, candidates, ANY_TRUSTED)) {
      Unwrapped unwrapped = authenticated.unwrapped();
      if (body.isPresent()) {
        verifyBody(parsed, body.get(), unwrapped);
        if (!accepts(rule, unwrapped.writer())) {
          return new Refreshed.Rejected<>(unwrapped.writer());
        }
      }
      return refreshed(
          new Opening(
              unwrapped,
              new Body.Detached(body.isPresent()),
              candidates,
              authenticated.candidate()),
          options);
    }
  }

  /** A verified value a refresh works from: one unwrap, and what it holds of the body. */
  private record Opening(Unwrapped unwrapped, Body body, List<Context> candidates, int matched) {

    Context current() {
      return candidates.getFirst();
    }

    /**
     * The attached body, for the fixes that rewrite it; the plan never picks them for a detached
     * header.
     */
    Body.Attached attached() {
      if (body instanceof Body.Attached attached) {
        return attached;
      }
      throw new IllegalStateException("a detached header's body is never rewritten");
    }
  }

  /** What a refresh holds of a value's body. */
  private sealed interface Body {

    /** An attached envelope's verified body and its plaintext, for a re-encrypt. */
    record Attached(byte[] bytes, byte[] plaintext) implements Body {}

    /** A detached header's body: verified (and read past) or never passed. */
    record Detached(boolean verified) implements Body {}
  }

  private Refreshed<byte[]> refreshed(Opening opening, Set<RefreshOption> options) {
    Unwrapped unwrapped = opening.unwrapped();
    Set<Reason> reasons = reasons(staleness(unwrapped, opening.matched()));
    boolean alwaysRewrap = options.contains(RefreshOption.ALWAYS_REWRAP);
    if (alwaysRewrap) {
      reasons.add(Reason.SLOT_SET);
    }
    if (reasons.isEmpty()) {
      return new Refreshed.Unchanged<>();
    }
    Writer writer = unwrapped.writer();
    Optional<TrustedSigner> owner = owningSigner(writer);
    boolean signed = writer instanceof Writer.Signed;
    List<Slot> kept =
        options.contains(RefreshOption.DROP_FOREIGN_SLOTS)
            ? List.of()
            : foreignSlots(unwrapped.header());
    boolean detached = opening.body() instanceof Body.Detached;
    boolean bodyMissing = opening.body() instanceof Body.Detached(boolean verified) && !verified;
    RefreshPlan plan =
        RefreshPlan.of(
            new RefreshPlan.Facts(
                reasons,
                signed,
                owner.isPresent(),
                !signed && sealKeysRequireSignatures(),
                !kept.isEmpty(),
                policy.sealKeys().size() + kept.size() > MAX_SLOTS,
                detached,
                bodyMissing && mustVerifyBody(unwrapped)));
    if (!plan.applies()) {
      return new Refreshed.Blocked<>(plan.remaining());
    }
    byte[] result =
        plan.reencrypt()
            ? sealAttached(
                opening.attached().plaintext(), opening.current(), resigningAs(writer, owner))
            : rebuilt(opening, plan, kept, owner);
    Writer after = plan.reencrypt() || plan.resign() ? resignedWriter(writer, owner) : writer;
    recheck(result, after, plan, opening, alwaysRewrap);
    return plan.remaining().isEmpty()
        ? new Refreshed.Updated<>(result)
        : new Refreshed.Partial<>(result, plan.remaining());
  }

  private static Set<Reason> reasons(Staleness staleness) {
    Set<Reason> reasons = EnumSet.noneOf(Reason.class);
    if (staleness instanceof Staleness.Stale stale) {
      reasons.addAll(stale.reasons());
    }
    return reasons;
  }

  /**
   * Builds the one new header a refresh without a re-encrypt writes: the rewrapped slots or the old
   * ones, under the current context if the move applies or the matched one otherwise, with a new
   * signature by the owning identity if a re-sign applies (the frames kept, a new trailer) or the
   * old signature section and body otherwise. A detached header comes back as a detached header;
   * the plan never re-signs one.
   */
  private byte[] rebuilt(
      Opening opening, RefreshPlan plan, List<Slot> kept, Optional<TrustedSigner> owner) {
    Unwrapped unwrapped = opening.unwrapped();
    Header header = unwrapped.header();
    DataSection data = header.data();
    Context target = plan.move() ? opening.current() : opening.candidates().get(opening.matched());
    byte[] ctxBytes = target.encoded();
    Optional<Signing> resigning =
        plan.resign() ? Optional.of(resigningAs(unwrapped.writer(), owner)) : Optional.empty();
    return withDataKey(
        unwrapped,
        (dek, keys) -> {
          List<Slot> slots =
              plan.rewrap() ? wrapSlots(policy.sealKeys(), kept, dek, data) : header.slots();
          if (resigning.isEmpty()) {
            byte[] headerBytes = sealHeader(keys, data, slots, header.signature(), ctxBytes);
            return switch (opening.body()) {
              case Body.Attached attached -> Containers.attached(headerBytes, attached.bytes());
              case Body.Detached _ -> Containers.detachedHeader(headerBytes);
            };
          }
          // The frames first: once signed, the footer's trailer is open until sealed closes it.
          byte[] frames = framesOf(header, opening.attached().bytes());
          return sealed(
              keys,
              data,
              slots,
              resigning.get().sign(dek, keys.hash(), data, ctxBytes),
              ctxBytes,
              frames);
        });
  }

  /**
   * Checks that the result is stale with exactly the reasons the plan left unfixed: anything else
   * means the fixes and the staleness rules disagree, a bug.
   */
  private void recheck(
      byte[] result, Writer after, RefreshPlan plan, Opening opening, boolean alwaysRewrap) {
    Set<Reason> left = EnumSet.noneOf(Reason.class);
    plan.remaining().forEach(remaining -> left.add(remaining.reason()));
    Set<Reason> measured =
        reasons(StaleCheck.check(policy, Containers.parse(result).header(), after));
    boolean moved = plan.reencrypt() || plan.move();
    if (!moved && opening.matched() != 0) {
      measured.add(Reason.CONTEXT);
    }
    if (alwaysRewrap && left.contains(Reason.SLOT_SET)) {
      measured.add(Reason.SLOT_SET);
    }
    if (!measured.equals(left)) {
      throw new IllegalStateException(
          "refresh did not converge: " + measured + " remain stale, but " + left + " were left");
    }
  }

  /**
   * The signer identity key that may re-sign a value: for a signed value, the signing key of the
   * signer identity that owns its writer's sid, if any.
   */
  private Optional<TrustedSigner> owningSigner(Writer writer) {
    return writer instanceof Writer.Signed signed
        ? policy.identityOf(signed.sid()).flatMap(policy::signingKeyOf)
        : Optional.empty();
  }

  /**
   * How a refresh signs what it rebuilds: an unsigned value stays unsigned; a signed one is signed
   * by {@code owner}, which must belong to the writer's own identity.
   *
   * @throws IllegalStateException if it would sign outside the writer's identity (a bug)
   */
  private Signing resigningAs(Writer writer, Optional<TrustedSigner> owner) {
    if (!(writer instanceof Writer.Signed signed)) {
      return (_, _, _, _) -> Footer.unsigned();
    }
    TrustedSigner signer =
        owner
            .filter(key -> key.identity().equals(signed.identity()))
            .orElseThrow(() ->
                new IllegalStateException(
                    "a value may only be re-signed by the signer identity that owns its writer"));
    return (dek, hash, data, ctxBytes) -> signWith(signer, dek, hash, data, ctxBytes);
  }

  private static Writer resignedWriter(Writer writer, Optional<TrustedSigner> owner) {
    return writer instanceof Writer.Signed && owner.isPresent()
        ? new Writer.Signed(owner.get().identity(), owner.get().sid(), owner.get().alg())
        : writer;
  }

  private boolean sealKeysRequireSignatures() {
    return policy.sealKeys().stream()
        .anyMatch(key -> policy.signaturesFor(key) == SignaturePolicy.REQUIRED);
  }

  /**
   * Authenticates, applies the rewrap refusals, then builds the new header: fresh slots for the
   * sealing keys, then the kept foreign slots, the signature section unchanged, a new MAC.
   */
  private byte[] rewrapped(
      Parsed parsed, Context ctx, Choices choices, Consumer<Unwrapped> bodyCheck) {
    byte[] ctxBytes = ctx.encoded();
    try (Unwrapped unwrapped = authenticate(parsed, ctx)) {
      if (choices.verifyBody() || mustVerifyBody(unwrapped)) {
        bodyCheck.accept(unwrapped);
      }
      Header header = unwrapped.header();
      List<Slot> kept = choices.dropForeign() ? List.of() : foreignSlots(header);
      requireSignedOnto(header.signature(), "rewrapped");
      requireRoom(policy.sealKeys().size() + kept.size());
      DataSection data = header.data();
      return withDataKey(
          unwrapped,
          (dek, keys) ->
              sealHeader(
                  keys,
                  data,
                  wrapSlots(policy.sealKeys(), kept, dek, data),
                  header.signature(),
                  ctxBytes));
    }
  }

  /**
   * Whether a rewrap must verify the signature over the body before it wraps: the envelope is
   * signed, the key that opened it requires signatures, and a sealing key does not. Anyone who can
   * make a slot for the opening key (any holder of an ML-KEM public key) can fake a signature; once
   * the slot is moved onto a key that accepts unsigned envelopes, they could strip that signature
   * and the forgery would open as unsigned.
   */
  private boolean mustVerifyBody(Unwrapped unwrapped) {
    return unwrapped.signature().isPresent()
        && policy.signaturesFor(unwrapped.openedWith()) == SignaturePolicy.REQUIRED
        && policy.sealKeys().stream()
            .anyMatch(key -> policy.signaturesFor(key) == SignaturePolicy.OPTIONAL);
  }

  /** Refuses a rebuilt key section of more than eight slots, with a hint at the way out. */
  private static void requireRoom(int slotCount) {
    if (slotCount > MAX_SLOTS) {
      throw new IllegalStateException(
          "the rewrapped envelope would have "
              + slotCount
              + " slots, more than "
              + MAX_SLOTS
              + "; drop the slots for keys not configured here with RewrapOption.DROP_FOREIGN");
    }
  }

  /** A fresh slot for each of {@code keys}, in order, each with a new KWK, then {@code kept}. */
  private List<Slot> wrapSlots(
      List<KeyConfig> keys, List<Slot> kept, byte[] dek, DataSection data) {
    List<Slot> slots = new ArrayList<>();
    for (KeyConfig key : keys) {
      slots.add(wrapSlot(key, dek, data));
    }
    slots.addAll(kept);
    return slots;
  }

  /**
   * Hands an authenticated envelope's data key and its derived keys to {@code action}, wiping both
   * afterwards.
   */
  private static <T> T withDataKey(Unwrapped unwrapped, BiFunction<byte[], DataKeys, T> action) {
    return withDataKey(unwrapped.cipher(), unwrapped.selection(), action);
  }

  private static <T> T withDataKey(
      CheckedCipher cipher, Selection selection, BiFunction<byte[], DataKeys, T> action) {
    byte[] dek = selection.dek();
    try (DataKeys keys = selection.keys(cipher)) {
      return action.apply(dek, keys);
    } finally {
      Arrays.fill(dek, (byte) 0);
    }
  }

  /** Slots for keys not configured here: neither matching a configured key nor forbidden. */
  private List<Slot> foreignSlots(Header header) {
    return header.slots().stream()
        .filter(slot ->
            policy.matchSlot(slot.alg(), slot.kid()).isEmpty()
                && !policy.slotForbidden(slot.alg(), slot.kid()))
        .toList();
  }

  /**
   * Refuses to put an unsigned envelope onto a sealing key that requires signatures: it would not
   * open, and signing it here would launder it (spec section 9).
   */
  private void requireSignedOnto(SignatureSection signature, String operation) {
    if (signature instanceof SignatureSection.Absent && sealKeysRequireSignatures()) {
      throw new IllegalStateException(
          "unsigned envelope cannot be "
              + operation
              + " onto a key that requires signatures; attest it first");
    }
  }

  /**
   * How an operation that changes signed content signs it again: an unsigned envelope stays
   * unsigned; a signed one, whose signature has verified, is signed by the signing key of the
   * signer identity that owns its writer's sid. Re-signing never crosses identities.
   */
  private Signing resigning(SignatureSection signature, String operation) {
    if (!(signature instanceof SignatureSection.Present present)) {
      return (_, _, _, _) -> Footer.unsigned();
    }
    TrustedSigner signer =
        policy
            .identityOf(present.sid())
            .flatMap(policy::signingKeyOf)
            .orElseThrow(() ->
                new IllegalStateException(
                    "a signed envelope cannot be "
                        + operation
                        + " here: its writer is not a signer identity of this service"));
    return (dek, hash, data, ctxBytes) -> signWith(signer, dek, hash, data, ctxBytes);
  }

  /**
   * Opens every frame of an attached body in memory and verifies the signature after them, if any,
   * wiping the plaintext.
   */
  private void verifyBody(Unwrapped unwrapped, byte[] body) {
    try (BodyKeys keys = bodyKeys(unwrapped)) {
      Arrays.fill(
          FrameOpener.openAll(keys.params(), body, Long.MAX_VALUE, keys.trailer()), (byte) 0);
    }
  }

  /**
   * Opens every frame of {@code body}, wiping the plaintext. A body that ends with a signature to
   * check ({@code vouched}) is verified through it; otherwise {@code body} is the frames alone.
   */
  private void verifyAttested(
      CheckedCipher cipher,
      Selection selection,
      DataSection data,
      Optional<PendingSignature> vouched,
      byte[] body) {
    try (BodyKeys keys = bodyKeys(cipher, selection, data, vouched)) {
      Arrays.fill(
          FrameOpener.openAll(keys.params(), body, Long.MAX_VALUE, keys.trailer()), (byte) 0);
    }
  }

  /**
   * Streams a detached body past the frame opener, which authenticates every frame, the end of the
   * body and the signature after it, if any; the caller's stream is read but never closed.
   */
  private void verifyBody(Parsed header, InputStream body, Unwrapped unwrapped) {
    requireBodyOf(header, Containers.parseHeaderPrefix(body));
    byte[] chunk = new byte[DRAIN_CHUNK];
    try (InputStream frames = framing(new BorrowedStream(body), bodyKeys(unwrapped))) {
      int read;
      do {
        read = frames.read(chunk);
      } while (read >= 0);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    } finally {
      Arrays.fill(chunk, (byte) 0);
    }
  }

  /** The rewrap options, read once. */
  private record Choices(boolean dropForeign, boolean verifyBody) {

    static Choices of(RewrapOption... options) {
      List<RewrapOption> chosen = List.of(options);
      return new Choices(
          chosen.contains(RewrapOption.DROP_FOREIGN), chosen.contains(RewrapOption.VERIFY_BODY));
    }
  }

  /** Makes the signature section and trailer of an envelope being sealed, under its data key. */
  @FunctionalInterface
  private interface Signing {
    Footer sign(byte[] dek, JcaHash hash, DataSection data, byte[] ctxBytes);
  }

  /**
   * What a signature adds to an envelope being sealed: the header's signature section, and the
   * trailer that signs the frames, which owns a key derived from the data key.
   */
  private record Footer(SignatureSection section, TrailerSealer trailer) {

    static Footer unsigned() {
      return new Footer(new SignatureSection.Absent(), TrailerSealer.none());
    }
  }

  /** Hands the header and frame keys of an envelope being sealed to what writes its body. */
  @FunctionalInterface
  private interface Finish<T> {
    T apply(byte[] headerBytes, FrameParams params, TrailerSealer trailer);
  }

  /**
   * The keys that open a body: the frame parameters, and the opener of the trailer after the
   * frames. Closing wipes both.
   */
  private record BodyKeys(FrameParams params, TrailerOpener trailer) implements AutoCloseable {

    @Override
    public void close() {
      try (params) {
        trailer.close();
      }
    }
  }

  /**
   * Authenticates a parsed header: cipher enablement, slot selection and unwrap, header MAC,
   * commitment, then the signer allowlist and signature policy. The body is not read: a signature
   * covers the body, so the result carries it as pending, for whatever reads the body to verify
   * through {@link #bodyKeys}.
   *
   * <p>A signature naming a signer that is not configured here, is forbidden, whose configured
   * scheme is not the header's {@code sigAlg}, or whose {@code encSigLength} is not that scheme's
   * is refused before any slot is tried, so no backend is called for it (spec invariant 6). The
   * check after the MAC stays authoritative. Attest goes through {@link #unlock} directly:
   * replacing such a signature is its purpose.
   */
  private Unwrapped authenticate(Parsed parsed, Context ctx) {
    return authenticate(parsed, List.of(ctx), ANY_TRUSTED).unwrapped();
  }

  /**
   * As {@link #authenticate(Parsed, Context)}, under the first of {@code candidates} the header MAC
   * verifies under, and accepting only the writers {@code rule} accepts.
   *
   * <p>A writer the rule refuses is refused from the header alone, before any slot is tried,
   * exactly as an unknown signer is: a signature from an identity outside {@code WrittenBy}, and a
   * missing signature under {@code WrittenBy}. The slot is unwrapped once; then the header MAC is
   * checked under each candidate in order, skipping a candidate equal to an earlier one. Only a MAC
   * that does not verify falls through to the next candidate; a key service failure propagates from
   * slot selection, before any candidate is tried.
   */
  Authenticated authenticate(Parsed parsed, List<Context> candidates, WriterRule rule) {
    Header header = parsed.header();
    refuseFromHeader(header.signature(), rule);
    return unlock(
        parsed,
        candidates,
        (cipher, selection, ctxBytes, candidate) -> {
          Optional<PendingSignature> pending =
              pendingSignature(header, ctxBytes, cipher.suiteHash());
          Writer writer =
              pending
                  .<Writer>map(p ->
                      new Writer.Signed(
                          p.signer().identity(), p.section().sid(), p.section().sigAlg()))
                  .orElseGet(() -> unsigned(selection.key()));
          return new Authenticated(
              new Unwrapped(header, cipher, selection.copy(), writer, pending), candidate);
        });
  }

  /**
   * The refusals decidable from the header alone (spec invariant 6): a signer that is not
   * configured here, is forbidden or does not match its configured scheme; a signer outside the
   * rule's {@code WrittenBy}; no signature where the rule requires one. They reveal nothing the
   * bytes don't, so they happen before any backend call, all with the one refusal.
   */
  private void refuseFromHeader(SignatureSection signature, WriterRule rule) {
    boolean accepted =
        switch (signature) {
          case SignatureSection.Present present ->
              trustedSignerFor(present)
                  .filter(signer -> writes(rule, signer.identity()))
                  .isPresent();
          case SignatureSection.Absent _ -> !(rule instanceof WriterRule.WrittenBy);
        };
    if (!accepted) {
      throw new RefusedException();
    }
  }

  /** Whether a rule accepts a verified writer: an unsigned one only without {@code WrittenBy}. */
  private static boolean accepts(WriterRule rule, Writer writer) {
    return switch (writer) {
      case Writer.Signed signed -> writes(rule, signed.identity());
      case Writer.Unsigned _ -> !(rule instanceof WriterRule.WrittenBy);
    };
  }

  private static boolean writes(WriterRule rule, String identity) {
    return !(rule instanceof WriterRule.WrittenBy writtenBy)
        || writtenBy.identities().contains(identity);
  }

  /**
   * Every check of {@link #authenticate} but signature policy: cipher enablement, slot selection
   * and unwrap, header MAC, commitment. Hands the selection, which still holds the data key, to
   * {@code then}, and wipes it once {@code then} returns or throws.
   */
  private <T> T unlock(Parsed parsed, List<Context> candidates, Unlocked<T> then) {
    Header header = parsed.header();
    DataSection data = header.data();
    CheckedCipher cipher = policy.cipher(data.enc()).orElseThrow(RefusedException::new);
    requireHashLengths(cipher, header);
    try (Selection selection = selector.select(header)) {
      Match match;
      try (DataKeys keys = selection.keys(cipher)) {
        match = matchMac(keys, parsed, candidates);
        verifyCommit(keys, data);
      }
      return then.apply(cipher, selection, match.context().encoded(), match.candidate());
    }
  }

  /** The candidate context a header MAC verified under, and its index. */
  private record Match(int candidate, Context context) {}

  /**
   * Refuses a header whose {@code commit} or {@code hdrMac} is not exactly as long as the data
   * cipher's declared hash, before any slot is tried.
   */
  private static void requireHashLengths(CheckedCipher cipher, Header header) {
    int length = cipher.suiteHash().length();
    if (header.data().commit().length != length || header.hdrMac().length != length) {
      throw new RefusedException();
    }
  }

  /** What to do with a header whose MAC and commitment have verified, under its data key. */
  @FunctionalInterface
  private interface Unlocked<T> {
    T apply(CheckedCipher cipher, Selection selection, byte[] ctxBytes, int candidate);
  }

  /**
   * Builds everything but the body: a fresh DEK and nonce prefix, the data section, the signature
   * section and the trailer that will sign the frames, one slot per sealing key and the MACed
   * header. Hands the header bytes, the frame parameters and the trailer to {@code finish}, which
   * owns both from then on.
   */
  private <T> T sealWith(Context ctx, Signing signing, Finish<T> finish) {
    policy.requireSealing();
    byte[] dek = random(DEK_LENGTH);
    byte[] noncePrefix = random(NONCE_PREFIX_LENGTH);
    CheckedCipher cipher = policy.sealCipher();
    try (DataKeys keys =
        DataKeys.derive(dek, cipher.suiteHash(), cipher.id(), cipher.keyLength())) {
      var data =
          new DataSection(
              DATA_VERSION, cipher.id(), policy.frameSize(), noncePrefix, keys.commit());
      byte[] ctxBytes = ctx.encoded();
      Footer footer = signing.sign(dek, keys.hash(), data, ctxBytes);
      return Handoff.closingOnFailure(
          footer.trailer(),
          () -> {
            List<Slot> slots = wrapSlots(policy.sealKeys(), List.of(), dek, data);
            byte[] headerBytes = sealHeader(keys, data, slots, footer.section(), ctxBytes);
            return finish.apply(headerBytes, frameParams(cipher, keys, data), footer.trailer());
          });
    } finally {
      Arrays.fill(dek, (byte) 0);
    }
  }

  /**
   * The keys that open an authenticated envelope's body: its frame parameters and, for a signed
   * envelope, the opener that verifies the pending signature over the frames.
   */
  private BodyKeys bodyKeys(Unwrapped unwrapped) {
    return bodyKeys(
        unwrapped.cipher(),
        unwrapped.selection(),
        unwrapped.header().data(),
        unwrapped.signature());
  }

  private BodyKeys bodyKeys(
      CheckedCipher cipher,
      Selection selection,
      DataSection data,
      Optional<PendingSignature> signature) {
    FrameParams params = frameParams(cipher, selection, data);
    return Handoff.closingOnFailure(
        params, () -> new BodyKeys(params, trailerOpener(selection, signature)));
  }

  private TrailerOpener trailerOpener(Selection selection, Optional<PendingSignature> signature) {
    return signature
        .<TrailerOpener>map(pending -> {
          SignatureBox box = selection.signatureBox(pending.section(), pending.input().hash());
          return Handoff.closingOnFailure(
              box,
              () ->
                  new SignatureTrailer.Opener(
                      box,
                      pending.input(),
                      pending.signer().maxSignatureLength(),
                      (input, sig) -> verifies(pending.signer(), input, sig)));
        })
        .orElseGet(TrailerOpener::none);
  }

  private static FrameParams frameParams(
      CheckedCipher cipher, Selection selection, DataSection data) {
    try (DataKeys keys = selection.keys(cipher)) {
      return frameParams(cipher, keys, data);
    }
  }

  /** Builds frame parameters with their own copy of {@code encKey}; the caller closes them. */
  private static FrameParams frameParams(CheckedCipher cipher, DataKeys keys, DataSection data) {
    byte[] dataAad =
        FrameSealer.dataAAD(
            data.dataVersion(), data.enc(), data.frameSize(), data.noncePrefix(), data.commit());
    return keys.withEncKey(
        encKey -> new FrameParams(cipher, encKey, data.noncePrefix(), data.frameSize(), dataAad));
  }

  private static Opened<byte[]> asOpened(OpenResult result) {
    return new Opened<>(result.plaintext(), result.writer(), result.staleness(), result.openedBy());
  }

  /** Authenticates the header, then opens the body {@code bodyFor} gives under its keys. */
  private OpenResult opened(
      Parsed parsed,
      List<Context> candidates,
      WriterRule rule,
      long maxBytes,
      Function<BodyKeys, byte[]> bodyFor) {
    try (Authenticated authenticated = authenticate(parsed, candidates, rule);
        BodyKeys keys = bodyKeys(authenticated.unwrapped())) {
      Unwrapped unwrapped = authenticated.unwrapped();
      byte[] plaintext =
          FrameOpener.openAll(keys.params(), bodyFor.apply(keys), maxBytes, keys.trailer());
      // Once handed over, the array is the caller's, who owns it: it is zeroed here only if
      // something fails before then.
      boolean handedOver = false;
      try {
        var result =
            new OpenResult(
                plaintext,
                unwrapped.writer(),
                staleness(unwrapped, authenticated.candidate()),
                new OpenedBy(unwrapped.openedWith().name(), unwrapped.keyVersion()));
        handedOver = true;
        return result;
      } finally {
        if (!handedOver) {
          Arrays.fill(plaintext, (byte) 0);
        }
      }
    }
  }

  /**
   * How an authenticated envelope differs from current policy: nothing is measured under an
   * open-only policy; otherwise {@link StaleCheck}'s reasons, and {@code CONTEXT} when the header
   * authenticated only under a later candidate.
   */
  private Staleness staleness(Unwrapped unwrapped, int candidate) {
    if (policy.openOnly()) {
      return new Staleness.Unmeasured();
    }
    Staleness measured = StaleCheck.check(policy, unwrapped.header(), unwrapped.writer());
    if (candidate == 0) {
      return measured;
    }
    Set<Reason> reasons = EnumSet.of(Reason.CONTEXT);
    if (measured instanceof Staleness.Stale stale) {
      reasons.addAll(stale.reasons());
    }
    return new Staleness.Stale(reasons);
  }

  private static void require(Parsed parsed, Form form) {
    if (parsed.form() != form) {
      throw new RefusedException();
    }
  }

  /** A detached body must be one, and its {@code dataVersion} must be its header's (§6.1). */
  private static void requireBodyOf(Parsed header, Parsed body) {
    require(body, Form.DETACHED_BODY);
    if (body.dataVersion() != header.dataVersion()) {
      throw new RefusedException();
    }
  }

  /**
   * Reads the rest of {@code source}, refusing as soon as it is longer than {@code maxLength},
   * which is at most the largest array.
   */
  private static byte[] readBody(InputStream source, long maxLength) {
    byte[] body;
    try {
      body = source.readNBytes((int) maxLength + 1);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    if (body.length > maxLength) {
      throw new IllegalStateException("envelope exceeds maxBytes");
    }
    return body;
  }

  private byte[] random(int length) {
    byte[] bytes = new byte[length];
    entropy.nextBytes(bytes);
    return bytes;
  }

  private Footer sign(byte[] dek, JcaHash hash, DataSection data, byte[] ctxBytes) {
    return policy
        .sealSigner()
        .map(signer -> signWith(signer, dek, hash, data, ctxBytes))
        .orElseGet(Footer::unsigned);
  }

  /**
   * The signature section, with a fresh salt and the scheme's {@code encSigLength}, and the trailer
   * that signs the frames once they are written (spec section 9).
   */
  private Footer signWith(
      TrustedSigner signer, byte[] dek, JcaHash hash, DataSection data, byte[] ctxBytes) {
    byte[] salt = random(SIG_SALT_LENGTH);
    int max = signer.maxSignatureLength();
    var section =
        new SignatureSection.Present(
            signer.alg(), signer.sid(), salt, SignatureTrailer.encSigLength(max));
    var input = new SigInput(policy.deployment(), signer.alg(), signer.sid(), data, ctxBytes, hash);
    SignatureScheme.Signer signing = signer.signer().orElseThrow();
    var box = new SignatureBox(input.hash(), dek, salt, signer.alg(), signer.sid());
    TrailerSealer trailer =
        Handoff.closingOnFailure(
            box,
            () ->
                new SignatureTrailer.Sealer(
                    box, input, max, complete -> signature(signer, signing, complete)));
    return new Footer(section, trailer);
  }

  /** Signs a complete input; a scheme that fails or misbehaves is an error naming it. */
  private static byte[] signature(
      TrustedSigner signer, SignatureScheme.Signer signing, byte[] input) {
    byte[] sig =
        AddOns.onSeal(
            "signature scheme " + signer.alg() + " failed to sign", () -> signing.sign(input));
    if (sig == null || sig.length > signer.maxSignatureLength()) {
      throw new IllegalStateException(
          "signature scheme " + signer.alg() + " returned a signature of the wrong length");
    }
    return sig;
  }

  private Slot wrapSlot(KeyConfig key, byte[] dek, DataSection data) {
    KeyWrapper wrapper = algorithms.wrapper(key.alg()).orElseThrow();
    JcaHash hash = algorithms.wrapperHash(key.alg());
    byte[] slotId = SlotCrypto.slotId(HEADER_VERSION, data, key.alg(), key.kid());
    BindHash bind = SlotCrypto.bindHash(hash, slotId);
    NewKwk fresh =
        AddOns.onSeal(
            "key wrapper " + key.alg() + " failed to wrap",
            () -> wrapper.newKwk(policy.keyRef(key), bind));
    try (Kwk kwk = fresh.kwk()) {
      requireOwnFields(wrapper, key.alg(), fresh.fields());
      List<Field> fields = fields(fresh.fields());
      var draft = new Slot(key.alg(), key.kid(), fresh.keyVersion(), fields, new byte[EK_LENGTH]);
      byte[] aad = SlotCrypto.slotAad(slotId, fresh.keyVersion(), draft.fieldBytes());
      byte[] ek = SlotCrypto.wrap(hash, kwk, slotId, aad, dek);
      return new Slot(key.alg(), key.kid(), fresh.keyVersion(), fields, ek);
    }
  }

  /**
   * Checks a wrapper's new fields with its own {@code validateFields}: a cheap self-check against a
   * wrapper that writes slots it could not open. Any failure, even an undeclared checked one, is a
   * misbehaving wrapper.
   */
  private static void requireOwnFields(KeyWrapper wrapper, String alg, Fields fields) {
    try {
      wrapper.validateFields(fields);
    } catch (Exception _) {
      throw new IllegalStateException("key wrapper " + alg + " returned fields it does not accept");
    }
  }

  private static List<Field> fields(Fields fields) {
    return fields.names().stream().map(name -> new Field(name, fields.require(name))).toList();
  }

  private static byte[] sealHeader(
      DataKeys keys,
      DataSection data,
      List<Slot> slots,
      SignatureSection signature,
      byte[] ctxBytes) {
    var draft = new Header(HEADER_VERSION, data, slots, signature, new byte[keys.hash().length()]);
    byte[] hdrKey = keys.hdrKey();
    try {
      byte[] mac =
          HeaderMac.compute(keys.hash(), hdrKey, HEADER_VERSION, draft.bytesBeforeMac(), ctxBytes);
      return HeaderCodec.encode(new Header(HEADER_VERSION, data, slots, signature, mac));
    } finally {
      Arrays.fill(hdrKey, (byte) 0);
    }
  }

  /** The header bytes, as stored, without the trailing {@code bytes8(hdrMac)} field. */
  private static byte[] beforeMac(Parsed parsed) {
    byte[] headerBytes = parsed.headerBytes();
    return Arrays.copyOf(headerBytes, headerBytes.length - 1 - parsed.header().hdrMac().length);
  }

  /**
   * Finds the first candidate context the MAC over the header bytes, exactly as stored, verifies
   * under, comparing in constant time. A candidate equal to an earlier one is skipped: it would
   * repeat the same check.
   *
   * @throws RefusedException if it verifies under none
   */
  private static Match matchMac(DataKeys keys, Parsed parsed, List<Context> candidates) {
    Header header = parsed.header();
    byte[] beforeMac = beforeMac(parsed);
    byte[] hdrKey = keys.hdrKey();
    try {
      for (int i = 0; i < candidates.size(); i++) {
        Context candidate = candidates.get(i);
        if (!candidates.subList(0, i).contains(candidate)) {
          byte[] mac =
              HeaderMac.compute(
                  keys.hash(), hdrKey, header.headerVersion(), beforeMac, candidate.encoded());
          if (ConstantTime.equals(mac, header.hdrMac())) {
            return new Match(i, candidate);
          }
        }
      }
      throw new RefusedException();
    } finally {
      Arrays.fill(hdrKey, (byte) 0);
    }
  }

  /** Checks in constant time that the commitment belongs to this data key. */
  private static void verifyCommit(DataKeys keys, DataSection data) {
    byte[] commit = keys.commit();
    try {
      if (!ConstantTime.equals(commit, data.commit())) {
        throw new RefusedException();
      }
    } finally {
      Arrays.fill(commit, (byte) 0);
    }
  }

  /**
   * The signature to verify over the body, if any. Signature policy follows the key whose slot
   * opened the envelope: an unsigned envelope opens only under {@code OPTIONAL} ({@link
   * #unsigned}); a signature must come from a trusted, non-forbidden signer whose configured scheme
   * is the header's {@code sigAlg} and whose {@code encSigLength} is that scheme's, whatever the
   * key's policy, and must later decrypt under the DEK and verify over this deployment, data
   * section, context and body hash. The scheme always comes from configuration, never from the
   * header.
   */
  private Optional<PendingSignature> pendingSignature(Header header, byte[] ctx, JcaHash hash) {
    return switch (header.signature()) {
      case SignatureSection.Absent _ -> Optional.empty();
      case SignatureSection.Present present ->
          Optional.of(
              new PendingSignature(
                  trustedSignerFor(present).orElseThrow(RefusedException::new),
                  present,
                  new SigInput(
                      policy.deployment(),
                      present.sigAlg(),
                      present.sid(),
                      header.data(),
                      ctx,
                      hash)));
    };
  }

  /**
   * The signature an attest checks before it replaces it: one that names a trusted, non-forbidden
   * signer, checked exactly as {@link #pendingSignature} would, so one whose header {@code sigAlg}
   * or {@code encSigLength} is not that signer's configured scheme is refused. A signature from any
   * other signer, unknown or forbidden, is a retired signer's: it is dropped unread, and the
   * operator vouches for the envelope.
   */
  private Optional<PendingSignature> vouchedSignature(Header header, byte[] ctx, JcaHash hash) {
    return switch (header.signature()) {
      case SignatureSection.Absent _ -> Optional.empty();
      case SignatureSection.Present present ->
          policy.trustedSigner(present.sid()).isPresent()
              ? pendingSignature(header, ctx, hash)
              : Optional.empty();
    };
  }

  private Writer unsigned(KeyConfig openedWith) {
    if (policy.signaturesFor(openedWith) == SignaturePolicy.REQUIRED) {
      throw new RefusedException();
    }
    return new Writer.Unsigned();
  }

  /**
   * Returns the trusted, non-forbidden signer a signature section names, provided its configured
   * scheme is the header's {@code sigAlg} and {@code encSigLength} is exactly that scheme's: the
   * signature is padded to the scheme's maximum, so the length is fixed per scheme. Reads only the
   * header; the scheme always comes from configuration.
   */
  private Optional<TrustedSigner> trustedSignerFor(SignatureSection.Present present) {
    return policy
        .trustedSigner(present.sid())
        .filter(candidate -> candidate.alg().equals(present.sigAlg()))
        .filter(candidate ->
            present.encSigLength()
                == SignatureTrailer.encSigLength(candidate.maxSignatureLength()));
  }

  /**
   * Any exception from a scheme's verifier counts as a failed verification, including an undeclared
   * checked one: letting its type escape would be an oracle. The one exception is a {@link
   * ConfigurationException} that the scheme's argument-free {@code checkAvailable()} confirms: an
   * algorithm missing from this runtime, reported by a check that is given no envelope data. A
   * scheme that keeps the {@code SignatureScheme} retention contract therefore cannot turn an
   * envelope into a distinguishable error.
   */
  private boolean verifies(TrustedSigner signer, byte[] input, byte[] sig) {
    try {
      return signer.verifier().verify(input, sig);
    } catch (ConfigurationException _) {
      var scheme = algorithms.scheme(signer.alg()).orElseThrow();
      throw AddOns.confirmedUnavailable(scheme::checkAvailable)
          .<BullaException>map(Function.identity())
          .orElseGet(RefusedException::new);
    } catch (Exception _) {
      return false;
    }
  }
}
