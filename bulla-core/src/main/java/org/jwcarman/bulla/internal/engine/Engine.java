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
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Stream;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.BullaException;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Detached;
import org.jwcarman.bulla.DetachedSealing;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyState;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.Opened;
import org.jwcarman.bulla.RewrapOption;
import org.jwcarman.bulla.SignaturePolicy;
import org.jwcarman.bulla.Slots;
import org.jwcarman.bulla.Verify;
import org.jwcarman.bulla.Writer;
import org.jwcarman.bulla.internal.crypto.AddOns;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.crypto.ConstantTime;
import org.jwcarman.bulla.internal.crypto.DataKeys;
import org.jwcarman.bulla.internal.crypto.Entropy;
import org.jwcarman.bulla.internal.frame.FrameOpener;
import org.jwcarman.bulla.internal.frame.FrameParams;
import org.jwcarman.bulla.internal.frame.FrameSealer;
import org.jwcarman.bulla.internal.frame.FramingInputStream;
import org.jwcarman.bulla.internal.frame.FramingOutputStream;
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
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.Kwk;
import org.jwcarman.bulla.spi.NewKwk;

/**
 * Seals and opens envelopes, attached or detached, in memory or streamed, owning the order of
 * operations of spec section 6.4.
 *
 * <p>Seal: generate the DEK and nonce prefix; derive {@code encKey} and {@code commit}; sign if a
 * signer is configured; for each sealing key build {@code slotId}, call {@code newKwk(bindHash)},
 * build {@code slotAAD} from the returned key version and fields, wrap; serialize the header;
 * compute {@code hdrMac}; seal the frames.
 *
 * <p>Open: parse with limits; look up the cipher among the enabled ones; select a slot ({@code
 * recoverKwk}, unwrap); verify {@code hdrMac} with the caller's context; check {@code commit};
 * decrypt and verify the signature and apply signature policy; open the frames. No data cipher or
 * signature scheme code runs before the header MAC verifies: the cipher's lengths were read at
 * startup. Every failure is a bare {@link EnvelopeOpenException}, except that slot selection may
 * surface {@link KeyServiceUnavailableException} or {@link KeyUnusableException} when no slot
 * failed generically.
 *
 * <p>Every open path, streamed or not, authenticates the whole header before any frame is read: a
 * stream is returned only after the header MAC, commitment and signature policy pass, and holds no
 * secret but the frame key, which it owns and wipes on close.
 *
 * <p>Rewrap, re-context, reencrypt and resign authenticate exactly as open does before they change
 * anything: no backend is asked for a new key-wrapping key, and nothing is signed, until the header
 * MAC, commitment and signature policy have passed. Attest and migrate run an attest-open instead:
 * every check of an open, every frame included, except signature policy, which they replace. Their
 * own refusals (an operator error, not an open failure) are {@link IllegalStateException}s, raised
 * only after authentication when they depend on the envelope. Attest and migrate also refuse bad
 * arguments (a blank or multi-line reason, a migration target that is unknown, decrypt-only or
 * forbidden) with {@link IllegalArgumentException}s, before anything is parsed or any backend is
 * called.
 *
 * <p>Under an open-only policy every operation that produces an envelope (seal in each form,
 * rewrap, re-context, reencrypt, resign, attest and migrate) refuses with an {@link
 * IllegalStateException} before anything else happens, and an opened envelope has no staleness.
 *
 * <p>Stateless apart from immutable configuration, so one instance serves any number of threads.
 * Data keys and derived keys are wiped when no longer needed.
 */
public final class Engine {

  private static final int HEADER_VERSION = 1;
  private static final int DATA_VERSION = 1;
  private static final int DEK_LENGTH = 32;
  private static final int NONCE_PREFIX_LENGTH = 7;
  private static final int MAC_LENGTH = 32;
  private static final int EK_LENGTH = 48;
  private static final int BOX_TAG_LENGTH = 16;
  private static final int MAX_SLOTS = 8;
  private static final int DRAIN_CHUNK = 8192;
  private static final byte[] NO_BYTES = new byte[0];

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

  private byte[] sealAttached(byte[] plaintext, Context ctx, Signing signing) {
    return sealWith(
        ctx,
        signing,
        (headerBytes, params) -> {
          try (params) {
            return Containers.attached(headerBytes, FrameSealer.sealAll(params, plaintext));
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
  public Detached sealDetached(byte[] plaintext, Context ctx) {
    return sealWith(
        ctx,
        this::sign,
        (headerBytes, params) -> {
          try (params) {
            return new Detached(
                Containers.detachedHeader(headerBytes),
                Containers.detachedBody(DATA_VERSION, FrameSealer.sealAll(params, plaintext)));
          }
        });
  }

  /**
   * Starts sealing an attached envelope to {@code target}. The header is built now (every backend
   * call happens here) and written just before the first frame; the returned stream owns the frame
   * key and wipes it on close.
   *
   * @param target where the envelope goes; closed when the returned stream is closed, or at once if
   *     this throws
   * @param ctx the context to bind
   * @return the stream to write the value to
   * @throws KeyServiceUnavailableException if a sealing key's backend is unavailable
   * @throws KeyUnusableException if a sealing key is unusable
   */
  public OutputStream sealing(OutputStream target, Context ctx) {
    return Handoff.closingOnFailure(
        target,
        () ->
            sealWith(
                ctx,
                this::sign,
                (headerBytes, params) ->
                    framing(target, params, Containers.attached(headerBytes, NO_BYTES))));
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
    return Handoff.closingOnFailure(
        bodyTarget,
        () ->
            sealWith(
                ctx,
                this::sign,
                (headerBytes, params) ->
                    new DetachedSealing(
                        Containers.detachedHeader(headerBytes),
                        framing(bodyTarget, params, Containers.detachedBodyPrefix(DATA_VERSION)))));
  }

  /**
   * Opens and fully verifies an attached envelope.
   *
   * @param envelope the envelope bytes
   * @param ctx the context it was sealed with
   * @return the verified result
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope
   * @throws KeyServiceUnavailableException if no slot failed generically and the last slot tried
   *     was unavailable
   * @throws KeyUnusableException if no slot failed generically and the last slot tried was unusable
   */
  public Opened open(byte[] envelope, Context ctx) {
    Parsed parsed = Containers.parse(envelope);
    require(parsed, Form.ATTACHED);
    return opened(parsed, Arrays.copyOfRange(envelope, parsed.bodyOffset(), envelope.length), ctx);
  }

  /**
   * Opens and fully verifies a detached envelope. Both parts are checked structurally, including
   * that the body's {@code dataVersion} is the header's, before any backend call.
   *
   * @param header the detached header
   * @param body the detached body
   * @param ctx the context it was sealed with
   * @return the verified result
   * @throws EnvelopeOpenException for any malformed, unauthentic, mismatched or refused envelope
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   */
  public Opened openDetached(byte[] header, byte[] body, Context ctx) {
    Parsed parsedHeader = Containers.parse(header);
    require(parsedHeader, Form.DETACHED_HEADER);
    Parsed parsedBody = Containers.parse(body);
    requireBodyOf(parsedHeader, parsedBody);
    return opened(
        parsedHeader, Arrays.copyOfRange(body, parsedBody.bodyOffset(), body.length), ctx);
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
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused header
   * @throws UncheckedIOException if reading the header fails
   */
  public InputStream opening(InputStream source, Context ctx) {
    return Handoff.closingOnFailure(
        source,
        () -> {
          Parsed parsed = Containers.parseHeaderPrefix(source);
          require(parsed, Form.ATTACHED);
          return framing(source, frameParams(parsed, ctx));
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
   * @throws EnvelopeOpenException for any malformed, unauthentic, mismatched or refused envelope
   * @throws UncheckedIOException if reading the body's prefix fails
   */
  public InputStream openingDetached(byte[] header, InputStream body, Context ctx) {
    return Handoff.closingOnFailure(
        body,
        () -> {
          Parsed parsedHeader = Containers.parse(header);
          require(parsedHeader, Form.DETACHED_HEADER);
          requireBodyOf(parsedHeader, Containers.parseHeaderPrefix(body));
          return framing(body, frameParams(parsedHeader, ctx));
        });
  }

  /** Builds an opening stream that owns {@code params}, wiping them if it cannot be built. */
  private static InputStream framing(InputStream source, FrameParams params) {
    return Handoff.closingOnFailure(params, () -> new FramingInputStream(source, params));
  }

  /** Builds a sealing stream that owns {@code params}, wiping them if it cannot be built. */
  private static OutputStream framing(OutputStream target, FrameParams params, byte[] preamble) {
    return Handoff.closingOnFailure(
        params, () -> new FramingOutputStream(target, params, preamble));
  }

  /**
   * Reads a whole attached envelope from {@code source}, verifies all of it and only then returns
   * the plaintext. {@code source} is read up to the end of the envelope, or less: reading stops as
   * soon as the body is certainly too long or a read fails. It is never closed.
   *
   * @param source the envelope
   * @param ctx the context it was sealed with
   * @param maxBytes the largest plaintext accepted, never more than the largest array
   * @return the plaintext
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope
   * @throws IllegalStateException if the plaintext would exceed {@code maxBytes}
   * @throws UncheckedIOException if reading fails
   */
  public byte[] openVerified(InputStream source, Context ctx, long maxBytes) {
    Parsed parsed = Containers.parseHeaderPrefix(source);
    require(parsed, Form.ATTACHED);
    try (FrameParams params = frameParams(parsed, ctx)) {
      byte[] body = readBody(source, FrameOpener.maxBodyLength(params, maxBytes));
      return FrameOpener.openAll(params, body, maxBytes);
    }
  }

  /**
   * Rewraps an attached envelope onto the current sealing keys (spec section 10). The header is
   * authenticated as on open, and with {@link Verify#BODY} every frame too, before any backend is
   * asked for a new key-wrapping key. The new key section is a fresh slot for each sealing key, in
   * order, then the foreign slots (keys not configured here) unchanged and in header order, unless
   * {@link Slots#DROP_FOREIGN}; slots for other configured keys, decrypt-only and forbidden keys
   * are dropped. The data key, data section, signature section and body are kept byte for byte;
   * only the header MAC is recomputed, under the same context.
   *
   * @param envelope the attached envelope
   * @param ctx the context it was sealed with
   * @param options {@link Slots#DROP_FOREIGN} and {@link Verify#BODY}
   * @return the rewrapped envelope
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope
   * @throws IllegalStateException if an unsigned envelope would go onto a key that requires
   *     signatures, or the result would have more than eight slots
   */
  public byte[] rewrap(byte[] envelope, Context ctx, Set<? extends RewrapOption> options) {
    policy.requireSealing();
    Parsed parsed = Containers.parse(envelope);
    require(parsed, Form.ATTACHED);
    byte[] frames = Arrays.copyOfRange(envelope, parsed.bodyOffset(), envelope.length);
    byte[] header =
        rewrapped(parsed, ctx, Choices.of(options), unwrapped -> verifyFrames(unwrapped, frames));
    return Containers.attached(header, frames);
  }

  /**
   * As {@link #rewrap}, for a detached header; the body is not read.
   *
   * @param header the detached header
   * @param ctx the context it was sealed with
   * @param options {@link Slots#DROP_FOREIGN}
   * @return the rewrapped detached header
   */
  public byte[] rewrapHeader(byte[] header, Context ctx, Set<Slots> options) {
    return rewrapHeader(header, InputStream.nullInputStream(), ctx, options);
  }

  /**
   * As {@link #rewrap}, for a detached header. With {@link Verify#BODY} the body is checked to
   * belong to the header and every frame is authenticated as it streams past, before anything is
   * rewrapped; otherwise it is never read. It is never closed.
   *
   * @param header the detached header
   * @param body the detached body
   * @param ctx the context it was sealed with
   * @param options {@link Slots#DROP_FOREIGN} and {@link Verify#BODY}
   * @return the rewrapped detached header
   * @throws UncheckedIOException if reading the body fails
   */
  public byte[] rewrapHeader(
      byte[] header, InputStream body, Context ctx, Set<? extends RewrapOption> options) {
    policy.requireSealing();
    Parsed parsed = Containers.parse(header);
    require(parsed, Form.DETACHED_HEADER);
    return Containers.detachedHeader(
        rewrapped(
            parsed, ctx, Choices.of(options), unwrapped -> verifyBody(parsed, body, unwrapped)));
  }

  /**
   * Re-contexts an attached envelope (spec sections 9 and 10): authenticates the header under
   * {@code oldCtx}, then reseals it under {@code newCtx}. Every slot, the data section and the body
   * are kept byte for byte, so no backend is called. A signed envelope is re-signed over {@code
   * newCtx} by the current seal signer with a fresh salt; an unsigned one stays unsigned.
   *
   * @param envelope the attached envelope
   * @param oldCtx the context it was sealed with
   * @param newCtx the context to bind
   * @return the re-contexted envelope
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope
   * @throws IllegalStateException if the envelope is signed and no seal signer is configured
   */
  public byte[] recontext(byte[] envelope, Context oldCtx, Context newCtx) {
    policy.requireSealing();
    return resealed(envelope, oldCtx, newCtx, signature -> resigning(signature, "re-contexted"));
  }

  /**
   * Re-signs an attached envelope with the current seal signer (spec section 9), for planned signer
   * or algorithm rotation. The header is authenticated exactly as on open, so the existing
   * signature must verify under a trusted, non-forbidden signer; the body is not read. Every slot,
   * the data section and the body are kept byte for byte, so no backend is called; the new
   * signature, under a fresh salt, covers the same data section and context, and the header MAC is
   * recomputed.
   *
   * @param envelope the attached envelope
   * @param ctx the context it was sealed with
   * @return the re-signed envelope
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope, including one
   *     whose signature does not verify under a trusted, non-forbidden signer
   * @throws IllegalStateException if the envelope is unsigned, or no seal signer is configured
   */
  public byte[] resign(byte[] envelope, Context ctx) {
    policy.requireSealing();
    return resealed(
        envelope,
        ctx,
        ctx,
        signature -> {
          if (signature instanceof SignatureSection.Absent) {
            throw new IllegalStateException(
                "an unsigned envelope cannot be re-signed; use attest or migrate");
          }
          return resigning(signature, "re-signed");
        });
  }

  /**
   * Authenticates an attached envelope under {@code authCtx}, then reseals its header under {@code
   * newCtx} with every slot and the data section unchanged and the signature section that {@code
   * signingFor} decides, which may refuse. Only the header changes; the body is kept as it is.
   */
  private byte[] resealed(
      byte[] envelope,
      Context authCtx,
      Context newCtx,
      Function<SignatureSection, Signing> signingFor) {
    Parsed parsed = Containers.parse(envelope);
    require(parsed, Form.ATTACHED);
    byte[] frames = Arrays.copyOfRange(envelope, parsed.bodyOffset(), envelope.length);
    byte[] ctxBytes = newCtx.encoded();
    try (Unwrapped unwrapped = authenticate(parsed, authCtx)) {
      Header header = unwrapped.header();
      DataSection data = header.data();
      Signing signing = signingFor.apply(header.signature());
      byte[] headerBytes =
          withDataKey(
              unwrapped,
              (dek, keys) ->
                  sealHeader(
                      keys, data, header.slots(), signing.sign(dek, data, ctxBytes), ctxBytes));
      return Containers.attached(headerBytes, frames);
    }
  }

  /**
   * Attests an attached envelope (spec section 9): signs it with the current seal signer, asserting
   * a provenance the operator established out of band. It runs an attest-open first: every check of
   * an open (cipher, allowlist, slot unwrap, header MAC under {@code ctx}, commitment, every frame)
   * except signature policy, the thing being replaced, so the existing signature section, absent or
   * from any signer, is authenticated by the MAC but never verified or trusted. Every slot, the
   * data section and the body are kept byte for byte; the new signature has a fresh salt and the
   * header MAC is recomputed. One audit record is logged, only on success.
   *
   * @param envelope the attached envelope
   * @param ctx the context it was sealed with
   * @param reason why its provenance is trusted, recorded in the audit log
   * @return the attested envelope
   * @throws EnvelopeOpenException for any malformed or unauthentic envelope, or a wrong context
   * @throws IllegalArgumentException if the reason is blank or not a single line
   * @throws IllegalStateException if no seal signer is configured, or the audit logger does not
   *     record {@code INFO}
   */
  public byte[] attest(byte[] envelope, Context ctx, String reason) {
    policy.requireSealing();
    AuditLog.requireReason(reason);
    audit.requireRecording();
    TrustedSigner signer = attestingSigner("attested");
    return attested(
        envelope,
        ctx,
        signer,
        header -> (_, _) -> header.slots(),
        (in, out) -> audit.attested(signer.sid(), in, out, reason));
  }

  /**
   * Migrates an attached envelope (spec section 9): an attest and a rewrap in one step, with {@code
   * targetKeyName} added to the sealing keys for this call. After the attest-open, the slots are
   * rebuilt as a rewrap would build them (a fresh slot for each sealing key and then the target,
   * and the slots for keys not configured here, unchanged), the envelope is signed by the current
   * seal signer and one audit record is logged. The data section and the body are kept byte for
   * byte.
   *
   * @param envelope the attached envelope
   * @param ctx the context it was sealed with
   * @param targetKeyName the configured key to move it onto
   * @param reason why its provenance is trusted, recorded in the audit log
   * @return the migrated envelope
   * @throws EnvelopeOpenException for any malformed or unauthentic envelope, or a wrong context
   * @throws IllegalArgumentException if the reason is blank or not a single line, or the target is
   *     not a configured, active, non-forbidden key
   * @throws IllegalStateException if no seal signer is configured, the audit logger does not record
   *     {@code INFO}, or the result would have more than eight slots
   */
  public byte[] migrate(byte[] envelope, Context ctx, String targetKeyName, String reason) {
    policy.requireSealing();
    AuditLog.requireReason(reason);
    audit.requireRecording();
    TrustedSigner signer = attestingSigner("migrated");
    KeyConfig target = migrationTarget(targetKeyName);
    List<KeyConfig> onto =
        policy.sealKeys().contains(target)
            ? policy.sealKeys()
            : Stream.concat(policy.sealKeys().stream(), Stream.of(target)).toList();
    return attested(
        envelope,
        ctx,
        signer,
        header -> {
          List<Slot> kept = foreignSlots(header);
          requireRoom(onto.size() + kept.size(), "migrated", "; attest it, then rewrap it");
          return (dek, data) -> wrapSlots(onto, kept, dek, data);
        },
        (in, out) -> audit.migrated(signer.sid(), target.kid(), in, out, reason));
  }

  /** The seal signer that attests, or a refusal before anything else happens. */
  private TrustedSigner attestingSigner(String operation) {
    return policy
        .sealSigner()
        .orElseThrow(() ->
            new IllegalStateException(
                "an envelope cannot be " + operation + " without a seal signer"));
  }

  /** The key a migration moves onto: configured, active and not forbidden. */
  private KeyConfig migrationTarget(String name) {
    KeyConfig key =
        policy
            .key(name)
            .orElseThrow(
                () -> new IllegalArgumentException("no key named '" + name + "' is configured"));
    if (key.state() == KeyState.DECRYPT_ONLY) {
      throw new IllegalArgumentException(
          "key '" + name + "' is decrypt-only and cannot be migrated onto");
    }
    if (policy.slotForbidden(key.alg(), key.kid())) {
      throw new IllegalArgumentException(
          "key '" + name + "' is forbidden and cannot be migrated onto");
    }
    return key;
  }

  /**
   * Attest-opens an attached envelope, then builds its new header: the slots {@code planFor}
   * decides (it may refuse, after authentication and before any new key is made), a new signature
   * by {@code signer} and a new MAC, all under the same data key and context. Once the new envelope
   * is built, hands {@code onAttested} the attested and the new header, each without its MAC.
   */
  private byte[] attested(
      byte[] envelope,
      Context ctx,
      TrustedSigner signer,
      Function<Header, SlotPlan> planFor,
      BiConsumer<byte[], byte[]> onAttested) {
    Parsed parsed = Containers.parse(envelope);
    require(parsed, Form.ATTACHED);
    byte[] headerBytes = parsed.headerBytes();
    byte[] frames = Arrays.copyOfRange(envelope, parsed.bodyOffset(), envelope.length);
    byte[] attested =
        unlock(
            parsed,
            ctx,
            (cipher, selection, ctxBytes) -> {
              Header header = parsed.header();
              DataSection data = header.data();
              verifyFrames(cipher, selection, data, frames);
              SlotPlan plan = planFor.apply(header);
              return withDataKey(
                  cipher,
                  selection,
                  (dek, keys) ->
                      sealHeader(
                          keys,
                          data,
                          plan.slots(dek, data),
                          signWith(signer, dek, data, ctxBytes),
                          ctxBytes));
            });
    onAttested.accept(beforeMac(headerBytes), beforeMac(attested));
    return Containers.attached(attested, frames);
  }

  /** Builds the slots of a header being resealed, under its data key. */
  @FunctionalInterface
  private interface SlotPlan {
    List<Slot> slots(byte[] dek, DataSection data);
  }

  /**
   * Re-encrypts an attached envelope under the current policy (spec sections 9 and 10): a full,
   * verified open, then a seal of the same plaintext with a new data key and nonce prefix, the
   * current cipher, frame size and sealing keys. A signed envelope is re-signed by the current seal
   * signer; an unsigned one stays unsigned. Every refusal happens before the body is decrypted.
   *
   * @param envelope the attached envelope
   * @param ctx the context it was sealed with
   * @param options {@link Slots#DROP_FOREIGN}
   * @return the re-encrypted envelope
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope
   * @throws IllegalStateException if foreign slots would be lost without {@link
   *     Slots#DROP_FOREIGN}, an unsigned envelope would go onto a key that requires signatures, or
   *     a signed envelope has no seal signer to re-sign it
   */
  public byte[] reencrypt(byte[] envelope, Context ctx, Set<Slots> options) {
    policy.requireSealing();
    boolean dropForeign = options.stream().anyMatch(Slots.DROP_FOREIGN::equals);
    Parsed parsed = Containers.parse(envelope);
    require(parsed, Form.ATTACHED);
    byte[] frames = Arrays.copyOfRange(envelope, parsed.bodyOffset(), envelope.length);
    Signing signing;
    byte[] plaintext;
    try (Unwrapped unwrapped = authenticate(parsed, ctx)) {
      Header header = unwrapped.header();
      if (!dropForeign && !foreignSlots(header).isEmpty()) {
        throw new IllegalStateException(
            "the envelope has slots for keys not configured here, which a new data key would lose;"
                + " pass Slots.DROP_FOREIGN to drop them");
      }
      requireSignedOnto(header.signature(), "reencrypted");
      signing = resigning(header.signature(), "reencrypted");
      try (FrameParams params = frameParams(unwrapped)) {
        plaintext = FrameOpener.openAll(params, frames, Long.MAX_VALUE);
      }
    }
    try {
      return sealAttached(plaintext, ctx, signing);
    } finally {
      Arrays.fill(plaintext, (byte) 0);
    }
  }

  /**
   * Authenticates, applies the rewrap refusals, then builds the new header: fresh slots for the
   * sealing keys, then the kept foreign slots, the signature section unchanged, a new MAC.
   */
  private byte[] rewrapped(
      Parsed parsed, Context ctx, Choices choices, Consumer<Unwrapped> bodyCheck) {
    byte[] ctxBytes = ctx.encoded();
    try (Unwrapped unwrapped = authenticate(parsed, ctx)) {
      if (choices.verifyBody()) {
        bodyCheck.accept(unwrapped);
      }
      Header header = unwrapped.header();
      List<Slot> kept = choices.dropForeign() ? List.of() : foreignSlots(header);
      requireSignedOnto(header.signature(), "rewrapped");
      requireRoom(
          policy.sealKeys().size() + kept.size(),
          "rewrapped",
          "; drop the slots for keys not configured here");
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

  /** Refuses a rebuilt key section of more than eight slots, with a hint at the way out. */
  private static void requireRoom(int slotCount, String operation, String hint) {
    if (slotCount > MAX_SLOTS) {
      throw new IllegalStateException(
          "the "
              + operation
              + " envelope would have "
              + slotCount
              + " slots, more than "
              + MAX_SLOTS
              + hint
              + " with Slots.DROP_FOREIGN");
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
    try (DataKeys keys = selection.keys(cipher.id(), cipher.keyLength())) {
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
    if (signature instanceof SignatureSection.Absent
        && policy.sealKeys().stream()
            .anyMatch(key -> policy.signaturesFor(key) == SignaturePolicy.REQUIRED)) {
      throw new IllegalStateException(
          "unsigned envelope cannot be "
              + operation
              + " onto a key that requires signatures; use attest or migrate");
    }
  }

  /**
   * How an operation that changes signed content signs it again: an unsigned envelope stays
   * unsigned; a signed one, whose signature has verified, is signed by the current seal signer.
   */
  private Signing resigning(SignatureSection signature, String operation) {
    if (signature instanceof SignatureSection.Absent) {
      return (_, _, _) -> new SignatureSection.Absent();
    }
    TrustedSigner signer =
        policy
            .sealSigner()
            .orElseThrow(() ->
                new IllegalStateException(
                    "a signed envelope cannot be " + operation + " without a seal signer"));
    return (dek, data, ctxBytes) -> signWith(signer, dek, data, ctxBytes);
  }

  /** Opens every frame of an attached body in memory, wiping the plaintext. */
  private static void verifyFrames(Unwrapped unwrapped, byte[] frames) {
    verifyFrames(unwrapped.cipher(), unwrapped.selection(), unwrapped.header().data(), frames);
  }

  private static void verifyFrames(
      CheckedCipher cipher, Selection selection, DataSection data, byte[] frames) {
    try (FrameParams params = frameParams(cipher, selection, data)) {
      Arrays.fill(FrameOpener.openAll(params, frames, Long.MAX_VALUE), (byte) 0);
    }
  }

  /**
   * Streams a detached body past the frame opener, which authenticates every frame and the end of
   * the body; the caller's stream is read but never closed.
   */
  private static void verifyBody(Parsed header, InputStream body, Unwrapped unwrapped) {
    requireBodyOf(header, Containers.parseHeaderPrefix(body));
    byte[] chunk = new byte[DRAIN_CHUNK];
    try (InputStream frames = framing(new BorrowedStream(body), frameParams(unwrapped))) {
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

  /**
   * The rewrap options, read once: a snapshot of a set the caller might change, and safe for any
   * set, including a sorted one whose {@code contains} would fail on an option of the other type.
   */
  private record Choices(boolean dropForeign, boolean verifyBody) {

    static Choices of(Set<? extends RewrapOption> options) {
      return new Choices(
          options.stream().anyMatch(Slots.DROP_FOREIGN::equals),
          options.stream().anyMatch(Verify.BODY::equals));
    }
  }

  /** Makes the signature section of a header being sealed, under its data key. */
  @FunctionalInterface
  private interface Signing {
    SignatureSection sign(byte[] dek, DataSection data, byte[] ctxBytes);
  }

  /**
   * Authenticates a parsed header: cipher enablement, slot selection and unwrap, header MAC,
   * commitment, then signature and signature policy. The body is not read.
   *
   * <p>A signature naming a signer that is not configured here, is forbidden, or whose configured
   * scheme is not the header's {@code sigAlg} is refused before any slot is tried, so no backend is
   * called for it (spec invariant 6). The check after the MAC stays authoritative. Attest and
   * migrate go through {@link #unlock} directly: replacing such a signature is their purpose.
   */
  Unwrapped authenticate(Parsed parsed, Context ctx) {
    Header header = parsed.header();
    if (header.signature() instanceof SignatureSection.Present present
        && trustedSignerFor(present).isEmpty()) {
      throw new EnvelopeOpenException();
    }
    return unlock(
        parsed,
        ctx,
        (cipher, selection, ctxBytes) -> {
          Writer writer = verifySignature(selection, header, ctxBytes);
          return new Unwrapped(header, cipher, selection.copy(), writer);
        });
  }

  /**
   * Every check of {@link #authenticate} but signature policy: cipher enablement, slot selection
   * and unwrap, header MAC, commitment. Hands the selection, which still holds the data key, to
   * {@code then}, and wipes it once {@code then} returns or throws.
   */
  private <T> T unlock(Parsed parsed, Context ctx, Unlocked<T> then) {
    Header header = parsed.header();
    DataSection data = header.data();
    CheckedCipher cipher = policy.cipher(data.enc()).orElseThrow(EnvelopeOpenException::new);
    byte[] ctxBytes = ctx.encoded();
    try (Selection selection = selector.select(header)) {
      try (DataKeys keys = selection.keys(cipher.id(), cipher.keyLength())) {
        verifyMac(keys, header, parsed.headerBytes(), ctxBytes);
        verifyCommit(keys, data);
      }
      return then.apply(cipher, selection, ctxBytes);
    }
  }

  /** What to do with a header whose MAC and commitment have verified, under its data key. */
  @FunctionalInterface
  private interface Unlocked<T> {
    T apply(CheckedCipher cipher, Selection selection, byte[] ctxBytes);
  }

  /**
   * Builds everything but the frames: a fresh DEK and nonce prefix, the data section, the
   * signature, one slot per sealing key and the MACed header. Hands the header bytes and the frame
   * parameters to {@code finish}, which owns the parameters from then on.
   */
  private <T> T sealWith(Context ctx, Signing signing, BiFunction<byte[], FrameParams, T> finish) {
    policy.requireSealing();
    byte[] dek = random(DEK_LENGTH);
    byte[] noncePrefix = random(NONCE_PREFIX_LENGTH);
    CheckedCipher cipher = policy.sealCipher();
    try (DataKeys keys = DataKeys.derive(dek, cipher.id(), cipher.keyLength())) {
      var data =
          new DataSection(
              DATA_VERSION, cipher.id(), policy.frameSize(), noncePrefix, keys.commit());
      byte[] ctxBytes = ctx.encoded();
      SignatureSection signature = signing.sign(dek, data, ctxBytes);
      List<Slot> slots = new ArrayList<>();
      for (KeyConfig key : policy.sealKeys()) {
        slots.add(wrapSlot(key, dek, data));
      }
      byte[] headerBytes = sealHeader(keys, data, slots, signature, ctxBytes);
      return finish.apply(headerBytes, frameParams(cipher, keys, data));
    } finally {
      Arrays.fill(dek, (byte) 0);
    }
  }

  /** Authenticates the header, then keeps only the frame key: the DEK is wiped before returning. */
  private FrameParams frameParams(Parsed parsed, Context ctx) {
    try (Unwrapped unwrapped = authenticate(parsed, ctx)) {
      return frameParams(unwrapped);
    }
  }

  private static FrameParams frameParams(Unwrapped unwrapped) {
    return frameParams(unwrapped.cipher(), unwrapped.selection(), unwrapped.header().data());
  }

  private static FrameParams frameParams(
      CheckedCipher cipher, Selection selection, DataSection data) {
    try (DataKeys keys = selection.keys(cipher.id(), cipher.keyLength())) {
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

  private Opened opened(Parsed parsed, byte[] frames, Context ctx) {
    try (Unwrapped unwrapped = authenticate(parsed, ctx);
        FrameParams params = frameParams(unwrapped)) {
      byte[] plaintext = FrameOpener.openAll(params, frames, Long.MAX_VALUE);
      try {
        return new Opened(
            plaintext,
            unwrapped.writer(),
            unwrapped.openedWith().name(),
            unwrapped.keyVersion(),
            policy.openOnly()
                ? null
                : StaleCheck.check(policy, unwrapped.header(), unwrapped.writer()));
      } finally {
        Arrays.fill(plaintext, (byte) 0);
      }
    }
  }

  private static void require(Parsed parsed, Form form) {
    if (parsed.form() != form) {
      throw new EnvelopeOpenException();
    }
  }

  /** A detached body must be one, and its {@code dataVersion} must be its header's (§6.1). */
  private static void requireBodyOf(Parsed header, Parsed body) {
    require(body, Form.DETACHED_BODY);
    if (body.dataVersion() != header.dataVersion()) {
      throw new EnvelopeOpenException();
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

  private SignatureSection sign(byte[] dek, DataSection data, byte[] ctxBytes) {
    return policy
        .sealSigner()
        .<SignatureSection>map(signer -> signWith(signer, dek, data, ctxBytes))
        .orElseGet(SignatureSection.Absent::new);
  }

  private SignatureSection.Present signWith(
      TrustedSigner signer, byte[] dek, DataSection data, byte[] ctxBytes) {
    byte[] input = SigInput.build(policy.deployment(), signer.alg(), signer.sid(), data, ctxBytes);
    var signing = signer.signer().orElseThrow();
    byte[] sig =
        AddOns.onSeal(
            "signature scheme " + signer.alg() + " failed to sign", () -> signing.sign(input));
    if (sig == null || sig.length > signer.maxSignatureLength()) {
      throw new IllegalStateException(
          "signature scheme " + signer.alg() + " returned a signature of the wrong length");
    }
    try {
      return SignatureBox.seal(dek, signer.alg(), signer.sid(), sig, entropy);
    } finally {
      Arrays.fill(sig, (byte) 0);
    }
  }

  private Slot wrapSlot(KeyConfig key, byte[] dek, DataSection data) {
    KeyWrapper wrapper = algorithms.wrapper(key.alg()).orElseThrow();
    byte[] slotId = SlotCrypto.slotId(HEADER_VERSION, data, key.alg(), key.kid());
    NewKwk fresh =
        AddOns.onSeal(
            "key wrapper " + key.alg() + " failed to wrap",
            () -> wrapper.newKwk(SlotSelector.keyRef(key), SlotCrypto.bindHash(slotId)));
    try (Kwk kwk = fresh.kwk()) {
      requireOwnFields(wrapper, key.alg(), fresh.fields());
      List<Field> fields = fields(fresh.fields());
      var draft = new Slot(key.alg(), key.kid(), fresh.keyVersion(), fields, new byte[EK_LENGTH]);
      byte[] aad = SlotCrypto.slotAad(slotId, fresh.keyVersion(), draft.fieldBytes());
      byte[] ek = SlotCrypto.wrap(kwk, slotId, aad, dek);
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
    var draft = new Header(HEADER_VERSION, data, slots, signature, new byte[MAC_LENGTH]);
    byte[] hdrKey = keys.hdrKey();
    try {
      byte[] mac = HeaderMac.compute(hdrKey, HEADER_VERSION, draft.bytesBeforeMac(), ctxBytes);
      return HeaderCodec.encode(new Header(HEADER_VERSION, data, slots, signature, mac));
    } finally {
      Arrays.fill(hdrKey, (byte) 0);
    }
  }

  /** The header bytes, as stored, without the trailing MAC. */
  private static byte[] beforeMac(byte[] headerBytes) {
    return Arrays.copyOf(headerBytes, headerBytes.length - MAC_LENGTH);
  }

  /** Verifies the MAC over the header bytes exactly as stored, in constant time. */
  private static void verifyMac(DataKeys keys, Header header, byte[] headerBytes, byte[] ctx) {
    byte[] beforeMac = beforeMac(headerBytes);
    byte[] hdrKey = keys.hdrKey();
    try {
      HeaderMac.verify(hdrKey, header.headerVersion(), beforeMac, ctx, header.hdrMac());
    } finally {
      Arrays.fill(hdrKey, (byte) 0);
    }
  }

  /** Checks in constant time that the commitment belongs to this data key. */
  private static void verifyCommit(DataKeys keys, DataSection data) {
    byte[] commit = keys.commit();
    try {
      if (!ConstantTime.equals(commit, data.commit())) {
        throw new EnvelopeOpenException();
      }
    } finally {
      Arrays.fill(commit, (byte) 0);
    }
  }

  /**
   * Applies signature policy, which follows the key whose slot opened the envelope: an unsigned
   * envelope opens only under {@code OPTIONAL}; a signature must come from a trusted, non-forbidden
   * signer whose configured scheme is the header's {@code sigAlg}, fit that scheme's length limit,
   * decrypt under the DEK and verify over this deployment, data section and context, whatever the
   * key's policy. The scheme always comes from configuration, never from the header.
   */
  private Writer verifySignature(Selection selection, Header header, byte[] ctx) {
    return switch (header.signature()) {
      case SignatureSection.Absent _ -> unsigned(selection.key());
      case SignatureSection.Present present -> verified(present, header.data(), selection, ctx);
    };
  }

  private Writer unsigned(KeyConfig openedWith) {
    if (policy.signaturesFor(openedWith) == SignaturePolicy.REQUIRED) {
      throw new EnvelopeOpenException();
    }
    return new Writer.Unsigned();
  }

  private Writer verified(
      SignatureSection.Present present, DataSection data, Selection selection, byte[] ctx) {
    TrustedSigner signer = trustedSignerFor(present).orElseThrow(EnvelopeOpenException::new);
    byte[] sig = selection.openSignature(present);
    try {
      byte[] input =
          SigInput.build(policy.deployment(), present.sigAlg(), present.sid(), data, ctx);
      if (!verifies(signer, input, sig)) {
        throw new EnvelopeOpenException();
      }
    } finally {
      Arrays.fill(sig, (byte) 0);
    }
    return new Writer.Signed(present.sid(), present.sigAlg());
  }

  /**
   * Returns the trusted, non-forbidden signer a signature section names, provided its configured
   * scheme is the header's {@code sigAlg} and the encrypted signature fits that scheme's limit.
   * Reads only the header; the scheme always comes from configuration.
   */
  private Optional<TrustedSigner> trustedSignerFor(SignatureSection.Present present) {
    return policy
        .trustedSigner(present.sid())
        .filter(candidate -> candidate.alg().equals(present.sigAlg()))
        .filter(candidate ->
            present.encSig().length <= candidate.maxSignatureLength() + BOX_TAG_LENGTH);
  }

  /**
   * Any exception from a scheme's verifier counts as a failed verification, including an undeclared
   * checked one: letting its type escape would be an oracle. The one exception is a {@link
   * BullaConfigurationException} that the scheme's argument-free {@code checkAvailable()} confirms:
   * an algorithm missing from this runtime, reported by a check that is given no envelope data. A
   * scheme that keeps the {@code SignatureScheme} retention contract therefore cannot turn an
   * envelope into a distinguishable error.
   */
  private boolean verifies(TrustedSigner signer, byte[] input, byte[] sig) {
    try {
      return signer.verifier().verify(input, sig);
    } catch (BullaConfigurationException _) {
      var scheme = algorithms.scheme(signer.alg()).orElseThrow();
      throw AddOns.confirmedUnavailable(scheme::checkAvailable)
          .<BullaException>map(Function.identity())
          .orElseGet(EnvelopeOpenException::new);
    } catch (Exception _) {
      return false;
    }
  }
}
