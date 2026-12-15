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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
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
import java.util.function.BiFunction;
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
import org.jwcarman.bulla.OpenedBy;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.RefreshOption;
import org.jwcarman.bulla.RefreshOutcome;
import org.jwcarman.bulla.RefusedException;
import org.jwcarman.bulla.SealingStream;
import org.jwcarman.bulla.SignaturePolicy;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.Staleness.Reason;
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
 * <p>A refresh authenticates the header exactly as open does (slot unwrap, header MAC, commitment,
 * signature policy) and plans its fixes from it before it changes anything. Whatever rewrites a
 * body, in memory or streamed, goes through one streaming pipeline ({@link BodyRewrite}): the new
 * header is written first, then each old frame once it authenticates (copied, or decrypted and
 * sealed again), and at the end the old signature is verified and the writer rule applied before
 * the signature that ends the new body is written. A streamed refresh decides {@code Current} and
 * {@code Blocked} from the header, writes nothing for them, and still reads and verifies the whole
 * body and applies the writer rule before answering, as in memory; when a fix applies, a body that
 * does not verify or a writer the rule refuses throws at the end, after output was written, which
 * the caller discards. An in-memory refresh verifies the whole body and applies the writer rule
 * first, so no backend is asked for a new key-wrapping key, and nothing is signed, for a value that
 * fails. A detached header refreshed without its body carries the signature over unread, and leaves
 * a rewrap that must verify it first undone. What a refresh can't fix is reported as remaining; a
 * writer the rule refuses is thrown as {@link WriterNotAccepted}, once the writer is verified.
 * Endorse runs an endorse-open instead: every check of an open, every frame included, except
 * signature policy, which it replaces; it refuses a blank or multi-line reason with an {@link
 * IllegalArgumentException} before anything is parsed or any backend is called.
 *
 * <p>Under an open-only policy every operation that produces an envelope (seal in each form,
 * refresh and endorse) refuses with an {@link IllegalStateException} before anything else happens,
 * and an opened envelope has no staleness.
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
   * Seals a value under the current policy, signed as {@code signAs} says.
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
      case SignAs.Identity(var name) -> {
        TrustedSigner signer = signerIdentity(name);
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
   * Seals a value into a detached header and body, signed as {@code signAs} says.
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
   * Starts sealing an attached envelope to {@code target}, signed as {@code signAs} says. The
   * header is built now (every backend call happens here) and written just before the first frame;
   * the returned stream owns the frame key and wipes it on finish or close, and only finish
   * completes the envelope.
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
   * Starts sealing a detached envelope, signed as {@code signAs} says: the header is returned at
   * once, the body is streamed to {@code bodyTarget}.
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
   * Opens and fully verifies an attached envelope that may have been sealed under any of {@code
   * candidates}, accepting only the writers {@code rule} accepts. The slot is unwrapped once and
   * the header MAC checked under each candidate in order, skipping one equal to an earlier one; a
   * value that authenticates only under a later candidate is stale with {@code CONTEXT}. A writer
   * {@code rule} refuses is not refused from the header: it is checked once everything has
   * authenticated, so the writer named is the verified one, and is then signalled with {@link
   * WriterNotAccepted}, which {@code Binding} turns into a {@code RejectedWriterException}.
   *
   * @param envelope the envelope bytes
   * @param candidates the contexts to try, the current one first
   * @param rule the writers to accept
   * @return the verified result, whose plaintext the caller owns
   * @throws RefusedException for any malformed, unauthentic or refused envelope, or one that
   *     authenticates under no candidate
   * @throws KeyServiceUnavailableException if no slot failed generically and the last slot tried
   *     was unavailable
   * @throws KeyUnusableException if no slot failed generically and the last slot tried was unusable
   */
  public OpenResult open(byte[] envelope, List<Context> candidates, WriterRule rule) {
    Parsed parsed = Containers.parse(envelope);
    require(parsed, Form.ATTACHED);
    byte[] body = Arrays.copyOfRange(envelope, parsed.bodyOffset(), envelope.length);
    return opened(parsed, candidates, rule, Long.MAX_VALUE, _ -> body);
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
   * stream of its plaintext, released frame by frame; nothing is returned unless the header
   * authenticates, and truncation and trailing bytes surface from the last read. Candidate contexts
   * work as {@link #open(byte[], List, WriterRule)} does them: the slot is unwrapped once, and the
   * header MAC is checked under each candidate in order, skipping one equal to an earlier one. The
   * writer rule does not: the signature is only verified at the end of the stream, so a writer the
   * rule refuses is refused generically from the header, before any slot is tried, and is never
   * named.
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
          framing(source, bodyKeys(unwrapped)), unwrapped.provenance(), staleness, openedBy);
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
   * the result, under candidate contexts and a writer rule as {@link #open(byte[], List,
   * WriterRule)} does. {@code source} is read up to the end of the envelope, or less: reading stops
   * as soon as the body is certainly too long or a read fails. It is never closed.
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
   * Endorses an attached envelope (spec "Endorse"): signs it as the signer identity {@code
   * identity}, asserting a provenance the operator established out of band. As {@link
   * #endorse(InputStream, OutputStream, List, String, String, String)}, in memory: nothing is
   * returned unless the whole envelope verified.
   *
   * @param envelope the attached envelope
   * @param candidates the contexts it may have been sealed under, in order
   * @param identity the signer identity of this service to sign as
   * @param label the kind's purpose, or {@code raw}, for the audit record
   * @param reason why the value is endorsed, recorded in the audit log
   * @return the endorsed envelope
   * @throws RefusedException for any malformed or unauthentic envelope, one that authenticates
   *     under no candidate, or a signature from a trusted, non-forbidden signer that is not of its
   *     configured scheme or does not verify over the body
   * @throws IllegalArgumentException if the reason is blank or not a single line
   * @throws ConfigurationException if the audit logger does not record {@code INFO}
   * @throws IllegalStateException if this engine is open-only, or {@code identity} is no signer
   *     identity here
   */
  public byte[] endorse(
      byte[] envelope, List<Context> candidates, String identity, String label, String reason) {
    var out = new ByteArrayOutputStream(envelope.length);
    try {
      endorse(new ByteArrayInputStream(envelope), out, candidates, identity, label, reason);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    return out.toByteArray();
  }

  /**
   * Endorses an attached envelope read from {@code envelope}, writing the endorsed envelope to
   * {@code out} (spec "Endorse"): signs it as the signer identity {@code identity}, asserting a
   * provenance the operator established out of band. It runs an endorse-open under the first of
   * {@code candidates} the header MAC verifies under (the context it is then sealed under again, so
   * a value found under a previous context stays under it): every check of an open (cipher, slot
   * unwrap, header MAC, commitment, every frame) except signature policy, the thing being replaced.
   * An existing signature is checked before it is replaced when its signer is configured here and
   * neither the signer nor its algorithm is forbidden: it must name that signer's configured scheme
   * and length and verify over the body as it stands, so a body a reader swapped in under a trusted
   * writer's header is refused, not re-signed. A signature from a retired signer, one that is
   * unknown here or forbidden, is dropped unread. Every slot, the data section and the frames are
   * kept byte for byte; the new signature has a fresh salt and the header MAC is recomputed. The
   * writer rule of the kind is not applied: an endorse takes responsibility for whatever the value
   * is.
   *
   * <p>The new header is built first (a new signature is set up under the data key) and written
   * before the body is proven, then each frame once it authenticates; the new signature is written
   * only once the old one has verified. A failure at the end (an existing signature that does not
   * verify) therefore throws after output was written, and the caller must discard it. Memory is
   * bounded by the format, whatever the body's size. Neither stream is closed.
   *
   * <p>One audit record is logged, only on success, holding {@code label}, the new signature's sid,
   * who the value was signed by before ({@code identity/sid}, {@code unsigned} or {@code dropped
   * unread}), digests of the header before and after, and the reason.
   *
   * @param envelope the attached envelope; read to its end, never closed
   * @param out where the endorsed envelope goes; never closed
   * @param candidates the contexts it may have been sealed under, in order
   * @param identity the signer identity of this service to sign as
   * @param label the kind's purpose, or {@code raw}, for the audit record
   * @param reason why the value is endorsed, recorded in the audit log
   * @return the endorsed envelope's header, in its stored form
   * @throws RefusedException for any malformed or unauthentic envelope, one that authenticates
   *     under no candidate, or a signature from a trusted, non-forbidden signer that is not of its
   *     configured scheme or does not verify over the body; possibly after output was written
   * @throws IllegalArgumentException if the reason is blank or not a single line
   * @throws ConfigurationException if the audit logger does not record {@code INFO}
   * @throws IllegalStateException if this engine is open-only, or {@code identity} is no signer
   *     identity here
   * @throws IOException if reading or writing fails
   */
  public byte[] endorse(
      InputStream envelope,
      OutputStream out,
      List<Context> candidates,
      String identity,
      String label,
      String reason)
      throws IOException {
    policy.requireSealing();
    AuditLog.requireReason(reason);
    audit.requireRecording();
    TrustedSigner signer = signerIdentity(identity);
    Parsed parsed = headerOf(envelope);
    require(parsed, Form.ATTACHED);
    byte[] headerBytes;
    try (Endorsing endorsing = endorsing(parsed, candidates, signer)) {
      headerBytes = endorsing.headerBytes();
      out.write(Containers.attached(headerBytes, NO_BYTES));
      BodyRewrite.resign(
          envelope,
          out,
          endorsing.old().params(),
          endorsing.old().trailer(),
          endorsing.signature(),
          () -> {});
    }
    byte[] stored = Containers.detachedHeader(headerBytes);
    audit.endorsed(
        label,
        signer.sid(),
        previousWriter(parsed.header().signature()),
        beforeMac(parsed),
        beforeMac(Containers.parse(stored)),
        reason);
    return stored;
  }

  /** The signer identity of this service named {@code identity}, with its signing key. */
  private TrustedSigner signerIdentity(String identity) {
    return policy
        .signingKeyOf(identity)
        .orElseThrow(() ->
            new IllegalStateException(
                "'" + identity + "' is not a signer identity of this service"));
  }

  /** Who an endorsed value was signed by: a trusted signer's {@code identity/sid}, or nobody. */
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
   * What an endorse writes, with the keys it streams the body under: the new header (the same slots
   * and data section, a new signature section and MAC), the old frame keys with the opener that
   * checks the existing signature (or skips one dropped unread), and the new signature.
   */
  private record Endorsing(byte[] headerBytes, BodyKeys old, TrailerSealer signature)
      implements AutoCloseable {

    @Override
    public void close() {
      try (old) {
        signature.close();
      }
    }
  }

  /**
   * Endorse-opens a header (every check of an open but signature policy) and prepares its endorse
   * under the same data key and context; the data key is wiped before this returns.
   */
  private Endorsing endorsing(Parsed parsed, List<Context> candidates, TrustedSigner signer) {
    Header header = parsed.header();
    DataSection data = header.data();
    return unlock(
        parsed,
        candidates,
        (cipher, selection, ctxBytes, _) -> {
          Optional<PendingSignature> checked =
              endorsedSignature(header, ctxBytes, cipher.suiteHash());
          FrameParams params = frameParams(cipher, selection, data);
          BodyKeys old =
              Handoff.closingOnFailure(
                  params,
                  () ->
                      new BodyKeys(
                          params,
                          checked.isPresent()
                              ? trailerOpener(selection, checked)
                              : unread(header.signature())));
          return Handoff.closingOnFailure(
              old,
              () ->
                  withDataKey(
                      cipher,
                      selection,
                      (dek, keys) -> {
                        Footer footer = signWith(signer, dek, keys.hash(), data, ctxBytes);
                        return Handoff.closingOnFailure(
                            footer.trailer(),
                            () ->
                                new Endorsing(
                                    sealHeader(
                                        keys, data, header.slots(), footer.section(), ctxBytes),
                                    old,
                                    footer.trailer()));
                      }));
        });
  }

  /** Skips a signature an endorse drops unread; nothing for an unsigned body. */
  private static TrailerOpener unread(SignatureSection signature) {
    return switch (signature) {
      case SignatureSection.Absent _ -> TrailerOpener.none();
      case SignatureSection.Present present -> BodyRewrite.unread(present.encSigLength());
    };
  }

  /**
   * Brings an attached envelope up to the current seal policy as far as this service can, in one
   * pass (spec "Refreshing"), in memory:
   *
   * <ol>
   *   <li>authenticates under the first of {@code candidates} the header MAC verifies under,
   *       accepting any trusted writer, and unsigned values per the opening key's signature policy;
   *       then opens every frame and verifies the signature over them;
   *   <li>only then applies {@code rule}: a writer it doesn't accept throws {@link
   *       WriterNotAccepted}, and nothing is applied: no backend is asked for a new key and nothing
   *       is signed;
   *   <li>takes the stale reasons ({@code CONTEXT} when a previous candidate matched, {@code
   *       SLOT_SET} with {@link RefreshOption#ALWAYS_REWRAP}); none is {@code Current};
   *   <li>plans the fixes ({@link RefreshPlan}) and, if any applies, writes the result through the
   *       same streaming pipeline as {@link #refresh(InputStream, OutputStream, List, WriterRule,
   *       Set)};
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
   * @return what the refresh did; a replacement is the whole new envelope
   * @throws RefusedException for any malformed, unauthentic or refused envelope
   * @throws WriterNotAccepted if the envelope verified in full but {@code rule} does not accept its
   *     writer; nothing was applied
   * @throws IllegalStateException if this engine is open-only, or (a bug) the result's staleness is
   *     not what the plan left
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   */
  public RefreshOutcome<byte[]> refresh(
      byte[] envelope, List<Context> candidates, WriterRule rule, Set<RefreshOption> options) {
    policy.requireSealing();
    Parsed parsed = Containers.parse(envelope);
    require(parsed, Form.ATTACHED);
    int offset = parsed.bodyOffset();
    int length = envelope.length - offset;
    try (Authenticated authenticated = authenticate(parsed, candidates, ANY_TRUSTED)) {
      Unwrapped unwrapped = authenticated.unwrapped();
      // In memory the whole body is at hand, so it is verified, and the writer rule applied,
      // before anything else, as an open would; the pipeline then checks it again as it streams.
      drain(new ByteArrayInputStream(envelope, offset, length), unwrapped);
      requireAccepted(rule, unwrapped.provenance());
      var out = new ByteArrayOutputStream(envelope.length);
      var streams =
          new Streams(new ByteArrayInputStream(envelope, offset, length), false, out, true);
      RefreshOutcome<byte[]> outcome =
          rewritten(authenticated, parsed, candidates, rule, options, streams, true);
      return outcome instanceof RefreshOutcome.Replaced<byte[]>(var _, var remaining)
          ? new RefreshOutcome.Replaced<>(out.toByteArray(), remaining)
          : outcome;
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /**
   * As {@link #refresh(byte[], List, WriterRule, Set)}, streamed: reads an attached envelope from
   * {@code envelope} and, only for {@code Replaced}, writes the new envelope to {@code out}.
   *
   * <p>The header is read and authenticated, and the fixes planned from it, before any body byte is
   * read. For {@code Current} and {@code Blocked} nothing is written, but the answer means what it
   * means in memory: the rest of the body is read, every frame authenticated, the signature
   * verified and {@code rule} applied before it is returned, so a forged body or a writer {@code
   * rule} refuses throws even when nothing needed fixing. A check that reads no body is {@link
   * #refreshHeader(byte[], List, WriterRule, Set)}, which applies only header fixes and checks no
   * writer. When a fix applies, the new header is built first (which may ask the key service for
   * new key-wrapping keys and set up a new signature) before the body is proven, and written first,
   * then the body streams through: each old frame is authenticated before anything derived from it
   * is written (copied unchanged for a rewrap, a move or a re-sign; decrypted and sealed again for
   * a re-encrypt); at the end the old signature is decrypted and verified, {@code rule} is applied,
   * and only then is the signature that ends the new body written (the old one for a rewrap, a new
   * one otherwise). A failure at the end, a signature that does not verify ({@link
   * RefusedException}) or a writer {@code rule} does not accept ({@link WriterNotAccepted}),
   * therefore throws after output was written: the caller must discard it. The final frame is held
   * back until those checks pass. Memory is bounded by the format, whatever the body's size.
   * Neither stream is closed.
   *
   * <p>Since new slots are written before the signature is proven, a value signed under a key that
   * requires signatures is never rewrapped here when a sealing key accepts unsigned values: a
   * forger who can make a slot for the first key could strip the signature under the second. That
   * rewrap remains with {@code NeedsBody}; only the in-memory {@link #refresh(byte[], List,
   * WriterRule, Set)}, which proves the whole body first, moves such a value.
   *
   * @param envelope the attached envelope; read to its end, never closed
   * @param out where the new envelope goes, for {@code Replaced} only; never closed
   * @param candidates the contexts to try, the current one first
   * @param rule the writers the kind accepts, applied at the end of the body
   * @param options the refresh options
   * @return what the refresh did; a replacement is the new header, in its stored form
   * @throws RefusedException for any malformed, unauthentic or refused envelope; after output was
   *     written if a fix applied
   * @throws WriterNotAccepted if the envelope verified in full but {@code rule} does not accept its
   *     writer; after output was written if a fix applied
   * @throws IllegalStateException if this engine is open-only, or (a bug) the result's staleness is
   *     not what the plan left
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IOException if reading or writing fails
   */
  public RefreshOutcome<byte[]> refresh(
      InputStream envelope,
      OutputStream out,
      List<Context> candidates,
      WriterRule rule,
      Set<RefreshOption> options)
      throws IOException {
    policy.requireSealing();
    Parsed parsed = headerOf(envelope);
    require(parsed, Form.ATTACHED);
    try (Authenticated authenticated = authenticate(parsed, candidates, ANY_TRUSTED)) {
      return rewritten(
          authenticated,
          parsed,
          candidates,
          rule,
          options,
          new Streams(envelope, false, out, true),
          false);
    }
  }

  /**
   * As {@link #refresh(InputStream, OutputStream, List, WriterRule, Set)}, for a header stored
   * apart from its body: reads the body from {@code body} and, only for {@code Replaced}, writes
   * the new body to {@code bodyOut}, in its stored form. Every fix applies, as for a whole envelope
   * but one, and the body is always read to its end and verified, as there: a value signed under a
   * key that requires signatures is not rewrapped onto a sealing key that accepts unsigned values
   * (that remains with {@code NeedsBody}; the in-memory refresh does it). A failure at the end of a
   * fix throws after output was written, which the caller must discard.
   *
   * @param header the stored header
   * @param body the body: its stored form, which must belong to the header, or, with {@code
   *     rawBody}, the rest of a whole envelope whose header was just read off it; read to its end,
   *     never closed
   * @param rawBody whether {@code body} is the raw rest of a whole envelope
   * @param bodyOut where the new body goes, for {@code Replaced} only; never closed
   * @param candidates the contexts to try, the current one first
   * @param rule the writers the kind accepts, applied at the end of the body
   * @param options the refresh options
   * @return what the refresh did; a replacement is the new header, in its stored form
   * @throws RefusedException for any malformed, unauthentic or refused header, or a body that is
   *     not the header's or does not verify; after output was written if a fix applied
   * @throws WriterNotAccepted if the value verified in full but {@code rule} does not accept its
   *     writer; after output was written if a fix applied
   * @throws IllegalStateException if this engine is open-only, or (a bug) the result's staleness is
   *     not what the plan left
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IOException if reading or writing fails
   */
  public RefreshOutcome<byte[]> refreshBody(
      byte[] header,
      InputStream body,
      boolean rawBody,
      OutputStream bodyOut,
      List<Context> candidates,
      WriterRule rule,
      Set<RefreshOption> options)
      throws IOException {
    policy.requireSealing();
    Parsed parsed = Containers.parse(header);
    require(parsed, Form.DETACHED_HEADER);
    try (Authenticated authenticated = authenticate(parsed, candidates, ANY_TRUSTED)) {
      return rewritten(
          authenticated,
          parsed,
          candidates,
          rule,
          options,
          new Streams(body, !rawBody, bodyOut, false),
          false);
    }
  }

  /**
   * Where a body being refreshed comes from and where the new one goes.
   *
   * @param in the old body
   * @param storedBody whether {@code in} starts with a stored body's prefix, to check against the
   *     header, rather than with the first frame
   * @param out where the new body goes
   * @param envelope whether the new header goes first, making a whole envelope, rather than a
   *     stored body's prefix
   */
  private record Streams(InputStream in, boolean storedBody, OutputStream out, boolean envelope) {

    /**
     * Returns the old body from its first frame, having checked a stored body's prefix.
     *
     * @throws RefusedException if a stored body does not belong to the header
     */
    InputStream frames(Parsed header) throws IOException {
      if (storedBody) {
        requireBodyOf(header, headerOf(in));
      }
      return in;
    }

    /**
     * Writes what precedes the new frames: the new header, or a stored body's prefix with the new
     * header's {@code dataVersion}.
     */
    void begin(byte[] headerBytes, int dataVersion) throws IOException {
      out.write(
          envelope
              ? Containers.attached(headerBytes, NO_BYTES)
              : Containers.detachedBodyPrefix(dataVersion));
    }
  }

  /**
   * Plans the refresh of an authenticated value whose body is at hand and, if a fix applies, writes
   * the new header (or a stored body's prefix) and streams the new body. Returns the new header in
   * its stored form. When nothing applies, the body is still read to its end and verified, and the
   * writer rule applied, unless {@code bodyVerified} says that was already done; nothing is
   * written.
   */
  private RefreshOutcome<byte[]> rewritten(
      Authenticated authenticated,
      Parsed parsed,
      List<Context> candidates,
      WriterRule rule,
      Set<RefreshOption> options,
      Streams streams,
      boolean bodyVerified)
      throws IOException {
    Unwrapped unwrapped = authenticated.unwrapped();
    // A streamed rewrap writes its new slots before the old signature is proven. When a sealing key
    // accepts unsigned values and the opening key requires signatures, that would hand a forger's
    // data key a slot to strip the signature under (see mustVerifyBody): such a rewrap needs the
    // body proven first, which only the in-memory refresh does.
    boolean bodyRequired = !bodyVerified && mustVerifyBody(unwrapped);
    return switch (decide(unwrapped, authenticated.candidate(), options, false, bodyRequired)) {
      case Decision.Settled(var outcome) -> {
        // Nothing is written, but the answer means what it means in memory: the whole body is
        // authenticated, the signature verified and the writer rule applied before it is given.
        if (!bodyVerified) {
          verifyFrames(streams.frames(parsed), unwrapped);
          requireAccepted(rule, unwrapped.provenance());
        }
        yield outcome;
      }
      case Decision.Planned planned -> {
        InputStream frames = streams.frames(parsed);
        Runnable atEnd = () -> requireAccepted(rule, unwrapped.provenance());
        byte[] headerBytes =
            planned.plan().reencrypt()
                ? reencrypted(authenticated, planned, candidates, frames, streams, atEnd)
                : copied(authenticated, planned, candidates, frames, streams, atEnd);
        yield new RefreshOutcome.Replaced<>(
            Containers.detachedHeader(headerBytes), planned.plan().remaining());
      }
    };
  }

  /**
   * A refresh that keeps the frames (a rewrap, a move, a re-sign): builds the new header, then
   * copies each frame once it authenticates, ending with the old signature or a new one.
   */
  private byte[] copied(
      Authenticated authenticated,
      Decision.Planned planned,
      List<Context> candidates,
      InputStream frames,
      Streams streams,
      Runnable atEnd)
      throws IOException {
    Unwrapped unwrapped = authenticated.unwrapped();
    try (Rebuilt rebuilt = rebuilt(unwrapped, planned, planned.target(candidates));
        BodyKeys old = bodyKeys(unwrapped)) {
      recheck(rebuilt.headerBytes(), planned.after(unwrapped.provenance()), planned);
      // The new header and every key the body needs are built: the data key is wiped now, not
      // after the body has streamed.
      authenticated.close();
      streams.begin(rebuilt.headerBytes(), unwrapped.header().data().dataVersion());
      if (rebuilt.signature().isPresent()) {
        BodyRewrite.resign(
            frames, streams.out(), old.params(), old.trailer(), rebuilt.signature().get(), atEnd);
      } else {
        BodyRewrite.carry(frames, streams.out(), old.params(), old.trailer(), atEnd);
      }
      return rebuilt.headerBytes();
    }
  }

  /**
   * A re-encrypt: seals a new header under a new data key and the first candidate's context, then
   * decrypts each old frame once it authenticates and seals its plaintext again, signed by the
   * writer's owning identity if the value was signed.
   */
  private byte[] reencrypted(
      Authenticated authenticated,
      Decision.Planned planned,
      List<Context> candidates,
      InputStream frames,
      Streams streams,
      Runnable atEnd)
      throws IOException {
    Unwrapped unwrapped = authenticated.unwrapped();
    Provenance writer = unwrapped.provenance();
    try (BodyKeys old = bodyKeys(unwrapped);
        Fresh fresh =
            sealWith(candidates.getFirst(), resigningAs(writer, planned.owner()), Fresh::new)) {
      recheck(fresh.headerBytes(), planned.after(writer), planned);
      // Every key the body needs is built: the old data key is wiped now.
      authenticated.close();
      streams.begin(fresh.headerBytes(), DATA_VERSION);
      BodyRewrite.reencrypt(
          frames,
          streams.out(),
          old.params(),
          old.trailer(),
          fresh.params(),
          fresh.trailer(),
          atEnd);
      return fresh.headerBytes();
    }
  }

  /** A newly sealed header, with the keys its body is sealed under. Closing wipes them. */
  private record Fresh(byte[] headerBytes, FrameParams params, TrailerSealer trailer)
      implements AutoCloseable {

    @Override
    public void close() {
      try (params) {
        trailer.close();
      }
    }
  }

  /**
   * As {@link #refresh}, for a detached header (spec "Refreshing a detached header"). The result is
   * always a detached header, and the body is never rewritten, so a fix that changes the body (a
   * re-encrypt, a re-sign, the move of a signed value) is {@code NeedsBody}; a signed value under a
   * previous context is rewrapped under that context.
   *
   * <p>Without the body, the signature can't be verified, so {@code rule} isn't checked and nothing
   * is ever refused for its writer: a rewrap carries the signature section over unchanged and
   * unverified, for every reader to check on open, and a rewrap that must verify the body first
   * ({@link #mustVerifyBody}) is {@code NeedsBody}. An unsigned value's move changes only the
   * header MAC, so it applies.
   *
   * <p>{@link #refreshHeader(byte[], InputStream, List, WriterRule, Set)} reads the body too.
   *
   * @param header the detached header
   * @param candidates the contexts to try, the current one first
   * @param rule the writers the kind accepts, applied only with the body
   * @param options the refresh options
   * @return what the refresh did, the value a detached header
   * @throws RefusedException for any malformed, unauthentic or refused header
   * @throws IllegalStateException if this engine is open-only, or (a bug) the result's staleness is
   *     not what the plan left
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   */
  public RefreshOutcome<byte[]> refreshHeader(
      byte[] header, List<Context> candidates, WriterRule rule, Set<RefreshOption> options) {
    return refreshDetached(header, new Body.HeaderOnly(), candidates, rule, options);
  }

  /**
   * As {@link #refreshHeader(byte[], List, WriterRule, Set)}, reading the body: it is checked to
   * belong to the header and every frame and the signature after them are verified as it streams
   * past, before anything else; then {@code rule} is applied as for attached envelopes, and every
   * rewrap applies. The body is read to its end and never closed.
   *
   * @param header the detached header
   * @param body the detached body
   * @param candidates the contexts to try, the current one first
   * @param rule the writers the kind accepts
   * @param options the refresh options
   * @return what the refresh did, the value a detached header
   * @throws RefusedException for any malformed, unauthentic or refused header, or a body that does
   *     not belong to it or does not verify
   * @throws WriterNotAccepted if the body verified but {@code rule} does not accept its writer;
   *     nothing was applied
   * @throws IllegalStateException if this engine is open-only, or (a bug) the result's staleness is
   *     not what the plan left
   * @throws UncheckedIOException if reading the body fails
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   */
  public RefreshOutcome<byte[]> refreshHeader(
      byte[] header,
      InputStream body,
      List<Context> candidates,
      WriterRule rule,
      Set<RefreshOption> options) {
    return refreshDetached(header, new Body.WithBody(body), candidates, rule, options);
  }

  private RefreshOutcome<byte[]> refreshDetached(
      byte[] header,
      Body body,
      List<Context> candidates,
      WriterRule rule,
      Set<RefreshOption> options) {
    policy.requireSealing();
    Parsed parsed = Containers.parse(header);
    require(parsed, Form.DETACHED_HEADER);
    try (Authenticated authenticated = authenticate(parsed, candidates, ANY_TRUSTED)) {
      Unwrapped unwrapped = authenticated.unwrapped();
      if (body instanceof Body.WithBody(InputStream stream)) {
        verifyBody(parsed, stream, unwrapped);
        requireAccepted(rule, unwrapped.provenance());
      }
      boolean bodyRequired = body instanceof Body.HeaderOnly && mustVerifyBody(unwrapped);
      return switch (decide(unwrapped, authenticated.candidate(), options, true, bodyRequired)) {
        case Decision.Settled(var outcome) -> outcome;
        case Decision.Planned planned -> {
          if (planned.plan().reencrypt() || planned.plan().resign()) {
            throw new IllegalStateException("a header refresh never rewrites the body");
          }
          try (Rebuilt rebuilt = rebuilt(unwrapped, planned, planned.target(candidates))) {
            recheck(rebuilt.headerBytes(), unwrapped.provenance(), planned);
            yield new RefreshOutcome.Replaced<>(
                Containers.detachedHeader(rebuilt.headerBytes()), planned.plan().remaining());
          }
        }
      };
    }
  }

  /** What a header refresh holds of a value's body, which it never rewrites. */
  private sealed interface Body {

    /** A detached header refreshed alone: its body was never passed, so nothing verified it. */
    record HeaderOnly() implements Body {}

    /**
     * A detached header refreshed with its body, which is verified (and read past) before anything
     * else.
     */
    record WithBody(InputStream stream) implements Body {}
  }

  /** Whether a refresh changes anything, and if so what. */
  private sealed interface Decision {

    /** Nothing applies: the value is {@code Current}, or {@code Blocked}. */
    record Settled(RefreshOutcome<byte[]> outcome) implements Decision {}

    /**
     * The fixes that apply.
     *
     * @param plan the fixes and what remains
     * @param kept the slots for keys not configured here that a rewrap keeps
     * @param owner the signing key of the signer identity that owns the writer's sid, if any
     * @param matched the index of the candidate context the header authenticated under
     * @param alwaysRewrap whether {@link RefreshOption#ALWAYS_REWRAP} was given
     */
    record Planned(
        RefreshPlan plan,
        List<Slot> kept,
        Optional<TrustedSigner> owner,
        int matched,
        boolean alwaysRewrap)
        implements Decision {

      /** The context the result is sealed under: the current one once moved, else the matched. */
      Context target(List<Context> candidates) {
        return plan.reencrypt() || plan.move() ? candidates.getFirst() : candidates.get(matched);
      }

      /** The writer the result is signed by. */
      Provenance after(Provenance writer) {
        return plan.reencrypt() || plan.resign() ? resignedWriter(writer, owner) : writer;
      }
    }
  }

  /**
   * Takes the stale reasons of an authenticated value ({@code SLOT_SET} added with {@link
   * RefreshOption#ALWAYS_REWRAP}) and plans the fixes from its header alone: {@code Current} with
   * no reason, {@code Blocked} when no fix applies.
   */
  private Decision decide(
      Unwrapped unwrapped,
      int matched,
      Set<RefreshOption> options,
      boolean detached,
      boolean bodyRequired) {
    Set<Reason> reasons = reasons(staleness(unwrapped, matched));
    boolean alwaysRewrap = options.contains(RefreshOption.ALWAYS_REWRAP);
    if (alwaysRewrap) {
      reasons.add(Reason.SLOT_SET);
    }
    if (reasons.isEmpty()) {
      return new Decision.Settled(new RefreshOutcome.Current<>());
    }
    Provenance writer = unwrapped.provenance();
    Optional<TrustedSigner> owner = owningSigner(writer);
    boolean signed = writer instanceof Provenance.Signed;
    List<Slot> kept =
        options.contains(RefreshOption.DROP_FOREIGN_SLOTS)
            ? List.of()
            : foreignSlots(unwrapped.header());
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
                bodyRequired));
    if (!plan.applies()) {
      return new Decision.Settled(new RefreshOutcome.Blocked<>(plan.remaining()));
    }
    return new Decision.Planned(plan, kept, owner, matched, alwaysRewrap);
  }

  private static Set<Reason> reasons(Staleness staleness) {
    Set<Reason> reasons = EnumSet.noneOf(Reason.class);
    if (staleness instanceof Staleness.Stale(var stale)) {
      reasons.addAll(stale);
    }
    return reasons;
  }

  /**
   * A header rebuilt without a re-encrypt, and how its body ends: with the old signature carried
   * over (empty), or with a new one, which this owns until it is handed to the body.
   */
  private record Rebuilt(byte[] headerBytes, Optional<TrailerSealer> signature)
      implements AutoCloseable {

    @Override
    public void close() {
      signature.ifPresent(TrailerSealer::close);
    }
  }

  /**
   * Builds the one new header a refresh without a re-encrypt writes: the rewrapped slots or the old
   * ones, under {@code target}, with a new signature section by the owning identity if a re-sign
   * applies or the old one otherwise.
   */
  private Rebuilt rebuilt(Unwrapped unwrapped, Decision.Planned planned, Context target) {
    Header header = unwrapped.header();
    DataSection data = header.data();
    RefreshPlan plan = planned.plan();
    byte[] ctxBytes = target.encoded();
    Optional<Signing> resigning =
        plan.resign()
            ? Optional.of(resigningAs(unwrapped.provenance(), planned.owner()))
            : Optional.empty();
    return withDataKey(
        unwrapped,
        (dek, keys) -> {
          List<Slot> slots =
              plan.rewrap()
                  ? wrapSlots(policy.sealKeys(), planned.kept(), dek, data)
                  : header.slots();
          if (resigning.isEmpty()) {
            return new Rebuilt(
                sealHeader(keys, data, slots, header.signature(), ctxBytes), Optional.empty());
          }
          Footer footer = resigning.get().sign(dek, keys.hash(), data, ctxBytes);
          return Handoff.closingOnFailure(
              footer.trailer(),
              () ->
                  new Rebuilt(
                      sealHeader(keys, data, slots, footer.section(), ctxBytes),
                      Optional.of(footer.trailer())));
        });
  }

  /**
   * Checks that the result is stale with exactly the reasons the plan left unfixed: anything else
   * means the fixes and the staleness rules disagree, a bug.
   */
  private void recheck(byte[] headerBytes, Provenance after, Decision.Planned planned) {
    RefreshPlan plan = planned.plan();
    Set<Reason> left = EnumSet.noneOf(Reason.class);
    plan.remaining().forEach(remaining -> left.add(remaining.reason()));
    Set<Reason> measured =
        reasons(StaleCheck.check(policy, HeaderCodec.decode(headerBytes), after));
    boolean moved = plan.reencrypt() || plan.move();
    if (!moved && planned.matched() != 0) {
      measured.add(Reason.CONTEXT);
    }
    if (planned.alwaysRewrap() && left.contains(Reason.SLOT_SET)) {
      measured.add(Reason.SLOT_SET);
    }
    if (!measured.equals(left)) {
      throw new IllegalStateException(
          "refresh did not converge: " + measured + " remain stale, but " + left + " were left");
    }
  }

  /** Signals a writer {@code rule} does not accept; checked only once the writer is verified. */
  private static void requireAccepted(WriterRule rule, Provenance writer) {
    if (!accepts(rule, writer)) {
      throw new WriterNotAccepted(writer);
    }
  }

  /**
   * The signer identity key that may re-sign a value: for a signed value, the signing key of the
   * signer identity that owns its writer's sid, if any.
   */
  private Optional<TrustedSigner> owningSigner(Provenance writer) {
    return writer instanceof Provenance.Signed signed
        ? policy.identityOf(signed.sid()).flatMap(policy::signingKeyOf)
        : Optional.empty();
  }

  /**
   * How a refresh signs what it rebuilds: an unsigned value stays unsigned; a signed one is signed
   * by {@code owner}, which must belong to the writer's own identity.
   *
   * @throws IllegalStateException if it would sign outside the writer's identity (a bug)
   */
  private Signing resigningAs(Provenance writer, Optional<TrustedSigner> owner) {
    if (!(writer instanceof Provenance.Signed signed)) {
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

  private static Provenance resignedWriter(Provenance writer, Optional<TrustedSigner> owner) {
    return writer instanceof Provenance.Signed && owner.isPresent()
        ? new Provenance.Signed(owner.get().identity(), owner.get().sid(), owner.get().alg())
        : writer;
  }

  private boolean sealKeysRequireSignatures() {
    return policy.sealKeys().stream()
        .anyMatch(key -> policy.signaturesFor(key) == SignaturePolicy.REQUIRED);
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
   * Streams a detached body past the frame opener, which authenticates every frame, the end of the
   * body and the signature after it, if any; the caller's stream is read but never closed.
   */
  private void verifyBody(Parsed header, InputStream body, Unwrapped unwrapped) {
    requireBodyOf(header, Containers.parseHeaderPrefix(body));
    drain(body, unwrapped);
  }

  /**
   * Reads {@code frames} (a body from its first frame) to its end through the frame opener, which
   * authenticates every frame, the end of the body and the signature after it, if any; the
   * plaintext is wiped, and the caller's stream is never closed.
   */
  private void drain(InputStream frames, Unwrapped unwrapped) {
    try {
      verifyFrames(frames, unwrapped);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** As {@link #drain}, passing an I/O failure through as it is. */
  private void verifyFrames(InputStream frames, Unwrapped unwrapped) throws IOException {
    byte[] chunk = new byte[DRAIN_CHUNK];
    try (InputStream opened = framing(new BorrowedStream(frames), bodyKeys(unwrapped))) {
      int read;
      do {
        read = opened.read(chunk);
      } while (read >= 0);
    } finally {
      Arrays.fill(chunk, (byte) 0);
    }
  }

  /**
   * Reads a container's prefix and header off a caller's stream, passing an I/O failure through as
   * it is.
   */
  private static Parsed headerOf(InputStream in) throws IOException {
    try {
      return Containers.parseHeaderPrefix(in, false);
    } catch (UncheckedIOException e) {
      throw e.getCause();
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
          Provenance writer =
              pending
                  .<Provenance>map(p ->
                      new Provenance.Signed(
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
  private static boolean accepts(WriterRule rule, Provenance writer) {
    return switch (writer) {
      case Provenance.Signed signed -> writes(rule, signed.identity());
      case Provenance.Unsigned _ -> !(rule instanceof WriterRule.WrittenBy);
    };
  }

  private static boolean writes(WriterRule rule, String identity) {
    return !(rule instanceof WriterRule.WrittenBy(var identities)) || identities.contains(identity);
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

  /** Authenticates the header, then opens the body {@code bodyFor} gives under its keys. */
  private OpenResult opened(
      Parsed parsed,
      List<Context> candidates,
      WriterRule rule,
      long maxBytes,
      Function<BodyKeys, byte[]> bodyFor) {
    try (Authenticated authenticated = authenticate(parsed, candidates, ANY_TRUSTED);
        BodyKeys keys = bodyKeys(authenticated.unwrapped())) {
      Unwrapped unwrapped = authenticated.unwrapped();
      byte[] plaintext =
          FrameOpener.openAll(keys.params(), bodyFor.apply(keys), maxBytes, keys.trailer());
      // Once handed over, the array is the caller's, who owns it: it is zeroed here only if
      // something fails before then.
      boolean handedOver = false;
      try {
        // The writer rule applies only now that the header, every frame and the signature have
        // verified: a writer is named to the caller only once it is certain to be that writer.
        requireAccepted(rule, unwrapped.provenance());
        var result =
            new OpenResult(
                plaintext,
                unwrapped.provenance(),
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
    Staleness measured = StaleCheck.check(policy, unwrapped.header(), unwrapped.provenance());
    if (candidate == 0) {
      return measured;
    }
    Set<Reason> reasons = EnumSet.of(Reason.CONTEXT);
    if (measured instanceof Staleness.Stale(var stale)) {
      reasons.addAll(stale);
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
   * The signature an endorse checks before it replaces it: one that names a trusted, non-forbidden
   * signer, checked exactly as {@link #pendingSignature} would, so one whose header {@code sigAlg}
   * or {@code encSigLength} is not that signer's configured scheme is refused. A signature from any
   * other signer, unknown or forbidden, is a retired signer's: it is dropped unread, and the
   * operator takes responsibility for the envelope unchecked.
   */
  private Optional<PendingSignature> endorsedSignature(Header header, byte[] ctx, JcaHash hash) {
    return switch (header.signature()) {
      case SignatureSection.Absent _ -> Optional.empty();
      case SignatureSection.Present present ->
          policy.trustedSigner(present.sid()).isPresent()
              ? pendingSignature(header, ctx, hash)
              : Optional.empty();
    };
  }

  private Provenance unsigned(KeyConfig openedWith) {
    if (policy.signaturesFor(openedWith) == SignaturePolicy.REQUIRED) {
      throw new RefusedException();
    }
    return new Provenance.Unsigned();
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
