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
import java.nio.ByteBuffer;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.config.WriterRule;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.engine.Engine.BodyKeys;
import org.jwcarman.bulla.internal.engine.Engine.Footer;
import org.jwcarman.bulla.internal.engine.Engine.Signing;
import org.jwcarman.bulla.internal.frame.FrameParams;
import org.jwcarman.bulla.internal.frame.TrailerSealer;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.DataSection;
import org.jwcarman.bulla.internal.header.Form;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.HeaderCodec;
import org.jwcarman.bulla.internal.header.Parsed;
import org.jwcarman.bulla.internal.header.Slot;
import org.jwcarman.bulla.refresh.RefreshOption;
import org.jwcarman.bulla.refresh.RefreshOutcome;

/**
 * The refresh half of {@link Engine} (spec "Refreshing"): authenticates a value as an open does,
 * plans its fixes from the header ({@link RefreshPlan}), and, when a fix applies, writes the new
 * header and streams the body through {@link BodyRewrite}. {@link Engine}'s refresh methods
 * delegate here and document the contract; this class borrows the engine's authentication, body
 * verification and sealing steps, so the order of operations is the engine's.
 *
 * <p>Stateless apart from immutable configuration, so one instance serves any number of threads.
 */
final class RefreshEngine {

  private final Engine engine;
  private final Policy policy;

  RefreshEngine(Engine engine, Policy policy) {
    this.engine = engine;
    this.policy = policy;
  }

  /** As {@link Engine#refresh(byte[], List, WriterRule, Set)}. */
  RefreshOutcome<byte[]> refresh(
      byte[] envelope, List<Context> candidates, WriterRule rule, Set<RefreshOption> options) {
    policy.requireSealing();
    Parsed parsed = Containers.parse(envelope);
    Engine.require(parsed, Form.ATTACHED);
    int offset = parsed.bodyOffset();
    int length = envelope.length - offset;
    return InMemory.call(() -> {
      try (Authenticated authenticated = engine.authenticate(parsed, candidates)) {
        Unwrapped unwrapped = authenticated.unwrapped();
        // In memory the whole body is at hand, so it is verified, and the writer rule applied,
        // before anything else, as an open would; the pipeline then checks it again as it streams.
        engine.verifyFrames(new ByteArrayInputStream(envelope, offset, length), unwrapped);
        Engine.requireAccepted(rule, unwrapped.provenance());
        var out = new ByteArrayOutputStream(envelope.length);
        var streams =
            new Streams(new ByteArrayInputStream(envelope, offset, length), false, out, true);
        RefreshOutcome<byte[]> outcome =
            rewritten(authenticated, parsed, candidates, rule, options, streams, true);
        return outcome instanceof RefreshOutcome.Replaced<byte[]> replaced
            ? new RefreshOutcome.Replaced<>(out.toByteArray(), replaced.remaining())
            : outcome;
      }
    });
  }

  /** As {@link Engine#refresh(InputStream, OutputStream, List, WriterRule, Set)}. */
  RefreshOutcome<byte[]> refresh(
      InputStream envelope,
      OutputStream out,
      List<Context> candidates,
      WriterRule rule,
      Set<RefreshOption> options)
      throws IOException {
    policy.requireSealing();
    Parsed parsed = Engine.headerOf(envelope);
    Engine.require(parsed, Form.ATTACHED);
    try (Authenticated authenticated = engine.authenticate(parsed, candidates)) {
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
   * As {@link Engine#refreshBody(byte[], InputStream, boolean, OutputStream, List, WriterRule,
   * Set)}.
   */
  RefreshOutcome<byte[]> refreshBody(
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
    Engine.require(parsed, Form.DETACHED_HEADER);
    try (Authenticated authenticated = engine.authenticate(parsed, candidates)) {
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

  /** As {@link Engine#refreshHeader(byte[], List, Set)}. */
  RefreshOutcome<byte[]> refreshHeader(
      byte[] header, List<Context> candidates, Set<RefreshOption> options) {
    policy.requireSealing();
    Parsed parsed = Containers.parse(header);
    Engine.require(parsed, Form.DETACHED_HEADER);
    try (Authenticated authenticated = engine.authenticate(parsed, candidates)) {
      return headerRefreshed(
          authenticated.unwrapped(), authenticated.candidate(), candidates, options);
    }
  }

  /**
   * Plans the refresh of an authenticated header, without its body, and, if a fix applies, builds
   * the new header, in its stored form.
   */
  private RefreshOutcome<byte[]> headerRefreshed(
      Unwrapped unwrapped, int matched, List<Context> candidates, Set<RefreshOption> options) {
    boolean needsInMemoryRefresh = mustVerifyBody(unwrapped);
    return switch (decide(unwrapped, matched, options, true, needsInMemoryRefresh)) {
      case Decision.Settled(var outcome) -> outcome;
      case Decision.Planned planned -> {
        planned.plan().requireHeaderOnly();
        try (Rebuilt rebuilt = rebuilt(unwrapped, planned, planned.target(candidates))) {
          recheck(rebuilt.header().array(), unwrapped.provenance(), planned);
          yield new RefreshOutcome.Replaced<>(
              Containers.detachedHeader(rebuilt.header().array()), planned.plan().remaining());
        }
      }
    };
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
        Engine.requireBodyOf(header, Engine.headerOf(in));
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
              ? Containers.attached(headerBytes, Engine.NO_BYTES)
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
    boolean needsInMemoryRefresh = !bodyVerified && mustVerifyBody(unwrapped);
    return switch (decide(
        unwrapped, authenticated.candidate(), options, false, needsInMemoryRefresh)) {
      case Decision.Settled(var outcome) -> {
        // Nothing is written, but the answer means what it means in memory: the whole body is
        // authenticated, the signature verified and the writer rule applied before it is given.
        if (!bodyVerified) {
          engine.verifyFrames(streams.frames(parsed), unwrapped);
          Engine.requireAccepted(rule, unwrapped.provenance());
        }
        streams.out().flush();
        yield outcome;
      }
      case Decision.Planned planned -> {
        InputStream frames = streams.frames(parsed);
        Runnable atEnd = () -> Engine.requireAccepted(rule, unwrapped.provenance());
        byte[] headerBytes =
            planned.plan().reencrypt()
                ? reencrypted(authenticated, planned, candidates, frames, streams, atEnd)
                : copied(authenticated, planned, candidates, frames, streams, atEnd);
        streams.out().flush();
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
        BodyKeys old = engine.bodyKeys(unwrapped)) {
      recheck(rebuilt.header().array(), planned.after(unwrapped.provenance()), planned);
      // The new header and every key the body needs are built: the data key is wiped now, not
      // after the body has streamed.
      authenticated.close();
      streams.begin(rebuilt.header().array(), unwrapped.header().data().dataVersion());
      if (rebuilt.signature().isPresent()) {
        BodyRewrite.resign(
            frames, streams.out(), old.params(), old.trailer(), rebuilt.signature().get(), atEnd);
      } else {
        BodyRewrite.carry(frames, streams.out(), old.params(), old.trailer(), atEnd);
      }
      return rebuilt.header().array();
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
    try (BodyKeys old = engine.bodyKeys(unwrapped);
        Fresh fresh =
            engine.sealWith(
                planned.target(candidates),
                resigningAs(writer, planned.owner()),
                (header, params, trailer) -> new Fresh(ByteBuffer.wrap(header), params, trailer))) {
      recheck(fresh.header().array(), planned.after(writer), planned);
      // Every key the body needs is built: the old data key is wiped now.
      authenticated.close();
      streams.begin(fresh.header().array(), Engine.DATA_VERSION);
      BodyRewrite.reencrypt(
          frames,
          streams.out(),
          old.params(),
          old.trailer(),
          fresh.params(),
          fresh.trailer(),
          atEnd);
      return fresh.header().array();
    }
  }

  /** A newly sealed header, with the keys its body is sealed under. Closing wipes them. */
  private record Fresh(ByteBuffer header, FrameParams params, TrailerSealer trailer)
      implements AutoCloseable {

    @Override
    public void close() {
      try (params) {
        trailer.close();
      }
    }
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
        if (!plan.reencrypt() && !plan.resign()) {
          return writer;
        }
        // The owning signer identity's key is present only for a signed value; an unsigned
        // writer stays as it is.
        return owner
            .<Provenance>map(key -> new Provenance.Signed(key.identity(), key.sid(), key.alg()))
            .orElse(writer);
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
      boolean needsInMemoryRefresh) {
    Set<Reason> reasons = reasons(engine.staleness(unwrapped, matched));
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
                policy.sealKeys().size() + kept.size() > Engine.MAX_SLOTS,
                detached,
                needsInMemoryRefresh));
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
  private record Rebuilt(ByteBuffer header, Optional<TrailerSealer> signature)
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
    return Engine.withDataKey(
        unwrapped,
        (dek, keys) -> {
          List<Slot> slots =
              plan.rewrap()
                  ? engine.wrapSlots(policy.sealKeys(), planned.kept(), dek, data)
                  : header.slots();
          if (resigning.isEmpty()) {
            return new Rebuilt(
                ByteBuffer.wrap(Engine.sealHeader(keys, data, slots, header.signature(), ctxBytes)),
                Optional.empty());
          }
          Footer footer = resigning.get().sign(dek, keys.hash(), data, ctxBytes);
          return Handoff.closingOnFailure(
              footer.trailer(),
              () ->
                  new Rebuilt(
                      ByteBuffer.wrap(
                          Engine.sealHeader(keys, data, slots, footer.section(), ctxBytes)),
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
    requireConverged(measured, left);
  }

  /**
   * Checks that a result is stale with exactly the reasons a plan left.
   *
   * @throws IllegalStateException if it is not (a bug: the fixes and the staleness rules disagree)
   */
  static void requireConverged(Set<Reason> measured, Set<Reason> left) {
    if (!measured.equals(left)) {
      throw new IllegalStateException(
          "refresh did not converge: " + measured + " remain stale, but " + left + " were left");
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
  Signing resigningAs(Provenance writer, Optional<TrustedSigner> owner) {
    if (!(writer instanceof Provenance.Signed signed)) {
      return (_, _, _, _) -> Footer.unsigned();
    }
    TrustedSigner signer =
        owner
            .filter(key -> key.identity().equals(signed.identity()))
            .orElseThrow(() ->
                new IllegalStateException(
                    "a value may only be re-signed by the signer identity that owns its writer"));
    return (dek, hash, data, ctxBytes) -> engine.signWith(signer, dek, hash, data, ctxBytes);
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

  /** Slots for keys not configured here: neither matching a configured key nor forbidden. */
  private List<Slot> foreignSlots(Header header) {
    return header.slots().stream()
        .filter(slot ->
            policy.matchSlot(slot.alg(), slot.kid()).isEmpty()
                && !policy.slotForbidden(slot.alg(), slot.kid()))
        .toList();
  }
}
