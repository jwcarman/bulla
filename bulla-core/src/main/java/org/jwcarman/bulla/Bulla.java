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
import java.lang.System.Logger.Level;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import org.jwcarman.bulla.internal.engine.Algorithms;
import org.jwcarman.bulla.internal.engine.Engine;
import org.jwcarman.bulla.internal.engine.Policy;
import org.jwcarman.bulla.internal.engine.SignAs;
import org.jwcarman.bulla.internal.engine.StaleLog;

/**
 * Envelope encryption under a configured policy. Create one with {@link #builder()}; an instance is
 * immutable and safe to share between threads.
 *
 * <p>An instance built {@linkplain BullaBuilder#openOnly() open-only} opens envelopes and never
 * produces one: every seal and maintenance operation throws {@link IllegalStateException}, and what
 * it opens reports {@link Staleness.Unmeasured}.
 */
public final class Bulla {

  private static final String ENVELOPE = "envelope";
  private static final String HEADER = "header";
  private static final String OPTIONS = "options";

  private final Policy policy;
  private final Algorithms algorithms;
  private final Engine engine;
  private final StartupSummary.Built built;
  private final Supplier<ConfigurationSummary> summary;
  private final StaleReporter staleReporter;
  private final System.Logger warnings;
  private final Map<String, Kind<?, ?>> purposes = new ConcurrentHashMap<>();
  private final Set<String> warnedPrevious = ConcurrentHashMap.newKeySet();

  Bulla(StartupSummary.Built built, Supplier<ConfigurationSummary> summary) {
    this.policy = built.policy();
    this.algorithms = built.algorithms();
    this.engine = new Engine(policy, algorithms);
    this.built = built;
    this.summary = summary;
    this.staleReporter = new StaleReporter(built.staleListener().orElseGet(StaleLog::system));
    this.warnings = built.warnings();
  }

  /**
   * Starts configuring a new instance.
   *
   * @return a builder with the safe defaults: AES-256-GCM-SHA256 and 64 KiB frames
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
   * Describes the cryptography this instance is configured with as a CycloneDX 1.6 cryptography
   * bill of materials (CBOM), in JSON (media type {@code application/vnd.cyclonedx+json}).
   *
   * <p>It contains: the time it was taken and a fresh {@code urn:uuid:} serial number; {@code
   * bulla-core}, with its version, as the tool and as the library that provides the algorithms it
   * implements itself; the deployment name as the subject (or {@code application} when none is
   * set); one algorithm component per algorithm in use, with its CycloneDX properties where Bulla
   * knows them and with how it is used ({@code bulla:use}: {@code data} for the seal cipher, {@code
   * key-wrapping}, {@code signature}, or {@code format} for what the envelope format itself uses:
   * the slot wrap's AES-256-GCM and the HKDF and HMAC of each suite hash in use); one component per
   * key, with its entry name, algorithm, state ({@code active}, or {@code deactivated} when
   * decrypt-only), role and custody ({@code local}, {@code aws-kms}, {@code gcp-kms}, {@code
   * azure-key-vault}, {@code openbao}, {@code pkcs11} or {@code unknown}); one per signer, with its
   * name, scheme, {@code sid}, role, custody and public-key fingerprint; and the dependencies
   * between them. Forbidden keys and signers are left out, since nothing uses them. An algorithm
   * Bulla has no facts for (from a third party) is still listed, with its name and use.
   *
   * <p>It never contains key material: no secret, private key, seed or credential, and no public
   * key except as the fingerprint {@link ConfigurationSummary} uses. It contains no {@code kid} and
   * no {@code private-key-ref} unless {@link CbomOption#INCLUDE_KEY_REFS} is given, nor any key
   * wrapper's description, which can name a key. It describes the configuration only, never
   * envelopes: where an application keeps those is its own business.
   *
   * <p>Each call writes a new document, with its own timestamp and serial number.
   *
   * @param options {@link CbomOption#INCLUDE_KEY_REFS}, if wanted
   * @return the CBOM, as compact JSON
   */
  public String cbom(CbomOption... options) {
    Objects.requireNonNull(options, OPTIONS);
    boolean includeKeyRefs = List.of(options).contains(CbomOption.INCLUDE_KEY_REFS);
    return Cbom.json(built, summary.get(), includeKeyRefs, Instant.now(), UUID.randomUUID());
  }

  /**
   * Creates a sealer for a kind. It signs as the kind's writer: the one {@code writtenBy} identity
   * that is a signer of this service, nobody for an {@code unsigned} kind, and otherwise the
   * default signer ({@link BullaBuilder#sealSigner}), if any.
   *
   * <p>A purpose names one kind per {@code Bulla}: a kind whose purpose was already seen here on a
   * kind that isn't equal to this one is refused. Kinds are meant to be constants, since kinds
   * holding functions are equal only when they hold the very same function objects. A refused
   * creation is not recorded. A kind with previous contexts is logged once per purpose, at {@code
   * WARNING}, as a reminder to remove them once the refresh sweep is done.
   *
   * @param kind the kind
   * @param <R> the reference type
   * @param <V> the value type
   * @return the sealer
   * @throws ConfigurationException naming the purpose if this instance is open-only; if none, or
   *     more than one, of the kind's {@code writtenBy} identities is a signer of this service; if
   *     the sealer would not sign while a sealing key requires signatures; or if another kind with
   *     the same purpose is in use here
   */
  public <R, V> Sealer<R, V> sealer(Kind<R, V> kind) {
    Objects.requireNonNull(kind, "kind");
    SignAs signAs = signingAs(kind.purpose(), kind.writerRule());
    register(kind);
    return new Sealer<>(Binding.of(kind), engine, signAs);
  }

  /**
   * Creates a sealer for a raw kind, whose reference is the context itself. Raw kinds are not
   * entered in the purpose registry.
   *
   * @param kind the raw kind
   * @return the sealer
   * @throws ConfigurationException as for {@link #sealer(Kind)}, naming {@code raw}, except for the
   *     purpose registry
   */
  public Sealer<Context, byte[]> sealer(RawKind kind) {
    Objects.requireNonNull(kind, "kind");
    SignAs signAs = signingAs(kind.label(), kind.writerRule());
    return new Sealer<>(Binding.of(kind), engine, signAs);
  }

  /**
   * Creates an opener for a kind. It accepts the writers the kind's rule accepts: only the {@code
   * writtenBy} identities, signed, when it has any; otherwise any trusted writer, and unsigned
   * values the opening key's signature policy allows. A listed identity that isn't configured here
   * is logged at creation, at {@code WARNING}; values it signed are refused. The purpose registry
   * and the previous-context warning are as for {@link #sealer(Kind)}.
   *
   * @param kind the kind
   * @param <R> the reference type
   * @param <V> the value type
   * @return the opener
   * @throws ConfigurationException naming the purpose if none of the kind's {@code writtenBy}
   *     identities is configured here, as a signer or a verifier, or if another kind with the same
   *     purpose is in use here
   */
  public <R, V> Opener<R, V> opener(Kind<R, V> kind) {
    Objects.requireNonNull(kind, "kind");
    List<String> unconfigured = unconfiguredWriters(kind.purpose(), kind.writerRule());
    register(kind);
    warnUnconfigured(kind.purpose(), unconfigured);
    return new Opener<>(Binding.of(kind), engine, staleReporter);
  }

  /**
   * Creates an opener for a raw kind, whose reference is the context itself. Raw kinds are not
   * entered in the purpose registry, and stale reads of them are reported with the purpose {@code
   * raw}.
   *
   * @param kind the raw kind
   * @return the opener
   * @throws ConfigurationException as for {@link #opener(Kind)}, naming {@code raw}, except for the
   *     purpose registry
   */
  public Opener<Context, byte[]> opener(RawKind kind) {
    Objects.requireNonNull(kind, "kind");
    List<String> unconfigured = unconfiguredWriters(kind.label(), kind.writerRule());
    warnUnconfigured(kind.label(), unconfigured);
    return new Opener<>(Binding.of(kind), engine, staleReporter);
  }

  /**
   * Creates a refresher for a kind written by this service: it moves values onto this service's
   * sealing keys and cipher, which it logs once, at {@code INFO}. A reader with seal settings of
   * its own can still cut a writer off with it for a kind with no {@code writtenBy}, an {@code
   * unsigned} kind or a raw kind, since this service is then assumed to be the writer. A listed
   * identity that isn't configured here is logged at {@code WARNING}. The purpose registry and the
   * previous-context warning are as for {@link #sealer(Kind)}.
   *
   * @param kind the kind
   * @param <R> the reference type
   * @return the refresher
   * @throws ConfigurationException naming the purpose if this instance is open-only; if the kind is
   *     {@code writtenBy} identities none of which is a signer identity of this service (a reader
   *     meant to refresh uses {@link #readerRefresher(Kind)}); or if another kind with the same
   *     purpose is in use here
   */
  public <R> Refresher<R> refresher(Kind<R, ?> kind) {
    Objects.requireNonNull(kind, "kind");
    List<String> unconfigured = refreshing(kind.purpose(), kind.writerRule());
    register(kind);
    warnUnconfigured(kind.purpose(), unconfigured);
    logRefresher(kind.purpose());
    return new Refresher<>(Binding.of(kind), engine);
  }

  /**
   * Creates a refresher for a raw kind, whose reference is the context itself. Raw kinds are not
   * entered in the purpose registry.
   *
   * @param kind the raw kind
   * @return the refresher
   * @throws ConfigurationException as for {@link #refresher(Kind)}, naming {@code raw}, except for
   *     the purpose registry
   */
  public Refresher<Context> refresher(RawKind kind) {
    Objects.requireNonNull(kind, "kind");
    List<String> unconfigured = refreshing(kind.label(), kind.writerRule());
    warnUnconfigured(kind.label(), unconfigured);
    logRefresher(kind.label());
    return new Refresher<>(Binding.of(kind), engine);
  }

  /**
   * Creates a refresher for a reader that is meant to refresh a kind someone else writes, such as
   * an ML-KEM reader holding the private key while the writer holds only the public key.
   *
   * <p><strong>Precondition:</strong> this service's sealing keys and cipher must be the writer's,
   * or refreshing will move the writer's values onto this service's keys and cut the writer off.
   * The refresher logs this once at creation, at {@code WARNING}, with the sealing keys and cipher.
   * Fixes that need the writer's signature come back {@link Obstacle.OutsideIdentity}. A listed
   * identity that isn't configured here is logged at {@code WARNING}; the purpose registry and the
   * previous-context warning are as for {@link #sealer(Kind)}.
   *
   * @param kind the kind
   * @param <R> the reference type
   * @return the refresher
   * @throws ConfigurationException naming the purpose if this instance is open-only; if none of the
   *     kind's {@code writtenBy} identities is configured here, as a signer or a verifier; or if
   *     another kind with the same purpose is in use here
   */
  public <R> Refresher<R> readerRefresher(Kind<R, ?> kind) {
    Objects.requireNonNull(kind, "kind");
    List<String> unconfigured = readerRefreshing(kind.purpose(), kind.writerRule());
    register(kind);
    warnUnconfigured(kind.purpose(), unconfigured);
    logReaderRefresher(kind.purpose());
    return new Refresher<>(Binding.of(kind), engine);
  }

  /**
   * As {@link #readerRefresher(Kind)}, for a raw kind, whose reference is the context itself. Raw
   * kinds are not entered in the purpose registry.
   *
   * @param kind the raw kind
   * @return the refresher
   * @throws ConfigurationException as for {@link #readerRefresher(Kind)}, naming {@code raw},
   *     except for the purpose registry
   */
  public Refresher<Context> readerRefresher(RawKind kind) {
    Objects.requireNonNull(kind, "kind");
    List<String> unconfigured = readerRefreshing(kind.label(), kind.writerRule());
    warnUnconfigured(kind.label(), unconfigured);
    logReaderRefresher(kind.label());
    return new Refresher<>(Binding.of(kind), engine);
  }

  /**
   * Creates a stream sealer for a byte kind: the streamed and detached forms of a {@link Sealer},
   * for values that don't fit in memory. Streaming bypasses the codec, so only a kind whose codec
   * is {@link ValueCodec#bytes()} is accepted. Otherwise it is created exactly as {@link
   * #sealer(Kind)} creates a sealer: the same refusals, the purpose registry and the
   * previous-context warning.
   *
   * @param kind the kind
   * @param <R> the reference type
   * @return the stream sealer
   * @throws ConfigurationException naming the purpose if the kind's codec is not {@link
   *     ValueCodec#bytes()}, or as for {@link #sealer(Kind)}
   */
  public <R> StreamSealer<R> streamSealer(Kind<R, byte[]> kind) {
    Objects.requireNonNull(kind, "kind");
    requireBytes(kind);
    SignAs signAs = signingAs(kind.purpose(), kind.writerRule());
    register(kind);
    return new StreamSealer<>(Binding.of(kind), engine, signAs);
  }

  /**
   * Creates a stream sealer for a raw kind, whose reference is the context itself. Raw kinds are
   * not entered in the purpose registry.
   *
   * @param kind the raw kind
   * @return the stream sealer
   * @throws ConfigurationException as for {@link #sealer(RawKind)}
   */
  public StreamSealer<Context> streamSealer(RawKind kind) {
    Objects.requireNonNull(kind, "kind");
    SignAs signAs = signingAs(kind.label(), kind.writerRule());
    return new StreamSealer<>(Binding.of(kind), engine, signAs);
  }

  /**
   * Creates a stream opener for a byte kind: the streamed and detached forms of an {@link Opener},
   * following its rules for contexts, writers and staleness. Streaming bypasses the codec, so only
   * a kind whose codec is {@link ValueCodec#bytes()} is accepted. Otherwise it is created exactly
   * as {@link #opener(Kind)} creates an opener: the same refusals and logs, the purpose registry
   * and the previous-context warning.
   *
   * @param kind the kind
   * @param <R> the reference type
   * @return the stream opener
   * @throws ConfigurationException naming the purpose if the kind's codec is not {@link
   *     ValueCodec#bytes()}, or as for {@link #opener(Kind)}
   */
  public <R> StreamOpener<R> streamOpener(Kind<R, byte[]> kind) {
    Objects.requireNonNull(kind, "kind");
    requireBytes(kind);
    List<String> unconfigured = unconfiguredWriters(kind.purpose(), kind.writerRule());
    register(kind);
    warnUnconfigured(kind.purpose(), unconfigured);
    return new StreamOpener<>(Binding.of(kind), engine, staleReporter);
  }

  /**
   * Creates a stream opener for a raw kind, whose reference is the context itself. Raw kinds are
   * not entered in the purpose registry, and stale reads of them are reported with the purpose
   * {@code raw}.
   *
   * @param kind the raw kind
   * @return the stream opener
   * @throws ConfigurationException as for {@link #opener(RawKind)}
   */
  public StreamOpener<Context> streamOpener(RawKind kind) {
    Objects.requireNonNull(kind, "kind");
    List<String> unconfigured = unconfiguredWriters(kind.label(), kind.writerRule());
    warnUnconfigured(kind.label(), unconfigured);
    return new StreamOpener<>(Binding.of(kind), engine, staleReporter);
  }

  /** Refuses a stream sealer or opener for a kind whose codec is not the bytes codec. */
  private static void requireBytes(Kind<?, byte[]> kind) {
    if (!ValueCodec.bytes().equals(kind.codec())) {
      throw new ConfigurationException(
          "kind '"
              + kind.purpose()
              + "': streams bypass the codec, so they need a kind whose codec is"
              + " ValueCodec.bytes(), as Kind.ofBytes gives");
    }
  }

  /**
   * Refuses a refresher this service can't make: on an open-only instance, or for a kind written by
   * identities none of which is a signer here.
   *
   * @return the {@code writtenBy} identities not configured here
   * @throws ConfigurationException naming the label, the identities and {@code readerRefresher}
   */
  private List<String> refreshing(String label, WriterRule rule) {
    requireSealingFor(label, "a refresher");
    if (rule instanceof WriterRule.WrittenBy writtenBy
        && writtenBy.identities().stream()
            .noneMatch(name -> policy.signingKeyOf(name).isPresent())) {
      throw new ConfigurationException(
          "kind '"
              + label
              + "' is written by "
              + quoted(writtenBy.identities())
              + ", none of which is a signer identity of this service, so refreshing would move"
              + " another writer's values onto this service's sealing keys and cipher; if those"
              + " are the writer's, create the refresher with readerRefresher");
    }
    return unconfiguredWriters(label, rule);
  }

  /**
   * Refuses a reader refresher this service can't make: on an open-only instance, or for a kind
   * none of whose identities is configured here, as for an opener.
   *
   * @return the {@code writtenBy} identities not configured here
   */
  private List<String> readerRefreshing(String label, WriterRule rule) {
    requireSealingFor(label, "a reader refresher");
    return unconfiguredWriters(label, rule);
  }

  private void requireSealingFor(String label, String what) {
    if (policy.openOnly()) {
      throw new ConfigurationException(
          "kind '" + label + "': " + what + " cannot be created on an open-only Bulla");
    }
  }

  private void logRefresher(String label) {
    warnings.log(
        Level.INFO, "kind '" + label + "': refresher moves values onto " + sealPolicyDescription());
  }

  private void logReaderRefresher(String label) {
    warnings.log(
        Level.WARNING,
        "kind '"
            + label
            + "': reader refresher moves values onto this service's "
            + sealPolicyDescription()
            + "; these must be the writer's, or refreshing will cut the writer off");
  }

  /** The sealing keys, by name, and the seal cipher; never a kid or anything secret. */
  private String sealPolicyDescription() {
    return "sealing keys "
        + quoted(policy.sealKeys().stream().map(KeyConfig::name).toList())
        + " and cipher "
        + policy.sealCipher().id();
  }

  /**
   * Whom a sealer for a kind signs as, refusing a sealer this service can't make.
   *
   * @throws ConfigurationException naming the label and the identities
   */
  private SignAs signingAs(String label, WriterRule rule) {
    requireSealingFor(label, "a sealer");
    SignAs signAs =
        switch (rule) {
          case WriterRule.WrittenBy writtenBy -> new SignAs.Identity(soleSigner(label, writtenBy));
          case WriterRule.Unsigned _ -> new SignAs.None();
          case WriterRule.AnyTrusted _ ->
              policy
                  .sealSigner()
                  .<SignAs>map(signer -> new SignAs.Identity(signer.identity()))
                  .orElseGet(SignAs.None::new);
        };
    if (signAs instanceof SignAs.None) {
      Optional<KeyConfig> requiring =
          policy.sealKeys().stream()
              .filter(key -> policy.signaturesFor(key) == SignaturePolicy.REQUIRED)
              .findFirst();
      if (requiring.isPresent()) {
        throw new ConfigurationException(
            "kind '"
                + label
                + "' would be sealed unsigned ("
                + (rule instanceof WriterRule.Unsigned
                    ? "it is unsigned"
                    : "it has no writtenBy and seal.signer is not set")
                + "), but sealing key '"
                + requiring.get().name()
                + "' requires signatures");
      }
    }
    return signAs;
  }

  /** The one {@code writtenBy} identity that is a signer of this service. */
  private String soleSigner(String label, WriterRule.WrittenBy writtenBy) {
    List<String> signers =
        writtenBy.identities().stream()
            .filter(name -> policy.signingKeyOf(name).isPresent())
            .toList();
    if (signers.size() == 1) {
      return signers.getFirst();
    }
    String listed = quoted(writtenBy.identities());
    throw new ConfigurationException(
        signers.isEmpty()
            ? "kind '"
                + label
                + "' is written by "
                + listed
                + ", none of which is a signer identity of this service; a sealer signs as one"
            : "kind '"
                + label
                + "' is written by "
                + listed
                + ", and "
                + quoted(signers)
                + " are all signer identities of this service; a sealer signs as exactly one, so"
                + " list only one of them");
  }

  /**
   * The {@code writtenBy} identities not configured here, refusing a kind none of whose identities
   * is.
   *
   * @throws ConfigurationException naming the label and the identities
   */
  private List<String> unconfiguredWriters(String label, WriterRule rule) {
    if (!(rule instanceof WriterRule.WrittenBy writtenBy)) {
      return List.of();
    }
    List<String> unconfigured =
        writtenBy.identities().stream().filter(name -> !policy.hasIdentity(name)).toList();
    if (unconfigured.size() == writtenBy.identities().size()) {
      throw new ConfigurationException(
          "kind '"
              + label
              + "' is written by "
              + quoted(writtenBy.identities())
              + ", none of which is configured here as a signer or verifier identity");
    }
    return unconfigured;
  }

  private void warnUnconfigured(String label, List<String> unconfigured) {
    for (String name : unconfigured) {
      warnings.log(
          Level.WARNING,
          "kind '"
              + label
              + "': writtenBy identity '"
              + name
              + "' is not configured here, so values it signed are refused");
    }
  }

  /**
   * Records a kind under its purpose, refusing another kind with the same purpose; then warns, once
   * per purpose, about previous contexts.
   */
  private void register(Kind<?, ?> kind) {
    String purpose = kind.purpose();
    Kind<?, ?> seen = purposes.putIfAbsent(purpose, kind);
    if (seen != null && !seen.equals(kind)) {
      throw new ConfigurationException(
          "kind '"
              + purpose
              + "': another kind with this purpose is already in use here; a purpose names one"
              + " kind, so declare each kind once, as a constant");
    }
    if (kind.hasPrevious() && warnedPrevious.add(purpose)) {
      warnings.log(
          Level.WARNING,
          "kind '"
              + purpose
              + "' declares a previous context, whose weaker binding still opens values; remove it"
              + " once a refresh sweep reports nothing stale with CONTEXT");
    }
  }

  private static String quoted(Iterable<String> names) {
    var joined = new StringBuilder();
    for (String name : names) {
      if (!joined.isEmpty()) {
        joined.append(", ");
      }
      joined.append('\'').append(name).append('\'');
    }
    return joined.toString();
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
  public Envelope seal(byte[] plaintext, Context ctx) {
    Objects.requireNonNull(plaintext, "plaintext");
    Objects.requireNonNull(ctx, "ctx");
    return Envelope.fromBytes(engine.seal(plaintext, ctx));
  }

  /**
   * Opens and fully verifies an envelope: header, context, commitment, every frame, the writer
   * signature over them and signature policy are checked before anything is returned.
   *
   * @param envelope the envelope
   * @param ctx the context it was sealed with
   * @return the plaintext with its verified writer, which key opened it and whether it is stale
   * @throws RefusedException for any malformed, unauthentic or refused envelope, or a wrong
   *     context; it carries no detail
   * @throws KeyServiceUnavailableException if every usable slot failed and the last one tried was
   *     unavailable, with no slot failing for any other reason (retryable)
   * @throws KeyUnusableException if every usable slot failed and the last one tried was unusable,
   *     with no slot failing for any other reason
   */
  public Opened<byte[]> open(Envelope envelope, Context ctx) {
    Objects.requireNonNull(envelope, ENVELOPE);
    Objects.requireNonNull(ctx, "ctx");
    return engine.open(envelope.bytes(), ctx);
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
  public DetachedEnvelope sealDetached(byte[] plaintext, Context ctx) {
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
   * @throws RefusedException for any malformed, unauthentic, mismatched or refused envelope, or a
   *     wrong context; it carries no detail
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   */
  public Opened<byte[]> openDetached(DetachedHeader header, byte[] body, Context ctx) {
    Objects.requireNonNull(header, HEADER);
    Objects.requireNonNull(body, "body");
    Objects.requireNonNull(ctx, "ctx");
    return engine.openDetached(header.bytes(), body, ctx);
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
   * fails only on the read that reaches the end, with {@link RefusedException} thrown from {@code
   * read}. Every frame but the last may be released before then. Do not act on partial output; use
   * {@link #openVerified} for anything that fits in memory.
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
   * @throws RefusedException for any malformed, unauthentic or refused header, or a wrong context;
   *     it carries no detail. Reads throw it for any bad frame, truncation, trailing bytes or bad
   *     signature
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
   * @throws RefusedException for any malformed, unauthentic, mismatched or refused envelope, or a
   *     wrong context; it carries no detail
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   * @throws UncheckedIOException if reading the start of the body fails
   */
  public InputStream openingDetached(DetachedHeader header, InputStream body, Context ctx) {
    Objects.requireNonNull(header, HEADER);
    Objects.requireNonNull(body, "body");
    Objects.requireNonNull(ctx, "ctx");
    return engine.openingDetached(header.bytes(), body, ctx);
  }

  /**
   * Reads an envelope from a stream, verifies all of it exactly as {@link #open} does, and only
   * then returns: the safe default for anything that fits in memory. Reading stops as soon as the
   * envelope is certainly larger than {@code maxBytes}, or a read fails; otherwise it is read to
   * the end of the envelope. {@code source} is never closed: the caller owns it.
   *
   * @param source the envelope
   * @param ctx the context it was sealed with
   * @param maxBytes the largest plaintext to accept; values beyond the largest array are capped
   *     there
   * @return the plaintext with its verified writer, which key opened it and whether it is stale
   * @throws RefusedException for any malformed, unauthentic or refused envelope, or a wrong
   *     context; it carries no detail
   * @throws IllegalStateException if the plaintext is larger than {@code maxBytes}
   * @throws IllegalArgumentException if {@code maxBytes} is negative
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   * @throws UncheckedIOException if reading fails
   */
  public Opened<byte[]> openVerified(InputStream source, Context ctx, long maxBytes) {
    Objects.requireNonNull(source, "source");
    Objects.requireNonNull(ctx, "ctx");
    if (maxBytes < 0) {
      throw new IllegalArgumentException("maxBytes must not be negative");
    }
    return engine.openVerified(source, ctx, maxBytes);
  }

  /**
   * Moves an envelope onto the current sealing keys without touching the data. The header is
   * authenticated first exactly as on open (slot unwrap, header MAC under {@code ctx}, key
   * commitment, the signer allowlist and signature policy), then the slots are rebuilt: a fresh
   * slot for every sealing key, in order, each with a new key-wrapping key; then, unless {@link
   * RewrapOption#DROP_FOREIGN} is given, the slots for keys not configured here, unchanged and in
   * their original order. Slots for other configured keys, decrypt-only keys and forbidden keys are
   * dropped. The data key, the data section, the body and the signature section are kept byte for
   * byte, so a signature, which covers the body but not the slots, stays valid; only the header MAC
   * is recomputed.
   *
   * <p>With {@link RewrapOption#VERIFY_BODY}, every frame, and the signature over them, is verified
   * before anything is rewrapped. The signature is also verified, whatever the options, when the
   * key whose slot opened the envelope requires signatures and a sealing key does not: a holder of
   * an ML-KEM public key could otherwise fake one, have it moved onto that key, then strip it and
   * open the forgery as unsigned. In every other case the body is not read and a signature is
   * carried over unverified; it is never recreated, so a body it does not cover still fails under a
   * key that requires signatures. It would open as unsigned wherever the same key is configured as
   * optional: keep a key's signature policy the same in every service that uses it, and rewrap with
   * {@link RewrapOption#VERIFY_BODY} before relaxing it from required to optional.
   *
   * @param envelope the envelope
   * @param ctx the context it was sealed with
   * @param options {@link RewrapOption#DROP_FOREIGN} and {@link RewrapOption#VERIFY_BODY}, as
   *     wanted
   * @return the rewrapped envelope, with the same data section, body and signature
   * @throws RefusedException for any malformed, unauthentic or refused envelope or body, or a wrong
   *     context; it carries no detail
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IllegalStateException if this instance is open-only; if the envelope is unsigned and a
   *     sealing key requires signatures (attest it first), or the result would have more than 8
   *     slots
   */
  public Envelope rewrap(Envelope envelope, Context ctx, RewrapOption... options) {
    Objects.requireNonNull(envelope, ENVELOPE);
    Objects.requireNonNull(ctx, "ctx");
    Objects.requireNonNull(options, OPTIONS);
    return Envelope.fromBytes(engine.rewrap(envelope.bytes(), ctx, options));
  }

  /**
   * As {@link #rewrap}, for a detached header, without reading the body: only the header changes,
   * and the body stays valid with the new header. So it refuses an envelope whose signature a
   * rewrap must verify (see there), and {@link RewrapOption#VERIFY_BODY}: pass the body instead.
   *
   * @param header the detached header
   * @param ctx the context it was sealed with
   * @param options {@link RewrapOption#DROP_FOREIGN}, if wanted
   * @return the rewrapped detached header
   * @throws RefusedException as for {@link #rewrap}
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IllegalArgumentException if {@link RewrapOption#VERIFY_BODY} is given
   * @throws IllegalStateException as for {@link #rewrap}, including on an open-only instance; if
   *     the signature must be verified over the body
   */
  public DetachedHeader rewrapHeader(DetachedHeader header, Context ctx, RewrapOption... options) {
    Objects.requireNonNull(header, HEADER);
    Objects.requireNonNull(ctx, "ctx");
    Objects.requireNonNull(options, OPTIONS);
    return DetachedHeader.fromBytes(engine.rewrapHeader(header.bytes(), ctx, options));
  }

  /**
   * As {@link #rewrap}, for a detached header whose body is available as a stream. The body is read
   * only when {@link RewrapOption#VERIFY_BODY} is given or the signature must be verified (see
   * there): then it is read to the end and every frame is authenticated, frame by frame and never
   * buffered whole, before anything is rewrapped. It must belong to the header.
   *
   * @param header the detached header
   * @param body the detached body; never closed: the caller owns it
   * @param ctx the context it was sealed with
   * @param options {@link RewrapOption#DROP_FOREIGN} and {@link RewrapOption#VERIFY_BODY}, as
   *     wanted
   * @return the rewrapped detached header
   * @throws RefusedException as for {@link #rewrap}, and for a body that does not belong to the
   *     header
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IllegalStateException as for {@link #rewrap}, including on an open-only instance
   * @throws UncheckedIOException if reading the body fails
   */
  public DetachedHeader rewrapHeader(
      DetachedHeader header, InputStream body, Context ctx, RewrapOption... options) {
    Objects.requireNonNull(header, HEADER);
    Objects.requireNonNull(body, "body");
    Objects.requireNonNull(ctx, "ctx");
    Objects.requireNonNull(options, OPTIONS);
    return DetachedHeader.fromBytes(engine.rewrapHeader(header.bytes(), body, ctx, options));
  }

  /**
   * Re-contexts an envelope: binds it to {@code newCtx} instead of {@code oldCtx}, for example
   * after a record's id changes. The header is authenticated under {@code oldCtx} exactly as on
   * open (including signature policy). Every slot, the data key, the data section and the frames
   * are kept byte for byte; the header MAC is recomputed under {@code newCtx}. The context is
   * signed, so a signed envelope's body is read and its existing signature verified over it, then
   * it is re-signed over {@code newCtx} and the same frames by the signing key of the signer
   * identity that owns its writer's sid, with a fresh signature salt. An unsigned envelope stays
   * unsigned, and its body is not read.
   *
   * @param envelope the envelope
   * @param oldCtx the context it was sealed with
   * @param newCtx the context to bind it to
   * @return the re-contexted envelope; it no longer opens under {@code oldCtx}
   * @throws RefusedException for any malformed, unauthentic or refused envelope, or a wrong {@code
   *     oldCtx}; it carries no detail
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   * @throws IllegalStateException if this instance is open-only; if the envelope is signed by a key
   *     of no signer identity configured here
   */
  public Envelope recontext(Envelope envelope, Context oldCtx, Context newCtx) {
    Objects.requireNonNull(envelope, ENVELOPE);
    Objects.requireNonNull(oldCtx, "oldCtx");
    Objects.requireNonNull(newCtx, "newCtx");
    return Envelope.fromBytes(engine.recontext(envelope.bytes(), oldCtx, newCtx));
  }

  /**
   * Re-encrypts an envelope under the current policy, for a stale data cipher: the envelope is
   * fully opened and verified first (every frame), then sealed again with a new data key, a new
   * nonce prefix, the current cipher and frame size, and a fresh slot for every sealing key. A
   * signed envelope, whose signature verified under a trusted key, is re-signed by the signing key
   * of the signer identity that owns its writer's sid. An unsigned envelope stays unsigned.
   *
   * <p>A new data key invalidates every old slot, including slots for keys not configured here,
   * which this service cannot recreate; so an envelope with such slots is refused unless {@link
   * RewrapOption#DROP_FOREIGN} is given. {@link RewrapOption#VERIFY_BODY} changes nothing: the body
   * is always verified.
   *
   * @param envelope the envelope
   * @param ctx the context it was sealed with
   * @param options {@link RewrapOption#DROP_FOREIGN}, if wanted
   * @return the re-encrypted envelope
   * @throws RefusedException for any malformed, unauthentic or refused envelope, or a wrong
   *     context; it carries no detail
   * @throws KeyServiceUnavailableException if a key service is unavailable (retryable)
   * @throws KeyUnusableException if a key cannot be used
   * @throws IllegalStateException if this instance is open-only; if the envelope has foreign slots
   *     and {@link RewrapOption#DROP_FOREIGN} is not given, if it is unsigned and a sealing key
   *     requires signatures (attest it first), or if it is signed by a key of no signer identity
   *     configured here
   */
  public Envelope reencrypt(Envelope envelope, Context ctx, RewrapOption... options) {
    Objects.requireNonNull(envelope, ENVELOPE);
    Objects.requireNonNull(ctx, "ctx");
    Objects.requireNonNull(options, OPTIONS);
    return Envelope.fromBytes(engine.reencrypt(envelope.bytes(), ctx, options));
  }

  /**
   * Re-signs an envelope with the signing key of the signer identity that owns its writer's sid,
   * for a <strong>planned</strong> rotation of that identity's key or signature algorithm. The
   * header is authenticated first exactly as on open, so the signer must be trusted and not
   * forbidden; then the body is read and the existing signature must verify over it. Every slot,
   * the data section and the frames are kept byte for byte and no key service is called: only the
   * signature (with a fresh salt, over the same frames) and the header MAC change.
   *
   * <p>This cannot recover from a compromised signer, whose forgeries it would re-sign too: forbid
   * that signer and {@link #attest} what you can vouch for instead.
   *
   * @param envelope the envelope
   * @param ctx the context it was sealed with
   * @return the re-signed envelope
   * @throws RefusedException for any malformed, unauthentic or refused envelope, including an
   *     untrusted, forbidden or invalid signature, a body the signature does not cover, or a wrong
   *     context; it carries no detail
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   * @throws IllegalStateException if this instance is open-only; if the envelope is unsigned (use
   *     attest), or it is signed by a key of no signer identity configured here
   */
  public Envelope resign(Envelope envelope, Context ctx) {
    Objects.requireNonNull(envelope, ENVELOPE);
    Objects.requireNonNull(ctx, "ctx");
    return Envelope.fromBytes(engine.resign(envelope.bytes(), ctx));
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
   * <p>To move unsigned data onto a key that requires signatures, such as an ML-KEM key, attest it,
   * then rewrap it: {@code bulla.rewrap(bulla.attest(envelope, ctx, reason), ctx)}.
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
   * @throws RefusedException for any malformed or unauthentic envelope or body, or a wrong context;
   *     it carries no detail
   * @throws KeyServiceUnavailableException as for {@link #open}
   * @throws KeyUnusableException as for {@link #open}
   * @throws IllegalArgumentException if {@code reason} is blank or holds a control, format, line
   *     separator or paragraph separator character
   * @throws IllegalStateException if this instance is open-only; if no seal signer is configured,
   *     or the audit logger does not record {@code INFO}
   */
  public Envelope attest(Envelope envelope, Context ctx, String reason) {
    Objects.requireNonNull(envelope, ENVELOPE);
    Objects.requireNonNull(ctx, "ctx");
    Objects.requireNonNull(reason, "reason");
    return Envelope.fromBytes(engine.attest(envelope.bytes(), ctx, reason));
  }

  Policy policy() {
    return policy;
  }

  Algorithms algorithms() {
    return algorithms;
  }
}
