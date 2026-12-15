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

import java.lang.System.Logger.Level;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import org.jwcarman.bulla.config.CbomOption;
import org.jwcarman.bulla.config.ConfigurationSummary;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.config.WriterRule;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.engine.Algorithms;
import org.jwcarman.bulla.internal.engine.Engine;
import org.jwcarman.bulla.internal.engine.Policy;
import org.jwcarman.bulla.internal.engine.SignAs;
import org.jwcarman.bulla.internal.engine.StaleLog;
import org.jwcarman.bulla.refresh.Obstacle;
import org.jwcarman.bulla.refresh.StaleListener;

/**
 * Envelope encryption under a configured policy. Create one with {@link #builder()}; an instance is
 * immutable and safe to share between threads.
 *
 * <p>Values are sealed, opened and refreshed through the sealers, openers and refreshers it creates
 * for a {@link Kind} or a {@link RawKind}.
 *
 * <p>An instance built {@linkplain BullaBuilder#openOnly() open-only} opens envelopes and never
 * produces one: creating a sealer or refresher throws {@link ConfigurationException}, and what it
 * opens reports {@link Staleness.Unmeasured}.
 */
public final class Bulla {

  private static final int TEST_KEY_BYTES = 32;

  private static final SecureRandom TEST_KEY_RANDOM = new SecureRandom();
  private static final String OPTIONS = "options";
  private static final String KIND_PREFIX = "kind '";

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
   * Never use in production code: the key is random per instance and lost on restart.
   *
   * <p>Creates an instance for unit tests, with no configuration: one fresh random {@code
   * LOCAL-HKDF-SHA256} key (32 random bytes from {@link SecureRandom}), deployment {@code test}, no
   * signer, and stale reads ignored. Each call has a new key, so what an instance seals opens only
   * in that same instance, and cannot be opened by a production configuration. Each call logs one
   * {@code WARNING} saying so.
   *
   * <pre>{@code
   * Bulla bulla = Bulla.forTests();
   * Kind<String, String> kind = Kind.ofString("test.value", String.class).context("id", id -> id);
   * Envelope envelope = bulla.sealer(kind).seal("1", "v");
   * String value = bulla.opener(kind).open("1", envelope).value();
   * // another instance cannot open it: Bulla.forTests().opener(kind).open("1", envelope)
   * // throws RefusedException, because the envelope was sealed under another instance's key
   * }</pre>
   *
   * <p>If you see that {@link RefusedException} in a test, two {@code forTests()} instances are
   * being mixed: seal and open with the same one. If you see it in production, replace {@code
   * forTests()} with {@link #builder()} or the Spring Boot starter and configure a real key.
   *
   * @return a sealing instance with its own throwaway key
   */
  public static Bulla forTests() {
    byte[] secret = new byte[TEST_KEY_BYTES];
    TEST_KEY_RANDOM.nextBytes(secret);
    System.getLogger(Bulla.class.getName())
        .log(
            Level.WARNING,
            "Bulla.forTests(): throwaway random key; values sealed by this instance cannot be"
                + " opened after a restart or by any other instance. Use Bulla.builder() or the"
                + " Spring Boot starter in production.");
    String encoded;
    try {
      encoded = Base64.getEncoder().encodeToString(secret);
    } finally {
      Arrays.fill(secret, (byte) 0);
    }
    return builder()
        .deployment("test")
        .key(KeyConfig.local("test", "test-kid", encoded))
        .staleListener(StaleListener.ignore())
        .build();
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
  public ConfigurationSummary summary() {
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
   * <p>A {@link ByteKind} held as a {@code Kind<R, byte[]>} gets a plain {@code Sealer}; keep it
   * typed {@code ByteKind} (or {@code var}) to stream.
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
   * Creates a sealer for a byte kind, which also streams: a {@link ByteSealer}. Otherwise as {@link
   * #sealer(Kind)}.
   *
   * <pre>{@code
   * ByteSealer<UUID> scans = bulla.sealer(Kind.ofBytes("acme.document-scan", UUID.class));
   * Header header = scans.seal(id, out, body -> Files.copy(source, body));
   * }</pre>
   *
   * @param kind the byte kind
   * @param <R> the reference type
   * @return the sealer
   * @throws ConfigurationException as for {@link #sealer(Kind)}
   */
  public <R> ByteSealer<R> sealer(ByteKind<R> kind) {
    Objects.requireNonNull(kind, "kind");
    SignAs signAs = signingAs(kind.purpose(), kind.writerRule());
    register(kind);
    return new ByteSealer<>(Binding.of(kind), engine, signAs);
  }

  /**
   * Creates a sealer for a raw kind, whose reference is the context itself. It streams, as a {@link
   * ByteSealer}. Raw kinds are not entered in the purpose registry.
   *
   * @param kind the raw kind
   * @return the sealer
   * @throws ConfigurationException as for {@link #sealer(Kind)}, naming {@code raw}, except for the
   *     purpose registry
   */
  public ByteSealer<Context> sealer(RawKind kind) {
    Objects.requireNonNull(kind, "kind");
    SignAs signAs = signingAs(kind.label(), kind.writerRule());
    return new ByteSealer<>(Binding.of(kind), engine, signAs);
  }

  /**
   * Creates an opener for a kind. It accepts the writers the kind's rule accepts: only the {@code
   * writtenBy} identities, signed, when it has any; otherwise any trusted writer, and unsigned
   * values the opening key's signature policy allows. A listed identity that isn't configured here
   * is logged at creation, at {@code WARNING}; values it signed are refused. The purpose registry
   * and the previous-context warning are as for {@link #sealer(Kind)}.
   *
   * <p>A {@link ByteKind} held as a {@code Kind<R, byte[]>} gets a plain {@code Opener}; keep it
   * typed {@code ByteKind} (or {@code var}) to stream.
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
   * Creates an opener for a byte kind, which also streams: a {@link ByteOpener}. Otherwise as
   * {@link #opener(Kind)}.
   *
   * <pre>{@code
   * ByteOpener<UUID> scans = bulla.opener(Kind.ofBytes("acme.document-scan", UUID.class));
   * Opened<Long> opened = scans.open(id, in, body -> body.transferTo(out));
   * }</pre>
   *
   * @param kind the byte kind
   * @param <R> the reference type
   * @return the opener
   * @throws ConfigurationException as for {@link #opener(Kind)}
   */
  public <R> ByteOpener<R> opener(ByteKind<R> kind) {
    Objects.requireNonNull(kind, "kind");
    List<String> unconfigured = unconfiguredWriters(kind.purpose(), kind.writerRule());
    register(kind);
    warnUnconfigured(kind.purpose(), unconfigured);
    return new ByteOpener<>(Binding.of(kind), engine, staleReporter);
  }

  /**
   * Creates an opener for a raw kind, whose reference is the context itself. It streams, as a
   * {@link ByteOpener}. Raw kinds are not entered in the purpose registry, and stale reads of them
   * are reported with the purpose {@code raw}.
   *
   * @param kind the raw kind
   * @return the opener
   * @throws ConfigurationException as for {@link #opener(Kind)}, naming {@code raw}, except for the
   *     purpose registry
   */
  public ByteOpener<Context> opener(RawKind kind) {
    Objects.requireNonNull(kind, "kind");
    List<String> unconfigured = unconfiguredWriters(kind.label(), kind.writerRule());
    warnUnconfigured(kind.label(), unconfigured);
    return new ByteOpener<>(Binding.of(kind), engine, staleReporter);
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
    return new Refresher<>(Binding.of(kind), engine, staleReporter);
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
    return new Refresher<>(Binding.of(kind), engine, staleReporter);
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
    return new Refresher<>(Binding.of(kind), engine, staleReporter);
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
    return new Refresher<>(Binding.of(kind), engine, staleReporter);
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
    if (rule instanceof WriterRule.WrittenBy(var identities)
        && identities.stream().noneMatch(name -> policy.signingKeyOf(name).isPresent())) {
      throw new ConfigurationException(
          KIND_PREFIX
              + label
              + "' is written by "
              + quoted(identities)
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
          KIND_PREFIX + label + "': " + what + " cannot be created on an open-only Bulla");
    }
  }

  private void logRefresher(String label) {
    warnings.log(
        Level.INFO,
        KIND_PREFIX + label + "': refresher moves values onto " + sealPolicyDescription());
  }

  private void logReaderRefresher(String label) {
    warnings.log(
        Level.WARNING,
        KIND_PREFIX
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
            KIND_PREFIX
                + label
                + "' would be sealed unsigned ("
                + (rule instanceof WriterRule.Unsigned
                    ? "it is unsigned"
                    : "it has no writtenBy and seal.signer is not set")
                + "), but sealing key '"
                + requiring.get().name()
                + "' requires signatures; name its writer with writtenBy(...) "
                + (rule instanceof WriterRule.Unsigned
                    ? "instead of unsigned()"
                    : "or set seal.signer"));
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
            ? KIND_PREFIX
                + label
                + "' is written by "
                + listed
                + ", none of which is a signer identity of this service; a sealer signs as one"
            : KIND_PREFIX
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
    if (!(rule instanceof WriterRule.WrittenBy(var identities))) {
      return List.of();
    }
    List<String> unconfigured =
        identities.stream().filter(name -> !policy.hasIdentity(name)).toList();
    if (unconfigured.size() == identities.size()) {
      throw new ConfigurationException(
          KIND_PREFIX
              + label
              + "' is written by "
              + quoted(identities)
              + ", none of which is configured here as a signer or verifier identity");
    }
    return unconfigured;
  }

  private void warnUnconfigured(String label, List<String> unconfigured) {
    for (String name : unconfigured) {
      warnings.log(
          Level.WARNING,
          KIND_PREFIX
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
          KIND_PREFIX
              + purpose
              + "': another kind with this purpose is already in use here; a purpose names one"
              + " kind, so declare each kind once, as a constant");
    }
    if (kind.hasPrevious() && warnedPrevious.add(purpose)) {
      warnings.log(
          Level.WARNING,
          KIND_PREFIX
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

  Policy policy() {
    return policy;
  }

  Algorithms algorithms() {
    return algorithms;
  }
}
