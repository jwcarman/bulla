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

import static java.nio.charset.StandardCharsets.UTF_8;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.SequencedMap;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.ConfigurationSummary;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.internal.crypto.AddOns;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.crypto.JcaHash;
import org.jwcarman.bulla.internal.crypto.KeyLayerAead;
import org.jwcarman.bulla.internal.engine.Algorithms;
import org.jwcarman.bulla.internal.engine.CipherSelfTest;
import org.jwcarman.bulla.internal.engine.Forbidden;
import org.jwcarman.bulla.internal.engine.Policy;
import org.jwcarman.bulla.internal.engine.PrivateKeyHolders;
import org.jwcarman.bulla.internal.engine.Seal;
import org.jwcarman.bulla.internal.engine.TrustedSigner;
import org.jwcarman.bulla.refresh.StaleListener;
import org.jwcarman.bulla.spi.DataCipher;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.PrivateKeyHolder;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * Collects keys, signers, sealing choices, allow and forbid lists and add-on algorithms, then
 * validates all of it in {@link #build()}. A builder is not thread-safe; the {@link Bulla} it
 * builds is.
 *
 * <p>Every refusal is a {@link ConfigurationException} that names the entry and the setting at
 * fault and never a value.
 *
 * <p>A configuration seals and opens, unless {@link #openOnly()} makes it open-only.
 */
public final class BullaBuilder {

  private static final String KEY_PREFIX = "key '";
  private static final String IS_UNKNOWN = " is unknown";
  private static final String PRIVATE_KEY = "private-key";
  private static final String PRIVATE_KEY_REF = "private-key-ref";
  private static final int MAX_STR8_BYTES = 255;
  private static final int MAX_KID_BYTES = 2048;
  private static final int MAX_SEAL_KEYS = 8;
  private static final int FRAME_SIZE = 65_536;
  private static final byte[] PROBE = {'b', 'u', 'l', 'l', 'a'};

  private final System.Logger logger;
  private String deployment = "";
  private boolean openOnly;
  private String sealCipher = Ciphers.AES_256_GCM;
  private boolean sealCipherSet;
  private final List<String> sealKeys = new ArrayList<>();
  private String sealSigner;
  private final List<KeyConfig> keys = new ArrayList<>();
  private final List<Identity> signers = new ArrayList<>();
  private final List<Identity> verifiers = new ArrayList<>();
  private final List<KeyWrapper> wrappers = new ArrayList<>();
  private final List<DataCipher> dataCiphers = new ArrayList<>();
  private final List<SignatureScheme> schemes = new ArrayList<>();
  private final List<PrivateKeyHolder> holders = new ArrayList<>();
  private final Set<String> allowCiphers = new LinkedHashSet<>();
  private final Set<String> forbidKids = new HashSet<>();
  private final Set<String> forbidAlgs = new HashSet<>();
  private StaleListener staleListener;

  BullaBuilder(System.Logger logger) {
    this.logger = Objects.requireNonNull(logger, "logger");
  }

  /**
   * Names the deployment, which is bound into every signature. Required when any identity (signer
   * or verifier) is configured.
   *
   * @param deployment the name, at most 255 UTF-8 bytes
   * @return this builder
   */
  public BullaBuilder deployment(String deployment) {
    this.deployment = Objects.requireNonNull(deployment, "deployment");
    return this;
  }

  /**
   * Sets the data cipher for new envelopes; the default is {@link Ciphers#AES_256_GCM}. It must be
   * allowed (see {@link #allowCipher(String)}). Not allowed in an open-only configuration.
   *
   * @param id the cipher id
   * @return this builder
   */
  public BullaBuilder sealCipher(String id) {
    this.sealCipher = Objects.requireNonNull(id, "id");
    this.sealCipherSet = true;
    return this;
  }

  /**
   * Allows a data cipher for sealing and opening. Until this is called, every built-in cipher is
   * allowed and no add-on is. Once it is called, exactly the ciphers allowed here are, built-ins
   * included: every other cipher, and any built-in a later release adds, is refused. A jar on the
   * classpath never widens what this instance accepts. Allowing an id that no module provides is a
   * startup error.
   *
   * @param id the cipher id
   * @return this builder
   */
  public BullaBuilder allowCipher(String id) {
    allowCiphers.add(Objects.requireNonNull(id, "id"));
    return this;
  }

  /**
   * Names the keys every new envelope gets a slot for, first is primary. Optional when exactly one
   * key is {@code ACTIVE}. Not allowed in an open-only configuration; naming no keys is the same as
   * not calling this.
   *
   * @param names configured key names; at most 8
   * @return this builder
   */
  public BullaBuilder sealKeys(String... names) {
    for (String name : names) {
      Objects.requireNonNull(name, "seal.keys must not contain null");
    }
    sealKeys.clear();
    sealKeys.addAll(Arrays.asList(names));
    return this;
  }

  /**
   * Names the default signer: the signer identity whose signing key signs values of kinds with no
   * {@code writtenBy} and no {@code unsigned}. Optional; while a sealing key requires signatures, a
   * sealer that would not sign (such a kind with no default signer, or an {@code unsigned} kind) is
   * refused when it is created. Not allowed in an open-only configuration.
   *
   * @param identityName the name of an identity configured with {@link #signer(Identity)}
   * @return this builder
   */
  public BullaBuilder sealSigner(String identityName) {
    this.sealSigner = Objects.requireNonNull(identityName, "identityName");
    return this;
  }

  /**
   * Makes the configuration open-only: it opens envelopes and never seals one, for a reader such as
   * a service that holds an ML-KEM private key and only the public keys of the writers it trusts.
   *
   * <p>No sealing key or seal signer is resolved, so no key needs to be {@code ACTIVE}. The seal
   * settings ({@link #sealKeys}, {@link #sealSigner} and {@link #sealCipher}) and signer identities
   * ({@link #signer(Identity)}) must not be set: the writers it trusts are {@link
   * #verifier(Identity) verifiers}. Every key must be able to open (a writer-only key is refused),
   * and at least one key must not be forbidden. Every other check is unchanged.
   *
   * <p>On the instance built, creating anything that produces an envelope (a sealer, a stream
   * sealer or a refresher) throws {@link ConfigurationException}. Every open works as usual, and
   * what it opens reports {@link Staleness.Unmeasured}, since staleness is measured against seal
   * configuration.
   *
   * @return this builder
   */
  public BullaBuilder openOnly() {
    this.openOnly = true;
    return this;
  }

  /**
   * Adds a key to the allowlist.
   *
   * @param key the key
   * @return this builder
   */
  public BullaBuilder key(KeyConfig key) {
    keys.add(Objects.requireNonNull(key, "key"));
    return this;
  }

  /**
   * Adds an identity this service signs as. Exactly one of its keys carries private material
   * ({@code privateKey} or {@code privateKeyRef}) and signs; the others are earlier keys of the
   * same identity, whose values are reported stale and re-signed with the signing key. Every key is
   * trusted for verifying. {@link #build()} refuses an identity with no signing key or more than
   * one, and one whose signing key's algorithm is forbidden.
   *
   * @param identity the identity
   * @return this builder
   */
  public BullaBuilder signer(Identity identity) {
    signers.add(Objects.requireNonNull(identity, "identity"));
    return this;
  }

  /**
   * Adds an identity whose signatures this service accepts: public keys only. {@link #build()}
   * refuses a key with private material. A service trusts its own signer identities' keys without
   * repeating them here.
   *
   * @param identity the identity
   * @return this builder
   */
  public BullaBuilder verifier(Identity identity) {
    verifiers.add(Objects.requireNonNull(identity, "identity"));
    return this;
  }

  /**
   * Refuses a key id, whatever else is configured.
   *
   * @param kid the key id
   * @return this builder
   */
  public BullaBuilder forbidKid(String kid) {
    forbidKids.add(Objects.requireNonNull(kid, "kid"));
    return this;
  }

  /**
   * Refuses an algorithm id, whatever else is configured. Key algorithms and signature schemes
   * share one namespace, so this refuses keys and signers of that id alike. Ids are case-sensitive.
   * So that a typo never forbids nothing, {@link #build()} refuses an entry that is not 1 to 64
   * characters of {@code [A-Za-z0-9._+-]}, a data cipher id here (leave it out of {@link
   * #allowCipher(String)} instead) and an id that differs from a known id only in case; an unknown
   * id is allowed.
   *
   * @param alg the algorithm id
   * @return this builder
   */
  public BullaBuilder forbidAlg(String alg) {
    forbidAlgs.add(Objects.requireNonNull(alg, "alg"));
    return this;
  }

  /**
   * Sets the listener stale reads are reported to (see {@link StaleListener}); without one, Bulla
   * logs them. {@link StaleListener#ignore()} turns reporting off. An open-only configuration
   * accepts one and never calls it, since it measures nothing.
   *
   * @param listener the listener
   * @return this builder
   */
  public BullaBuilder staleListener(StaleListener listener) {
    this.staleListener = Objects.requireNonNull(listener, "listener");
    return this;
  }

  /**
   * Registers a key wrapper explicitly. It settles a conflict between {@code
   * ServiceLoader}-discovered wrappers with the same algorithm id; it may not use a built-in id.
   *
   * @param wrapper the wrapper
   * @return this builder
   */
  public BullaBuilder keyWrapper(KeyWrapper wrapper) {
    wrappers.add(Objects.requireNonNull(wrapper, "wrapper"));
    return this;
  }

  /**
   * Registers an add-on data cipher explicitly. Registering does not enable it: allow it with
   * {@link #allowCipher(String)}. It settles a conflict between discovered ciphers with the same
   * id; it may not use a built-in id.
   *
   * @param cipher the cipher
   * @return this builder
   */
  public BullaBuilder dataCipher(DataCipher cipher) {
    dataCiphers.add(Objects.requireNonNull(cipher, "cipher"));
    return this;
  }

  /**
   * Registers an add-on signature scheme explicitly, for signers that name its id. It settles a
   * conflict between discovered schemes with the same id; it may not use a built-in id.
   *
   * @param scheme the scheme
   * @return this builder
   */
  public BullaBuilder signatureScheme(SignatureScheme scheme) {
    schemes.add(Objects.requireNonNull(scheme, "scheme"));
    return this;
  }

  /**
   * Registers a private key holder explicitly, for keys and signers that name a {@code
   * private-key-ref}. It settles a reference that two {@code ServiceLoader}-discovered holders both
   * claim.
   *
   * @param holder the holder
   * @return this builder
   */
  public BullaBuilder privateKeyHolder(PrivateKeyHolder holder) {
    holders.add(Objects.requireNonNull(holder, "holder"));
    return this;
  }

  /**
   * Validates the configuration and builds an instance. On success it logs one {@code INFO} record
   * on the {@code org.jwcarman.bulla.config} logger summarizing what the instance uses (mode,
   * cipher, keys, signers, policy and non-secret backend details, never a secret); raise that
   * logger's level to silence it. {@link Bulla#summary()} returns the same summary as a {@link
   * ConfigurationSummary}.
   *
   * @return the instance
   * @throws ConfigurationException naming the entry and setting at fault
   */
  public Bulla build() {
    if (keys.isEmpty()) {
      throw new ConfigurationException(
          "no key is configured: add at least one with key(KeyConfig), or, with the Spring Boot"
              + " starter, as bulla.keys.<name> with alg, kid and the material its alg needs"
              + " (secret for LOCAL-HKDF-SHA256)");
    }
    if (openOnly) {
      refuseSealSettings();
    }
    checkForbidden(forbidKids, "forbid.keys: a kid ");
    checkForbiddenForm(forbidAlgs, "forbid.algs: an alg ");
    var held = PrivateKeyHolders.load(holders);
    var algorithms =
        Algorithms.load(new Algorithms.Catalog(wrappers, dataCiphers, schemes), names());
    checkFormatAlgorithms();
    checkForbiddenIds(algorithms);
    var refs = new LinkedHashMap<KeyConfig, KeyRef>();
    var warnings = checkKeys(algorithms, held, refs);
    var trusted = checkIdentities(algorithms, held);
    checkDeployment();
    var forbidden = new Forbidden(forbidKids, forbidAlgs);
    var policy =
        openOnly
            ? openOnlyPolicy(algorithms, refs, trusted, forbidden)
            : sealingPolicy(algorithms, refs, trusted, forbidden);
    warnings.forEach(warning -> logger.log(System.Logger.Level.WARNING, warning));
    var built =
        new StartupSummary.Built(
            policy,
            algorithms,
            List.copyOf(keys),
            trusted,
            Set.copyOf(allowCiphers),
            forbidden,
            logger,
            Optional.ofNullable(staleListener));
    var summary = StartupSummary.lazy(built);
    StartupSummary.log(summary);
    return new Bulla(built, summary);
  }

  private Policy sealingPolicy(
      Algorithms algorithms,
      SequencedMap<KeyConfig, KeyRef> refs,
      List<TrustedSigner> trusted,
      Forbidden forbidden) {
    var enabled = enabledCiphers(algorithms);
    checkSealCipher(algorithms, enabled);
    var sealKeyConfigs = resolveSealKeys(forbidden);
    var signer = resolveSealSigner(trusted);
    var policy =
        new Policy(
            deployment,
            refs,
            trusted,
            new Seal(enabled.get(sealCipher), FRAME_SIZE, sealKeyConfigs, signer),
            forbidden,
            List.copyOf(enabled.values()),
            algorithms::wrapper);
    checkSomeoneSigns(policy, sealKeyConfigs);
    return policy;
  }

  /**
   * A sealing key that requires signatures with no trusted signer at all could neither seal (no
   * sealer could sign) nor open anything it sealed: refuse it at startup. With an identity
   * configured, whether a kind can seal is decided when its sealer is created.
   */
  private static void checkSomeoneSigns(Policy policy, List<KeyConfig> sealKeyConfigs) {
    if (policy.hasTrustedSigner()) {
      return;
    }
    sealKeyConfigs.stream()
        .filter(key -> policy.signaturesFor(key) == SignaturePolicy.REQUIRED)
        .findFirst()
        .ifPresent(key -> {
          throw new ConfigurationException(
              "seal.keys: key '"
                  + key.name()
                  + "' requires signatures, but no signer identity is configured to sign");
        });
  }

  // No seal settings, no sealing key and no seal signer: only what opening needs.
  private Policy openOnlyPolicy(
      Algorithms algorithms,
      SequencedMap<KeyConfig, KeyRef> refs,
      List<TrustedSigner> trusted,
      Forbidden forbidden) {
    for (KeyConfig key : keys) {
      if (!canOpen(refs.get(key), wrapperFor(key, algorithms))) {
        throw new ConfigurationException(
            KEY_PREFIX
                + key.name()
                + "': a writer-only key can neither seal nor open in an open-only configuration");
      }
    }
    var enabled = enabledCiphers(algorithms);
    var policy =
        Policy.openOnly(
            deployment,
            refs,
            trusted,
            forbidden,
            List.copyOf(enabled.values()),
            algorithms::wrapper);
    checkSomethingOpens(policy);
    return policy;
  }

  private static boolean canOpen(KeyRef key, KeyWrapper wrapper) {
    try {
      return wrapper.canOpen(key);
    } catch (ConfigurationException e) {
      throw named(key.name(), e);
    } catch (RuntimeException _) {
      throw new ConfigurationException(KEY_PREFIX + key.name() + "': validation failed");
    }
  }

  /**
   * A reader that can open nothing would start and then refuse every envelope: refuse it at
   * startup. Every key forbidden opens nothing; nor does a set of keys that all require signatures
   * with no verifier key, not forbidden, to verify one.
   */
  private void checkSomethingOpens(Policy policy) {
    var openable =
        keys.stream().filter(key -> !policy.slotForbidden(key.alg(), key.kid())).toList();
    if (openable.isEmpty()) {
      throw new ConfigurationException(
          "open-only: no configured key can open; every key is forbidden");
    }
    if (!policy.hasTrustedSigner()
        && openable.stream()
            .allMatch(key -> policy.signaturesFor(key) == SignaturePolicy.REQUIRED)) {
      var names =
          openable.stream().map(key -> "'" + key.name() + "'").collect(Collectors.joining(", "));
      var keysRequire =
          openable.size() == 1 ? "key " + names + " requires" : "keys " + names + " require";
      throw new ConfigurationException(
          verifiers.isEmpty()
              ? "open-only: a verifier's public key must be configured because "
                  + keysRequire
                  + " signatures"
              : "open-only: "
                  + keysRequire
                  + " signatures, but every configured verifier key is forbidden");
    }
  }

  private void refuseSealSettings() {
    if (!signers.isEmpty()) {
      throw new ConfigurationException(
          "open-only: signers must not be set; configure the identities whose signatures this"
              + " service accepts under verifiers");
    }
    refuseIfSet(!sealKeys.isEmpty(), "seal.keys");
    refuseIfSet(sealSigner != null, "seal.signer");
    refuseIfSet(sealCipherSet, "seal.cipher");
  }

  private static void refuseIfSet(boolean set, String setting) {
    if (set) {
      throw new ConfigurationException("open-only: " + setting + " must not be set");
    }
  }

  /** The ids configuration names; only these can make add-ons load. */
  private Algorithms.Names names() {
    var cipherIds = new HashSet<>(allowCiphers);
    cipherIds.add(sealCipher);
    return new Algorithms.Names(
        keys.stream().map(KeyConfig::alg).collect(Collectors.toSet()),
        cipherIds,
        identities()
            .flatMap(identity -> identity.keys().stream())
            .map(IdentityKey::alg)
            .collect(Collectors.toSet()));
  }

  /**
   * An id that can't be printable can't match a configured one, so it would silently forbid
   * nothing: refuse it rather than fail open. Forbidding an unknown, printable id stays legal.
   */
  private static void checkForbidden(Set<String> ids, String setting) {
    if (!ids.stream().allMatch(Identifiers::isPrintable)) {
      throw new ConfigurationException(setting + Identifiers.NOT_PRINTABLE);
    }
  }

  /**
   * An alg entry that is not in the form of an id can't match one, so it would silently forbid
   * nothing; it could also be a pasted ARN, which the startup summary would then show. Refuse it
   * without its value. Signer ids are only required to be printable, as every {@code sid} is.
   */
  private static void checkForbiddenForm(Set<String> ids, String setting) {
    if (!ids.stream().allMatch(Algorithms::isId)) {
      throw new ConfigurationException(setting + "is not 1 to 64 characters of [A-Za-z0-9._+-]");
    }
  }

  /**
   * A forbid entry naming a data cipher, or in the wrong case, would match nothing and so silently
   * forbid nothing: refuse both rather than fail open. Ids are case-sensitive, so an entry that
   * differs from a known id only in case is a typo. An unknown id stays legal.
   */
  private void checkForbiddenIds(Algorithms algorithms) {
    var cipherIds = algorithms.cipherIds();
    var known = new HashSet<>(algorithms.algIds());
    known.addAll(cipherIds);
    for (String id : forbidAlgs) {
      if (cipherIds.contains(id)) {
        throw new ConfigurationException(
            "forbid.algs: " + id + " is a data cipher id; leave it out of allow.ciphers instead");
      }
      checkCase("forbid.algs: ", id, known);
    }
  }

  private static void checkCase(String setting, String id, Set<String> known) {
    if (!known.contains(id) && known.stream().anyMatch(id::equalsIgnoreCase)) {
      throw new ConfigurationException(
          setting + id + " differs only in case from a known id; ids are case-sensitive");
    }
  }

  /** Checks every key; puts into {@code refs} each key's reference, its holder resolved. */
  private List<String> checkKeys(
      Algorithms algorithms, PrivateKeyHolders held, Map<KeyConfig, KeyRef> refs) {
    var warnings = new ArrayList<String>();
    var names = new HashSet<String>();
    var kidsByAlg = new HashMap<String, Set<String>>();
    var checked = new HashSet<String>();
    for (KeyConfig key : keys) {
      if (!Identifiers.isPrintable(key.name())) {
        throw new ConfigurationException("a key name " + Identifiers.NOT_PRINTABLE);
      }
      var wrapper = wrapperFor(key, algorithms);
      checkAvailableOnce(
          checked,
          "key wrapper",
          wrapper.alg(),
          "remove the keys that use it",
          wrapper::checkAvailable);
      algorithms.wrapperHash(wrapper.alg()).checkAvailable();
      if (!names.add(key.name())) {
        throw new ConfigurationException(KEY_PREFIX + key.name() + "': name is used twice");
      }
      var kids = kidsByAlg.computeIfAbsent(key.alg(), _ -> new HashSet<>());
      checkKid(key, key.kid(), "kid", kids);
      if (!key.equivalents().isEmpty() && !wrapper.allowsEquivalents()) {
        throw new ConfigurationException(
            KEY_PREFIX + key.name() + "': equivalents are not allowed for alg " + key.alg());
      }
      for (String equivalent : key.equivalents()) {
        checkKid(key, equivalent, "an equivalent kid", kids);
      }
      refs.put(key, validateWithWrapper(key, wrapper, held));
      if (wrapper.sealsWithPublicKey()
          && key.signatures().orElse(SignaturePolicy.REQUIRED) == SignaturePolicy.OPTIONAL) {
        warnings.add(
            KEY_PREFIX
                + key.name()
                + "' has signatures OPTIONAL: anyone holding its public key can plant data");
      }
    }
    return warnings;
  }

  private static void checkKid(KeyConfig key, String kid, String setting, Set<String> seen) {
    if (!Identifiers.isPrintable(kid)) {
      throw new ConfigurationException(
          KEY_PREFIX + key.name() + "': " + setting + " " + Identifiers.NOT_PRINTABLE);
    }
    if (kid.getBytes(UTF_8).length > MAX_KID_BYTES) {
      throw new ConfigurationException(
          KEY_PREFIX
              + key.name()
              + "': "
              + setting
              + " is longer than "
              + MAX_KID_BYTES
              + " bytes");
    }
    if (!seen.add(kid)) {
      throw new ConfigurationException(
          KEY_PREFIX + key.name() + "': " + setting + " is used twice for alg " + key.alg());
    }
  }

  private static KeyWrapper wrapperFor(KeyConfig key, Algorithms algorithms) {
    return algorithms
        .wrapper(key.alg())
        .orElseThrow(() ->
            new ConfigurationException(
                KEY_PREFIX
                    + key.name()
                    + "': "
                    + Algorithms.moduleFor(key.alg())
                        .map(module -> "alg " + key.alg() + " needs the module " + module)
                        .orElse("alg " + key.alg() + IS_UNKNOWN)));
  }

  /**
   * Resolves the key's private key holder, once, and has its wrapper validate it.
   *
   * @return the reference the key's wrapper is called with from now on
   */
  private static KeyRef validateWithWrapper(
      KeyConfig key, KeyWrapper wrapper, PrivateKeyHolders held) {
    try {
      var ref =
          new KeyRef(
              key.name(),
              key.alg(),
              key.kid(),
              key.settings(),
              key.settings().optional(PRIVATE_KEY_REF).map(held::holder));
      wrapper.validate(ref);
      return ref;
    } catch (ConfigurationException e) {
      throw named(key.name(), e);
    } catch (RuntimeException _) {
      throw new ConfigurationException(KEY_PREFIX + key.name() + "': validation failed");
    }
  }

  /**
   * A wrapper's own refusal of a key, which is safe to show (it is a {@link ConfigurationException}
   * the wrapper chose to throw), naming the key unless it already does.
   */
  private static ConfigurationException named(String keyName, ConfigurationException e) {
    var message = Objects.requireNonNullElse(e.getMessage(), "validation failed");
    var named = "'" + keyName + "'";
    return new ConfigurationException(
        message.contains(named) ? message : "key " + named + ": " + message, e.getCause());
  }

  private Stream<Identity> identities() {
    return Stream.concat(signers.stream(), verifiers.stream());
  }

  /**
   * Checks every identity, signers first, and returns every key of every identity as a trusted
   * signer. Names are unique across both sections, and sids across all identities.
   */
  private List<TrustedSigner> checkIdentities(Algorithms algorithms, PrivateKeyHolders held) {
    var names = new HashSet<String>();
    var owners = new HashMap<String, String>();
    var trusted = new ArrayList<TrustedSigner>();
    var checked = new HashSet<String>();
    for (Identity identity : signers) {
      trusted.addAll(checkIdentity(identity, true, names, owners, algorithms, checked, held));
    }
    for (Identity identity : verifiers) {
      trusted.addAll(checkIdentity(identity, false, names, owners, algorithms, checked, held));
    }
    return trusted;
  }

  private List<TrustedSigner> checkIdentity(
      Identity identity,
      boolean signer,
      Set<String> names,
      Map<String, String> owners,
      Algorithms algorithms,
      Set<String> checked,
      PrivateKeyHolders held) {
    var section = signer ? "signer" : "verifier";
    var name = identity.name();
    if (!Identifiers.isPrintable(name)) {
      throw new ConfigurationException("a " + section + " name " + Identifiers.NOT_PRINTABLE);
    }
    if (name.getBytes(UTF_8).length > MAX_STR8_BYTES) {
      throw new ConfigurationException(
          section + " name is longer than " + MAX_STR8_BYTES + " bytes");
    }
    var label = section + " '" + name + "': ";
    if (!names.add(name)) {
      throw new ConfigurationException(
          label
              + "the name is used twice; an identity name appears once across signers and"
              + " verifiers");
    }
    for (IdentityKey key : identity.keys()) {
      checkSid(key.sid(), label);
      var owner = owners.putIfAbsent(key.sid(), name);
      if (owner != null) {
        throw new ConfigurationException(
            label
                + "sid '"
                + key.sid()
                + "' is used twice"
                + (owner.equals(name) ? "" : ", also by identity '" + owner + "'")
                + "; a sid belongs to one identity");
      }
    }
    var signing = identity.keys().stream().filter(IdentityKey::hasPrivateMaterial).toList();
    if (signer) {
      checkSigningKey(identity, signing, label);
    } else if (!signing.isEmpty()) {
      throw new ConfigurationException(
          label
              + KEY_PREFIX
              + signing.getFirst().sid()
              + "' has "
              + PRIVATE_KEY
              + " or "
              + PRIVATE_KEY_REF
              + "; verifiers take public keys only");
    }
    var trusted = new ArrayList<TrustedSigner>();
    for (IdentityKey key : identity.keys()) {
      var keyLabel = label + KEY_PREFIX + key.sid() + "': ";
      trusted.add(trust(name, signer, key, keyLabel, algorithms, checked, held));
    }
    return trusted;
  }

  private static void checkSid(String sid, String label) {
    if (sid.getBytes(UTF_8).length > MAX_STR8_BYTES) {
      throw new ConfigurationException(label + "sid is longer than " + MAX_STR8_BYTES + " bytes");
    }
    if (!Identifiers.isPrintable(sid)) {
      throw new ConfigurationException(label + "sid " + Identifiers.NOT_PRINTABLE);
    }
  }

  /**
   * A signer identity signs with exactly one key, whose algorithm is not forbidden. Earlier keys
   * may use a forbidden algorithm: that is how one is retired.
   */
  private void checkSigningKey(Identity identity, List<IdentityKey> signing, String label) {
    if (signing.size() != 1) {
      var sids =
          (signing.isEmpty() ? identity.keys() : signing)
              .stream().map(key -> "'" + key.sid() + "'").collect(Collectors.joining(", "));
      throw new ConfigurationException(
          label
              + "exactly one key must have "
              + PRIVATE_KEY
              + " or "
              + PRIVATE_KEY_REF
              + (signing.isEmpty()
                  ? ", but none of sids " + sids + " has"
                  : "; sids " + sids + " all have"));
    }
    var key = signing.getFirst();
    if (forbidAlgs.contains(key.alg())) {
      throw new ConfigurationException(
          label + "signing key '" + key.sid() + "' uses alg " + key.alg() + ", which is forbidden");
    }
  }

  // Each scheme decodes its own keys once, at startup, so a misconfigured verifying key fails
  // here rather than on every open. A private key is further checked against the public key by
  // signing a fixed message and verifying it, which catches a pair from two different key pairs.
  private static TrustedSigner trust(
      String identity,
      boolean signerIdentity,
      IdentityKey key,
      String label,
      Algorithms algorithms,
      Set<String> checked,
      PrivateKeyHolders held) {
    var signingKey = key.hasPrivateMaterial();
    var scheme =
        algorithms
            .scheme(key.alg())
            .orElseThrow(() ->
                new ConfigurationException(
                    label
                        + "alg "
                        + key.alg()
                        + Algorithms.schemeModuleFor(key.alg())
                            .map(module -> " needs the module " + module)
                            .orElse(IS_UNKNOWN)));
    checkAvailableOnce(
        checked,
        "signature scheme",
        key.alg(),
        "remove the identity keys that use it",
        scheme::checkAvailable);
    var invalid = " is not a valid " + key.alg() + " key";
    var verifier = decode(() -> scheme.verifier(key.publicKey()), label + "public-key" + invalid);
    var signing =
        key.privateKeyRef().isEmpty()
            ? key.privateKey()
                .map(bytes -> decode(() -> scheme.signer(bytes), label + PRIVATE_KEY + invalid))
            : Optional.of(held(identity, key, label, held));
    int maxSignatureLength = algorithms.maxSignatureLength(key.alg());
    var isHeld = key.privateKeyRef().isPresent();
    signing.ifPresent(found -> probe(found, verifier, maxSignatureLength, label, isHeld));
    return new TrustedSigner(
        identity, signerIdentity, signingKey, key, maxSignatureLength, verifier, signing);
  }

  /**
   * The signer of a held key. The holder's refusal of the alg or key is reported with its own
   * reason as the cause; any other failure (the key service unreachable, say) as unchecked.
   */
  private static SignatureScheme.Signer held(
      String identity, IdentityKey key, String label, PrivateKeyHolders held) {
    if (key.privateKey().isPresent()) {
      throw new ConfigurationException(
          label + "set " + PRIVATE_KEY + " or " + PRIVATE_KEY_REF + ", not both");
    }
    var ref = key.privateKeyRef().orElseThrow();
    PrivateKeyHolder holder;
    try {
      holder = held.holder(ref);
    } catch (ConfigurationException e) {
      throw new ConfigurationException(label + e.getMessage());
    }
    try {
      return Objects.requireNonNull(holder.signer(identity, ref, key.alg(), key.publicKey()));
    } catch (ConfigurationException e) {
      throw new ConfigurationException(
          label + PRIVATE_KEY_REF + " cannot sign with " + key.alg(), e);
    } catch (Exception e) {
      // Exception, not only RuntimeException: an add-on may throw an undeclared checked one.
      // A holder that looks the key up (and could not) is not refusing the alg: say so.
      throw PrivateKeyHolders.uncheckable(label, e);
    }
  }

  private static <T> T decode(Supplier<T> decoder, String failure) {
    try {
      return Objects.requireNonNull(decoder.get());
    } catch (Exception _) {
      // Exception, not only RuntimeException: an add-on may throw an undeclared checked one.
      throw new ConfigurationException(failure);
    }
  }

  private static void probe(
      SignatureScheme.Signer signer,
      SignatureScheme.Verifier verifier,
      int maxSignatureLength,
      String label,
      boolean held) {
    boolean matches;
    try {
      byte[] signature = signer.sign(PROBE.clone());
      matches =
          signature != null
              && signature.length <= maxSignatureLength
              && verifier.verify(PROBE.clone(), signature);
    } catch (Exception e) {
      // Exception, not only RuntimeException: an add-on may throw an undeclared checked one.
      // A holder that could not sign (no permission, an outage) is not a mismatch: say so.
      if (held) {
        throw PrivateKeyHolders.uncheckable(label, e);
      }
      matches = false;
    }
    if (!matches) {
      throw new ConfigurationException(
          label + (held ? PRIVATE_KEY_REF : PRIVATE_KEY) + " does not match public-key");
    }
  }

  private void checkDeployment() {
    if ((!signers.isEmpty() || !verifiers.isEmpty()) && deployment.isBlank()) {
      throw new ConfigurationException(
          "deployment must be set when signers or verifiers are configured");
    }
    if (deployment.getBytes(UTF_8).length > MAX_STR8_BYTES) {
      throw new ConfigurationException("deployment is longer than " + MAX_STR8_BYTES + " bytes");
    }
  }

  private void checkSealCipher(Algorithms algorithms, Map<String, CheckedCipher> enabled) {
    known(algorithms, sealCipher, "seal.cipher");
    if (!enabled.containsKey(sealCipher)) {
      throw new ConfigurationException("seal.cipher " + sealCipher + " is not in allow.ciphers");
    }
  }

  // allow.ciphers is an exact allowlist; unset, it is every built-in and no add-on. Only allowed
  // ciphers are checked: each must be available in this runtime, and an add-on must then pass its
  // self-test.
  private Map<String, CheckedCipher> enabledCiphers(Algorithms algorithms) {
    var ids = allowCiphers.isEmpty() ? algorithms.builtinCiphers() : allowCiphers;
    var enabled = new LinkedHashMap<String, CheckedCipher>();
    for (String id : ids) {
      enabled.put(id, known(algorithms, id, "allow.ciphers"));
    }
    for (CheckedCipher cipher : enabled.values()) {
      AddOns.checkAvailable(
          "data cipher",
          cipher.id(),
          "leave it out of allow.ciphers to run without it",
          cipher.cipher()::checkAvailable);
      cipher.suiteHash().checkAvailable();
      selfTestAddOn(algorithms, cipher);
    }
    return enabled;
  }

  private static void selfTestAddOn(Algorithms algorithms, CheckedCipher cipher) {
    if (!algorithms.builtinCipher(cipher.id())) {
      CipherSelfTest.run(cipher);
    }
  }

  /**
   * The algorithms used whatever is configured: AES-256-GCM, the AEAD of the slot wrap and the
   * signature box (fixed in format v1), and SHA-256, which only names things outside the format
   * (key fingerprints, audit-record digests). Each is looked up, nothing more. Each suite's hash is
   * checked with its cipher or wrapper.
   */
  private static void checkFormatAlgorithms() {
    JcaHash.SHA_256.newDigest();
    KeyLayerAead.checkAvailable();
  }

  // Every configured key and signer is checked, forbidden or not, as validate and key decoding
  // cover them all.
  private static void checkAvailableOnce(
      Set<String> checked, String noun, String id, String remedy, Runnable check) {
    if (checked.add(id)) {
      AddOns.checkAvailable(noun, id, remedy, check);
    }
  }

  private static CheckedCipher known(Algorithms algorithms, String id, String setting) {
    return algorithms
        .cipher(id)
        .orElseThrow(() -> new ConfigurationException(setting + ": cipher " + id + IS_UNKNOWN));
  }

  private List<KeyConfig> resolveSealKeys(Forbidden forbidden) {
    var names = sealKeys.isEmpty() ? onlyActiveKey() : List.copyOf(sealKeys);
    if (names.size() > MAX_SEAL_KEYS) {
      throw new ConfigurationException("seal.keys lists more than " + MAX_SEAL_KEYS + " keys");
    }
    var selected = new ArrayList<KeyConfig>();
    for (String name : names) {
      var key = keys.stream().filter(candidate -> candidate.name().equals(name)).findFirst();
      var config = key.orElseThrow(() -> sealKeyError(name, "is not a configured key"));
      if (selected.contains(config)) {
        throw sealKeyError(name, "is listed twice");
      }
      if (config.state() != KeyState.ACTIVE) {
        throw sealKeyError(name, "is DECRYPT_ONLY");
      }
      if (forbidden.kids().contains(config.kid()) || forbidden.algs().contains(config.alg())) {
        throw sealKeyError(name, "is forbidden");
      }
      selected.add(config);
    }
    return selected;
  }

  private List<String> onlyActiveKey() {
    var active = keys.stream().filter(key -> key.state() == KeyState.ACTIVE).toList();
    if (active.isEmpty()) {
      throw new ConfigurationException(
          "a configuration needs at least one ACTIVE key to seal with");
    }
    if (active.size() > 1) {
      throw new ConfigurationException("seal.keys must be set unless exactly one key is ACTIVE");
    }
    return List.of(active.getFirst().name());
  }

  private static ConfigurationException sealKeyError(String name, String problem) {
    return new ConfigurationException("seal.keys: key '" + name + "' " + problem);
  }

  /**
   * The default signer, if one is named. It is not required here: a kind that would seal unsigned
   * while a sealing key requires signatures is refused when its sealer is created.
   */
  private Optional<TrustedSigner> resolveSealSigner(List<TrustedSigner> trusted) {
    if (sealSigner == null) {
      return Optional.empty();
    }
    if (verifiers.stream().anyMatch(identity -> identity.name().equals(sealSigner))) {
      throw new ConfigurationException(
          "seal.signer: '" + sealSigner + "' is a verifier; only an identity under signers signs");
    }
    // A signer identity's signing key is never forbidden: checkSigningKey refused that already.
    var signer =
        trusted.stream()
            .filter(candidate ->
                candidate.signerIdentity()
                    && candidate.signingKey()
                    && candidate.identity().equals(sealSigner))
            .findFirst()
            .orElseThrow(() ->
                new ConfigurationException(
                    "seal.signer: '" + sealSigner + "' is not a configured signer"));
    return Optional.of(signer);
  }
}
