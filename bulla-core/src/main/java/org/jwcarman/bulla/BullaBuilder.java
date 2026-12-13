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
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.jwcarman.bulla.internal.engine.Forbidden;
import org.jwcarman.bulla.internal.engine.KeyWrapperRegistry;
import org.jwcarman.bulla.internal.engine.Policy;
import org.jwcarman.bulla.internal.engine.Seal;
import org.jwcarman.bulla.internal.sig.MlDsa;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;

/**
 * Collects keys, signers, sealing choices and forbid lists, then validates all of it in {@link
 * #build()}. A builder is not thread-safe; the {@link Bulla} it builds is.
 *
 * <p>Every refusal is a {@link BullaConfigurationException} that names the entry and the setting at
 * fault and never a value.
 */
public final class BullaBuilder {

  private static final int MAX_STR8_BYTES = 255;
  private static final int MAX_KID_BYTES = 2048;
  private static final int MAX_SEAL_KEYS = 8;
  private static final int MIN_FRAME_SIZE = 4096;
  private static final int MAX_FRAME_SIZE = 4_194_304;
  private static final int DEFAULT_FRAME_SIZE = 65_536;
  private static final byte[] PROBE = {'b', 'u', 'l', 'l', 'a'};

  private final System.Logger logger;
  private String deployment = "";
  private Cipher sealCipher = Cipher.AES_256_GCM;
  private int frameSize = DEFAULT_FRAME_SIZE;
  private final List<String> sealKeys = new ArrayList<>();
  private String sealSigner;
  private final List<KeyConfig> keys = new ArrayList<>();
  private final List<SignerConfig> signers = new ArrayList<>();
  private final List<KeyWrapper> wrappers = new ArrayList<>();
  private final Set<String> forbidKids = new HashSet<>();
  private final Set<String> forbidAlgs = new HashSet<>();
  private final Set<Cipher> forbidCiphers = new HashSet<>();
  private final Set<String> forbidSids = new HashSet<>();

  BullaBuilder(System.Logger logger) {
    this.logger = Objects.requireNonNull(logger, "logger");
  }

  /**
   * Names the deployment, which is bound into every signature. Required when signers are
   * configured.
   *
   * @param deployment the name, at most 255 UTF-8 bytes
   * @return this builder
   */
  public BullaBuilder deployment(String deployment) {
    this.deployment = Objects.requireNonNull(deployment, "deployment");
    return this;
  }

  /**
   * Sets the cipher for new envelopes; the default is AES-256-GCM.
   *
   * @param cipher the cipher
   * @return this builder
   */
  public BullaBuilder sealCipher(Cipher cipher) {
    this.sealCipher = Objects.requireNonNull(cipher, "cipher");
    return this;
  }

  /**
   * Sets the frame size for new envelopes; the default is 65536.
   *
   * @param frameSize the size in bytes, from 4096 to 4194304
   * @return this builder
   */
  public BullaBuilder frameSize(int frameSize) {
    this.frameSize = frameSize;
    return this;
  }

  /**
   * Names the keys every new envelope gets a slot for, first is primary. Optional when exactly one
   * key is {@code ACTIVE}.
   *
   * @param names configured key names; at least one and at most 8
   * @return this builder
   */
  public BullaBuilder sealKeys(String... names) {
    for (String name : names) {
      Objects.requireNonNull(name, "seal-keys must not contain null");
    }
    sealKeys.clear();
    sealKeys.addAll(Arrays.asList(names));
    return this;
  }

  /**
   * Names the signer for new envelopes. Required when a sealing key requires signatures.
   *
   * @param name a configured signer name
   * @return this builder
   */
  public BullaBuilder sealSigner(String name) {
    this.sealSigner = Objects.requireNonNull(name, "name");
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
   * Adds a trusted signer.
   *
   * @param signer the signer
   * @return this builder
   */
  public BullaBuilder signer(SignerConfig signer) {
    signers.add(Objects.requireNonNull(signer, "signer"));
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
   * Refuses an algorithm id, whatever else is configured.
   *
   * @param alg the algorithm id
   * @return this builder
   */
  public BullaBuilder forbidAlg(String alg) {
    forbidAlgs.add(Objects.requireNonNull(alg, "alg"));
    return this;
  }

  /**
   * Refuses a cipher, whatever else is configured.
   *
   * @param cipher the cipher
   * @return this builder
   */
  public BullaBuilder forbidCipher(Cipher cipher) {
    forbidCiphers.add(Objects.requireNonNull(cipher, "cipher"));
    return this;
  }

  /**
   * Refuses a signer id, whatever else is configured.
   *
   * @param sid the signer id
   * @return this builder
   */
  public BullaBuilder forbidSid(String sid) {
    forbidSids.add(Objects.requireNonNull(sid, "sid"));
    return this;
  }

  /**
   * Registers a key wrapper explicitly. It replaces a {@code ServiceLoader}-discovered wrapper with
   * the same algorithm id.
   *
   * @param wrapper the wrapper
   * @return this builder
   */
  public BullaBuilder keyWrapper(KeyWrapper wrapper) {
    wrappers.add(Objects.requireNonNull(wrapper, "wrapper"));
    return this;
  }

  /**
   * Validates the configuration and builds an instance.
   *
   * @return the instance
   * @throws BullaConfigurationException naming the entry and setting at fault
   */
  public Bulla build() {
    if (keys.isEmpty()) {
      throw new BullaConfigurationException("at least one key must be configured");
    }
    var registry = KeyWrapperRegistry.load(wrappers);
    var warnings = checkKeys(registry);
    checkSigners();
    checkDeployment();
    checkSealing();
    var forbidden = new Forbidden(forbidKids, forbidAlgs, forbidCiphers, forbidSids);
    var sealKeyConfigs = resolveSealKeys(forbidden);
    var signer = resolveSealSigner(sealKeyConfigs, forbidden);
    var policy =
        new Policy(
            deployment,
            keys,
            signers,
            new Seal(sealCipher, frameSize, sealKeyConfigs, signer),
            forbidden);
    warnings.forEach(warning -> logger.log(System.Logger.Level.WARNING, warning));
    return new Bulla(policy, registry);
  }

  private List<String> checkKeys(KeyWrapperRegistry registry) {
    var warnings = new ArrayList<String>();
    var names = new HashSet<String>();
    var kidsByAlg = new HashMap<String, Set<String>>();
    for (KeyConfig key : keys) {
      var wrapper = wrapperFor(key, registry);
      if (!names.add(key.name())) {
        throw new BullaConfigurationException("key '" + key.name() + "': name is used twice");
      }
      var kids = kidsByAlg.computeIfAbsent(key.alg(), _ -> new HashSet<>());
      checkKid(key, key.kid(), "kid", kids);
      if (!key.equivalents().isEmpty() && !key.allowsEquivalents()) {
        throw new BullaConfigurationException(
            "key '" + key.name() + "': equivalents are only allowed for AWS-KMS keys");
      }
      for (String equivalent : key.equivalents()) {
        checkKid(key, equivalent, "an equivalent kid", kids);
      }
      validateWithWrapper(key, wrapper);
      if (key.isMlKem() && key.effectiveSignatures() == SignaturePolicy.OPTIONAL) {
        warnings.add(
            "key '"
                + key.name()
                + "' has signatures OPTIONAL: anyone holding its public key can plant data");
      }
    }
    return warnings;
  }

  private static void checkKid(KeyConfig key, String kid, String setting, Set<String> seen) {
    if (kid.getBytes(UTF_8).length > MAX_KID_BYTES) {
      throw new BullaConfigurationException(
          "key '" + key.name() + "': " + setting + " is longer than " + MAX_KID_BYTES + " bytes");
    }
    if (!seen.add(kid)) {
      throw new BullaConfigurationException(
          "key '" + key.name() + "': " + setting + " is used twice for alg " + key.alg());
    }
  }

  private static KeyWrapper wrapperFor(KeyConfig key, KeyWrapperRegistry registry) {
    return registry
        .forAlg(key.alg())
        .orElseThrow(() ->
            new BullaConfigurationException(
                "key '"
                    + key.name()
                    + "': "
                    + KeyWrapperRegistry.moduleFor(key.alg())
                        .map(module -> "alg " + key.alg() + " needs the module " + module)
                        .orElse("alg " + key.alg() + " is unknown")));
  }

  private static void validateWithWrapper(KeyConfig key, KeyWrapper wrapper) {
    var ref = new KeyRef(key.name(), key.alg(), key.kid(), key.settings());
    try {
      wrapper.validate(ref);
    } catch (BullaConfigurationException e) {
      var message = Objects.requireNonNullElse(e.getMessage(), "validation failed");
      var named = "'" + key.name() + "'";
      throw new BullaConfigurationException(
          message.contains(named) ? message : "key " + named + ": " + message);
    } catch (RuntimeException _) {
      throw new BullaConfigurationException("key '" + key.name() + "': validation failed");
    }
  }

  private void checkSigners() {
    var names = new HashSet<String>();
    var sids = new HashSet<String>();
    for (SignerConfig signer : signers) {
      if (signer.name().getBytes(UTF_8).length > MAX_STR8_BYTES) {
        throw new BullaConfigurationException(
            "signer name is longer than " + MAX_STR8_BYTES + " bytes");
      }
      var label = "signer '" + signer.name() + "': ";
      if (signer.sid().getBytes(UTF_8).length > MAX_STR8_BYTES) {
        throw new BullaConfigurationException(
            label + "sid is longer than " + MAX_STR8_BYTES + " bytes");
      }
      if (!names.add(signer.name())) {
        throw new BullaConfigurationException(label + "name is used twice");
      }
      if (!sids.add(signer.sid())) {
        throw new BullaConfigurationException(label + "sid is used twice");
      }
      checkSignerKeys(signer, label);
    }
  }

  // JDK 25: every ML-DSA key reports its algorithm as "ML-DSA", whatever its parameter set, so the
  // name cannot tell the sets apart. The per-set Signature refuses a key of another set at init
  // (InvalidKeyException), which MlDsa.acceptsPublicKey/acceptsPrivateKey turn into false. That
  // works for a public-only signer too. A private key is further checked against the public key by
  // signing a fixed message and verifying it, which catches a pair from two different key pairs.
  private static void checkSignerKeys(SignerConfig signer, String label) {
    if (!MlDsa.acceptsPublicKey(signer.alg(), signer.publicKey())) {
      throw new BullaConfigurationException(
          label + "public-key does not belong to alg " + signer.alg());
    }
    if (signer.privateKey().isEmpty()) {
      return;
    }
    var privateKey = signer.privateKey().get();
    if (!MlDsa.acceptsPrivateKey(signer.alg(), privateKey)) {
      throw new BullaConfigurationException(
          label + "private-key does not belong to alg " + signer.alg());
    }
    var signature = MlDsa.sign(signer.alg(), privateKey, PROBE);
    if (!MlDsa.verify(signer.alg(), signer.publicKey(), PROBE, signature)) {
      throw new BullaConfigurationException(label + "private-key does not match public-key");
    }
  }

  private void checkDeployment() {
    if (!signers.isEmpty() && deployment.isBlank()) {
      throw new BullaConfigurationException("deployment must be set when signers are configured");
    }
    if (deployment.getBytes(UTF_8).length > MAX_STR8_BYTES) {
      throw new BullaConfigurationException(
          "deployment is longer than " + MAX_STR8_BYTES + " bytes");
    }
  }

  private void checkSealing() {
    if (forbidCiphers.contains(sealCipher)) {
      throw new BullaConfigurationException("seal-cipher is forbidden");
    }
    if (frameSize < MIN_FRAME_SIZE || frameSize > MAX_FRAME_SIZE) {
      throw new BullaConfigurationException(
          "frame-size must be from " + MIN_FRAME_SIZE + " to " + MAX_FRAME_SIZE);
    }
  }

  private List<KeyConfig> resolveSealKeys(Forbidden forbidden) {
    var names = sealKeys.isEmpty() ? onlyActiveKey() : List.copyOf(sealKeys);
    if (names.size() > MAX_SEAL_KEYS) {
      throw new BullaConfigurationException("seal-keys lists more than " + MAX_SEAL_KEYS + " keys");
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
      throw new BullaConfigurationException(
          "a configuration needs at least one ACTIVE key to seal with");
    }
    if (active.size() > 1) {
      throw new BullaConfigurationException(
          "seal-keys must be set unless exactly one key is ACTIVE");
    }
    return List.of(active.getFirst().name());
  }

  private static BullaConfigurationException sealKeyError(String name, String problem) {
    return new BullaConfigurationException("seal-keys: key '" + name + "' " + problem);
  }

  private Optional<SignerConfig> resolveSealSigner(
      List<KeyConfig> sealKeyConfigs, Forbidden forbidden) {
    if (sealSigner == null) {
      var needsSigner =
          sealKeyConfigs.stream()
              .filter(key -> key.effectiveSignatures() == SignaturePolicy.REQUIRED)
              .findFirst();
      if (needsSigner.isPresent()) {
        throw new BullaConfigurationException(
            "seal-signer must be set because key '"
                + needsSigner.get().name()
                + "' requires signatures");
      }
      return Optional.empty();
    }
    var signer =
        signers.stream()
            .filter(candidate -> candidate.name().equals(sealSigner))
            .findFirst()
            .orElseThrow(() ->
                new BullaConfigurationException(
                    "seal-signer: '" + sealSigner + "' is not a configured signer"));
    if (signer.privateKey().isEmpty()) {
      throw new BullaConfigurationException(
          "seal-signer: signer '" + sealSigner + "' has no private-key");
    }
    if (forbidden.sids().contains(signer.sid()) || forbidden.algs().contains(signer.alg())) {
      throw new BullaConfigurationException(
          "seal-signer: signer '" + sealSigner + "' is forbidden");
    }
    return Optional.of(signer);
  }
}
