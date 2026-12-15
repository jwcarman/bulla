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
package org.jwcarman.bulla.config;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.spi.KeySettings;

/**
 * One entry of the key allowlist.
 *
 * <p>The factories {@link #local}, {@link #mlKem}, {@link #mlKemHeld} and {@link #mlKemWriterOnly}
 * build the common cases with the default signature policy and state {@code ACTIVE}; {@link
 * #withState} and {@link #withSignatures} adjust them. The canonical constructor covers everything
 * else, including add-on key wrappers.
 *
 * @param name the configuration entry name, used in messages and to select sealing keys
 * @param alg the algorithm id of the {@code KeyWrapper} that handles the key
 * @param kid the permanent key id written into slots; at most 2048 UTF-8 bytes
 * @param state whether the key may seal
 * @param signatures whether envelopes opened by this key must be signed; empty means the default,
 *     {@code REQUIRED} when the key's wrapper seals with a public key (ML-KEM) and {@code OPTIONAL}
 *     otherwise (see {@code KeyWrapper.sealsWithPublicKey()})
 * @param equivalents other key ids that select this entry; only for wrappers that allow them, such
 *     as {@code AWS-KMS-AES-256-GCM-SHA256} multi-Region keys (see {@code
 *     KeyWrapper.allowsEquivalents()})
 * @param settings backend settings, which may hold secrets and are never printed
 */
public record KeyConfig(
    String name,
    String alg,
    String kid,
    KeyState state,
    Optional<SignaturePolicy> signatures,
    List<String> equivalents,
    KeySettings settings) {

  private static final String SECRET = "secret";
  private static final String PUBLIC_KEY = "public-key";
  private static final String PRIVATE_KEY = "private-key";
  private static final String PRIVATE_KEY_REF = "private-key-ref";

  /** Rejects nulls and copies the equivalents. */
  public KeyConfig {
    Objects.requireNonNull(name, "name");
    Objects.requireNonNull(alg, "alg");
    Objects.requireNonNull(kid, "kid");
    Objects.requireNonNull(state, "state");
    Objects.requireNonNull(signatures, "signatures");
    equivalents = List.copyOf(Objects.requireNonNull(equivalents, "equivalents"));
    Objects.requireNonNull(settings, "settings");
  }

  /**
   * A local key ({@link KeyAlgs#LOCAL_HKDF_SHA256}): {@code ACTIVE}, default signature policy.
   *
   * @param name the configuration entry name
   * @param kid the permanent key id written into slots
   * @param secret the 32-byte master key, base64
   * @return the key
   * @throws ConfigurationException if {@code secret} is null, naming the key
   */
  public static KeyConfig local(String name, String kid, String secret) {
    return local(name, KeyAlgs.LOCAL_HKDF_SHA256, kid, secret);
  }

  /**
   * A local key of the given suite: {@code ACTIVE}, default signature policy.
   *
   * @param name the configuration entry name
   * @param alg {@link KeyAlgs#LOCAL_HKDF_SHA256} or {@link KeyAlgs#LOCAL_HKDF_SHA384}
   * @param kid the permanent key id written into slots
   * @param secret the 32-byte master key, base64
   * @return the key
   * @throws ConfigurationException if {@code secret} is null, naming the key
   */
  public static KeyConfig local(String name, String alg, String kid, String secret) {
    return active(name, alg, kid, Map.of(SECRET, required(name, SECRET, secret)));
  }

  /**
   * An ML-KEM key pair that seals and opens: {@code ACTIVE}, signatures {@code REQUIRED} by
   * default, so a sealing configuration also needs a signer.
   *
   * @param name the configuration entry name
   * @param alg {@link KeyAlgs#ML_KEM_768}, {@link KeyAlgs#ML_KEM_1024} or {@link
   *     KeyAlgs#ML_KEM_1024_SHA384}
   * @param kid the permanent key id written into slots
   * @param publicKey the raw FIPS 203 encapsulation key, base64
   * @param privateKey the decapsulation key, base64 of the PKCS#8 encoding the JDK produces
   * @return the key
   * @throws ConfigurationException if a key is null, naming the entry and the setting
   */
  public static KeyConfig mlKem(
      String name, String alg, String kid, String publicKey, String privateKey) {
    return active(
        name,
        alg,
        kid,
        Map.of(
            PUBLIC_KEY,
            required(name, PUBLIC_KEY, publicKey),
            PRIVATE_KEY,
            required(name, PRIVATE_KEY, privateKey)));
  }

  /**
   * An ML-KEM key pair whose private key a {@code PrivateKeyHolder} holds, such as an AWS KMS
   * ML-KEM key: it seals with the public key, as any ML-KEM key does, and opens by asking the
   * holder to decapsulate. Its slots are ordinary slots of {@code alg}. {@code ACTIVE}, signatures
   * {@code REQUIRED} by default.
   *
   * @param name the configuration entry name
   * @param alg {@link KeyAlgs#ML_KEM_768}, {@link KeyAlgs#ML_KEM_1024} or {@link
   *     KeyAlgs#ML_KEM_1024_SHA384}
   * @param kid the permanent key id written into slots
   * @param publicKey the raw FIPS 203 encapsulation key, base64
   * @param privateKeyRef the held key's reference, such as an AWS KMS key ARN
   * @return the key
   * @throws ConfigurationException if an argument is null, naming the entry and the setting
   */
  public static KeyConfig mlKemHeld(
      String name, String alg, String kid, String publicKey, String privateKeyRef) {
    return active(
        name,
        alg,
        kid,
        Map.of(
            PUBLIC_KEY,
            required(name, PUBLIC_KEY, publicKey),
            PRIVATE_KEY_REF,
            required(name, PRIVATE_KEY_REF, privateKeyRef)));
  }

  /**
   * A writer-only ML-KEM key: it seals with the public key alone and cannot open. {@code ACTIVE},
   * signatures {@code REQUIRED} by default.
   *
   * @param name the configuration entry name
   * @param alg {@link KeyAlgs#ML_KEM_768}, {@link KeyAlgs#ML_KEM_1024} or {@link
   *     KeyAlgs#ML_KEM_1024_SHA384}
   * @param kid the permanent key id written into slots
   * @param publicKey the raw FIPS 203 encapsulation key, base64
   * @return the key
   * @throws ConfigurationException if {@code publicKey} is null, naming the entry
   */
  public static KeyConfig mlKemWriterOnly(String name, String alg, String kid, String publicKey) {
    return active(name, alg, kid, Map.of(PUBLIC_KEY, required(name, PUBLIC_KEY, publicKey)));
  }

  /**
   * Returns this key with another state, for example {@code DECRYPT_ONLY} to retire it.
   *
   * @param state the state
   * @return the changed key
   */
  public KeyConfig withState(KeyState state) {
    return new KeyConfig(name, alg, kid, state, signatures, equivalents, settings);
  }

  /**
   * Returns this key with an explicit signature policy instead of the default.
   *
   * @param policy the policy
   * @return the changed key
   */
  public KeyConfig withSignatures(SignaturePolicy policy) {
    return new KeyConfig(
        name,
        alg,
        kid,
        state,
        Optional.of(Objects.requireNonNull(policy, "policy")),
        equivalents,
        settings);
  }

  private static KeyConfig active(
      String name, String alg, String kid, Map<String, String> settings) {
    return new KeyConfig(
        name, alg, kid, KeyState.ACTIVE, Optional.empty(), List.of(), KeySettings.of(settings));
  }

  /** Never echoes the value: the message names only the entry and the setting. */
  private static String required(String name, String setting, String value) {
    Objects.requireNonNull(name, "name");
    if (value == null) {
      throw new ConfigurationException("key '" + name + "': " + setting + " is required");
    }
    return value;
  }
}
