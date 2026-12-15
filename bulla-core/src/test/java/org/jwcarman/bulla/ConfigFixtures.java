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

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.internal.wrappers.LocalHkdfKeyWrapper;
import org.jwcarman.bulla.internal.wrappers.MlKemKeyWrapper;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.KeyWrapper;

/** Builders for configuration objects used across the policy tests. */
public final class ConfigFixtures {

  public static final String LOCAL_ALG = "LOCAL-HKDF-SHA256";
  public static final String AWS_ALG = "AWS-KMS-AES-256-GCM-SHA256";

  private static final int SPKI_PREFIX = 22;
  private static final int SEED_LENGTH = 32;

  private ConfigFixtures() {}

  /**
   * The wrapper for an algorithm id, as a policy looks it up: the core wrappers, and a stand-in for
   * {@code AWS-KMS-AES-256-GCM-SHA256} that allows equivalents.
   */
  public static Optional<KeyWrapper> wrapper(String alg) {
    return Optional.ofNullable(
        switch (alg) {
          case LOCAL_ALG -> new LocalHkdfKeyWrapper();
          case KeyAlgs.LOCAL_HKDF_SHA384 -> LocalHkdfKeyWrapper.sha384();
          case "ML-KEM-768-SHA256" -> new MlKemKeyWrapper.Kem768();
          case "ML-KEM-1024-SHA256" -> new MlKemKeyWrapper.Kem1024();
          case KeyAlgs.ML_KEM_1024_SHA384 -> new MlKemKeyWrapper.Kem1024Sha384();
          case AWS_ALG -> StubKeyWrapper.withEquivalents(AWS_ALG);
          case Sha384KeyWrapper.ALG -> new Sha384KeyWrapper();
          default -> null;
        });
  }

  public static String secret() {
    var bytes = new byte[32];
    Arrays.fill(bytes, (byte) 7);
    return Base64.getEncoder().encodeToString(bytes);
  }

  public static KeyConfig local(String name) {
    return key(name, LOCAL_ALG, name + "-kid", KeyState.ACTIVE, Optional.empty());
  }

  public static KeyConfig key(
      String name, String alg, String kid, KeyState state, Optional<SignaturePolicy> signatures) {
    return new KeyConfig(
        name, alg, kid, state, signatures, List.of(), KeySettings.of(Map.of("secret", secret())));
  }

  public static KeyConfig withEquivalents(String name, String alg, List<String> equivalents) {
    return new KeyConfig(
        name,
        alg,
        name + "-kid",
        KeyState.ACTIVE,
        Optional.empty(),
        equivalents,
        KeySettings.of(Map.of()));
  }

  public static KeyPair pair(String alg) {
    try {
      return KeyPairGenerator.getInstance(alg).generateKeyPair();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /** The raw public key: the JDK's X.509 encoding minus its 22-byte prefix (ML-DSA and ML-KEM). */
  public static byte[] rawPublic(KeyPair pair) {
    var spki = pair.getPublic().getEncoded();
    return Arrays.copyOfRange(spki, SPKI_PREFIX, spki.length);
  }

  /** The 32-byte ML-DSA seed: the tail of the JDK's seed-only PKCS#8 encoding. */
  public static byte[] seed(KeyPair pair) {
    var pkcs8 = pair.getPrivate().getEncoded();
    return Arrays.copyOfRange(pkcs8, pkcs8.length - SEED_LENGTH, pkcs8.length);
  }

  /** A signer identity with one key, which signs. */
  public static Identity signer(String name, String sid, String alg, KeyPair pair) {
    return Identity.of(name, signingKey(sid, alg, pair));
  }

  /** An identity with one key and no private material, for {@code verifier(...)}. */
  public static Identity verifyOnly(String name, String sid, String alg, KeyPair pair) {
    return Identity.of(name, verifyingKey(sid, alg, pair));
  }

  /** A key with a local private key. */
  public static IdentityKey signingKey(String sid, String alg, KeyPair pair) {
    return IdentityKey.signing(sid, alg, rawPublic(pair), seed(pair));
  }

  /** A key with no private material. */
  public static IdentityKey verifyingKey(String sid, String alg, KeyPair pair) {
    return IdentityKey.verifying(sid, alg, rawPublic(pair));
  }
}
