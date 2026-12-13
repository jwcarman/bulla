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
import org.jwcarman.bulla.spi.KeySettings;

/** Builders for configuration objects used across the policy tests. */
public final class ConfigFixtures {

  public static final String LOCAL_ALG = "LOCAL-HKDF-SHA256";

  private ConfigFixtures() {}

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

  public static SignerConfig signer(String name, String sid, String alg, KeyPair pair) {
    return new SignerConfig(name, sid, alg, pair.getPublic(), Optional.of(pair.getPrivate()));
  }

  public static SignerConfig verifyOnly(String name, String sid, String alg, KeyPair pair) {
    return new SignerConfig(name, sid, alg, pair.getPublic(), Optional.empty());
  }
}
