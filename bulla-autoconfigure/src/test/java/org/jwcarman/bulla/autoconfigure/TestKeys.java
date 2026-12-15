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
package org.jwcarman.bulla.autoconfigure;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/** Key material for tests, in the base64 encodings that {@code bulla.*} properties take. */
final class TestKeys {

  /** The JDK's X.509 prefix for ML-DSA and ML-KEM public keys is 22 bytes. */
  private static final int SPKI_PREFIX = 22;

  private static final int SEED_LENGTH = 32;
  private static final SecureRandom RANDOM = new SecureRandom();

  /** One ML-DSA-65 pair for the whole run: generating pairs is slow. */
  static final KeyPair ML_DSA_65 = pair("ML-DSA-65");

  static final KeyPair ML_DSA_65_EARLIER = pair("ML-DSA-65");

  /** One ML-KEM-768-SHA256 pair for the whole run. */
  static final KeyPair ML_KEM_768 = pair("ML-KEM-768");

  private TestKeys() {}

  /** A fresh 32-byte LOCAL master key, base64. */
  static String localSecret() {
    byte[] bytes = new byte[32];
    RANDOM.nextBytes(bytes);
    return encode(bytes);
  }

  /** The raw FIPS 204 / FIPS 203 public key, base64. */
  static String rawPublic(KeyPair pair) {
    var spki = pair.getPublic().getEncoded();
    return encode(Arrays.copyOfRange(spki, SPKI_PREFIX, spki.length));
  }

  /** The 32-byte ML-DSA seed, base64: the tail of the JDK's seed-only PKCS#8 encoding. */
  static String seed(KeyPair pair) {
    var pkcs8 = pair.getPrivate().getEncoded();
    return encode(Arrays.copyOfRange(pkcs8, pkcs8.length - SEED_LENGTH, pkcs8.length));
  }

  /** The JDK's PKCS#8 private key, base64 (the ML-KEM {@code private-key} setting). */
  static String pkcs8(KeyPair pair) {
    return encode(pair.getPrivate().getEncoded());
  }

  private static String encode(byte[] bytes) {
    return Base64.getEncoder().encodeToString(bytes);
  }

  private static KeyPair pair(String alg) {
    try {
      return KeyPairGenerator.getInstance(alg).generateKeyPair();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }
}
