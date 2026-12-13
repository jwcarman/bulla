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
package org.jwcarman.bulla.internal.crypto;

import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.KEM;
import org.jwcarman.bulla.BullaConfigurationException;

/**
 * Thin wrappers over the JDK's ML-KEM key factory and {@link KEM}. A provider without them is a
 * {@link BullaConfigurationException} naming the service, from every method.
 */
public final class MlKem {

  private MlKem() {}

  /**
   * Looks up the key factory and the KEM of a parameter set, and nothing more: a startup check.
   *
   * @param alg {@code ML-KEM-768} or {@code ML-KEM-1024}, the JCA parameter set
   * @throws BullaConfigurationException naming the service if no provider offers it
   */
  public static void checkAvailable(String alg) {
    keyFactory(alg);
    kem(alg);
  }

  /**
   * Imports an X.509 SubjectPublicKeyInfo-encoded encapsulation key.
   *
   * @param alg {@code ML-KEM-768} or {@code ML-KEM-1024}, the JCA parameter set
   * @param spki the encoded key
   * @return the key; the JDK does not range-check the coefficients on import, {@link #encapsulate}
   *     does
   */
  public static PublicKey publicKey(String alg, byte[] spki) {
    return Jce.call(
        "ML-KEM public key import failed",
        () -> keyFactory(alg).generatePublic(new X509EncodedKeySpec(spki)));
  }

  /**
   * Imports a PKCS#8-encoded decapsulation key.
   *
   * @param alg {@code ML-KEM-768} or {@code ML-KEM-1024}, the JCA parameter set
   * @param pkcs8 the encoded key
   * @return the key
   * @throws InvalidKeySpecException if the bytes are not a valid key of that parameter set
   */
  public static PrivateKey privateKey(String alg, byte[] pkcs8) throws InvalidKeySpecException {
    return keyFactory(alg).generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
  }

  /**
   * Encapsulates a fresh shared secret to the given key, drawing the encapsulation randomness from
   * {@code entropy}.
   *
   * @param alg {@code ML-KEM-768} or {@code ML-KEM-1024}, the JCA parameter set
   * @param key the encapsulation key
   * @param entropy the randomness source
   * @return the shared secret and the ciphertext
   * @throws InvalidKeyException if the key fails the FIPS 203 input checks
   */
  public static KEM.Encapsulated encapsulate(String alg, PublicKey key, Entropy entropy)
      throws InvalidKeyException {
    return kem(alg).newEncapsulator(key, new EntropyRandom(entropy)).encapsulate();
  }

  /**
   * Decapsulates a ciphertext. ML-KEM uses implicit rejection, so a tampered ciphertext of the
   * right length yields an unrelated secret rather than an error.
   *
   * @param alg {@code ML-KEM-768} or {@code ML-KEM-1024}, the JCA parameter set
   * @param key the decapsulation key
   * @param ciphertext a ciphertext of exactly the parameter set's length
   * @return the 32-byte shared secret
   * @throws InvalidKeyException if the key fails the JDK's consistency checks (for example the hash
   *     check of an expanded-form key)
   */
  public static byte[] decapsulate(String alg, PrivateKey key, byte[] ciphertext)
      throws InvalidKeyException {
    var decapsulator = kem(alg).newDecapsulator(key);
    return Jce.call(
        "ML-KEM decapsulation failed", () -> decapsulator.decapsulate(ciphertext).getEncoded());
  }

  private static KeyFactory keyFactory(String alg) {
    return Jce.lookup("KeyFactory", alg, () -> KeyFactory.getInstance(alg));
  }

  private static KEM kem(String alg) {
    return Jce.lookup("KEM", alg, () -> KEM.getInstance(alg));
  }
}
