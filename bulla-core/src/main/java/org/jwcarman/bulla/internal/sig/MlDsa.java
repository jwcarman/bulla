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
package org.jwcarman.bulla.internal.sig;

import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Set;
import org.jwcarman.bulla.internal.crypto.Jce;

/**
 * Pure ML-DSA (FIPS 204) with the empty context string, over the JDK's {@link Signature}.
 *
 * <p>JDK 25 findings (pinned by {@code MlDsaTest}): the per-parameter-set name ({@code ML-DSA-65})
 * is used rather than the generic {@code ML-DSA}, because it refuses a key of another parameter
 * set, which makes {@code alg} authoritative. The JDK signs the message directly (no pre-hash) with
 * an empty context, and signing is randomized (hedged) by default. A signature of the wrong length
 * makes {@code verify} throw, which {@link #verify} turns into {@code false}. Signatures are 2420,
 * 3309 and 4627 bytes for ML-DSA-44, -65 and -87.
 */
public final class MlDsa {

  private static final Set<String> ALGORITHMS = Set.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87");

  private MlDsa() {}

  /**
   * Returns whether {@code alg} is one of {@code ML-DSA-44}, {@code ML-DSA-65}, {@code ML-DSA-87}.
   */
  public static boolean isSupported(String alg) {
    return ALGORITHMS.contains(alg);
  }

  /**
   * Returns whether {@code key} is a public key of parameter set {@code alg}. The JDK reports every
   * ML-DSA key as algorithm {@code ML-DSA} whatever its parameter set, so the name cannot tell them
   * apart; the per-set {@link Signature} refuses a key of another set, and that refusal is the
   * answer.
   */
  public static boolean acceptsPublicKey(String alg, PublicKey key) {
    return Jce.call(
        "ML-DSA signature unavailable",
        () -> {
          var signature = Signature.getInstance(alg);
          try {
            signature.initVerify(key);
            return true;
          } catch (InvalidKeyException _) {
            return false;
          }
        });
  }

  /** Returns whether {@code key} is a private key of parameter set {@code alg}. */
  public static boolean acceptsPrivateKey(String alg, PrivateKey key) {
    return Jce.call(
        "ML-DSA signature unavailable",
        () -> {
          var signature = Signature.getInstance(alg);
          try {
            signature.initSign(key);
            return true;
          } catch (InvalidKeyException _) {
            return false;
          }
        });
  }

  /**
   * Signs {@code msg} (pure ML-DSA, empty context, randomized).
   *
   * @throws IllegalStateException if the key is not an ML-DSA private key of parameter set {@code
   *     alg}
   */
  public static byte[] sign(String alg, PrivateKey key, byte[] msg) {
    return Jce.call(
        "ML-DSA signing failed",
        () -> {
          var signature = Signature.getInstance(alg);
          signature.initSign(key);
          signature.update(msg);
          return signature.sign();
        });
  }

  /**
   * Verifies a signature. Never throws: a wrong-length or malformed signature, a key of another
   * parameter set or type, or an unknown algorithm all yield {@code false}.
   */
  public static boolean verify(String alg, PublicKey key, byte[] msg, byte[] sig) {
    try {
      var signature = Signature.getInstance(alg);
      signature.initVerify(key);
      signature.update(msg);
      return signature.verify(sig);
    } catch (GeneralSecurityException _) {
      return false;
    }
  }
}
