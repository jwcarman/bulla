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

import javax.crypto.KDF;
import javax.crypto.spec.HKDFParameterSpec;
import org.jwcarman.bulla.BullaConfigurationException;

/**
 * HKDF (RFC 5869) via the JDK, over the {@link JcaHash} every caller passes: the data or slot
 * suite's declared hash, or the hash a wrapper's id names for its own KWK derivation. There is no
 * default hash.
 */
public final class Hkdf {

  private Hkdf() {}

  /**
   * Looks up the JDK's HKDF over {@code hash}, and nothing more: a startup check.
   *
   * @throws BullaConfigurationException if no provider offers it
   */
  public static void checkAvailable(JcaHash hash) {
    kdf(hash);
  }

  /**
   * Derives {@code length} bytes with HKDF over {@code hash}. A {@code null} salt means no salt,
   * which RFC 5869 defines as HashLen zero bytes; the JDK applies exactly that when no salt is
   * supplied.
   *
   * @throws BullaConfigurationException if no provider offers it
   */
  public static byte[] derive(JcaHash hash, byte[] ikm, byte[] salt, byte[] info, int length) {
    KDF kdf = kdf(hash);
    return Jce.call(
        hash.kdfAlgorithm() + " derivation failed",
        () -> {
          HKDFParameterSpec.Builder extract = HKDFParameterSpec.ofExtract().addIKM(ikm);
          if (salt != null) {
            extract = extract.addSalt(salt);
          }
          return kdf.deriveData(extract.thenExpand(info, length));
        });
  }

  private static KDF kdf(JcaHash hash) {
    String algorithm = hash.kdfAlgorithm();
    return Jce.lookup("KDF", algorithm, () -> KDF.getInstance(algorithm));
  }
}
