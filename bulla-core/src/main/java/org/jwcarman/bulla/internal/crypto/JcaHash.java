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

import java.security.MessageDigest;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * The JCA side of a suite's hash (spec section 6.4), which a data cipher or key wrapper declares as
 * a {@link SuiteHash}: its digest, HMAC and HKDF, and its output length.
 */
public enum JcaHash {
  SHA_256("SHA-256", "HmacSHA256", "HKDF-SHA256", 32),
  SHA_384("SHA-384", "HmacSHA384", "HKDF-SHA384", 48);

  private final String digestAlgorithm;
  private final String macAlgorithm;
  private final String kdfAlgorithm;
  private final int length;

  JcaHash(String digestAlgorithm, String macAlgorithm, String kdfAlgorithm, int length) {
    this.digestAlgorithm = digestAlgorithm;
    this.macAlgorithm = macAlgorithm;
    this.kdfAlgorithm = kdfAlgorithm;
    this.length = length;
  }

  /** Returns the JCA side of a declared suite hash. */
  public static JcaHash of(SuiteHash hash) {
    return valueOf(hash.name());
  }

  /** The output length in bytes; for a data suite, that of {@code commit} and {@code hdrMac}. */
  public int length() {
    return length;
  }

  String macAlgorithm() {
    return macAlgorithm;
  }

  String kdfAlgorithm() {
    return kdfAlgorithm;
  }

  /**
   * Looks up the suite's digest, HMAC and HKDF, and nothing more: a startup check.
   *
   * @throws BullaConfigurationException naming the first one no provider offers
   */
  public void checkAvailable() {
    newDigest();
    Hmac.checkAvailable(this);
    Hkdf.checkAvailable(this);
  }

  /**
   * Returns a fresh digest for incremental hashing.
   *
   * @throws BullaConfigurationException if no provider offers it
   */
  public MessageDigest newDigest() {
    return Jce.lookup(
        "MessageDigest", digestAlgorithm, () -> MessageDigest.getInstance(digestAlgorithm));
  }

  /**
   * Returns the digest of the concatenation of {@code parts}.
   *
   * @throws BullaConfigurationException if no provider offers it
   */
  public byte[] digest(byte[]... parts) {
    MessageDigest digest = newDigest();
    for (byte[] part : parts) {
      digest.update(part);
    }
    return digest.digest();
  }
}
