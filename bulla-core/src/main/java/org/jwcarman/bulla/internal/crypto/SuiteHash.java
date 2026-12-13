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

/**
 * The hash of a data cipher suite (spec section 6.4), named by the cipher id: an id ending in
 * {@code -SHA384} is a SHA-384 suite, any other id a SHA-256 suite. It drives every derivation from
 * the data key, the header MAC and the body hash, and is the length of {@code commit} and {@code
 * hdrMac}.
 */
public enum SuiteHash {
  SHA_256("SHA-256", "HmacSHA256", "HKDF-SHA256", 32),
  SHA_384("SHA-384", "HmacSHA384", "HKDF-SHA384", 48);

  private static final String SHA_384_SUFFIX = "-SHA384";

  private final String digestAlgorithm;
  private final String macAlgorithm;
  private final String kdfAlgorithm;
  private final int length;

  SuiteHash(String digestAlgorithm, String macAlgorithm, String kdfAlgorithm, int length) {
    this.digestAlgorithm = digestAlgorithm;
    this.macAlgorithm = macAlgorithm;
    this.kdfAlgorithm = kdfAlgorithm;
    this.length = length;
  }

  /** Returns the hash that the data cipher id {@code enc} names. */
  public static SuiteHash of(String enc) {
    return enc.endsWith(SHA_384_SUFFIX) ? SHA_384 : SHA_256;
  }

  /** The output length in bytes, which is also that of {@code commit} and {@code hdrMac}. */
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
}
