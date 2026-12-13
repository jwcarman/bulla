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

/** SHA-256 over concatenated parts. */
public final class Sha256 {

  private static final String ALGORITHM = "SHA-256";

  private Sha256() {}

  /**
   * Looks up SHA-256, and nothing more: a startup check.
   *
   * @throws BullaConfigurationException if no provider offers it
   */
  public static void checkAvailable() {
    messageDigest();
  }

  /**
   * Returns SHA-256 of the concatenation of {@code parts}.
   *
   * @throws BullaConfigurationException if no provider offers SHA-256
   */
  public static byte[] digest(byte[]... parts) {
    MessageDigest digest = messageDigest();
    for (byte[] part : parts) {
      digest.update(part);
    }
    return digest.digest();
  }

  /**
   * Returns a fresh SHA-256 digest for incremental hashing.
   *
   * @throws BullaConfigurationException if no provider offers SHA-256
   */
  public static MessageDigest newDigest() {
    return messageDigest();
  }

  private static MessageDigest messageDigest() {
    return Jce.lookup("MessageDigest", ALGORITHM, () -> MessageDigest.getInstance(ALGORITHM));
  }
}
