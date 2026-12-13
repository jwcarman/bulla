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

import java.security.GeneralSecurityException;
import org.jwcarman.bulla.Cipher;
import org.jwcarman.bulla.EnvelopeOpenException;

/** AEAD seal and open with a fresh JCE cipher per call (128-bit tag). */
public final class Aead {

  private static final int KEY_LENGTH = 32;
  private static final int NONCE_LENGTH = 12;

  private Aead() {}

  /**
   * @throws IllegalArgumentException if the key or nonce has the wrong length
   */
  public static byte[] seal(
      Cipher cipher, byte[] key, byte[] nonce12, byte[] plaintext, byte[] aad) {
    requireSizes(key, nonce12);
    try {
      return JceCiphers.run(true, cipher == Cipher.AES_256_GCM, key, nonce12, plaintext, aad);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("AEAD seal failed", e);
    }
  }

  /**
   * @throws EnvelopeOpenException if authentication fails
   * @throws IllegalArgumentException if the key or nonce has the wrong length
   */
  public static byte[] open(
      Cipher cipher, byte[] key, byte[] nonce12, byte[] ciphertextAndTag, byte[] aad) {
    requireSizes(key, nonce12);
    try {
      return JceCiphers.run(
          false, cipher == Cipher.AES_256_GCM, key, nonce12, ciphertextAndTag, aad);
    } catch (GeneralSecurityException e) {
      throw new EnvelopeOpenException();
    }
  }

  private static void requireSizes(byte[] key, byte[] nonce) {
    if (key.length != KEY_LENGTH) {
      throw new IllegalArgumentException("key must be 32 bytes");
    }
    if (nonce.length != NONCE_LENGTH) {
      throw new IllegalArgumentException("nonce must be 12 bytes");
    }
  }
}
