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

import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.spi.AuthenticationException;

/**
 * The fixed AES-256-GCM of the key layer: slot wrapping ({@code ek}, spec section 6.4) and the
 * signature box ({@code encSig}, section 9). It is part of the format, not a data cipher, so no
 * cipher configuration ({@code sealCipher}, {@code forbidCipher}, {@code allowCipher}) affects it.
 */
public final class KeyLayerAead {

  private static final AesGcm256Cipher AES = new AesGcm256Cipher();

  private KeyLayerAead() {}

  /**
   * Looks up AES-256-GCM, and nothing more: a startup check.
   *
   * @throws BullaConfigurationException if no provider offers it
   */
  public static void checkAvailable() {
    AES.checkAvailable();
  }

  /**
   * Encrypts under a one-time key and nonce.
   *
   * @throws IllegalArgumentException if the key is not 32 bytes or the nonce not 12
   */
  public static byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
    return AES.seal(key, nonce, plaintext, aad);
  }

  /**
   * Decrypts.
   *
   * @throws EnvelopeOpenException if authentication fails
   * @throws IllegalArgumentException if the key is not 32 bytes or the nonce not 12
   * @throws BullaConfigurationException if no provider offers AES-256-GCM
   */
  public static byte[] open(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad) {
    try {
      return AES.open(key, nonce, ciphertext, aad);
    } catch (AuthenticationException _) {
      throw new EnvelopeOpenException();
    }
  }
}
