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
import java.security.spec.AlgorithmParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.spi.AuthenticationException;
import org.jwcarman.bulla.spi.DataCipher;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * A JDK AEAD with a 32-byte key, a 12-byte nonce, a 16-byte tag at the end and the suite's declared
 * hash, using a fresh JCE {@link Cipher} per call.
 */
abstract sealed class JdkAeadCipher implements DataCipher
    permits Aes256GcmCipher, ChaCha20Poly1305Cipher {

  static final int KEY_LENGTH = 32;
  static final int NONCE_LENGTH = 12;
  static final int TAG_LENGTH = 16;

  private final String id;
  private final SuiteHash hash;
  private final String transformation;
  private final String keyAlgorithm;

  JdkAeadCipher(String id, SuiteHash hash, String transformation, String keyAlgorithm) {
    this.id = id;
    this.hash = hash;
    this.transformation = transformation;
    this.keyAlgorithm = keyAlgorithm;
  }

  /** Returns the JCE parameters for a nonce. */
  abstract AlgorithmParameterSpec parameters(byte[] nonce);

  @Override
  public final String id() {
    return id;
  }

  @Override
  public final SuiteHash hash() {
    return hash;
  }

  @Override
  public final int keyLength() {
    return KEY_LENGTH;
  }

  @Override
  public final int nonceLength() {
    return NONCE_LENGTH;
  }

  @Override
  public final int tagLength() {
    return TAG_LENGTH;
  }

  /**
   * Looks up the JCE cipher, and nothing more.
   *
   * @throws BullaConfigurationException naming the transformation if no provider offers it
   */
  @Override
  public final void checkAvailable() {
    newCipher();
  }

  /**
   * @throws IllegalArgumentException if the key or nonce has the wrong length
   * @throws BullaConfigurationException if no provider offers the transformation
   */
  @Override
  public final byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
    requireSizes(key, nonce);
    Cipher cipher = newCipher();
    return Jce.call(
        id + " seal failed", () -> run(cipher, Cipher.ENCRYPT_MODE, key, nonce, plaintext, aad));
  }

  /**
   * The lookup stays outside the authentication catch: a provider without the transformation is a
   * configuration error, not a forged envelope.
   *
   * @throws IllegalArgumentException if the key or nonce has the wrong length
   * @throws BullaConfigurationException if no provider offers the transformation
   */
  @Override
  public final byte[] open(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad)
      throws AuthenticationException {
    requireSizes(key, nonce);
    Cipher cipher = newCipher();
    try {
      return run(cipher, Cipher.DECRYPT_MODE, key, nonce, ciphertext, aad);
    } catch (GeneralSecurityException _) {
      throw new AuthenticationException();
    }
  }

  private Cipher newCipher() {
    return Jce.lookup("Cipher", transformation, () -> Cipher.getInstance(transformation));
  }

  private byte[] run(Cipher cipher, int mode, byte[] key, byte[] nonce, byte[] input, byte[] aad)
      throws GeneralSecurityException {
    cipher.init(mode, new SecretKeySpec(key, keyAlgorithm), parameters(nonce));
    cipher.updateAAD(aad);
    return cipher.doFinal(input);
  }

  private static void requireSizes(byte[] key, byte[] nonce) {
    if (key.length != KEY_LENGTH) {
      throw new IllegalArgumentException("key must be 32 bytes");
    }
    if (nonce.length != NONCE_LENGTH) {
      throw new IllegalArgumentException("nonce must be 12 bytes");
    }
  }

  @Override
  public final String toString() {
    return id;
  }
}
