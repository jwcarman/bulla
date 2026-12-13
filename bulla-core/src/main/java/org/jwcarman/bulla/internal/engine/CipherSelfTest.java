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
package org.jwcarman.bulla.internal.engine;

import java.util.Arrays;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.crypto.Entropy;
import org.jwcarman.bulla.internal.format.Labels;
import org.jwcarman.bulla.spi.AuthenticationException;
import org.jwcarman.bulla.spi.DataCipher;

/**
 * The startup self-test of an enabled add-on data cipher (SPI design section 4.3): a non-empty and
 * an empty plaintext must round-trip with the right lengths, and a flipped ciphertext bit, tag bit,
 * AAD bit, a bit in the first nonce byte (inside core's 12 meaningful bytes) and a bit in the last
 * nonce byte (the zero tail when the nonce is longer than 12) must each make {@code open} throw
 * {@link AuthenticationException}. The realistic bug this catches is an implementation that ignores
 * the AAD or part of the nonce.
 */
public final class CipherSelfTest {

  private static final int PLAINTEXT_LENGTH = 64;

  private CipherSelfTest() {}

  /**
   * Runs the self-test.
   *
   * @param cipher the cipher, inside core's guard
   * @throws BullaConfigurationException naming the id if any check fails or the cipher throws
   */
  public static void run(CheckedCipher cipher) {
    boolean passed;
    try {
      passed = passes(cipher);
    } catch (Exception _) {
      // Exception, not only RuntimeException: an add-on may throw an undeclared checked one.
      passed = false;
    }
    if (!passed) {
      throw new BullaConfigurationException(
          "data cipher " + cipher.id() + " failed its startup self-test");
    }
  }

  private static boolean passes(CheckedCipher checked) {
    DataCipher cipher = checked.cipher();
    byte[] key = random(checked.keyLength());
    byte[] nonce = random(checked.nonceLength());
    byte[] emptyNonce = random(checked.nonceLength());
    byte[] aad = Labels.label("self-test");
    byte[] plaintext = random(PLAINTEXT_LENGTH);
    byte[] sealed = checked.seal(key, nonce, plaintext, aad);
    byte[] empty = checked.seal(key, emptyNonce, new byte[0], aad);
    return opens(cipher, key, nonce, sealed, aad, plaintext)
        && opens(cipher, key, emptyNonce, empty, aad, new byte[0])
        && rejects(cipher, key, nonce, flip(sealed, 0), aad)
        && rejects(cipher, key, nonce, flip(sealed, sealed.length - 1), aad)
        && rejects(cipher, key, nonce, sealed, flip(aad, 0))
        && rejects(cipher, key, flip(nonce, 0), sealed, aad)
        && rejects(cipher, key, flip(nonce, nonce.length - 1), sealed, aad);
  }

  private static boolean opens(
      DataCipher cipher, byte[] key, byte[] nonce, byte[] in, byte[] aad, byte[] expected) {
    try {
      return Arrays.equals(
          cipher.open(key.clone(), nonce.clone(), in.clone(), aad.clone()), expected);
    } catch (AuthenticationException _) {
      return false;
    }
  }

  private static boolean rejects(
      DataCipher cipher, byte[] key, byte[] nonce, byte[] in, byte[] aad) {
    try {
      cipher.open(key.clone(), nonce.clone(), in.clone(), aad.clone());
      return false;
    } catch (AuthenticationException _) {
      return true;
    }
  }

  private static byte[] flip(byte[] bytes, int index) {
    byte[] copy = bytes.clone();
    copy[index] ^= 1;
    return copy;
  }

  private static byte[] random(int length) {
    byte[] bytes = new byte[length];
    Entropy.secure().nextBytes(bytes);
    return bytes;
  }
}
