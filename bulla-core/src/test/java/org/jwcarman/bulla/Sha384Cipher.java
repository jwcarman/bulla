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
package org.jwcarman.bulla;

import java.security.GeneralSecurityException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.jwcarman.bulla.spi.AuthenticationException;
import org.jwcarman.bulla.spi.DataCipher;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * A test-only SHA-384 data cipher suite: AES-256-GCM from the JDK, declaring SHA-384 as its hash,
 * so every data-layer derivation, the header MAC and the body hash use SHA-384 and the commitment
 * and header MAC are 48 bytes. Not a production suite.
 */
final class Sha384Cipher implements DataCipher {

  static final String ID = "AES-256-GCM-SHA384";

  private static final int TAG_BITS = 128;

  @Override
  public String id() {
    return ID;
  }

  @Override
  public SuiteHash hash() {

    return SuiteHash.SHA_384;
  }

  @Override
  public int keyLength() {
    return 32;
  }

  @Override
  public int nonceLength() {
    return 12;
  }

  @Override
  public int tagLength() {
    return 16;
  }

  @Override
  public byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
    try {
      return run(Cipher.ENCRYPT_MODE, key, nonce, plaintext, aad);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  @Override
  public byte[] open(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad)
      throws AuthenticationException {
    try {
      return run(Cipher.DECRYPT_MODE, key, nonce, ciphertext, aad);
    } catch (GeneralSecurityException _) {
      throw new AuthenticationException();
    }
  }

  private static byte[] run(int mode, byte[] key, byte[] nonce, byte[] input, byte[] aad)
      throws GeneralSecurityException {
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
    cipher.updateAAD(aad);
    return cipher.doFinal(input);
  }
}
