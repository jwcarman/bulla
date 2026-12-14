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

/** The built-in data ciphers inside core's guard, for tests of the layers above. */
public final class TestCiphers {

  public static final CheckedCipher AES = new CheckedCipher(new AesGcm256Cipher());
  public static final CheckedCipher AES_SHA384 = new CheckedCipher(AesGcm256Cipher.sha384());
  public static final CheckedCipher CHACHA = new CheckedCipher(new ChaCha20Poly1305Cipher());

  private TestCiphers() {}

  /** Returns the built-in cipher with an id. */
  public static CheckedCipher of(String id) {
    if (id.equals(AES.id())) {
      return AES;
    }
    return id.equals(AES_SHA384.id()) ? AES_SHA384 : CHACHA;
  }
}
