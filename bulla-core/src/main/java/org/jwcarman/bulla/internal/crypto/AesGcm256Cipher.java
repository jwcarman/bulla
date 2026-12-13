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

import java.security.spec.AlgorithmParameterSpec;
import javax.crypto.spec.GCMParameterSpec;
import org.jwcarman.bulla.Ciphers;

/** The built-in {@code AES-256-GCM-SHA256} data cipher (12-byte nonce, 128-bit tag). */
public final class AesGcm256Cipher extends JdkAeadCipher {

  private static final int TAG_BITS = 128;

  public AesGcm256Cipher() {
    super(Ciphers.AES_256_GCM, "AES/GCM/NoPadding", "AES");
  }

  @Override
  AlgorithmParameterSpec parameters(byte[] nonce) {
    return new GCMParameterSpec(TAG_BITS, nonce);
  }
}
