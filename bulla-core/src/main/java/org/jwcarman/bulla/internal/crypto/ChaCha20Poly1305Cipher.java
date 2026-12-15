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
import javax.crypto.spec.IvParameterSpec;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.spi.SuiteHash;

/** The built-in {@code ChaCha20-Poly1305-SHA256} data cipher (RFC 8439). */
public final class ChaCha20Poly1305Cipher extends JdkAeadCipher {

  public ChaCha20Poly1305Cipher() {
    super(Ciphers.CHACHA20_POLY1305, SuiteHash.SHA_256, "ChaCha20-Poly1305", "ChaCha20");
  }

  @Override
  AlgorithmParameterSpec parameters(byte[] nonce) {
    return new IvParameterSpec(nonce);
  }
}
