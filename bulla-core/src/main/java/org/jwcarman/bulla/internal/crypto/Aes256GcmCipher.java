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
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * The built-in {@code AES-256-GCM-SHA256} and {@code AES-256-GCM-SHA384} data ciphers (12-byte
 * nonce, 128-bit tag): the same AEAD, differing only in the suite's hash.
 */
public final class Aes256GcmCipher extends JdkAeadCipher {

  private static final int TAG_BITS = 128;

  /** The {@code AES-256-GCM-SHA256} cipher. */
  public Aes256GcmCipher() {
    this(Ciphers.AES_256_GCM, SuiteHash.SHA_256);
  }

  private Aes256GcmCipher(String id, SuiteHash hash) {
    super(id, hash, "AES/GCM/NoPadding", "AES");
  }

  /**
   * Returns the {@code AES-256-GCM-SHA384} cipher, the CNSA 2.0 data suite.
   *
   * @return the cipher
   */
  public static Aes256GcmCipher sha384() {
    return new Aes256GcmCipher(Ciphers.AES_256_GCM_SHA384, SuiteHash.SHA_384);
  }

  @Override
  AlgorithmParameterSpec parameters(byte[] nonce) {
    return new GCMParameterSpec(TAG_BITS, nonce);
  }
}
