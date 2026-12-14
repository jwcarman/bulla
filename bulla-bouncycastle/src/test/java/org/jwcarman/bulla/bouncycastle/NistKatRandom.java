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
package org.jwcarman.bulla.bouncycastle;

import java.io.Serial;
import java.security.SecureRandom;
import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.params.KeyParameter;

/**
 * The {@code randombytes} of the NIST PQC known-answer-test harness: AES-256 CTR-DRBG with no
 * derivation function and no reseeding, instantiated from a 48-byte seed. Each {@link #nextBytes}
 * call is one {@code randombytes} call.
 */
final class NistKatRandom extends SecureRandom {

  @Serial private static final long serialVersionUID = 1L;

  private static final int BLOCK = 16;

  private final byte[] key = new byte[32];
  private final byte[] v = new byte[BLOCK];

  NistKatRandom(byte[] seed) {
    update(seed);
  }

  @Override
  public synchronized void nextBytes(byte[] bytes) {
    for (int offset = 0; offset < bytes.length; offset += BLOCK) {
      System.arraycopy(nextBlock(), 0, bytes, offset, Math.min(BLOCK, bytes.length - offset));
    }
    update(new byte[3 * BLOCK]);
  }

  private void update(byte[] provided) {
    byte[] temp = new byte[3 * BLOCK];
    for (int i = 0; i < 3; i++) {
      System.arraycopy(nextBlock(), 0, temp, i * BLOCK, BLOCK);
    }
    for (int i = 0; i < temp.length; i++) {
      temp[i] ^= provided[i];
    }
    System.arraycopy(temp, 0, key, 0, key.length);
    System.arraycopy(temp, key.length, v, 0, BLOCK);
  }

  /** Increments V as a big-endian counter and encrypts it. */
  private byte[] nextBlock() {
    int i = BLOCK - 1;
    while (i >= 0 && ++v[i] == 0) {
      i--;
    }
    BlockCipher aes = AESEngine.newInstance();
    aes.init(true, new KeyParameter(key));
    byte[] block = new byte[BLOCK];
    aes.processBlock(v, 0, block, 0);
    return block;
  }
}
