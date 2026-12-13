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
package org.jwcarman.bulla.internal.keylayer;

import java.util.Arrays;
import java.util.Optional;
import org.jwcarman.bulla.Cipher;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.internal.crypto.Aead;
import org.jwcarman.bulla.internal.crypto.Hkdf;
import org.jwcarman.bulla.internal.crypto.Sha256;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Labels;
import org.jwcarman.bulla.internal.header.DataSection;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Kwk;

/** Slot identity, binding hash, and wrapping of the data key under a KWK (§6.4). */
public final class SlotCrypto {

  private static final int DEK_LENGTH = 32;
  private static final int WRAP_KEY_LENGTH = 32;
  private static final int EK_LENGTH = 48;
  private static final byte[] ZERO_NONCE = new byte[12];

  private SlotCrypto() {}

  /** Returns {@code label(key1/slot) ‖ u8 headerVersion ‖ dataSection ‖ str8(alg) ‖ str16(kid)}. */
  public static byte[] slotId(int headerVersion, DataSection data, String alg, String kid) {
    return new ByteWriter()
        .raw(Labels.label("key1/slot"))
        .u8(headerVersion)
        .raw(data.encode())
        .str8(alg)
        .str16(kid)
        .toByteArray();
  }

  /** Returns {@code SHA-256(label(key1/bind) ‖ slotId)}, the value sent to backends. */
  public static BindHash bindHash(byte[] slotId) {
    return BindHash.of(Sha256.digest(Labels.label("key1/bind"), slotId));
  }

  /** Returns {@code slotId ‖ str8(keyVersion) ‖ fieldBytes}; an absent key version is empty. */
  public static byte[] slotAad(byte[] slotId, Optional<String> keyVersion, byte[] fieldBytes) {
    return new ByteWriter().raw(slotId).str8(keyVersion.orElse("")).raw(fieldBytes).toByteArray();
  }

  /** Returns {@code HKDF(KWK, info = label(key1/wrap) ‖ SHA-256(slotId), L = 32)}. */
  public static byte[] wrapKey(Kwk kwk, byte[] slotId) {
    byte[] kwkBytes = kwk.bytes();
    try {
      byte[] info =
          new ByteWriter().raw(Labels.label("key1/wrap")).raw(Sha256.digest(slotId)).toByteArray();
      return Hkdf.derive(kwkBytes, null, info, WRAP_KEY_LENGTH);
    } finally {
      Arrays.fill(kwkBytes, (byte) 0);
    }
  }

  /**
   * Wraps {@code dek} with AES-256-GCM under the wrap key, a zero nonce and {@code slotAad}.
   *
   * @return 48 bytes: the encrypted data key and its tag
   * @throws IllegalArgumentException if {@code dek} is not 32 bytes
   */
  public static byte[] wrap(Kwk kwk, byte[] slotId, byte[] slotAad, byte[] dek) {
    if (dek.length != DEK_LENGTH) {
      throw new IllegalArgumentException("dek must be 32 bytes");
    }
    byte[] wrapKey = wrapKey(kwk, slotId);
    try {
      return Aead.seal(Cipher.AES_256_GCM, wrapKey, ZERO_NONCE, dek, slotAad);
    } finally {
      Arrays.fill(wrapKey, (byte) 0);
    }
  }

  /**
   * Recovers the data key; the caller should wipe the result.
   *
   * @throws EnvelopeOpenException if {@code ek} is not 48 bytes or fails authentication
   */
  public static byte[] unwrap(Kwk kwk, byte[] slotId, byte[] slotAad, byte[] ek) {
    if (ek.length != EK_LENGTH) {
      throw new EnvelopeOpenException();
    }
    byte[] wrapKey = wrapKey(kwk, slotId);
    try {
      return Aead.open(Cipher.AES_256_GCM, wrapKey, ZERO_NONCE, ek, slotAad);
    } finally {
      Arrays.fill(wrapKey, (byte) 0);
    }
  }
}
