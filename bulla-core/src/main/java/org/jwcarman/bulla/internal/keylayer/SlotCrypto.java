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
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.internal.crypto.Hkdf;
import org.jwcarman.bulla.internal.crypto.JcaHash;
import org.jwcarman.bulla.internal.crypto.KeyLayerAead;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Labels;
import org.jwcarman.bulla.internal.header.DataSection;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Kwk;

/**
 * Slot identity, binding hash, and wrapping of the data key under a KWK (§6.4). The binding hash
 * and the wrap derivation use the slot algorithm's hash H; the wrap is AES-256-GCM.
 */
public final class SlotCrypto {

  private static final int DEK_LENGTH = 32;
  private static final int WRAP_KEY_LENGTH = 32;
  private static final int WRAP_NONCE_LENGTH = 12;
  private static final int WRAP_MATERIAL_LENGTH = WRAP_KEY_LENGTH + WRAP_NONCE_LENGTH;
  private static final int EK_LENGTH = 48;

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

  /** Returns {@code H(label(key1/bind) ‖ slotId)}, the value sent to backends. */
  public static BindHash bindHash(JcaHash hash, byte[] slotId) {
    return BindHash.of(hash.digest(Labels.label("key1/bind"), slotId));
  }

  /** Returns {@code slotId ‖ str8(keyVersion) ‖ fieldBytes}; an absent key version is empty. */
  public static byte[] slotAad(byte[] slotId, Optional<String> keyVersion, byte[] fieldBytes) {
    return new ByteWriter().raw(slotId).str8(keyVersion.orElse("")).raw(fieldBytes).toByteArray();
  }

  /** Returns the first 32 bytes of {@code HKDF-H(KWK, info = label(key1/wrap) ‖ H(slotId))}. */
  static byte[] wrapKey(JcaHash hash, Kwk kwk, byte[] slotId) {
    byte[] material = wrapMaterial(hash, kwk, slotId);
    try {
      return Arrays.copyOfRange(material, 0, WRAP_KEY_LENGTH);
    } finally {
      Arrays.fill(material, (byte) 0);
    }
  }

  /** Returns the last 12 bytes (32..44) of the same HKDF output that {@link #wrapKey} splits. */
  static byte[] wrapNonce(JcaHash hash, Kwk kwk, byte[] slotId) {
    byte[] material = wrapMaterial(hash, kwk, slotId);
    try {
      return Arrays.copyOfRange(material, WRAP_KEY_LENGTH, WRAP_MATERIAL_LENGTH);
    } finally {
      Arrays.fill(material, (byte) 0);
    }
  }

  /** Returns {@code HKDF-H(KWK, no salt, info = label(key1/wrap) ‖ H(slotId), L = 44)}. */
  private static byte[] wrapMaterial(JcaHash hash, Kwk kwk, byte[] slotId) {
    byte[] kwkBytes = kwk.bytes();
    try {
      byte[] info =
          new ByteWriter().raw(Labels.label("key1/wrap")).raw(hash.digest(slotId)).toByteArray();
      return Hkdf.derive(hash, kwkBytes, null, info, WRAP_MATERIAL_LENGTH);
    } finally {
      Arrays.fill(kwkBytes, (byte) 0);
    }
  }

  /**
   * Wraps {@code dek} with AES-256-GCM under the derived wrap key, the nonce derived beside it and
   * {@code slotAad}.
   *
   * @return 48 bytes: the encrypted data key and its tag
   * @throws IllegalArgumentException if {@code dek} is not 32 bytes
   */
  public static byte[] wrap(JcaHash hash, Kwk kwk, byte[] slotId, byte[] slotAad, byte[] dek) {
    if (dek.length != DEK_LENGTH) {
      throw new IllegalArgumentException("dek must be 32 bytes");
    }
    byte[] material = wrapMaterial(hash, kwk, slotId);
    byte[] wrapKey = Arrays.copyOfRange(material, 0, WRAP_KEY_LENGTH);
    byte[] wrapNonce = Arrays.copyOfRange(material, WRAP_KEY_LENGTH, WRAP_MATERIAL_LENGTH);
    try {
      return KeyLayerAead.seal(wrapKey, wrapNonce, dek, slotAad);
    } finally {
      Arrays.fill(material, (byte) 0);
      Arrays.fill(wrapKey, (byte) 0);
      Arrays.fill(wrapNonce, (byte) 0);
    }
  }

  /**
   * Recovers the data key; the caller should wipe the result.
   *
   * @throws EnvelopeOpenException if {@code ek} is not 48 bytes or fails authentication
   */
  public static byte[] unwrap(JcaHash hash, Kwk kwk, byte[] slotId, byte[] slotAad, byte[] ek) {
    if (ek.length != EK_LENGTH) {
      throw new EnvelopeOpenException();
    }
    byte[] material = wrapMaterial(hash, kwk, slotId);
    byte[] wrapKey = Arrays.copyOfRange(material, 0, WRAP_KEY_LENGTH);
    byte[] wrapNonce = Arrays.copyOfRange(material, WRAP_KEY_LENGTH, WRAP_MATERIAL_LENGTH);
    try {
      return KeyLayerAead.open(wrapKey, wrapNonce, ek, slotAad);
    } finally {
      Arrays.fill(material, (byte) 0);
      Arrays.fill(wrapKey, (byte) 0);
      Arrays.fill(wrapNonce, (byte) 0);
    }
  }
}
