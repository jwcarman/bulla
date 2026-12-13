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
package org.jwcarman.bulla.internal.sig;

import java.util.Arrays;
import org.jwcarman.bulla.Cipher;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.internal.crypto.Aead;
import org.jwcarman.bulla.internal.crypto.Entropy;
import org.jwcarman.bulla.internal.crypto.Hkdf;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Labels;
import org.jwcarman.bulla.internal.header.SignatureSection;

/**
 * Sign-then-encrypt box for the writer signature (spec section 9): the signature is stored under a
 * key derived from the DEK, so it reveals nothing to anyone without the DEK.
 */
public final class SignatureBox {

  private static final int SALT_LENGTH = 32;
  private static final int KEY_LENGTH = 32;
  private static final byte[] ZERO_NONCE = new byte[12];

  private SignatureBox() {}

  /**
   * Encrypts {@code sig} under {@code HKDF(DEK, label(sig1/enc) ‖ sigSalt)} with a zero nonce. The
   * key is unique per box because {@code sigSalt} is fresh random, so the zero nonce is never
   * reused under one key.
   *
   * @param entropy supplies the 32-byte {@code sigSalt}
   */
  public static SignatureSection.Present seal(
      byte[] dek, String sigAlg, String sid, byte[] sig, Entropy entropy) {
    byte[] salt = new byte[SALT_LENGTH];
    entropy.nextBytes(salt);
    byte[] key = sigKey(dek, salt);
    try {
      byte[] encSig = Aead.seal(Cipher.AES_256_GCM, key, ZERO_NONCE, sig, aad(sigAlg, sid));
      return new SignatureSection.Present(sigAlg, sid, salt, encSig);
    } finally {
      Arrays.fill(key, (byte) 0);
    }
  }

  /**
   * Decrypts the signature; the caller should wipe the result when done.
   *
   * @throws EnvelopeOpenException if authentication fails (wrong DEK, or an edited {@code sigAlg},
   *     {@code sid}, salt or ciphertext)
   */
  public static byte[] open(byte[] dek, SignatureSection.Present box) {
    byte[] key = sigKey(dek, box.sigSalt());
    try {
      return Aead.open(
          Cipher.AES_256_GCM, key, ZERO_NONCE, box.encSig(), aad(box.sigAlg(), box.sid()));
    } finally {
      Arrays.fill(key, (byte) 0);
    }
  }

  /** Returns {@code HKDF(DEK, info = label(sig1/enc) ‖ sigSalt, L = 32)}. */
  static byte[] sigKey(byte[] dek, byte[] sigSalt) {
    byte[] info = new ByteWriter().raw(Labels.label("sig1/enc")).raw(sigSalt).toByteArray();
    return Hkdf.derive(dek, null, info, KEY_LENGTH);
  }

  private static byte[] aad(String sigAlg, String sid) {
    return new ByteWriter().raw(Labels.label("sig1/enc")).str8(sigAlg).str8(sid).toByteArray();
  }
}
