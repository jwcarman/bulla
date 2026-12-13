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
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.internal.crypto.Hkdf;
import org.jwcarman.bulla.internal.crypto.KeyLayerAead;
import org.jwcarman.bulla.internal.crypto.SuiteHash;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Labels;

/**
 * The signature box of spec section 9: AES-256-GCM under {@code sigKey ‖ sigNonce = HKDF-H(DEK, no
 * salt, info = label(sig1/enc) ‖ sigSalt, L = 44)} with {@code aad = label(sig1/enc) ‖ str8(sigAlg)
 * ‖ str8(sid)}. Both the key and the nonce depend on {@code sigSalt}, which is fresh for every
 * signature, so a (key, nonce) pair is never reused.
 *
 * <p>The key and nonce are derived once, so a box outlives the data key it came from; {@link
 * #close()} wipes them, may be repeated, and makes every later use throw.
 */
public final class SignatureBox implements AutoCloseable {

  private static final int KEY_LENGTH = 32;
  private static final int NONCE_LENGTH = 12;
  private static final int MATERIAL_LENGTH = KEY_LENGTH + NONCE_LENGTH;

  private final byte[] key;
  private final byte[] nonce;
  private final byte[] aad;
  private volatile boolean closed;

  /**
   * Derives the box's key and nonce; {@code dek} is not kept.
   *
   * @param hash the data cipher suite's hash, H
   * @param dek the data key
   * @param sigSalt the 32-byte per-signature salt
   * @param sigAlg the signature scheme id, bound as associated data
   * @param sid the signer id, bound as associated data
   */
  public SignatureBox(SuiteHash hash, byte[] dek, byte[] sigSalt, String sigAlg, String sid) {
    byte[] material = sigMaterial(hash, dek, sigSalt);
    try {
      this.key = Arrays.copyOfRange(material, 0, KEY_LENGTH);
      this.nonce = Arrays.copyOfRange(material, KEY_LENGTH, MATERIAL_LENGTH);
    } finally {
      Arrays.fill(material, (byte) 0);
    }
    this.aad = new ByteWriter().raw(Labels.label("sig1/enc")).str8(sigAlg).str8(sid).toByteArray();
  }

  /** Encrypts the padded signature {@code sigPlain}; returns ciphertext ‖ 16-byte tag. */
  public byte[] seal(byte[] sigPlain) {
    requireOpen();
    return KeyLayerAead.seal(key, nonce, sigPlain, aad);
  }

  /**
   * Decrypts; the caller wipes the result.
   *
   * @throws EnvelopeOpenException if authentication fails
   * @throws BullaConfigurationException if no provider offers AES-256-GCM
   */
  public byte[] open(byte[] encSig) {
    requireOpen();
    return KeyLayerAead.open(key, nonce, encSig, aad);
  }

  @Override
  public void close() {
    closed = true;
    Arrays.fill(key, (byte) 0);
    Arrays.fill(nonce, (byte) 0);
  }

  private void requireOpen() {
    if (closed) {
      throw new IllegalStateException("SignatureBox is closed");
    }
  }

  /** Returns the first 32 bytes of {@code HKDF(DEK, info = label(sig1/enc) ‖ sigSalt)}. */
  static byte[] sigKey(SuiteHash hash, byte[] dek, byte[] sigSalt) {
    byte[] material = sigMaterial(hash, dek, sigSalt);
    try {
      return Arrays.copyOfRange(material, 0, KEY_LENGTH);
    } finally {
      Arrays.fill(material, (byte) 0);
    }
  }

  /** Returns the last 12 bytes (32..44) of the same HKDF output that {@link #sigKey} splits. */
  static byte[] sigNonce(SuiteHash hash, byte[] dek, byte[] sigSalt) {
    byte[] material = sigMaterial(hash, dek, sigSalt);
    try {
      return Arrays.copyOfRange(material, KEY_LENGTH, MATERIAL_LENGTH);
    } finally {
      Arrays.fill(material, (byte) 0);
    }
  }

  /** Returns {@code HKDF-H(DEK, no salt, info = label(sig1/enc) ‖ sigSalt, L = 44)}. */
  private static byte[] sigMaterial(SuiteHash hash, byte[] dek, byte[] sigSalt) {
    byte[] info = new ByteWriter().raw(Labels.label("sig1/enc")).raw(sigSalt).toByteArray();
    return Hkdf.derive(hash, dek, null, info, MATERIAL_LENGTH);
  }

  /** Prints no key material. */
  @Override
  public String toString() {
    return "SignatureBox[closed=" + closed + "]";
  }
}
