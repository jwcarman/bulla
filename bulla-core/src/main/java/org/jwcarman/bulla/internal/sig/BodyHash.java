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

import java.security.MessageDigest;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.internal.crypto.Sha256;
import org.jwcarman.bulla.internal.format.Labels;

/**
 * {@code bodyHash = SHA-256(label(sig1/body) ‖ frame_0 ‖ … ‖ frame_last)} (spec section 9): every
 * frame exactly as stored, ciphertext and tag, in order. A plain hash: what the signature needs is
 * second-preimage resistance, which a key derived from the data key would not add to against a
 * reader who holds it.
 */
public final class BodyHash {

  /** The length of a body hash in bytes. */
  public static final int LENGTH = 32;

  private final MessageDigest digest;

  /**
   * Starts a hash with the label fed in.
   *
   * @throws BullaConfigurationException if no provider offers SHA-256
   */
  public BodyHash() {
    this.digest = Sha256.newDigest();
    digest.update(Labels.label("sig1/body"));
  }

  /** Feeds frame bytes, as stored. */
  public void update(byte[] bytes, int offset, int length) {
    digest.update(bytes, offset, length);
  }

  /** Returns the hash of everything fed; the hash starts over afterwards, without the label. */
  public byte[] digest() {
    return digest.digest();
  }

  /** Returns the body hash of {@code frames}, all of a body's frames as stored. */
  public static byte[] of(byte[] frames) {
    BodyHash hash = new BodyHash();
    hash.update(frames, 0, frames.length);
    return hash.digest();
  }
}
