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
package org.jwcarman.bulla.spi;

/**
 * The hash of one layer's suite (spec section 6.4), which that layer's algorithm declares.
 *
 * <p>A {@link DataCipher}'s hash H drives every derivation from the data key, the header MAC, the
 * signature's body hash and the signature box, and fixes the length of the header's {@code commit}
 * and {@code hdrMac}. A {@link KeyWrapper}'s hash drives its slot's wrap: the HKDF from the KWK,
 * the digest of the slot id in its info, and the {@link BindHash} sent to the backend.
 */
public enum SuiteHash {

  /** SHA-256, 32 bytes. Every built-in cipher and key algorithm uses it. */
  SHA_256(32),

  /** SHA-384, 48 bytes. */
  SHA_384(48);

  private final int length;

  SuiteHash(int length) {
    this.length = length;
  }

  /**
   * The output length in bytes.
   *
   * @return the length
   */
  public int length() {
    return length;
  }
}
