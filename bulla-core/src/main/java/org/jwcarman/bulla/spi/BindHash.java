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

import java.util.Arrays;
import java.util.Objects;
import org.jwcarman.bulla.internal.format.Hex;

/**
 * The binding hash of one envelope slot, {@code H(label(key1/bind) || slotId)} under the slot
 * algorithm's {@link SuiteHash}: 32 bytes for SHA-256, 48 for SHA-384. It is unique per envelope
 * because it covers the commitment and the nonce prefix. Backends that can bind request data (an
 * AWS encryption context) use {@link #hex()}; the rest ignore it. It is not secret.
 */
public final class BindHash {

  private final byte[] bytes;

  private BindHash(byte[] bytes) {
    this.bytes = bytes;
  }

  /**
   * Wraps a copy of the given hash.
   *
   * @param bytes 32 or 48 bytes, a SHA-256 or SHA-384 output; the array is copied
   * @return the binding hash
   * @throws IllegalArgumentException if the length is neither 32 nor 48
   */
  public static BindHash of(byte[] bytes) {
    Objects.requireNonNull(bytes, "bytes");
    if (bytes.length != 32 && bytes.length != 48) {
      throw new IllegalArgumentException("a bind hash must be 32 or 48 bytes");
    }
    return new BindHash(bytes.clone());
  }

  /**
   * A copy of the hash bytes.
   *
   * @return a new 32-byte array
   */
  public byte[] bytes() {
    return bytes.clone();
  }

  /**
   * The hash as lowercase hexadecimal, as used for the AWS encryption context.
   *
   * @return 64 lowercase hex characters
   */
  public String hex() {
    return Hex.encode(bytes);
  }

  @Override
  public boolean equals(Object other) {
    return this == other || (other instanceof BindHash that && Arrays.equals(bytes, that.bytes));
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(bytes);
  }

  @Override
  public String toString() {
    return "BindHash[" + hex() + "]";
  }
}
