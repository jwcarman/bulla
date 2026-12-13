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

import java.util.Arrays;
import org.jwcarman.bulla.Cipher;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Labels;

/**
 * Keys derived from a data-encryption key (DEK). Accessors return copies, which the caller should
 * zero when done; {@link #close()} zeroes the retained material.
 */
public final class DataKeys implements AutoCloseable {

  private static final int LENGTH = 32;

  private final byte[] dek;
  private final byte[] encKey;
  private final byte[] commit;
  private final byte[] hdrKey;

  private DataKeys(byte[] dek, byte[] encKey, byte[] commit, byte[] hdrKey) {
    this.dek = dek;
    this.encKey = encKey;
    this.commit = commit;
    this.hdrKey = hdrKey;
  }

  /** Derives the keys; takes a private copy of {@code dek}. */
  public static DataKeys derive(byte[] dek, Cipher cipher) {
    byte[] copy = dek.clone();
    byte[] enc = new ByteWriter().str8(cipher.id()).toByteArray();
    byte[] encKey = Hkdf.derive(copy, null, concat(Labels.label("data1/enc"), enc), LENGTH);
    byte[] commit = Hkdf.derive(copy, null, concat(Labels.label("data1/commit"), enc), LENGTH);
    byte[] hdrKey = Hkdf.derive(copy, null, Labels.label("key1/header"), LENGTH);
    return new DataKeys(copy, encKey, commit, hdrKey);
  }

  public byte[] encKey() {
    return encKey.clone();
  }

  public byte[] commit() {
    return commit.clone();
  }

  public byte[] hdrKey() {
    return hdrKey.clone();
  }

  /** Returns the key that encrypts the signature, derived from the DEK and the signature salt. */
  public byte[] sigKey(byte[] sigSalt) {
    return Hkdf.derive(dek, null, concat(Labels.label("sig1/enc"), sigSalt), LENGTH);
  }

  @Override
  public void close() {
    Arrays.fill(dek, (byte) 0);
    Arrays.fill(encKey, (byte) 0);
    Arrays.fill(commit, (byte) 0);
    Arrays.fill(hdrKey, (byte) 0);
  }

  /** Returns true when every retained key array is all zeros. */
  boolean zeroed() {
    for (byte[] key : new byte[][] {dek, encKey, commit, hdrKey}) {
      for (byte b : key) {
        if (b != 0) {
          return false;
        }
      }
    }
    return true;
  }

  private static byte[] concat(byte[] a, byte[] b) {
    return new ByteWriter().raw(a).raw(b).toByteArray();
  }
}
