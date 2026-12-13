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
import java.util.function.Function;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Labels;

/**
 * Keys derived from a data-encryption key (DEK). Accessors return copies, which the caller should
 * zero when done; {@link #close()} zeroes the retained material, after which every accessor throws
 * {@link IllegalStateException} rather than hand out zeros.
 */
public final class DataKeys implements AutoCloseable {

  private final SuiteHash hash;
  private final byte[] dek;
  private final byte[] encKey;
  private final byte[] commit;
  private final byte[] hdrKey;
  private volatile boolean closed;

  private DataKeys(SuiteHash hash, byte[] dek, byte[] encKey, byte[] commit, byte[] hdrKey) {
    this.hash = hash;
    this.dek = dek;
    this.encKey = encKey;
    this.commit = commit;
    this.hdrKey = hdrKey;
  }

  /**
   * Derives the keys; takes a private copy of {@code dek}.
   *
   * @param dek the data key
   * @param hash the hash the data cipher declares
   * @param enc the data cipher id
   * @param encKeyLength the data cipher's key length, which is {@code encKey}'s
   */
  public static DataKeys derive(byte[] dek, SuiteHash hash, String enc, int encKeyLength) {
    int length = hash.length();
    byte[] copy = dek.clone();
    byte[] encBytes = new ByteWriter().str8(enc).toByteArray();
    byte[] encKey =
        Hkdf.derive(hash, copy, null, concat(Labels.label("data1/enc"), encBytes), encKeyLength);
    byte[] commit =
        Hkdf.derive(hash, copy, null, concat(Labels.label("data1/commit"), encBytes), length);
    byte[] hdrKey = Hkdf.derive(hash, copy, null, Labels.label("key1/header"), length);
    return new DataKeys(hash, copy, encKey, commit, hdrKey);
  }

  /** The suite's hash, which keys the header MAC. */
  public SuiteHash hash() {
    return hash;
  }

  /**
   * Returns a copy of the data cipher key.
   *
   * @return the key
   * @throws IllegalStateException after {@link #close()}
   */
  public byte[] encKey() {
    requireOpen();
    return encKey.clone();
  }

  /**
   * Lends the encryption key to {@code use} without copying it, so no copy is left to wipe; {@code
   * use} must neither change the array nor keep it, and copies what it needs.
   *
   * @param use what to do with the key
   * @param <T> what {@code use} returns
   * @return what {@code use} returns
   * @throws IllegalStateException after {@link #close()}
   */
  public <T> T withEncKey(Function<byte[], T> use) {
    requireOpen();
    return use.apply(encKey);
  }

  /**
   * Returns a copy of the key commitment.
   *
   * @return the commitment
   * @throws IllegalStateException after {@link #close()}
   */
  public byte[] commit() {
    requireOpen();
    return commit.clone();
  }

  /**
   * Returns a copy of the header MAC key.
   *
   * @return the key
   * @throws IllegalStateException after {@link #close()}
   */
  public byte[] hdrKey() {
    requireOpen();
    return hdrKey.clone();
  }

  /** Zeroes the retained material; idempotent. Every later accessor throws. */
  @Override
  public void close() {
    Arrays.fill(dek, (byte) 0);
    Arrays.fill(encKey, (byte) 0);
    Arrays.fill(commit, (byte) 0);
    Arrays.fill(hdrKey, (byte) 0);
    closed = true;
  }

  private void requireOpen() {
    if (closed) {
      throw new IllegalStateException("DataKeys is closed");
    }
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
