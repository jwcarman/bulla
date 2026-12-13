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
package org.jwcarman.bulla.internal.frame;

import java.util.Arrays;
import java.util.Objects;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.crypto.ConstantTime;
import org.jwcarman.bulla.internal.format.ByteWriter;

/**
 * Everything needed to seal or open the frames of one envelope. Holds its own copy of {@code
 * encKey}, hands it to the cipher guard without further copies (the guard copies and wipes its
 * own), and wipes it on {@link #close()}. Whoever creates one closes it; a framing stream it is
 * given to owns it from then on. After {@code close()} every accessor and every frame operation
 * throws {@link IllegalStateException}, so a closed instance can never seal or open under an
 * all-zero key.
 */
public final class FrameParams implements AutoCloseable {

  private static final int PREFIX_LENGTH = 7;
  private static final int BASE_NONCE_LENGTH = 12;
  private static final long MAX_FRAMES = 1L << 32;

  private final CheckedCipher cipher;
  private final byte[] encKey;
  private final byte[] noncePrefix;
  private final int frameSize;
  private final byte[] dataAAD;
  private volatile boolean closed;

  /**
   * Copies the key, nonce prefix and AAD.
   *
   * @param cipher the data cipher
   * @param encKey the frame key, of the cipher's key length
   * @param noncePrefix the 7-byte nonce prefix
   * @param frameSize the plaintext size of a non-final frame, at least 1
   * @param dataAAD the associated data of every frame
   */
  public FrameParams(
      CheckedCipher cipher, byte[] encKey, byte[] noncePrefix, int frameSize, byte[] dataAAD) {
    if (encKey.length != cipher.keyLength()) {
      throw new IllegalArgumentException("encKey must be the cipher's key length");
    }
    if (noncePrefix.length != PREFIX_LENGTH) {
      throw new IllegalArgumentException("noncePrefix must be 7 bytes");
    }
    if (frameSize < 1) {
      throw new IllegalArgumentException("frameSize must be positive");
    }
    this.cipher = cipher;
    this.encKey = encKey.clone();
    this.noncePrefix = noncePrefix.clone();
    this.frameSize = frameSize;
    this.dataAAD = dataAAD.clone();
  }

  private void requireOpen() {
    if (closed) {
      throw new IllegalStateException("FrameParams is closed");
    }
  }

  /**
   * Returns the data cipher.
   *
   * @return the cipher
   * @throws IllegalStateException after {@link #close()}
   */
  public CheckedCipher cipher() {
    requireOpen();
    return cipher;
  }

  /**
   * Returns a copy of the key; the caller wipes it. Framing never calls this.
   *
   * @return the key
   * @throws IllegalStateException after {@link #close()}
   */
  public byte[] encKey() {
    requireOpen();
    return encKey.clone();
  }

  /**
   * Returns a copy of the nonce prefix.
   *
   * @return the prefix
   * @throws IllegalStateException after {@link #close()}
   */
  public byte[] noncePrefix() {
    requireOpen();
    return noncePrefix.clone();
  }

  /**
   * Returns the plaintext size of a non-final frame.
   *
   * @return the size in bytes
   * @throws IllegalStateException after {@link #close()}
   */
  public int frameSize() {
    requireOpen();
    return frameSize;
  }

  /**
   * Returns a copy of the frames' associated data.
   *
   * @return the AAD
   * @throws IllegalStateException after {@link #close()}
   */
  public byte[] dataAAD() {
    requireOpen();
    return dataAAD.clone();
  }

  /** Wipes the key; idempotent. Every later accessor and frame operation throws. */
  @Override
  public void close() {
    Arrays.fill(encKey, (byte) 0);
    closed = true;
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof FrameParams that && sameAs(that);
  }

  private boolean sameAs(FrameParams that) {
    return cipher.equals(that.cipher)
        && frameSize == that.frameSize
        && ConstantTime.equals(encKey, that.encKey)
        && Arrays.equals(noncePrefix, that.noncePrefix)
        && Arrays.equals(dataAAD, that.dataAAD);
  }

  @Override
  public int hashCode() {
    int result = Objects.hash(cipher, frameSize);
    result = 31 * result + Arrays.hashCode(encKey);
    result = 31 * result + Arrays.hashCode(noncePrefix);
    return 31 * result + Arrays.hashCode(dataAAD);
  }

  /** Never prints key material, nonce prefix or AAD. */
  @Override
  public String toString() {
    return "FrameParams[cipher=" + cipher.id() + ", frameSize=" + frameSize + "]";
  }

  /**
   * Returns the nonce for frame {@code index}: {@code prefix ‖ u32 index ‖ u8 last ‖ 0^(n − 12)}
   * for a cipher with an {@code n}-byte nonce. The prefix is random per envelope (and the frame key
   * is derived from a fresh data key), so no nonce repeats under a key. The padding is written byte
   * by byte rather than copied from a zero-filled array, which static analysis would take for a
   * constant IV.
   */
  byte[] nonce(long index, boolean last) {
    requireOpen();
    return new ByteWriter()
        .raw(noncePrefix)
        .u32(index)
        .u8(last ? 1 : 0)
        .zeros(cipher.nonceLength() - BASE_NONCE_LENGTH)
        .toByteArray();
  }

  /** Returns the cipher's tag length, by which a sealed frame exceeds its plaintext. */
  int tagLength() {
    requireOpen();
    return cipher.tagLength();
  }

  /** Returns the size of a non-final frame including its tag. */
  int fullFrameLength() {
    return frameSize + tagLength();
  }

  /** Seals one frame. */
  byte[] seal(long index, boolean last, byte[] plaintext) {
    requireOpen();
    return cipher.seal(encKey, nonce(index, last), plaintext, dataAAD);
  }

  /** Opens one frame; any failure is the generic open failure. */
  byte[] open(long index, boolean last, byte[] frame) {
    requireOpen();
    return cipher.open(encKey, nonce(index, last), frame, dataAAD);
  }

  /** Returns whether a frame with this zero-based index may exist. */
  static boolean indexInRange(long index) {
    return index >= 0 && index < MAX_FRAMES;
  }
}
