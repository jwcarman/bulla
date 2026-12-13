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
import org.jwcarman.bulla.Cipher;
import org.jwcarman.bulla.internal.crypto.ConstantTime;
import org.jwcarman.bulla.internal.format.ByteWriter;

/** Everything needed to seal or open the frames of one envelope. */
public record FrameParams(
    Cipher cipher, byte[] encKey, byte[] noncePrefix, int frameSize, byte[] dataAAD) {

  static final int TAG_LENGTH = 16;
  private static final int PREFIX_LENGTH = 7;
  private static final long MAX_FRAMES = 1L << 32;

  public FrameParams {
    if (encKey.length != 32) {
      throw new IllegalArgumentException("encKey must be 32 bytes");
    }
    if (noncePrefix.length != PREFIX_LENGTH) {
      throw new IllegalArgumentException("noncePrefix must be 7 bytes");
    }
    if (frameSize < 1) {
      throw new IllegalArgumentException("frameSize must be positive");
    }
    encKey = encKey.clone();
    noncePrefix = noncePrefix.clone();
    dataAAD = dataAAD.clone();
  }

  @Override
  public byte[] encKey() {
    return encKey.clone();
  }

  @Override
  public byte[] noncePrefix() {
    return noncePrefix.clone();
  }

  @Override
  public byte[] dataAAD() {
    return dataAAD.clone();
  }

  @Override
  public boolean equals(Object o) {
    return o
            instanceof
            FrameParams(
                var otherCipher,
                var otherKey,
                var otherPrefix,
                var otherFrameSize,
                var otherAad)
        && cipher == otherCipher
        && frameSize == otherFrameSize
        && ConstantTime.equals(encKey, otherKey)
        && Arrays.equals(noncePrefix, otherPrefix)
        && Arrays.equals(dataAAD, otherAad);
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
    return "FrameParams[cipher=" + cipher + ", frameSize=" + frameSize + "]";
  }

  /** Returns the nonce for frame {@code index}: prefix ‖ u32 index ‖ u8 last. */
  byte[] nonce(long index, boolean last) {
    return new ByteWriter().raw(noncePrefix).u32(index).u8(last ? 1 : 0).toByteArray();
  }

  /** Returns the size of a non-final frame including its tag. */
  int fullFrameLength() {
    return frameSize + TAG_LENGTH;
  }

  /** Returns whether a frame with this zero-based index may exist. */
  static boolean indexInRange(long index) {
    return index >= 0 && index < MAX_FRAMES;
  }
}
