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
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Labels;

/** Seals a whole plaintext into STREAM frames (spec section 6.5). */
public final class FrameSealer {

  /** The largest array length the JDK reliably allocates. */
  static final long MAX_ARRAY = Integer.MAX_VALUE - 8L;

  private FrameSealer() {}

  /**
   * Returns {@code label(data1/frame) ‖ u8 dataVersion ‖ str8(enc) ‖ u32 frameSize ‖ prefix ‖
   * commit}.
   */
  public static byte[] dataAAD(
      int dataVersion, String enc, int frameSize, byte[] noncePrefix, byte[] commit) {
    return new ByteWriter()
        .raw(Labels.label("data1/frame"))
        .u8(dataVersion)
        .str8(enc)
        .u32(frameSize)
        .raw(noncePrefix)
        .raw(commit)
        .toByteArray();
  }

  /** Seals one frame; used by the streaming writer as well. Wipes its plaintext copy. */
  static byte[] sealFrame(
      FrameParams p, long index, boolean last, byte[] chunk, int offset, int length) {
    byte[] plain = Arrays.copyOfRange(chunk, offset, offset + length);
    try {
      return p.seal(index, last, plain);
    } finally {
      Arrays.fill(plain, (byte) 0);
    }
  }

  /** Seals {@code plaintext} into the frames of an unsigned body. */
  public static byte[] sealAll(FrameParams p, byte[] plaintext) {
    return sealAll(p, plaintext, TrailerSealer.none());
  }

  /**
   * Seals {@code plaintext} into frames and returns the body: the frames, then {@code trailer}'s
   * bytes over them.
   */
  public static byte[] sealAll(FrameParams p, byte[] plaintext, TrailerSealer trailer) {
    return withTrailer(sealFrames(p, plaintext), trailer);
  }

  /** Returns {@code frames}, a body's frames as stored, followed by {@code trailer}'s bytes. */
  public static byte[] withTrailer(byte[] frames, TrailerSealer trailer) {
    trailer.update(frames, 0, frames.length);
    return new ByteWriter().raw(frames).raw(trailer.finish()).toByteArray();
  }

  private static byte[] sealFrames(FrameParams p, byte[] plaintext) {
    int frameSize = p.frameSize();
    outputSize(plaintext.length, frameSize, p.tagLength());
    int frames = (int) frameCount(plaintext.length, frameSize);
    ByteWriter out = new ByteWriter();
    for (int i = 0; i < frames; i++) {
      int offset = i * frameSize;
      int length = Math.min(frameSize, plaintext.length - offset);
      out.raw(sealFrame(p, i, i == frames - 1, plaintext, offset, length));
    }
    return out.toByteArray();
  }

  /** Returns the number of frames for a plaintext length; empty plaintext is one frame. */
  static long frameCount(long plaintextLength, int frameSize) {
    return Math.max(1, (plaintextLength + frameSize - 1) / frameSize);
  }

  /**
   * Returns the sealed length (plaintext plus one tag per frame).
   *
   * @throws IllegalArgumentException if it cannot fit in a byte array
   */
  static long outputSize(long plaintextLength, int frameSize, int tagLength) {
    long frames = frameCount(plaintextLength, frameSize);
    long size = plaintextLength + tagLength * frames;
    if (!FrameParams.indexInRange(frames - 1) || size > MAX_ARRAY) {
      throw new IllegalArgumentException("plaintext too large");
    }
    return size;
  }
}
