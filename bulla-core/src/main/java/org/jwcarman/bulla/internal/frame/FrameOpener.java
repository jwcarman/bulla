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
import org.jwcarman.bulla.EnvelopeOpenException;

/** Opens a whole STREAM body held in memory (spec section 6.5). */
public final class FrameOpener {

  private FrameOpener() {}

  /**
   * Opens every frame of {@code body}. Each frame's plaintext is copied into the result and wiped;
   * the result is allocated once, at its exact size.
   *
   * @throws EnvelopeOpenException on any framing or authentication failure
   * @throws IllegalStateException if the plaintext would exceed {@code maxPlaintext}
   */
  public static byte[] openAll(FrameParams p, byte[] body, long maxPlaintext) {
    return openAll(p, body, maxPlaintext, TrailerOpener.none());
  }

  /**
   * Opens every frame of {@code body}, which ends with {@code trailer}'s bytes, then checks the
   * trailer against the frames. The plaintext is returned only once both have passed, and wiped
   * otherwise.
   *
   * @throws EnvelopeOpenException on any framing, authentication or trailer failure
   * @throws IllegalStateException if the plaintext would exceed {@code maxPlaintext}
   */
  public static byte[] openAll(
      FrameParams p, byte[] body, long maxPlaintext, TrailerOpener trailer) {
    int bodyLength = body.length - trailer.length();
    int full = p.fullFrameLength();
    long frames = ((long) bodyLength + full - 1) / full;
    if (frames <= 0) {
      throw new EnvelopeOpenException();
    }
    long lastLength = bodyLength - (frames - 1) * full;
    int tag = p.tagLength();
    if (lastLength < tag || (frames > 1 && lastLength == tag)) {
      throw new EnvelopeOpenException();
    }
    long plaintextLength = bodyLength - frames * tag;
    if (plaintextLength > maxPlaintext) {
      throw new IllegalStateException("envelope exceeds maxBytes");
    }
    byte[] out = new byte[(int) plaintextLength];
    boolean complete = false;
    try {
      for (long i = 0; i < frames; i++) {
        boolean last = i == frames - 1;
        int offset = (int) (i * full);
        int length = last ? (int) lastLength : full;
        byte[] frame = Arrays.copyOfRange(body, offset, offset + length);
        byte[] plain = p.open(i, last, frame);
        System.arraycopy(plain, 0, out, (int) (i * p.frameSize()), plain.length);
        Arrays.fill(plain, (byte) 0);
      }
      trailer.update(body, 0, bodyLength);
      trailer.verify(Arrays.copyOfRange(body, bodyLength, body.length));
      complete = true;
      return out;
    } finally {
      if (!complete) {
        Arrays.fill(out, (byte) 0);
      }
    }
  }

  /**
   * Returns the longest body whose plaintext can fit in {@code maxPlaintext} bytes: that many bytes
   * plus one tag per frame they need (at least one), plus the trailer, never more than the largest
   * array. A longer body certainly exceeds the limit, so a reader can stop reading there.
   */
  public static long maxBodyLength(FrameParams p, long maxPlaintext, int trailerLength) {
    long limit = Math.min(maxPlaintext, FrameSealer.MAX_ARRAY);
    long body =
        limit + FrameSealer.frameCount(limit, p.frameSize()) * p.tagLength() + trailerLength;
    return Math.min(body, FrameSealer.MAX_ARRAY);
  }
}
