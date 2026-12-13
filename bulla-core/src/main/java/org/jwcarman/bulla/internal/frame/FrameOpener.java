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

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.internal.crypto.Aead;

/** Opens a whole STREAM body held in memory (spec section 6.5). */
public final class FrameOpener {

  private FrameOpener() {}

  /**
   * Opens every frame of {@code body}.
   *
   * @throws EnvelopeOpenException on any framing or authentication failure
   * @throws IllegalStateException if the plaintext would exceed {@code maxPlaintext}
   */
  public static byte[] openAll(FrameParams p, byte[] body, long maxPlaintext) {
    int full = p.fullFrameLength();
    long frames = ((long) body.length + full - 1) / full;
    if (frames == 0 || !FrameParams.indexInRange(frames - 1)) {
      throw new EnvelopeOpenException();
    }
    long lastLength = body.length - (frames - 1) * full;
    if (lastLength < FrameParams.TAG_LENGTH
        || (frames > 1 && lastLength == FrameParams.TAG_LENGTH)) {
      throw new EnvelopeOpenException();
    }
    long plaintextLength = body.length - frames * FrameParams.TAG_LENGTH;
    if (plaintextLength > maxPlaintext) {
      throw new IllegalStateException("envelope exceeds maxBytes");
    }
    ByteArrayOutputStream out = new ByteArrayOutputStream((int) plaintextLength);
    for (long i = 0; i < frames; i++) {
      boolean last = i == frames - 1;
      int offset = (int) (i * full);
      int length = last ? (int) lastLength : full;
      byte[] frame = Arrays.copyOfRange(body, offset, offset + length);
      out.writeBytes(Aead.open(p.cipher(), p.encKey(), p.nonce(i, last), frame, p.dataAAD()));
    }
    return out.toByteArray();
  }
}
