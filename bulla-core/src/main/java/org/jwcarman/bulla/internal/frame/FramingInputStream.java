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

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Objects;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.internal.crypto.Aead;

/**
 * Opens STREAM frames from an input stream, one frame at a time. A frame is final exactly when the
 * input ends right after it, so one byte of look-ahead is kept. A frame's plaintext is released
 * only after that frame authenticates. Truncation at a frame boundary is only detected when the
 * input ends, as the final frame then fails to authenticate.
 */
public final class FramingInputStream extends InputStream {

  private static final int NO_LOOKAHEAD = -1;

  private final InputStream source;
  private final FrameParams params;
  private final byte[] raw;
  private byte[] plain = new byte[0];
  private int pos;
  private long nextIndex;
  private int lookahead = NO_LOOKAHEAD;
  private boolean sawFinal;
  private boolean failed;
  private boolean closed;

  public FramingInputStream(InputStream source, FrameParams params) {
    this(source, params, 0);
  }

  /** Test seam: starts at {@code firstIndex} so the frame-index limit is reachable. */
  FramingInputStream(InputStream source, FrameParams params, long firstIndex) {
    this.source = source;
    this.params = params;
    this.raw = new byte[params.fullFrameLength()];
    this.nextIndex = firstIndex;
  }

  @Override
  public int read() throws IOException {
    byte[] one = new byte[1];
    int n = read(one, 0, 1);
    return n < 0 ? -1 : one[0] & 0xFF;
  }

  @Override
  public int read(byte[] b, int off, int len) throws IOException {
    Objects.checkFromIndexSize(off, len, b.length);
    if (closed) {
      throw new IOException("stream closed");
    }
    if (failed) {
      throw new EnvelopeOpenException();
    }
    if (len == 0) {
      return 0;
    }
    while (pos == plain.length) {
      if (sawFinal) {
        return -1;
      }
      loadFrame();
    }
    int n = Math.min(len, plain.length - pos);
    System.arraycopy(plain, pos, b, off, n);
    pos += n;
    return n;
  }

  @Override
  public int available() {
    return plain.length - pos;
  }

  @Override
  public void close() throws IOException {
    closed = true;
    source.close();
  }

  private void loadFrame() throws IOException {
    int have = 0;
    if (lookahead != NO_LOOKAHEAD) {
      raw[0] = (byte) lookahead;
      have = 1;
      lookahead = NO_LOOKAHEAD;
    }
    have += source.readNBytes(raw, have, raw.length - have);
    boolean last = true;
    if (have == raw.length) {
      lookahead = source.read();
      last = lookahead == NO_LOOKAHEAD;
    }
    long index = nextIndex;
    if (have < FrameParams.TAG_LENGTH
        || (last && index > 0 && have == FrameParams.TAG_LENGTH)
        || !FrameParams.indexInRange(index)) {
      throw fail();
    }
    byte[] frame = Arrays.copyOf(raw, have);
    try {
      plain =
          Aead.open(
              params.cipher(), params.encKey(), params.nonce(index, last), frame, params.dataAAD());
    } catch (EnvelopeOpenException e) {
      failed = true;
      throw e;
    }
    pos = 0;
    nextIndex++;
    sawFinal = last;
  }

  private EnvelopeOpenException fail() {
    failed = true;
    return new EnvelopeOpenException();
  }
}
