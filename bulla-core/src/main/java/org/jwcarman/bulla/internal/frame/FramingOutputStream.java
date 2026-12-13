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

import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Objects;

/**
 * Seals written bytes into STREAM frames. One full frame is held back until more input or {@link
 * #close()} shows whether it is the final one. {@link #close()} emits the final frame (the empty
 * frame 0 if nothing was written), is idempotent, and closes the target stream.
 */
public final class FramingOutputStream extends FilterOutputStream {

  private final FrameParams params;
  private final byte[] buffer;
  private int filled;
  private long nextIndex;
  private boolean closed;

  public FramingOutputStream(OutputStream target, FrameParams params) {
    this(target, params, 0);
  }

  /** Test seam: starts at {@code firstIndex} so the frame-index limit is reachable. */
  FramingOutputStream(OutputStream target, FrameParams params, long firstIndex) {
    super(target);
    this.params = params;
    this.buffer = new byte[params.frameSize()];
    this.nextIndex = firstIndex;
  }

  @Override
  public void write(int b) throws IOException {
    write(new byte[] {(byte) b}, 0, 1);
  }

  @Override
  public void write(byte[] b, int off, int len) throws IOException {
    requireOpen();
    Objects.checkFromIndexSize(off, len, b.length);
    int pos = off;
    int remaining = len;
    while (remaining > 0) {
      if (filled == buffer.length) {
        emit(false);
      }
      int n = Math.min(remaining, buffer.length - filled);
      System.arraycopy(b, pos, buffer, filled, n);
      filled += n;
      pos += n;
      remaining -= n;
    }
  }

  @Override
  public void flush() throws IOException {
    requireOpen();
    out.flush();
  }

  @Override
  public void close() throws IOException {
    if (closed) {
      return;
    }
    closed = true;
    try {
      emit(true);
    } finally {
      out.close();
    }
  }

  private void emit(boolean last) throws IOException {
    if (!FrameParams.indexInRange(nextIndex) || (!last && nextIndex == 0xFFFFFFFFL)) {
      throw new IOException("too many frames");
    }
    out.write(FrameSealer.sealFrame(params, nextIndex, last, buffer, 0, filled));
    nextIndex++;
    filled = 0;
  }

  private void requireOpen() throws IOException {
    if (closed) {
      throw new IOException("stream closed");
    }
  }
}
