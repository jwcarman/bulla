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
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;

/**
 * Opens STREAM frames from an input stream, one frame at a time. A frame is final exactly when the
 * input ends right after it, so one byte of look-ahead is kept. A frame's plaintext is released
 * only after that frame authenticates. Truncation at a frame boundary is only detected when the
 * input ends, as the final frame then fails to authenticate.
 *
 * <p>This stream owns its frame parameters and wipes them as soon as they are no longer needed:
 * when the final frame has been opened, when a frame fails, and on {@link #close()}. Each frame's
 * plaintext is wiped when the next frame replaces it and on close. An I/O failure from the source
 * also wipes the key, and every later read throws. So does a {@link BullaConfigurationException}
 * from a frame (an algorithm missing from this runtime): every later read rethrows that same
 * exception. Callers must close it, also when they stop reading early.
 *
 * <p>A stream is meant for one reader, but {@code read}, {@code available} and {@code close} are
 * synchronized, so concurrent misuse can't corrupt the frame index or release unauthenticated
 * bytes.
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
  private BullaConfigurationException unavailable;
  private boolean ioFailed;
  private boolean closed;

  /**
   * Opens frames read from {@code source}.
   *
   * @param source the frames; closed by {@link #close()}
   * @param params the frame parameters; owned by this stream from now on
   */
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
  public synchronized int read() throws IOException {
    byte[] one = new byte[1];
    int n = read(one, 0, 1);
    return n < 0 ? -1 : one[0] & 0xFF;
  }

  @Override
  public synchronized int read(byte[] b, int off, int len) throws IOException {
    Objects.checkFromIndexSize(off, len, b.length);
    if (closed) {
      throw new IOException("stream closed");
    }
    if (ioFailed) {
      throw new IOException("stream failed");
    }
    if (unavailable != null) {
      throw unavailable;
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
  public synchronized int available() {
    return plain.length - pos;
  }

  @Override
  public synchronized void close() throws IOException {
    closed = true;
    Arrays.fill(plain, (byte) 0);
    try (params) {
      source.close();
    }
  }

  private void loadFrame() throws IOException {
    int have = readFrame();
    boolean last = lookahead == NO_LOOKAHEAD;
    long index = nextIndex;
    int tag = params.tagLength();
    if (have < tag || (last && index > 0 && have == tag) || !FrameParams.indexInRange(index)) {
      throw fail();
    }
    byte[] frame = Arrays.copyOf(raw, have);
    byte[] opened;
    try {
      opened = params.open(index, last, frame);
    } catch (EnvelopeOpenException _) {
      throw fail();
    } catch (BullaConfigurationException e) {
      // An algorithm missing from this runtime: the stream can never continue, so wipe the key and
      // report the same configuration error on every later read, not the generic failure.
      unavailable = e;
      params.close();
      throw e;
    }
    Arrays.fill(plain, (byte) 0);
    plain = opened;
    pos = 0;
    nextIndex++;
    sawFinal = last;
    if (last) {
      params.close();
    }
  }

  /**
   * Reads one frame's bytes into {@code raw}, plus one byte of look-ahead when the frame is full;
   * returns how many frame bytes were read. The frame is final when no look-ahead byte is left. An
   * I/O failure poisons the stream: the key is wiped and every later read throws.
   */
  private int readFrame() throws IOException {
    int have = 0;
    if (lookahead != NO_LOOKAHEAD) {
      raw[0] = (byte) lookahead;
      have = 1;
      lookahead = NO_LOOKAHEAD;
    }
    try {
      have += source.readNBytes(raw, have, raw.length - have);
      if (have == raw.length) {
        lookahead = source.read();
      }
    } catch (IOException e) {
      ioFailed = true;
      params.close();
      throw e;
    }
    return have;
  }

  /** Marks the stream failed and wipes the key: no later read can release anything. */
  private EnvelopeOpenException fail() {
    failed = true;
    params.close();
    return new EnvelopeOpenException();
  }
}
