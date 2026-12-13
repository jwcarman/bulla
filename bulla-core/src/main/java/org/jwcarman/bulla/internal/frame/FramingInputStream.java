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
 * Opens STREAM frames from an input stream, one frame at a time. A body is its frames, then a
 * trailer of fixed length (the encrypted writer signature of a signed body, or nothing). A frame is
 * final exactly when the input ends within a frame and a trailer after it, so that much plus one
 * byte is read ahead. A non-final frame's plaintext is released once that frame authenticates; the
 * final frame's only once the {@link TrailerOpener}, fed every frame as stored, has verified the
 * trailer, and only then is the end of input reported. Truncation at a frame boundary is only
 * detected when the input ends, as the final frame or the trailer then fails to authenticate.
 *
 * <p>This stream owns its frame parameters and trailer opener and wipes them as soon as they are no
 * longer needed: when the final frame and trailer have been checked, when either fails, and on
 * {@link #close()}. Each frame's plaintext is wiped when the next frame replaces it, on close and
 * on any terminal failure, after which {@link #available()} is 0. An I/O failure from the source
 * also wipes the keys, and every later read throws. So does a {@link BullaConfigurationException}
 * from a frame or the trailer (an algorithm missing from this runtime): every later read rethrows
 * that same exception. Callers must close it, also when they stop reading early.
 *
 * <p>A stream is meant for one reader, but {@code read}, {@code available} and {@code close} are
 * synchronized, so concurrent misuse can't corrupt the frame index or release unauthenticated
 * bytes.
 */
public final class FramingInputStream extends InputStream {

  private final InputStream source;
  private final FrameParams params;
  private final TrailerOpener trailer;
  private final byte[] window;
  private int have;
  private byte[] plain = new byte[0];
  private int pos;
  private long nextIndex;
  private boolean sawFinal;
  private boolean failed;
  private BullaConfigurationException unavailable;
  private boolean ioFailed;
  private boolean closed;

  /**
   * Opens the frames of an unsigned body read from {@code source}.
   *
   * @param source the frames; closed by {@link #close()}
   * @param params the frame parameters; owned by this stream from now on
   */
  public FramingInputStream(InputStream source, FrameParams params) {
    this(source, params, TrailerOpener.none(), 0);
  }

  /**
   * Opens the frames read from {@code source}, then checks the trailer after them.
   *
   * @param source the frames and trailer; closed by {@link #close()}
   * @param params the frame parameters; owned by this stream from now on
   * @param trailer checks the trailer; owned by this stream from now on
   */
  public FramingInputStream(InputStream source, FrameParams params, TrailerOpener trailer) {
    this(source, params, trailer, 0);
  }

  /** Test seam: starts at {@code firstIndex} so the frame-index limit is reachable. */
  FramingInputStream(InputStream source, FrameParams params, long firstIndex) {
    this(source, params, TrailerOpener.none(), firstIndex);
  }

  private FramingInputStream(
      InputStream source, FrameParams params, TrailerOpener trailer, long firstIndex) {
    this.source = source;
    this.params = params;
    this.trailer = trailer;
    this.window = new byte[params.fullFrameLength() + trailer.length() + 1];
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

  /** The released plaintext not yet read; 0 once the stream is closed or has failed. */
  @Override
  public synchronized int available() {
    return plain.length - pos;
  }

  @Override
  public synchronized void close() throws IOException {
    closed = true;
    dropPlaintext();
    try (params;
        trailer) {
      source.close();
    }
  }

  /** Test seam: a copy of the plaintext this stream still holds. */
  synchronized byte[] held() {
    return plain.clone();
  }

  private void loadFrame() throws IOException {
    fill();
    boolean last = have < window.length;
    int length = last ? have - trailer.length() : params.fullFrameLength();
    long index = nextIndex;
    int tag = params.tagLength();
    if (length < tag || (last && index > 0 && length == tag) || !FrameParams.indexInRange(index)) {
      throw fail();
    }
    byte[] opened = open(index, last, length);
    if (!last) {
      System.arraycopy(window, length, window, 0, have - length);
      have -= length;
    }
    Arrays.fill(plain, (byte) 0);
    plain = opened;
    pos = 0;
    nextIndex++;
    sawFinal = last;
    if (last) {
      closeKeys();
    }
  }

  /**
   * Opens the frame at the start of the window and feeds it to the trailer opener; for the final
   * frame, also checks the trailer that follows it. An authentication failure poisons the stream
   * with the generic failure; a missing algorithm poisons it with that configuration error, which
   * every later read reports. Any other failure poisons it with the generic failure. In every case
   * the keys and any opened plaintext are wiped.
   */
  private byte[] open(long index, boolean last, int length) {
    byte[] frame = Arrays.copyOf(window, length);
    byte[] opened = null;
    try {
      opened = params.open(index, last, frame);
      trailer.update(frame, 0, length);
      if (last) {
        trailer.verify(Arrays.copyOfRange(window, length, have));
      }
      return opened;
    } catch (EnvelopeOpenException _) {
      wipe(opened);
      throw fail();
    } catch (BullaConfigurationException e) {
      // An algorithm missing from this runtime: the stream can never continue, so wipe the keys and
      // report the same configuration error on every later read, not the generic failure.
      wipe(opened);
      unavailable = e;
      terminate();
      throw e;
    } catch (RuntimeException _) {
      // Anything else escaping the final frame's check must not leave the stream usable: fail it
      // with the generic failure, which says nothing about what went wrong.
      wipe(opened);
      throw fail();
    }
  }

  private static void wipe(byte[] bytes) {
    if (bytes != null) {
      Arrays.fill(bytes, (byte) 0);
    }
  }

  /**
   * Reads into the window until it is full (a full frame, a trailer and one byte more) or the input
   * ends. An I/O failure poisons the stream: the keys are wiped and every later read throws.
   */
  private void fill() throws IOException {
    try {
      have += source.readNBytes(window, have, window.length - have);
    } catch (IOException e) {
      ioFailed = true;
      terminate();
      throw e;
    }
  }

  /** Marks the stream failed and wipes the keys: no later read can release anything. */
  private EnvelopeOpenException fail() {
    failed = true;
    terminate();
    return new EnvelopeOpenException();
  }

  /** Terminal failure: drops the plaintext held from the last frame and wipes the keys. */
  private void terminate() {
    dropPlaintext();
    closeKeys();
  }

  /** Wipes the held plaintext and releases nothing more, so {@link #available()} is 0. */
  private void dropPlaintext() {
    Arrays.fill(plain, (byte) 0);
    plain = new byte[0];
    pos = 0;
  }

  private void closeKeys() {
    params.close();
    trailer.close();
  }
}
