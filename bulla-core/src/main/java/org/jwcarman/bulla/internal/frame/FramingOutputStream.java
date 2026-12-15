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
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Objects;

/**
 * Seals written bytes into STREAM frames. One full frame is held back until more input or {@link
 * #finish()} shows whether it is the final one. An optional preamble (a container prefix and
 * header) is written just before the first frame, so nothing reaches the target until a frame is
 * sealed. Every frame is fed to a {@link TrailerSealer}, owned by this stream, whose bytes follow
 * the final frame: the encrypted writer signature of a signed body, or nothing.
 *
 * <p>Only {@link #finish()} emits the final frame (the empty frame 0 if nothing was written) and
 * the trailer, then closes. {@link #close()} without it abandons the body: the held-back plaintext
 * is wiped and neither the final frame nor the trailer is written, so the output never opens. Both
 * close the target and wipe the frame parameters and trailer, which this stream owns; close is
 * idempotent, and a no-op after {@code finish()}. Writing or finishing again after a successful
 * {@code finish()} throws {@link IllegalStateException}: the envelope is complete. A {@code
 * finish()} that fails, whether emitting the final frame or closing the target, leaves the stream
 * closed and failed, not finished, so a retry throws {@link IOException}.
 *
 * <p>Any failure while emitting a frame (sealing it, signing, or writing it) or while flushing
 * poisons the stream: the held-back plaintext and the keys are wiped at once, every later {@code
 * write}, {@code flush} and {@code finish} throws, and {@link #close()} only closes the target. A
 * frame index is therefore never used twice, even if the caller retries.
 *
 * <p>A stream is meant for one writer, but {@code write}, {@code flush}, {@code finish} and {@code
 * close} are synchronized, so even concurrent misuse can never seal two frames under one index.
 */
public final class FramingOutputStream extends OutputStream {

  private static final byte[] NONE = new byte[0];

  private final OutputStream out;
  private final FrameParams params;
  private final TrailerSealer trailer;
  private final byte[] buffer;
  private byte[] preamble;
  private int filled;
  private long nextIndex;
  private boolean closed;
  private boolean failed;
  private boolean finished;

  /**
   * Seals frames to {@code target}, writing {@code preamble} just before the first frame and the
   * trailer just after the final one.
   *
   * @param target where the preamble, frames and trailer go; closed by {@link #finish()} or {@link
   *     #close()}
   * @param params the frame parameters; owned by this stream from now on
   * @param preamble the bytes that precede the frames; copied
   * @param trailer fed every frame, its bytes follow the final one; owned from now on
   */
  public FramingOutputStream(
      OutputStream target, FrameParams params, byte[] preamble, TrailerSealer trailer) {
    this(target, params, 0, trailer);
    this.preamble = preamble.clone();
  }

  /** Test seam: starts at {@code firstIndex} so the frame-index limit is reachable. */
  FramingOutputStream(OutputStream target, FrameParams params, long firstIndex) {
    this(target, params, firstIndex, TrailerSealer.none());
  }

  private FramingOutputStream(
      OutputStream target, FrameParams params, long firstIndex, TrailerSealer trailer) {
    this.out = target;
    this.params = params;
    this.trailer = trailer;
    this.buffer = new byte[params.frameSize()];
    this.preamble = NONE;
    this.nextIndex = firstIndex;
  }

  @Override
  public synchronized void write(int b) throws IOException {
    write(new byte[] {(byte) b}, 0, 1);
  }

  @Override
  public synchronized void write(byte[] b, int off, int len) throws IOException {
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

  /**
   * Flushes the target; a failure poisons the stream. Does nothing once the stream is closed, so a
   * wrapper that flushes when it closes does not fail after {@link #finish()}.
   */
  @Override
  public synchronized void flush() throws IOException {
    if (closed) {
      return;
    }
    requireOpen();
    try {
      out.flush();
    } catch (IOException | RuntimeException e) {
      poison();
      throw e;
    }
  }

  /**
   * Completes the body: seals the final frame (the empty frame 0 if nothing was written) and the
   * trailer after it, then closes the target and wipes the keys. The stream is closed afterwards,
   * also when this fails, and what reached the target may then be incomplete.
   *
   * @throws IOException if the stream was closed without finishing or has failed, or the target
   *     cannot be written or closed
   * @throws IllegalStateException if the body is already finished
   */
  public synchronized void finish() throws IOException {
    requireOpen();
    FramingOutputStream self = this;
    try (self) {
      emit(true);
    } catch (IOException | RuntimeException e) {
      // The final frame or closing the target failed: the stream is closed and failed, never
      // finished, so a retry reports it as closed rather than complete.
      failed = true;
      throw e;
    }
    finished = true;
  }

  @Override
  public synchronized void close() throws IOException {
    if (closed) {
      return;
    }
    closed = true;
    wipeBuffer();
    try (params;
        trailer) {
      out.close();
    }
  }

  /** Test seam: a copy of the whole plaintext buffer, held-back bytes and all. */
  synchronized byte[] heldBack() {
    return buffer.clone();
  }

  /**
   * Seals and writes the held-back frame, and after the final one the trailer. The index advances
   * before anything is written, and any exception poisons the stream, so no (key, nonce) pair can
   * be used twice.
   */
  private void emit(boolean last) throws IOException {
    try {
      if (!FrameParams.indexInRange(nextIndex) || (!last && nextIndex == 0xFFFFFFFFL)) {
        throw new IOException("too many frames");
      }
      byte[] frame = FrameSealer.sealFrame(params, nextIndex, last, buffer, 0, filled);
      nextIndex++;
      wipeBuffer();
      trailer.update(frame, 0, frame.length);
      if (preamble.length > 0) {
        out.write(preamble);
        preamble = NONE;
      }
      out.write(frame);
      if (last) {
        out.write(trailer.finish());
      }
    } catch (IOException | RuntimeException e) {
      poison();
      throw e;
    }
  }

  /** Terminal failure: wipes the held-back plaintext and the keys; every later use throws. */
  private void poison() {
    failed = true;
    wipeBuffer();
    params.close();
    trailer.close();
  }

  private void wipeBuffer() {
    Arrays.fill(buffer, 0, filled, (byte) 0);
    filled = 0;
  }

  private void requireOpen() throws IOException {
    if (finished) {
      throw new IllegalStateException("the envelope is already finished");
    }
    if (closed) {
      throw new IOException("stream closed");
    }
    if (failed) {
      throw new IOException("stream failed");
    }
  }
}
