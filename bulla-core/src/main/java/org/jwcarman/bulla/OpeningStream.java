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
package org.jwcarman.bulla;

import java.io.IOException;
import java.io.InputStream;
import java.util.Objects;

/**
 * The plaintext of a value being opened as it is read. Create one with {@link StreamOpener#opening}
 * or {@link StreamOpener#openingDetached}; the header has authenticated before it is returned.
 *
 * <p>Plaintext is released frame by frame, each frame only after it authenticates; in a signed
 * value the final frame and the end of the stream are released only after the signature verifies. A
 * truncation, trailing bytes or a bad signature surfaces at the end, as {@link RefusedException}
 * from {@code read}, so do not act on partial output. {@link #result()} is {@link
 * StreamResult.Unfinished} until a read has returned {@code -1}, and {@link StreamResult.Finished}
 * after; at that read, on the reading thread, a stale value is reported to the {@link
 * StaleListener}, once.
 *
 * <p>The stream holds the frame key and <strong>must be closed</strong>, also when reading stops
 * early; closing wipes the key and closes the source.
 *
 * <pre>{@code
 * try (OpeningStream in = opener.opening(ref, Files.newInputStream(path))) {
 *   in.transferTo(sink);
 *   if (in.result() instanceof StreamResult.Finished(var provenance, var staleness, var openedBy)) {
 *     ...
 *   }
 * }
 * }</pre>
 *
 * <p>A stream is meant for one reader; its methods are synchronized, so concurrent misuse can't
 * report the end twice.
 */
public final class OpeningStream extends InputStream {

  private final InputStream plaintext;
  private final StreamResult.Finished finished;
  private final Runnable atEnd;
  private StreamResult result = new StreamResult.Unfinished();

  /**
   * Wraps a plaintext stream whose header has authenticated.
   *
   * @param plaintext the verified plaintext, which reports its end only once everything verified
   * @param finished what the stream reports once read to its end
   * @param atEnd run once, when a read first reaches the end
   */
  OpeningStream(InputStream plaintext, StreamResult.Finished finished, Runnable atEnd) {
    this.plaintext = Objects.requireNonNull(plaintext, "plaintext");
    this.finished = Objects.requireNonNull(finished, "finished");
    this.atEnd = Objects.requireNonNull(atEnd, "atEnd");
  }

  @Override
  public synchronized int read() throws IOException {
    return reached(plaintext.read());
  }

  @Override
  public synchronized int read(byte[] b, int off, int len) throws IOException {
    return reached(plaintext.read(b, off, len));
  }

  @Override
  public synchronized int available() throws IOException {
    return plaintext.available();
  }

  /** Closes the plaintext stream, which wipes the key and closes the source. */
  @Override
  public synchronized void close() throws IOException {
    plaintext.close();
  }

  /**
   * What the stream has established so far. Never throws, whatever state the stream is in.
   *
   * @return {@link StreamResult.Unfinished} until a read has returned {@code -1} after every frame
   *     and the signature verified; {@link StreamResult.Finished} after
   */
  public synchronized StreamResult result() {
    return result;
  }

  /** Prints the result only. */
  @Override
  public synchronized String toString() {
    return "OpeningStream[" + result + "]";
  }

  private int reached(int read) {
    if (read < 0 && result instanceof StreamResult.Unfinished) {
      result = finished;
      atEnd.run();
    }
    return read;
  }
}
