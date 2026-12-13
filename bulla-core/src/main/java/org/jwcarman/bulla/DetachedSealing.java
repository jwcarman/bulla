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
import java.util.Arrays;
import java.util.Objects;

/**
 * A detached envelope being sealed: its header, complete before any of the value is written, and
 * the stream the value is written to. Store the header wherever headers go; the body stream writes
 * the detached body to the target it was opened on.
 *
 * <p>The body is a {@link SealingStream}: only {@link SealingStream#finish()} writes the final
 * frame and any writer signature after it. Closing this closes the body stream, so use
 * try-with-resources on it; closed without {@code finish()}, the body is abandoned and never opens.
 * Either way the target is closed and the keys are wiped. An abandoned body stream that is never
 * closed keeps the key in memory until it is garbage collected.
 *
 * <pre>{@code
 * try (DetachedSealing sealing = bulla.sealingDetached(objectStoreOut, ctx)) {
 *   value.transferTo(sealing.body());
 *   sealing.body().finish();
 *   headers.save(id, sealing.header());
 * }
 * }</pre>
 *
 * @param header the detached header container; copied in and out
 * @param body the stream to write the value to
 */
public record DetachedSealing(byte[] header, SealingStream body) implements AutoCloseable {

  /** Rejects nulls and copies the header. */
  public DetachedSealing {
    header = Objects.requireNonNull(header, "header").clone();
    Objects.requireNonNull(body, "body");
  }

  /**
   * Returns a copy of the header.
   *
   * @return a new array
   */
  @Override
  public byte[] header() {
    return header.clone();
  }

  /**
   * Closes the body stream: closes the target and wipes the frame key. Unless the body was
   * {@linkplain SealingStream#finish() finished} first, the body is abandoned and never opens.
   * Idempotent.
   *
   * @throws IOException if the target cannot be closed
   */
  @Override
  public void close() throws IOException {
    body.close();
  }

  /** Equal when the headers have the same content and the bodies are equal streams. */
  @Override
  public boolean equals(Object other) {
    return other instanceof DetachedSealing that && sameAs(that);
  }

  private boolean sameAs(DetachedSealing that) {
    return Arrays.equals(header, that.header) && body.equals(that.body);
  }

  @Override
  public int hashCode() {
    return 31 * Arrays.hashCode(header) + body.hashCode();
  }

  /** Prints the header length only. */
  @Override
  public String toString() {
    return "DetachedSealing[header=" + header.length + " bytes]";
  }
}
