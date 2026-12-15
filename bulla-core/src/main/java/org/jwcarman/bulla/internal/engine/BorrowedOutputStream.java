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
package org.jwcarman.bulla.internal.engine;

import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;

/**
 * A stream lent to someone who must not close it: a caller's output lent to a framing stream, or a
 * framing stream lent to a caller's lambda. Writes go straight through, and closing this leaves the
 * stream open; the owner finishes or closes it.
 */
final class BorrowedOutputStream extends FilterOutputStream {

  BorrowedOutputStream(OutputStream out) {
    super(out);
  }

  /** Writes straight through, in one call. */
  @Override
  public void write(byte[] b, int off, int len) throws IOException {
    out.write(b, off, len);
  }

  @Override
  public void close() {
    // The owner closes the stream.
  }
}
