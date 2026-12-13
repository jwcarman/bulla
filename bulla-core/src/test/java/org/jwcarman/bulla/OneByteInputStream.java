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

import java.io.ByteArrayInputStream;
import java.io.InputStream;

/** A source that hands out at most one byte per read, and records whether it was closed. */
public final class OneByteInputStream extends InputStream {

  private final ByteArrayInputStream in;
  private boolean closed;

  public OneByteInputStream(byte[] data) {
    in = new ByteArrayInputStream(data);
  }

  @Override
  public int read() {
    return in.read();
  }

  @Override
  public int read(byte[] b, int off, int len) {
    return len == 0 ? 0 : in.read(b, off, 1);
  }

  @Override
  public void close() {
    closed = true;
  }

  public boolean closed() {
    return closed;
  }

  /** Returns how many bytes have not been read yet. */
  public int remaining() {
    return in.available();
  }
}
