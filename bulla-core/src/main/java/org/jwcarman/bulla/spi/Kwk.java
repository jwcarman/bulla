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
package org.jwcarman.bulla.spi;

import java.util.Arrays;
import java.util.Objects;

/**
 * A 32-byte key-wrapping key. It is key material: it is copied on the way in and out, never
 * printed, and wiped by {@link #close()}. After {@code close()} every accessor throws {@link
 * IllegalStateException}; it never returns zeros.
 *
 * <p>Instances have identity equality; compare {@link #bytes()} in constant time if you must.
 */
public final class Kwk implements AutoCloseable {

  /** The required key length in bytes. */
  public static final int LENGTH = 32;

  private final byte[] bytes;
  private final Object lock = new Object();
  private boolean closed;

  private Kwk(byte[] bytes) {
    this.bytes = bytes;
  }

  /**
   * Wraps a copy of the given key bytes.
   *
   * @param bytes exactly 32 bytes; the array is copied, so the caller should wipe its own array
   * @return the key
   * @throws IllegalArgumentException if the length is not 32
   */
  public static Kwk of(byte[] bytes) {
    Objects.requireNonNull(bytes, "bytes");
    if (bytes.length != LENGTH) {
      throw new IllegalArgumentException("a KWK must be exactly 32 bytes");
    }
    return new Kwk(bytes.clone());
  }

  /**
   * A copy of the key bytes. The caller should wipe the copy when done.
   *
   * @return a new 32-byte array
   * @throws IllegalStateException if the key has been closed
   */
  public byte[] bytes() {
    synchronized (lock) {
      if (closed) {
        throw new IllegalStateException("Kwk is closed");
      }
      return bytes.clone();
    }
  }

  /** Wipes the key bytes. Safe to call more than once. */
  @Override
  public void close() {
    synchronized (lock) {
      Arrays.fill(bytes, (byte) 0);
      closed = true;
    }
  }

  @Override
  public String toString() {
    return "Kwk[***]";
  }
}
