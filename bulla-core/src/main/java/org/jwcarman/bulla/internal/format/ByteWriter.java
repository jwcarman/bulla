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
package org.jwcarman.bulla.internal.format;

import java.io.ByteArrayOutputStream;

/** Builds big-endian, length-prefixed byte structures. Every overflow is an error. */
public final class ByteWriter {

  private static final int MAX_U8 = 0xFF;
  private static final int MAX_U16 = 0xFFFF;
  private static final long MAX_U32 = 0xFFFFFFFFL;

  private final ByteArrayOutputStream out = new ByteArrayOutputStream();

  public ByteWriter u8(int value) {
    requireRange(value, MAX_U8, "u8");
    out.write(value);
    return this;
  }

  public ByteWriter u16(int value) {
    requireRange(value, MAX_U16, "u16");
    out.write(value >>> 8);
    out.write(value);
    return this;
  }

  public ByteWriter u32(long value) {
    requireRange(value, MAX_U32, "u32");
    out.write((int) (value >>> 24));
    out.write((int) (value >>> 16));
    out.write((int) (value >>> 8));
    out.write((int) value);
    return this;
  }

  public ByteWriter raw(byte[] bytes) {
    out.write(bytes, 0, bytes.length);
    return this;
  }

  /**
   * Writes {@code count} zero bytes, one at a time, with no intermediate array.
   *
   * @param count how many zero bytes; not negative
   * @return this writer
   */
  public ByteWriter zeros(int count) {
    requireRange(count, Integer.MAX_VALUE, "zeros count");
    for (int i = 0; i < count; i++) {
      out.write(0);
    }
    return this;
  }

  public ByteWriter str8(String text) {
    return bytes8(Utf8.encode(text));
  }

  public ByteWriter str16(String text) {
    return bytes16(Utf8.encode(text));
  }

  public ByteWriter bytes16(byte[] bytes) {
    requireRange(bytes.length, MAX_U16, "bytes16 length");
    return u16(bytes.length).raw(bytes);
  }

  public ByteWriter bytes32(byte[] bytes) {
    return u32(bytes.length).raw(bytes);
  }

  public byte[] toByteArray() {
    return out.toByteArray();
  }

  public int size() {
    return out.size();
  }

  public ByteWriter bytes8(byte[] bytes) {
    requireRange(bytes.length, MAX_U8, "bytes8 length");
    return u8(bytes.length).raw(bytes);
  }

  private static void requireRange(long value, long max, String what) {
    if (value < 0 || value > max) {
      throw new IllegalArgumentException(what + " out of range: " + value);
    }
  }
}
