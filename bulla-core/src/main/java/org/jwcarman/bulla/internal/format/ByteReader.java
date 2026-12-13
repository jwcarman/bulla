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

import java.util.Arrays;
import org.jwcarman.bulla.EnvelopeOpenException;

/** Reads what {@link ByteWriter} wrote. Every malformed or short read is an open failure. */
public final class ByteReader {

  private final byte[] data;
  private int position;

  public ByteReader(byte[] data) {
    this.data = data.clone();
  }

  public int u8() {
    require(1);
    return data[position++] & 0xFF;
  }

  public int u16() {
    require(2);
    int value = ((data[position] & 0xFF) << 8) | (data[position + 1] & 0xFF);
    position += 2;
    return value;
  }

  public long u32() {
    require(4);
    long value =
        ((long) (data[position] & 0xFF) << 24)
            | ((data[position + 1] & 0xFF) << 16)
            | ((data[position + 2] & 0xFF) << 8)
            | (data[position + 3] & 0xFF);
    position += 4;
    return value;
  }

  public byte[] raw(int n) {
    if (n < 0) {
      throw new EnvelopeOpenException();
    }
    require(n);
    byte[] bytes = Arrays.copyOfRange(data, position, position + n);
    position += n;
    return bytes;
  }

  public String str8() {
    return Utf8.decode(raw(u8()));
  }

  public String str16() {
    return Utf8.decode(raw(u16()));
  }

  public String ascii8() {
    byte[] bytes = raw(u8());
    if (!Utf8.isAscii(bytes)) {
      throw new EnvelopeOpenException();
    }
    return Utf8.decode(bytes);
  }

  public byte[] bytes16(int max) {
    int length = u16();
    if (length > max) {
      throw new EnvelopeOpenException();
    }
    return raw(length);
  }

  public byte[] bytes32(long max) {
    long length = u32();
    if (length > max || length > data.length - position) {
      throw new EnvelopeOpenException();
    }
    return raw((int) length);
  }

  public int position() {
    return position;
  }

  public boolean atEnd() {
    return position == data.length;
  }

  public void requireEnd() {
    if (!atEnd()) {
      throw new EnvelopeOpenException();
    }
  }

  private void require(int n) {
    if (n > data.length - position) {
      throw new EnvelopeOpenException();
    }
  }
}
