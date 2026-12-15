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
package org.jwcarman.bulla.internal.header;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.Arrays;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.format.ByteReader;
import org.jwcarman.bulla.internal.format.ByteWriter;

/** The three container forms of §6.1: attached envelope, detached header, detached body. */
public final class Containers {

  private static final byte[] MAGIC = {(byte) 0x89, 0x42, 0x55, 0x4C};
  private static final int VERSION = 1;
  private static final int FORM_ATTACHED = 0;
  private static final int FORM_DETACHED_HEADER = 1;
  private static final int FORM_DETACHED_BODY = 2;
  private static final int PREFIX_LENGTH = 6;
  private static final int LENGTH_FIELD = 4;

  private Containers() {}

  public static byte[] attached(byte[] headerBytes, byte[] body) {
    return new ByteWriter()
        .raw(prefix(VERSION, FORM_ATTACHED))
        .bytes32(headerBytes)
        .raw(body)
        .toByteArray();
  }

  public static byte[] detachedHeader(byte[] headerBytes) {
    return new ByteWriter()
        .raw(prefix(VERSION, FORM_DETACHED_HEADER))
        .bytes32(headerBytes)
        .toByteArray();
  }

  /** Returns the six bytes that start a detached body; the frames follow. */
  public static byte[] detachedBodyPrefix(int dataVersion) {
    return prefix(dataVersion, FORM_DETACHED_BODY);
  }

  /** Returns a detached body: its six-byte prefix, then {@code frames}. */
  public static byte[] detachedBody(int dataVersion, byte[] frames) {
    return new ByteWriter().raw(detachedBodyPrefix(dataVersion)).raw(frames).toByteArray();
  }

  /**
   * Parses a whole in-memory container. A detached body's version byte is its {@code dataVersion},
   * which is not checked here: the header is authoritative, so the caller compares it with the
   * header's (spec section 6.1).
   *
   * @throws RefusedException on any malformed input
   */
  public static Parsed parse(byte[] input) {
    ByteReader reader =
        new ByteReader(Arrays.copyOf(input, Math.min(input.length, PREFIX_LENGTH + LENGTH_FIELD)));
    int form = readPrefix(reader);
    if (form == FORM_DETACHED_BODY) {
      return detachedBodyParsed(input[4] & 0xFF);
    }
    long length = reader.u32();
    if (length > HeaderCodec.MAX_HEADER_BYTES || length > input.length - reader.position()) {
      throw new RefusedException();
    }
    int bodyOffset = reader.position() + (int) length;
    byte[] headerBytes = Arrays.copyOfRange(input, reader.position(), bodyOffset);
    if (form == FORM_DETACHED_HEADER && bodyOffset != input.length) {
      throw new RefusedException();
    }
    return withHeader(form, headerBytes, bodyOffset);
  }

  /**
   * Reads exactly the container prefix and header from a stream, never any body byte, and never
   * allocating more than the largest legal header. Tolerates a stream that returns one byte per
   * read.
   *
   * @throws RefusedException on a malformed or truncated prefix or header
   * @throws UncheckedIOException if the stream itself fails
   */
  public static Parsed parseHeaderPrefix(InputStream in) {
    return parseHeaderPrefix(in, true);
  }

  /**
   * As {@link #parseHeaderPrefix(InputStream)}, but with {@code requireEnd} false a stored header
   * is not checked for trailing bytes, so no byte past the header is read.
   *
   * @throws RefusedException on a malformed or truncated prefix or header
   * @throws UncheckedIOException if the stream itself fails
   */
  public static Parsed parseHeaderPrefix(InputStream in, boolean requireEnd) {
    byte[] prefix = readExactly(in, PREFIX_LENGTH);
    ByteReader reader = new ByteReader(prefix);
    int form = readPrefix(reader);
    if (form == FORM_DETACHED_BODY) {
      return detachedBodyParsed(prefix[4] & 0xFF);
    }
    long length = new ByteReader(readExactly(in, LENGTH_FIELD)).u32();
    if (length > HeaderCodec.MAX_HEADER_BYTES) {
      throw new RefusedException();
    }
    byte[] headerBytes = readExactly(in, (int) length);
    if (requireEnd && form == FORM_DETACHED_HEADER && readByte(in) != -1) {
      throw new RefusedException();
    }
    return withHeader(form, headerBytes, PREFIX_LENGTH + LENGTH_FIELD + (int) length);
  }

  private static byte[] prefix(int version, int form) {
    return new ByteWriter().raw(MAGIC).u8(version).u8(form).toByteArray();
  }

  /**
   * Checks magic, form and, for the header forms, {@code headerVersion}; returns the form. A
   * detached body's version byte is its {@code dataVersion}, left to the caller. Consumes six
   * bytes.
   */
  private static int readPrefix(ByteReader reader) {
    if (!Arrays.equals(reader.raw(MAGIC.length), MAGIC)) {
      throw new RefusedException();
    }
    int version = reader.u8();
    int form = reader.u8();
    if (form > FORM_DETACHED_BODY || (form != FORM_DETACHED_BODY && version != VERSION)) {
      throw new RefusedException();
    }
    return form;
  }

  private static Parsed detachedBodyParsed(int dataVersion) {
    return new Parsed(Form.DETACHED_BODY, null, dataVersion, new byte[0], PREFIX_LENGTH);
  }

  private static Parsed withHeader(int form, byte[] headerBytes, int bodyOffset) {
    Header header = HeaderCodec.decode(headerBytes);
    Form kind = form == FORM_ATTACHED ? Form.ATTACHED : Form.DETACHED_HEADER;
    return new Parsed(kind, header, header.data().dataVersion(), headerBytes, bodyOffset);
  }

  private static byte[] readExactly(InputStream in, int length) {
    byte[] bytes = new byte[length];
    int filled = 0;
    try {
      while (filled < length) {
        int read = in.read(bytes, filled, length - filled);
        if (read < 0) {
          throw new RefusedException();
        }
        filled += read;
      }
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    return bytes;
  }

  private static int readByte(InputStream in) {
    try {
      return in.read();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
