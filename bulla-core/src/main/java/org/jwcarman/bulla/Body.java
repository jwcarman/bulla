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

import java.util.Arrays;
import java.util.Objects;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.ErrorAccess;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.Form;
import org.jwcarman.bulla.internal.header.Parsed;
import org.jwcarman.bulla.internal.header.TextForm;

/**
 * An envelope's body: the encrypted frames, followed by the sealed signature when the envelope is
 * signed. It is stored bytes with no accessors; it can only be read together with its {@link
 * Header}, whose keys open it.
 *
 * <p>Read one from {@link Envelope#body()}, or rebuild a stored one with {@link #fromBytes} or
 * {@link #fromText}:
 *
 * <pre>{@code
 * Body body = Body.fromBytes(blobStore.get(id));
 * Envelope envelope = Envelope.of(header, body);
 * }</pre>
 *
 * <p>A body copies its bytes in and out, is equal to another body with the same bytes, and never
 * prints them.
 */
public final class Body {

  private static final int PREFIX_LENGTH = 6;
  private static final int DATA_VERSION_OFFSET = 4;

  private final byte[] bytes;

  private Body(byte[] bytes) {
    this.bytes = bytes;
  }

  /**
   * Rebuilds a stored body from its text form, decoding strictly: the text must be exactly what
   * {@link #text()} produces for some bytes, so padding, whitespace, other alphabets and non-zero
   * trailing bits are refused.
   *
   * <pre>{@code
   * Body body = Body.fromText(row.body());
   * }</pre>
   *
   * @param text the text form
   * @return the body
   * @throws RefusedException if the text is not the canonical text form of a well-formed body; the
   *     message says so when it is a header or a whole envelope instead
   * @throws NullPointerException if {@code text} is null
   */
  public static Body fromText(String text) {
    Objects.requireNonNull(text, "text");
    return of(TextForm.decode(text));
  }

  /**
   * Rebuilds a stored body from its bytes, copying them.
   *
   * <pre>{@code
   * Body body = Body.fromBytes(blobStore.get(id));
   * }</pre>
   *
   * @param bytes the body bytes, as {@link #bytes()} returns them
   * @return the body
   * @throws RefusedException if the bytes are not a well-formed body; the message says so when they
   *     are a header or a whole envelope instead
   * @throws NullPointerException if {@code bytes} is null
   */
  public static Body fromBytes(byte[] bytes) {
    Objects.requireNonNull(bytes, "bytes");
    return of(bytes.clone());
  }

  private static Body of(byte[] bytes) {
    Parsed parsed = Containers.parse(bytes);
    if (parsed.form() == Form.ATTACHED) {
      throw ErrorAccess.refused(
          "this is a whole envelope, not a body: use Envelope.fromBytes or Envelope.fromText,"
              + " or Envelope.body() to get its body");
    }
    if (parsed.form() == Form.DETACHED_HEADER) {
      throw ErrorAccess.refused(
          "this is a header, not a body: use Header.fromBytes or Header.fromText for it");
    }
    return new Body(bytes);
  }

  /**
   * Builds the body of an envelope from its raw bytes after the header.
   *
   * @param dataVersion the header's data version
   * @param frames the bytes that follow the header in a whole envelope
   */
  static Body ofFrames(int dataVersion, byte[] frames) {
    return new Body(Containers.detachedBody(dataVersion, frames));
  }

  /**
   * Returns the text form: {@code "bulla1."} followed by unpadded base64url of {@link #bytes()}.
   *
   * <pre>{@code
   * statement.setString(2, envelope.body().text());
   * }</pre>
   *
   * @return the text form
   */
  public String text() {
    return TextForm.encode(bytes);
  }

  /**
   * Returns a copy of the stored form of the body, the one {@link #fromBytes} takes.
   *
   * <pre>{@code
   * blobStore.put(id, envelope.body().bytes());
   * }</pre>
   *
   * @return a new array
   */
  public byte[] bytes() {
    return bytes.clone();
  }

  /** The data version the body says it was sealed with. */
  int dataVersion() {
    return bytes[DATA_VERSION_OFFSET] & 0xFF;
  }

  /** The raw bytes of the body as a whole envelope holds them, after its header. */
  byte[] frames() {
    return Arrays.copyOfRange(bytes, PREFIX_LENGTH, bytes.length);
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof Body that && Arrays.equals(bytes, that.bytes);
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(bytes);
  }

  /** Prints the length only, never the bytes. */
  @Override
  public String toString() {
    return "Body[" + bytes.length + " bytes]";
  }
}
