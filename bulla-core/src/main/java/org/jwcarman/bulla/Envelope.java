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
 * An immutable envelope: the stored form of a sealed value, made of a {@link Header} and a {@link
 * Body}.
 *
 * <p>Store it as {@link #text()} (the {@code bulla1.} text form, for text columns, JSON and caches)
 * or as {@link #bytes()} (raw, for binary columns, files and queues); rebuild it with {@link
 * #fromText} or {@link #fromBytes}. Both parse the header eagerly and decode strictly. The value
 * copies its bytes in and out, is equal to another envelope with the same bytes, and never prints
 * them. To store the header and the body apart, store {@link #header()} and {@link #body()}, and
 * rebuild the envelope with {@link #of}.
 *
 * <pre>{@code
 * Envelope envelope = Envelope.fromText(row.value());
 * Envelope same = Envelope.of(envelope.header(), envelope.body());
 * }</pre>
 */
public final class Envelope {

  private final byte[] bytes;
  private final Header header;
  private final int bodyOffset;

  private Envelope(byte[] bytes) {
    Parsed parsed = Containers.parse(bytes);
    if (parsed.form() == Form.DETACHED_HEADER) {
      throw ErrorAccess.refused(
          "this is a header, not a whole envelope: use Header.fromBytes or Header.fromText for it,"
              + " or Envelope.of(header, body) to join it with its body");
    }
    if (parsed.form() == Form.DETACHED_BODY) {
      throw ErrorAccess.refused(
          "this is a body, not a whole envelope: use Body.fromBytes or Body.fromText for it,"
              + " or Envelope.of(header, body) to join it with its header");
    }
    this.bytes = bytes;
    this.header = Header.from(parsed);
    this.bodyOffset = parsed.bodyOffset();
  }

  /**
   * Joins a stored header and body back into the envelope they were taken from.
   *
   * <pre>{@code
   * Envelope envelope = Envelope.of(Header.fromText(row.header()), Body.fromText(row.body()));
   * }</pre>
   *
   * @param header the header
   * @param body the body
   * @return the envelope
   * @throws RefusedException if the body was sealed with another data version than the header says
   * @throws NullPointerException if either is null
   */
  public static Envelope of(Header header, Body body) {
    Objects.requireNonNull(header, "header");
    Objects.requireNonNull(body, "body");
    if (body.dataVersion() != header.dataVersion()) {
      throw ErrorAccess.refused(
          "the body and the header disagree on the data version: they were not sealed together");
    }
    return new Envelope(Containers.attached(header.headerBytes(), body.frames()));
  }

  /**
   * Rebuilds an envelope from its text form, decoding strictly: the text must be exactly what
   * {@link #text()} produces for some bytes, so padding, whitespace, other alphabets and non-zero
   * trailing bits are refused.
   *
   * <pre>{@code
   * Envelope envelope = Envelope.fromText(row.getString("token"));
   * String token = opener.open(userId, envelope).value();
   * }</pre>
   *
   * @param text the text form
   * @return the envelope
   * @throws RefusedException if the text is not the canonical text form of a well-formed envelope;
   *     the message says so when it is a stored header or a stored body instead
   * @throws NullPointerException if {@code text} is null
   */
  public static Envelope fromText(String text) {
    Objects.requireNonNull(text, "text");
    return new Envelope(TextForm.decode(text));
  }

  /**
   * Rebuilds an envelope from its bytes, copying them.
   *
   * <pre>{@code
   * Envelope envelope = Envelope.fromBytes(row.getBytes("token"));
   * String token = opener.open(userId, envelope).value();
   * }</pre>
   *
   * @param bytes the envelope bytes
   * @return the envelope
   * @throws RefusedException if the bytes are not a well-formed envelope; the message says so when
   *     they are a stored header or a stored body instead
   * @throws NullPointerException if {@code bytes} is null
   */
  public static Envelope fromBytes(byte[] bytes) {
    Objects.requireNonNull(bytes, "bytes");
    return new Envelope(bytes.clone());
  }

  /**
   * Returns the text form: {@code "bulla1."} followed by unpadded base64url.
   *
   * <pre>{@code
   * statement.setString(1, sealer.seal(userId, token).text());
   * }</pre>
   *
   * @return the text form
   */
  public String text() {
    return TextForm.encode(bytes);
  }

  /**
   * Returns a copy of the raw bytes.
   *
   * <pre>{@code
   * statement.setBytes(1, sealer.seal(userId, token).bytes());
   * }</pre>
   *
   * @return a new array
   */
  public byte[] bytes() {
    return bytes.clone();
  }

  /**
   * Returns the header, read without any key, for inventory: which cipher, keys, key versions and
   * signer it names. An application may copy, say, the slot kids into an indexed column to find
   * rows still on an old key.
   *
   * <p><b>The result is unauthenticated.</b> Nothing can be checked without the data key, so anyone
   * who can edit stored envelopes can make it say anything. Never make a security decision from it;
   * see {@link Header}.
   *
   * @return the header
   */
  public Header header() {
    return header;
  }

  /**
   * Returns the body: the encrypted frames, and the sealed signature when the envelope is signed.
   * Store it with {@link #header()} and rebuild the envelope with {@link #of}.
   *
   * @return the body
   */
  public Body body() {
    return Body.ofFrames(header.dataVersion(), Arrays.copyOfRange(bytes, bodyOffset, bytes.length));
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof Envelope that && Arrays.equals(bytes, that.bytes);
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(bytes);
  }

  /** Prints the length only, never the bytes. */
  @Override
  public String toString() {
    return "Envelope[" + bytes.length + " bytes]";
  }
}
