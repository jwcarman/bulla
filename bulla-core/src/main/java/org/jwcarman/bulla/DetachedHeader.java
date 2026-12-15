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
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.Form;
import org.jwcarman.bulla.internal.header.Parsed;
import org.jwcarman.bulla.internal.header.TextForm;

/**
 * The immutable header of a detached envelope: the stored form of a sealed value's header.
 *
 * <p>Store it as {@link #text()} (the {@code bulla1.} text form, for text columns, JSON and caches)
 * or as {@link #bytes()} (raw, for binary columns, files and queues); rebuild it with {@link
 * #fromText} or {@link #fromBytes}. Both parse the header eagerly and decode strictly. The value
 * copies its bytes in and out, is equal to another detached header with the same bytes, and never
 * prints them.
 */
public final class DetachedHeader {

  private final byte[] bytes;
  private final HeaderView header;

  private DetachedHeader(byte[] bytes) {
    Parsed parsed = Containers.parse(bytes);
    if (parsed.form() != Form.DETACHED_HEADER) {
      throw new RefusedException();
    }
    this.bytes = bytes;
    this.header = HeaderViews.of(parsed.header());
  }

  /**
   * Rebuilds a detached header from its text form, decoding strictly: the text must be exactly what
   * {@link #text()} produces for some bytes, so padding, whitespace, other alphabets and non-zero
   * trailing bits are refused.
   *
   * @param text the text form
   * @return the detached header
   * @throws RefusedException if the text is not the canonical text form of a well-formed detached
   *     header; an attached envelope and a detached body are refused too
   * @throws NullPointerException if {@code text} is null
   */
  public static DetachedHeader fromText(String text) {
    Objects.requireNonNull(text, "text");
    return new DetachedHeader(TextForm.decode(text));
  }

  /**
   * Rebuilds a detached header from its bytes, copying them.
   *
   * @param bytes the header bytes
   * @return the detached header
   * @throws RefusedException if the bytes are not a well-formed detached header; an attached
   *     envelope and a detached body are refused too
   * @throws NullPointerException if {@code bytes} is null
   */
  public static DetachedHeader fromBytes(byte[] bytes) {
    Objects.requireNonNull(bytes, "bytes");
    return new DetachedHeader(bytes.clone());
  }

  /**
   * Returns the text form: {@code "bulla1."} followed by unpadded base64url.
   *
   * @return the text form
   */
  public String text() {
    return TextForm.encode(bytes);
  }

  /**
   * Returns a copy of the raw bytes.
   *
   * @return a new array
   */
  public byte[] bytes() {
    return bytes.clone();
  }

  /**
   * Reads the header without any key, for inventory: which cipher, keys, key versions and signer
   * the header names. An application may copy, say, the slot kids into an indexed column to find
   * rows still on an old key.
   *
   * <p><b>The result is unauthenticated.</b> Nothing can be checked without the data key, so anyone
   * who can edit stored envelopes can make it say anything. Never make a security decision from it;
   * see {@link HeaderView}. The header is parsed structurally only: names this deployment doesn't
   * know are shown, not refused, and no configuration or key service is consulted.
   *
   * @return the header's unauthenticated view
   */
  public HeaderView header() {
    return header;
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof DetachedHeader that && Arrays.equals(bytes, that.bytes);
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(bytes);
  }

  /** Prints the length only, never the bytes. */
  @Override
  public String toString() {
    return "DetachedHeader[" + bytes.length + " bytes]";
  }
}
