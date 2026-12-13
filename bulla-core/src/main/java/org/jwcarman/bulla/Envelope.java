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

import java.util.Objects;
import org.jwcarman.bulla.internal.header.TextForm;

/** Key-less helpers for envelope bytes. */
public final class Envelope {

  private Envelope() {}

  /**
   * Returns the text form of any container (attached envelope, detached header or detached body):
   * {@code "bulla1."} followed by unpadded base64url, for channels that carry only text.
   *
   * @param container the container bytes
   * @return the text form
   */
  public static String toText(byte[] container) {
    Objects.requireNonNull(container, "container");
    return TextForm.encode(container);
  }

  /**
   * Decodes the text form strictly: the text must be exactly what {@link #toText} produces for some
   * bytes, so padding, whitespace, other alphabets and non-zero trailing bits are refused. The
   * bytes are not otherwise checked until they are opened.
   *
   * @param text the text form
   * @return the container bytes
   * @throws EnvelopeOpenException if the text is not a canonical text form
   */
  public static byte[] fromText(String text) {
    Objects.requireNonNull(text, "text");
    return TextForm.decode(text);
  }
}
