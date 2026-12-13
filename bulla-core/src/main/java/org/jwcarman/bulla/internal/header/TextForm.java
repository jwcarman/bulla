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

import java.util.Base64;
import org.jwcarman.bulla.EnvelopeOpenException;

/** The text form of an envelope: {@code "bulla1."} followed by unpadded base64url. */
public final class TextForm {

  static final String PREFIX = "bulla1.";

  private TextForm() {}

  public static String encode(byte[] envelope) {
    return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(envelope);
  }

  /**
   * Decodes strictly: the result must re-encode to exactly the input, which rejects padding,
   * whitespace and non-zero trailing bits.
   *
   * @throws EnvelopeOpenException if the text is not the canonical text form of some bytes
   */
  public static byte[] decode(String text) {
    if (text == null || !text.startsWith(PREFIX)) {
      throw new EnvelopeOpenException();
    }
    byte[] decoded;
    try {
      decoded = Base64.getUrlDecoder().decode(text.substring(PREFIX.length()));
    } catch (IllegalArgumentException _) {
      throw new EnvelopeOpenException();
    }
    if (!encode(decoded).equals(text)) {
      throw new EnvelopeOpenException();
    }
    return decoded;
  }
}
