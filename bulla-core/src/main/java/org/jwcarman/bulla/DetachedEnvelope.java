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

/**
 * A detached envelope: the {@link DetachedHeader} and the body that belongs to it. The body is the
 * detached body container, kept as raw bytes (it has no text form). Arrays are copied in and out
 * and equality is by content.
 *
 * @param header the detached header
 * @param body the detached body bytes
 */
public record DetachedEnvelope(DetachedHeader header, byte[] body) {

  /** Rejects nulls and copies the body. */
  public DetachedEnvelope {
    Objects.requireNonNull(header, "header");
    body = Objects.requireNonNull(body, "body").clone();
  }

  /**
   * Returns a copy of the body.
   *
   * @return a new array
   */
  @Override
  public byte[] body() {
    return body.clone();
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof DetachedEnvelope(var thatHeader, var thatBody)
        && header.equals(thatHeader)
        && Arrays.equals(body, thatBody);
  }

  @Override
  public int hashCode() {
    return 31 * header.hashCode() + Arrays.hashCode(body);
  }

  /** Prints the lengths only, never the bytes. */
  @Override
  public String toString() {
    return "DetachedEnvelope[header=" + header + ", body=" + body.length + " bytes]";
  }
}
