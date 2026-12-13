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
 * A detached envelope: a small header to store in one place (a database row) and a body to store in
 * another (an object store). Neither opens without the other; changing keys rewrites only the
 * header.
 *
 * @param header the detached header container; copied in and out
 * @param body the detached body container; copied in and out
 */
public record Detached(byte[] header, byte[] body) {

  /** Rejects nulls and copies both parts. */
  public Detached {
    header = Objects.requireNonNull(header, "header").clone();
    body = Objects.requireNonNull(body, "body").clone();
  }

  /**
   * Returns a copy of the header.
   *
   * @return a new array
   */
  @Override
  public byte[] header() {
    return header.clone();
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
    return other instanceof Detached that && sameAs(that);
  }

  private boolean sameAs(Detached that) {
    return Arrays.equals(header, that.header) && Arrays.equals(body, that.body);
  }

  @Override
  public int hashCode() {
    return 31 * Arrays.hashCode(header) + Arrays.hashCode(body);
  }

  /** Prints the lengths only. */
  @Override
  public String toString() {
    return "Detached[header=" + header.length + " bytes, body=" + body.length + " bytes]";
  }
}
