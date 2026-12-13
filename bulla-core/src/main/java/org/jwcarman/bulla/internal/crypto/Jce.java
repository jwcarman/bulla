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
package org.jwcarman.bulla.internal.crypto;

import java.security.GeneralSecurityException;

/** Converts the checked exceptions of JCE calls into one unchecked failure. */
public final class Jce {

  /** A JCE operation that may throw a checked security exception. */
  @FunctionalInterface
  public interface Call<T> {
    T run() throws GeneralSecurityException;
  }

  private Jce() {}

  /**
   * Runs {@code call}, wrapping any {@link GeneralSecurityException} in an {@link
   * IllegalStateException} carrying {@code failure} as its message.
   */
  public static <T> T call(String failure, Call<T> call) {
    try {
      return call.run();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(failure, e);
    }
  }
}
