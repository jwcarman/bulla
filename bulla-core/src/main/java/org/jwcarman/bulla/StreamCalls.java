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

import java.io.Closeable;
import java.io.IOException;
import java.util.function.Supplier;

/** What the stream sealer and opener share: taking over a caller's stream. */
final class StreamCalls {

  private StreamCalls() {}

  /**
   * Returns what {@code action} gives; if it throws, closes {@code stream}, which the caller handed
   * over, and rethrows. A failure to close is added as suppressed, except on the generic {@link
   * RefusedException}, which must carry nothing.
   */
  static <T> T closingOnFailure(Closeable stream, Supplier<T> action) {
    try {
      return action.get();
    } catch (RuntimeException e) {
      try {
        stream.close();
      } catch (IOException | RuntimeException closeFailure) {
        if (!(e instanceof RefusedException)) {
          e.addSuppressed(closeFailure);
        }
      }
      throw e;
    }
  }
}
