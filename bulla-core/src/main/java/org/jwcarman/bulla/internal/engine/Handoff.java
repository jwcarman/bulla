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
package org.jwcarman.bulla.internal.engine;

import java.util.function.Supplier;
import org.jwcarman.bulla.error.RefusedException;

/**
 * Hands a resource to whatever {@code action} builds, closing it if the build fails. The streaming
 * factories, the engine's and the public stream sealer's and opener's, take a caller's stream (and
 * their own frame parameters) and must not leak either when they throw, for example on a refused
 * header or a failing context function.
 */
public final class Handoff {

  private Handoff() {}

  /**
   * Returns what {@code action} builds; if it throws, closes {@code resource} and rethrows. A
   * failure to close is added as suppressed, except on the generic {@link RefusedException}, which
   * must carry nothing; there it is dropped.
   *
   * @param resource what {@code action} takes over
   * @param action what builds the result
   * @param <T> the result type
   * @return what {@code action} builds
   */
  public static <T> T closingOnFailure(AutoCloseable resource, Supplier<T> action) {
    try {
      return action.get();
    } catch (RuntimeException e) {
      closeAfter(resource, e);
      throw e;
    }
  }

  private static void closeAfter(AutoCloseable resource, RuntimeException primary) {
    try {
      resource.close();
    } catch (Exception closeFailure) {
      if (!(primary instanceof RefusedException)) {
        primary.addSuppressed(closeFailure);
      }
    }
  }
}
