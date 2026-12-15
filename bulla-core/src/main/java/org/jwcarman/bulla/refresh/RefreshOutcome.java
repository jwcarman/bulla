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
package org.jwcarman.bulla.refresh;

import java.util.List;
import java.util.Objects;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.error.RejectedWriterException;

/**
 * What a refresh did, with the value in its stored form. A writer the kind doesn't accept is not an
 * arm: it throws {@link RejectedWriterException}, as on open.
 *
 * <pre>{@code
 * if (refresher.refresh(ref, stored) instanceof RefreshOutcome.Replaced(var fresh, var left)) {
 *   store.replaceIfUnchanged(ref, fresh);
 * }
 * }</pre>
 *
 * @param <E> the stored form
 */
public sealed interface RefreshOutcome<E> {

  /**
   * The value is current, as {@link Staleness.Current} says on open; nothing was written.
   *
   * @param <E> the stored form
   */
  record Current<E>() implements RefreshOutcome<E> {}

  /**
   * Fixes were applied: store the replacement in place of the old value, only if the stored value
   * hasn't changed meanwhile.
   *
   * @param replacement the refreshed value, to write back
   * @param remaining one entry per reason this service couldn't fix, in the order {@link
   *     Staleness.Reason} declares them; empty when every reason was fixed
   * @param <E> the stored form
   */
  record Replaced<E>(E replacement, List<Remaining> remaining) implements RefreshOutcome<E> {

    /** Rejects nulls and copies the remaining reasons. */
    public Replaced {
      Objects.requireNonNull(replacement, "replacement");
      remaining = List.copyOf(remaining);
    }
  }

  /**
   * The value is stale and no fix could be applied; nothing was written.
   *
   * @param remaining one entry per stale reason, in the order {@link Staleness.Reason} declares
   *     them; never empty
   * @param <E> the stored form
   */
  record Blocked<E>(List<Remaining> remaining) implements RefreshOutcome<E> {

    /**
     * Copies the remaining reasons.
     *
     * @throws IllegalArgumentException if there are none
     */
    public Blocked {
      Objects.requireNonNull(remaining, "remaining");
      if (remaining.isEmpty()) {
        throw new IllegalArgumentException("at least one reason must remain");
      }
      remaining = List.copyOf(remaining);
    }
  }
}
