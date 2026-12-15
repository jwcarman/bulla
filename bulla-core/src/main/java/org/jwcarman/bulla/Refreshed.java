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

import java.util.List;
import java.util.Objects;

/**
 * What a refresh did. Every arm is generic in the stored form {@code E} ({@link Envelope} or {@link
 * DetachedHeader}), so a switch over a {@code Refreshed<Envelope>} is exhaustive.
 *
 * @param <E> the stored form
 */
public sealed interface Refreshed<E> {

  /**
   * Nothing was stale; nothing was written.
   *
   * @param <E> the stored form
   */
  record Unchanged<E>() implements Refreshed<E> {}

  /**
   * Every stale reason was fixed: the value is now current.
   *
   * @param value the refreshed value, to write back
   * @param <E> the stored form
   */
  record Updated<E>(E value) implements Refreshed<E> {

    /** Rejects null. */
    public Updated {
      Objects.requireNonNull(value, "value");
    }
  }

  /**
   * Some fixes were applied, and some reasons remain that this service couldn't fix.
   *
   * @param value the refreshed value, to write back
   * @param remaining one entry per reason left, in the order {@link Staleness.Reason} declares
   *     them; never empty
   * @param <E> the stored form
   */
  record Partial<E>(E value, List<Remaining> remaining) implements Refreshed<E> {

    /**
     * Copies the remaining reasons.
     *
     * @throws IllegalArgumentException if there are none
     */
    public Partial {
      Objects.requireNonNull(value, "value");
      remaining = nonEmpty(remaining);
    }
  }

  /**
   * The value is stale and no fix could be applied; nothing was written.
   *
   * @param remaining one entry per stale reason, in the order {@link Staleness.Reason} declares
   *     them; never empty
   * @param <E> the stored form
   */
  record Blocked<E>(List<Remaining> remaining) implements Refreshed<E> {

    /**
     * Copies the remaining reasons.
     *
     * @throws IllegalArgumentException if there are none
     */
    public Blocked {
      remaining = nonEmpty(remaining);
    }
  }

  /**
   * The value authenticated, but its writer is one the kind doesn't accept; nothing was applied.
   * The writer has been verified.
   *
   * @param provenance the verified writer
   * @param <E> the stored form
   */
  record Rejected<E>(Provenance provenance) implements Refreshed<E> {

    /** Rejects null. */
    public Rejected {
      Objects.requireNonNull(provenance, "provenance");
    }
  }

  private static List<Remaining> nonEmpty(List<Remaining> remaining) {
    Objects.requireNonNull(remaining, "remaining");
    if (remaining.isEmpty()) {
      throw new IllegalArgumentException("at least one reason must remain");
    }
    return List.copyOf(remaining);
  }
}
