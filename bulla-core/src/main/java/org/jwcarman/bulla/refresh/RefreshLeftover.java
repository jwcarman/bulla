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

/**
 * The reasons a refresh left unfixed, reported to the {@link StaleListener} the way stale reads
 * are. It never holds a value or a reference.
 *
 * <pre>{@code
 * Bulla.builder().staleListener(new StaleListener() {
 *   public void staleRead(StaleRead read) {}
 *   public void refreshLeftover(RefreshLeftover leftover) {
 *     metrics.count(leftover.purpose(), leftover.remaining());
 *   }
 * })
 * }</pre>
 *
 * @param purpose the kind's purpose, or {@code raw}
 * @param remaining one entry per reason left, in the order {@link Staleness.Reason} declares them;
 *     never empty
 */
public record RefreshLeftover(String purpose, List<Remaining> remaining) {

  /**
   * Rejects nulls and copies the remaining reasons.
   *
   * @throws IllegalArgumentException if there are none
   */
  public RefreshLeftover {
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(remaining, "remaining");
    if (remaining.isEmpty()) {
      throw new IllegalArgumentException("at least one reason must remain");
    }
    remaining = List.copyOf(remaining);
  }
}
