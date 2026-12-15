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

import java.util.Objects;
import org.jwcarman.bulla.Staleness;

/**
 * A stale reason a refresh could not fix, and the first obstacle in its way.
 *
 * @param reason the reason that remains
 * @param obstacle what stands in the way of fixing it
 */
public record Remaining(Staleness.Reason reason, Obstacle obstacle) {

  /** Rejects nulls. */
  public Remaining {
    Objects.requireNonNull(reason, "reason");
    Objects.requireNonNull(obstacle, "obstacle");
  }
}
