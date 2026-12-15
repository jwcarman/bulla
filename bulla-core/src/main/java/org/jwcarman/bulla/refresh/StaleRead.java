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
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.RawKind;
import org.jwcarman.bulla.Staleness;

/**
 * One successful, accepted open of a stale value. It holds no value, reference or context.
 *
 * @param purpose the kind's purpose, or {@code raw} for a {@link RawKind}
 * @param stale why the value is stale
 * @param provenance who wrote it
 */
public record StaleRead(String purpose, Staleness.Stale stale, Provenance provenance) {

  /** Rejects nulls. */
  public StaleRead {
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(stale, "stale");
    Objects.requireNonNull(provenance, "provenance");
  }
}
