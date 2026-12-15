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

import java.util.Objects;

/**
 * What an {@link OpeningStream} has established so far: nothing until it has been read to its end
 * and verified, then who wrote the value, whether it is stale and which key opened it.
 */
public sealed interface StreamResult {

  /**
   * The stream has not yet been read to its end (a read returning {@code -1}) with every frame and
   * the signature verified: reading exactly the value's length is not enough. A stream closed
   * early, or one that failed, stays unfinished.
   */
  record Unfinished() implements StreamResult {}

  /**
   * The stream has been read to its end and verified.
   *
   * @param provenance the signer whose signature over the value verified, or {@link
   *     Provenance.Unsigned}
   * @param staleness whether, and why, the value differs from current policy
   * @param openedBy the configured key that opened it
   */
  record Finished(Provenance provenance, Staleness staleness, OpenedBy openedBy)
      implements StreamResult {

    /** Rejects nulls. */
    public Finished {
      Objects.requireNonNull(provenance, "provenance");
      Objects.requireNonNull(staleness, "staleness");
      Objects.requireNonNull(openedBy, "openedBy");
    }
  }
}
