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

import java.io.InputStream;
import java.util.Objects;
import org.jwcarman.bulla.OpenedBy;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.Staleness;

/**
 * A streamed open whose header has authenticated: the plaintext stream, and what a finished read
 * reports. The provenance is the one the header names; the stream verifies its signature over the
 * frames before it reports the end, so nothing may report it before then.
 *
 * @param plaintext the plaintext, released frame by frame; it owns the frame keys and the source
 * @param provenance the writer, verified once the stream has reached its end
 * @param staleness how the value differs from current policy, {@code CONTEXT} included
 * @param openedBy the key, and key version, that opened it
 */
public record StreamOpening(
    InputStream plaintext, Provenance provenance, Staleness staleness, OpenedBy openedBy) {

  /** Rejects nulls. */
  public StreamOpening {
    Objects.requireNonNull(plaintext, "plaintext");
    Objects.requireNonNull(provenance, "provenance");
    Objects.requireNonNull(staleness, "staleness");
    Objects.requireNonNull(openedBy, "openedBy");
  }
}
