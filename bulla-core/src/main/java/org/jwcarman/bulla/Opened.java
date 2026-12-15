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
 * A fully verified envelope: its value, who wrote it (the trusted signer whose signature over the
 * header and the body verified, if any), whether it is stale and which configured key opened it.
 * Every component was authenticated or reported by the backend that opened it; none is read from
 * unauthenticated header text.
 *
 * <pre>{@code
 * Opened<String> opened = opener.open(ref, envelope);
 * String value = opened.value();
 * if (opened.provenance() instanceof Provenance.Signed(var identity, var sid, var alg)) {
 *   audit.writtenBy(identity);
 * }
 * }</pre>
 *
 * <p>Equality and hashing follow the components. For {@code Opened<byte[]>} the array is handed
 * over once, fresh, and belongs to the caller; it is neither copied nor compared by content, so two
 * such values are equal only if they share the same array. {@link #toString()} never prints the
 * value.
 *
 * @param value the opened value
 * @param provenance the signer whose signature over this content verified, or {@link
 *     Provenance.Unsigned}
 * @param staleness whether, and why, the envelope differs from current policy
 * @param openedBy the configured key that opened it
 * @param <V> the type of the value
 */
public record Opened<V>(V value, Provenance provenance, Staleness staleness, OpenedBy openedBy) {

  /** Rejects nulls. */
  public Opened {
    Objects.requireNonNull(value, "value");
    Objects.requireNonNull(provenance, "provenance");
    Objects.requireNonNull(staleness, "staleness");
    Objects.requireNonNull(openedBy, "openedBy");
  }

  /** Never prints the value. */
  @Override
  public String toString() {
    return "Opened[provenance="
        + provenance
        + ", staleness="
        + staleness
        + ", openedBy="
        + openedBy
        + "]";
  }
}
