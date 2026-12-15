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

import java.util.Arrays;
import java.util.Objects;
import org.jwcarman.bulla.OpenedBy;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.Staleness;

/**
 * A fully verified open: the plaintext, handed over to the caller, who owns it and wipes it.
 *
 * @param plaintext the value
 * @param provenance the verified writer
 * @param staleness how the value differs from current policy, {@code CONTEXT} included
 * @param openedBy the key, and key version, that opened it
 */
public record OpenResult(
    byte[] plaintext, Provenance provenance, Staleness staleness, OpenedBy openedBy) {

  /** Rejects nulls; the plaintext is not copied. */
  public OpenResult {
    Objects.requireNonNull(plaintext, "plaintext");
    Objects.requireNonNull(provenance, "provenance");
    Objects.requireNonNull(staleness, "staleness");
    Objects.requireNonNull(openedBy, "openedBy");
  }

  /** Compares the plaintext by content. */
  @Override
  public boolean equals(Object other) {
    return other
            instanceof
            OpenResult(var thatPlaintext, var thatProvenance, var thatStaleness, var thatOpenedBy)
        && Arrays.equals(plaintext, thatPlaintext)
        && provenance.equals(thatProvenance)
        && staleness.equals(thatStaleness)
        && openedBy.equals(thatOpenedBy);
  }

  @Override
  public int hashCode() {
    return Objects.hash(Arrays.hashCode(plaintext), provenance, staleness, openedBy);
  }

  /** Never prints the plaintext. */
  @Override
  public String toString() {
    return "OpenResult[provenance="
        + provenance
        + ", staleness="
        + staleness
        + ", openedBy="
        + openedBy
        + "]";
  }
}
