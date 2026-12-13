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

import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import org.jwcarman.bulla.internal.engine.Policy;

/**
 * A fully verified envelope: its plaintext, its writer (the trusted signer whose signature over the
 * header and the body verified, if any), which configured key opened it and whether it is stale.
 * Every value here was authenticated or reported by the backend that opened it; none is read from
 * unauthenticated header text.
 *
 * <p>An {@code Opened} from an open-only instance has no staleness: {@link #staleness()} throws, so
 * a record deconstruction pattern, or a reflective serializer that calls every accessor, throws on
 * it too.
 *
 * @param bytes the plaintext; copied in and out
 * @param writer the signer whose signature over this content verified, or {@link Writer.Unsigned}
 * @param keyName the configured name of the key that opened the envelope
 * @param keyVersion the key version the backend reported on recovery, if it has one
 * @param staleness whether, why and how the envelope should be migrated; null only from an
 *     open-only instance, which has no seal configuration to measure staleness against
 */
public record Opened(
    byte[] bytes, Writer writer, String keyName, Optional<String> keyVersion, Staleness staleness) {

  /** Rejects nulls, except a missing staleness, and copies the plaintext. */
  public Opened {
    bytes = Objects.requireNonNull(bytes, "bytes").clone();
    Objects.requireNonNull(writer, "writer");
    Objects.requireNonNull(keyName, "keyName");
    Objects.requireNonNull(keyVersion, "keyVersion");
  }

  /**
   * Returns a copy of the plaintext.
   *
   * @return a new array
   */
  @Override
  public byte[] bytes() {
    return bytes.clone();
  }

  /**
   * Returns whether, why and how the envelope should be migrated, measured against the opening
   * instance's seal configuration.
   *
   * @return the staleness
   * @throws IllegalStateException if the envelope was opened by an open-only instance, which has no
   *     seal configuration to measure it against
   */
  @Override
  public Staleness staleness() {
    if (staleness == null) {
      throw new IllegalStateException(Policy.OPEN_ONLY);
    }
    return staleness;
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof Opened that && sameAs(that);
  }

  private boolean sameAs(Opened that) {
    return Arrays.equals(bytes, that.bytes)
        && writer.equals(that.writer)
        && keyName.equals(that.keyName)
        && keyVersion.equals(that.keyVersion)
        && Objects.equals(staleness, that.staleness);
  }

  @Override
  public int hashCode() {
    return Objects.hash(Arrays.hashCode(bytes), writer, keyName, keyVersion, staleness);
  }

  /** Never prints the plaintext. */
  @Override
  public String toString() {
    return "Opened[writer="
        + writer
        + ", keyName="
        + keyName
        + ", keyVersion="
        + keyVersion
        + ", staleness="
        + (staleness == null ? "undefined (open-only)" : staleness)
        + "]";
  }
}
