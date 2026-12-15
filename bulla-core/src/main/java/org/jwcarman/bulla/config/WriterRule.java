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
package org.jwcarman.bulla.config;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Who writes a kind's values: the writer's signing behaviour and, on the reading side, which
 * writers are accepted.
 */
public sealed interface WriterRule {

  /**
   * The writer signs as one of these identities, and readers accept only these identities; unsigned
   * values are refused.
   *
   * @param identities the identity names, at least one, each non-blank, in declaration order
   */
  record WrittenBy(Set<String> identities) implements WriterRule {

    /**
     * Copies the names, keeping their order.
     *
     * @throws NullPointerException if the set or a name is null
     * @throws IllegalArgumentException if the set is empty or a name is blank
     */
    public WrittenBy {
      Objects.requireNonNull(identities, "identities");
      if (identities.isEmpty()) {
        throw new IllegalArgumentException("writtenBy needs at least one identity");
      }
      for (String identity : identities) {
        Objects.requireNonNull(identity, "identity");
        if (identity.isBlank()) {
          throw new IllegalArgumentException("writtenBy identity names must not be blank");
        }
      }
      identities = Collections.unmodifiableSet(new LinkedHashSet<>(identities));
    }
  }

  /**
   * The writer never signs. Readers accept unsigned values, subject to the opening key's signature
   * policy, and also signed values from any trusted writer: this states what the writer does, and
   * does not refuse signatures.
   */
  record Unsigned() implements WriterRule {}

  /**
   * Neither declared: the writer signs as the service's default signer if it has one, and readers
   * accept any trusted writer, subject to the opening key's signature policy.
   */
  record AnyTrusted() implements WriterRule {}
}
