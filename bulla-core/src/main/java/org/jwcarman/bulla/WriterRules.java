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

import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;
import org.jwcarman.bulla.config.WriterRule;

/** The writer-rule declarations {@link Kind} and {@link RawKind} share. */
final class WriterRules {

  private WriterRules() {}

  /**
   * The rule after {@code writtenBy(identities)}.
   *
   * @param current the rule so far; anything but {@link WriterRule.AnyTrusted} is refused
   * @param label the kind's purpose or label, for messages
   * @throws IllegalArgumentException if a rule is already declared, or a name is missing, blank or
   *     repeated
   */
  static WriterRule writtenBy(WriterRule current, String label, String... identities) {
    Objects.requireNonNull(identities, "identities");
    requireUndeclared(current, label);
    Set<String> names = new LinkedHashSet<>();
    for (String identity : identities) {
      Objects.requireNonNull(identity, "identity");
      if (!names.add(identity)) {
        throw new IllegalArgumentException(
            "kind '" + label + "' names writer identity '" + identity + "' twice");
      }
    }
    if (names.isEmpty()) {
      throw new IllegalArgumentException("kind '" + label + "': writtenBy needs an identity");
    }
    if (names.stream().anyMatch(String::isBlank)) {
      throw new IllegalArgumentException("kind '" + label + "': writtenBy names a blank identity");
    }
    return new WriterRule.WrittenBy(names);
  }

  /**
   * The rule after {@code unsigned()}.
   *
   * @throws IllegalArgumentException if a rule is already declared
   */
  static WriterRule unsigned(WriterRule current, String label) {
    requireUndeclared(current, label);
    return new WriterRule.Unsigned();
  }

  private static void requireUndeclared(WriterRule current, String label) {
    switch (current) {
      case WriterRule.AnyTrusted _ -> {
        // Nothing declared yet.
      }
      case WriterRule.WrittenBy _ ->
          throw new IllegalArgumentException(
              "kind '"
                  + label
                  + "' already declares writtenBy; declare writtenBy or unsigned once");
      case WriterRule.Unsigned _ ->
          throw new IllegalArgumentException(
              "kind '" + label + "' already declares unsigned; declare writtenBy or unsigned once");
    }
  }
}
