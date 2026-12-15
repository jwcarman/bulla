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

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.OpenedBy;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.Staleness.Reason;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OpenResultTest {

  private static final byte[] PLAINTEXT = {1, 2, 3};
  private static final Provenance WRITER = new Provenance.Signed("writer", "writer-sid", "alg");
  private static final Staleness CURRENT = new Staleness.Current();
  private static final OpenedBy OPENED_BY = new OpenedBy("main", Optional.of("v1"));

  private static OpenResult result() {
    return new OpenResult(PLAINTEXT.clone(), WRITER, CURRENT, OPENED_BY);
  }

  @Nested
  class Equality {

    @Test
    void equal_contents_are_equal_whatever_the_plaintext_array() {
      assertThat(result()).isEqualTo(result()).hasSameHashCodeAs(result());
    }

    static Stream<OpenResult> differing() {
      return Stream.of(
          new OpenResult(new byte[] {1, 2, 4}, WRITER, CURRENT, OPENED_BY),
          new OpenResult(PLAINTEXT, new Provenance.Unsigned(), CURRENT, OPENED_BY),
          new OpenResult(PLAINTEXT, WRITER, new Staleness.Stale(Set.of(Reason.CIPHER)), OPENED_BY),
          new OpenResult(PLAINTEXT, WRITER, CURRENT, new OpenedBy("main", Optional.of("v2"))));
    }

    @ParameterizedTest
    @MethodSource("differing")
    void any_differing_component_is_unequal(OpenResult other) {
      assertThat(result()).isNotEqualTo(other);
    }

    @Test
    void is_not_equal_to_another_type() {
      OpenResult result = result();

      assertThat(result).isNotEqualTo(result.plaintext());
    }
  }

  @Nested
  class To_string {

    @Test
    void names_everything_but_the_plaintext() {
      String text = result().toString();

      assertThat(text)
          .isEqualTo(
              "OpenResult[provenance="
                  + WRITER
                  + ", staleness="
                  + CURRENT
                  + ", openedBy="
                  + OPENED_BY
                  + "]")
          .doesNotContain("[1, 2, 3]");
    }
  }
}
