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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.logging.Level;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.error.RefusedException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ForTestsTest {

  private static final Kind<String, String> KIND =
      Kind.ofString("test.value", String.class).context("id", id -> id);

  @Nested
  class Within_one_instance {

    @Test
    void seals_and_opens_with_no_configuration() {
      Bulla bulla = Bulla.forTests();
      Envelope envelope = bulla.sealer(KIND).seal("1", "v");
      assertThat(bulla.opener(KIND).open("1", envelope).value()).isEqualTo("v");
    }

    @Test
    void reports_the_test_deployment() {
      assertThat(Bulla.forTests().summary().header().deployment()).isEqualTo("test");
    }

    @Test
    void warns_once_per_call_that_the_key_is_throwaway() {
      try (var log = LogCapture.of("org.jwcarman.bulla.Bulla")) {
        Bulla.forTests();
        assertThat(log.messages(Level.WARNING))
            .anySatisfy(message ->
                assertThat(message)
                    .contains("Bulla.forTests()", "throwaway", "Bulla.builder()", "starter"));
      }
    }
  }

  @Nested
  class Across_instances {

    @Test
    void each_instance_has_its_own_key() {
      Bulla first = Bulla.forTests();
      Bulla second = Bulla.forTests();
      Envelope envelope = first.sealer(KIND).seal("1", "v");
      Opener<String, String> opener = second.opener(KIND);
      assertThatThrownBy(() -> opener.open("1", envelope))
          .isExactlyInstanceOf(RefusedException.class);
    }
  }
}
