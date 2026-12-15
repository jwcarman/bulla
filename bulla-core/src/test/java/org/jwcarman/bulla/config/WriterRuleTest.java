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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class WriterRuleTest {

  @Nested
  class Written_by {

    @Test
    void keeps_the_names_in_declaration_order_and_cannot_be_changed() {
      var names = new LinkedHashSet<>(List.of("pricing", "billing", "audit"));

      var rule = new WriterRule.WrittenBy(names);
      names.clear();

      assertThat(rule.identities()).containsExactly("pricing", "billing", "audit");
      var identities = rule.identities();
      assertThatThrownBy(() -> identities.add("other"))
          .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void needs_at_least_one_identity() {
      Set<String> none = Set.of();

      assertThatThrownBy(() -> new WriterRule.WrittenBy(none))
          .isExactlyInstanceOf(IllegalArgumentException.class)
          .hasMessage("writtenBy needs at least one identity");
    }

    @Test
    void refuses_a_blank_name() {
      Set<String> blank = Set.of("pricing", " ");

      assertThatThrownBy(() -> new WriterRule.WrittenBy(blank))
          .isExactlyInstanceOf(IllegalArgumentException.class)
          .hasMessage("writtenBy identity names must not be blank");
    }

    @Test
    void refuses_a_null_set_or_name() {
      Set<String> withNull = new HashSet<>(Arrays.asList("pricing", null));

      assertThatThrownBy(() -> new WriterRule.WrittenBy(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("identities");
      assertThatThrownBy(() -> new WriterRule.WrittenBy(withNull))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("identity");
    }
  }
}
