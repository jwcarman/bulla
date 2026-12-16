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
package org.jwcarman.bulla.hibernate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class RowKeyTest {

  @Test
  void entries_are_copied_and_sorted() {
    var source = new HashMap<String, String>();
    source.put("tenant", "acme");
    source.put("id", "7");
    var key = new RowKey(source);
    source.put("id", "8");
    assertThat(key.entries()).containsExactly(Map.entry("id", "7"), Map.entry("tenant", "acme"));
  }

  @Test
  void an_entry_is_found_by_name() {
    var key = new RowKey(Map.of("id", "7"));
    assertThat(key.entry("id")).isEqualTo("7");
  }

  @Test
  void a_missing_entry_is_refused_by_name() {
    var key = new RowKey(Map.of("id", "7"));
    assertThatIllegalArgumentException()
        .isThrownBy(() -> key.entry("tenant"))
        .withMessageContaining("tenant");
  }
}
