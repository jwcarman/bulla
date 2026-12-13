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
package org.jwcarman.bulla.internal.header;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.filled;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class FieldTest {

  @Test
  void null_name_is_refused() {
    byte[] value = filled(2, 1);
    assertThatNullPointerException().isThrownBy(() -> new Field(null, value));
  }

  @Test
  void value_is_copied_on_construction_and_on_access() {
    byte[] value = filled(2, 1);
    Field field = new Field("a", value);

    value[0] = 99;
    field.value()[1] = 99;

    assertThat(field.value()).isEqualTo(filled(2, 1));
  }

  @Nested
  class Equality {

    private final Field base = new Field("a", filled(2, 1));

    @Test
    void equal_content_is_equal_with_the_same_hash_code() {
      Field same = new Field("a", filled(2, 1));
      assertThat(base).isEqualTo(same).hasSameHashCodeAs(same).isEqualTo(base);
    }

    @Test
    void a_different_name_is_not_equal() {
      assertThat(base).isNotEqualTo(new Field("b", filled(2, 1)));
    }

    @Test
    void a_different_value_is_not_equal() {
      assertThat(base).isNotEqualTo(new Field("a", filled(2, 2)));
    }

    @Test
    void null_and_other_types_are_not_equal() {
      assertThat(base).isNotEqualTo(null).isNotEqualTo("Field");
    }
  }

  @Test
  void to_string_shows_only_the_value_length() {
    assertThat(new Field("a", filled(2, 1))).hasToString("Field[name=a, value=2 bytes]");
  }
}
