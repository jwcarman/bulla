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
package org.jwcarman.bulla.hibernate.binding;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.time.LocalDate;
import java.util.UUID;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class TextFormsTest {

  enum Color {
    RED
  }

  @Test
  void uuid_is_canonical_lower_case() {
    var id = UUID.fromString("0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9");
    assertThat(TextForms.text(id)).isEqualTo("0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9");
  }

  @Test
  void integers_are_decimal() {
    assertThat(TextForms.text(3)).isEqualTo("3");
    assertThat(TextForms.text(-7L)).isEqualTo("-7");
    assertThat(TextForms.text((short) 12)).isEqualTo("12");
  }

  @Test
  void strings_are_unchanged() {
    assertThat(TextForms.text("Acme Corp")).isEqualTo("Acme Corp");
  }

  @Test
  void supported_types_include_primitives_and_wrappers() {
    assertThat(TextForms.supports(int.class)).isTrue();
    assertThat(TextForms.supports(Integer.class)).isTrue();
    assertThat(TextForms.supports(long.class)).isTrue();
    assertThat(TextForms.supports(Long.class)).isTrue();
    assertThat(TextForms.supports(short.class)).isTrue();
    assertThat(TextForms.supports(Short.class)).isTrue();
    assertThat(TextForms.supports(String.class)).isTrue();
    assertThat(TextForms.supports(UUID.class)).isTrue();
  }

  @Test
  void enums_are_not_supported() {
    assertThat(TextForms.supports(Color.class)).isFalse();
  }

  @Test
  void local_dates_are_not_supported() {
    assertThat(TextForms.supports(LocalDate.class)).isFalse();
  }

  @Test
  void text_of_an_unsupported_value_names_its_type_not_its_value() {
    var date = LocalDate.of(2026, 12, 15);
    assertThatIllegalArgumentException()
        .isThrownBy(() -> TextForms.text(date))
        .withMessageContaining("LocalDate")
        .withMessageNotContaining("2026");
  }

  @Test
  void null_has_no_text_form() {
    assertThatIllegalArgumentException().isThrownBy(() -> TextForms.text(null));
  }
}
