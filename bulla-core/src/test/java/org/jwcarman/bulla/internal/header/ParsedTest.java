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
import static org.jwcarman.bulla.internal.header.HeaderFixtures.header;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ParsedTest {

  private static final Header HEADER = header(1, false);

  private static Parsed parsed(Form form, Header header, int version, byte[] bytes, int offset) {
    return new Parsed(form, header, version, bytes, offset);
  }

  private static Parsed base() {
    return parsed(Form.ATTACHED, HEADER, 1, filled(3, 1), 10);
  }

  @Test
  void null_form_is_refused() {
    byte[] bytes = filled(3, 1);
    assertThatNullPointerException().isThrownBy(() -> parsed(null, HEADER, 1, bytes, 10));
  }

  @Test
  void header_bytes_are_copied_on_construction_and_on_access() {
    byte[] bytes = filled(3, 1);
    Parsed parsed = parsed(Form.ATTACHED, HEADER, 1, bytes, 10);

    bytes[0] = 99;
    parsed.headerBytes()[1] = 99;

    assertThat(parsed.headerBytes()).isEqualTo(filled(3, 1));
  }

  @Nested
  class Equality {

    @Test
    void equal_content_is_equal_with_the_same_hash_code() {
      assertThat(base()).isEqualTo(base()).hasSameHashCodeAs(base()).isEqualTo(base());
    }

    @Test
    void a_different_form_is_not_equal() {
      assertThat(base()).isNotEqualTo(parsed(Form.DETACHED_HEADER, HEADER, 1, filled(3, 1), 10));
    }

    @Test
    void a_different_header_is_not_equal() {
      assertThat(base())
          .isNotEqualTo(parsed(Form.ATTACHED, header(2, false), 1, filled(3, 1), 10))
          .isNotEqualTo(parsed(Form.ATTACHED, null, 1, filled(3, 1), 10));
    }

    @Test
    void a_null_header_equals_a_null_header() {
      assertThat(parsed(Form.DETACHED_BODY, null, 1, new byte[0], 6))
          .isEqualTo(parsed(Form.DETACHED_BODY, null, 1, new byte[0], 6));
    }

    @Test
    void a_different_data_version_is_not_equal() {
      assertThat(base()).isNotEqualTo(parsed(Form.ATTACHED, HEADER, 2, filled(3, 1), 10));
    }

    @Test
    void different_header_bytes_are_not_equal() {
      assertThat(base()).isNotEqualTo(parsed(Form.ATTACHED, HEADER, 1, filled(3, 2), 10));
    }

    @Test
    void a_different_body_offset_is_not_equal() {
      assertThat(base()).isNotEqualTo(parsed(Form.ATTACHED, HEADER, 1, filled(3, 1), 11));
    }

    @Test
    void null_and_other_types_are_not_equal() {
      assertThat(base()).isNotEqualTo(null).isNotEqualTo("Parsed");
    }
  }

  @Test
  void to_string_shows_the_header_byte_count_only() {
    assertThat(base())
        .hasToString("Parsed[form=ATTACHED, dataVersion=1, headerBytes=3 bytes, bodyOffset=10]");
  }
}
