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
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.filled;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SlotTest {

  private static final List<Field> FIELDS = List.of(new Field("a", filled(2, 1)));

  private static Slot slot(
      String alg, String kid, Optional<String> version, List<Field> fields, byte[] ek) {
    return new Slot(alg, kid, version, fields, ek);
  }

  private static Slot base() {
    return slot("LOCAL", "k1", Optional.of("v1"), FIELDS, filled(48, 3));
  }

  @Nested
  class Validation {

    @Test
    void null_alg_is_refused() {
      byte[] ek = filled(48, 3);
      assertThatNullPointerException()
          .isThrownBy(() -> slot(null, "k1", Optional.empty(), FIELDS, ek));
    }

    @Test
    void null_kid_is_refused() {
      byte[] ek = filled(48, 3);
      assertThatNullPointerException()
          .isThrownBy(() -> slot("LOCAL", null, Optional.empty(), FIELDS, ek));
    }

    @Test
    void null_key_version_is_refused() {
      byte[] ek = filled(48, 3);
      assertThatNullPointerException().isThrownBy(() -> slot("LOCAL", "k1", null, FIELDS, ek));
    }

    @Test
    void wrong_length_ek_is_refused() {
      byte[] ek = filled(47, 3);
      assertThatIllegalArgumentException()
          .isThrownBy(() -> slot("LOCAL", "k1", Optional.empty(), FIELDS, ek))
          .withMessage("ek must be 48 bytes");
    }
  }

  @Nested
  class Defensive_copies {

    @Test
    void ek_accessor_returns_a_copy() {
      Slot slot = base();

      slot.ek()[0] = 99;

      assertThat(slot.ek()).isEqualTo(filled(48, 3));
    }

    @Test
    void fields_are_copied_on_construction() {
      List<Field> mutable = new ArrayList<>(FIELDS);
      Slot slot = slot("LOCAL", "k1", Optional.empty(), mutable, filled(48, 3));

      mutable.clear();

      assertThat(slot.fields()).isEqualTo(FIELDS);
    }
  }

  @Test
  void field_bytes_are_count_then_name_and_value() {
    Slot slot = slot("LOCAL", "k1", Optional.empty(), FIELDS, filled(48, 3));

    assertThat(slot.fieldBytes()).containsExactly(1, 1, 'a', 0, 2, 1, 1);
  }

  @Nested
  class Equality {

    @Test
    void equal_content_is_equal_with_the_same_hash_code() {
      assertThat(base()).isEqualTo(base()).hasSameHashCodeAs(base()).isEqualTo(base());
    }

    @Test
    void a_different_alg_is_not_equal() {
      assertThat(base())
          .isNotEqualTo(slot("OTHER", "k1", Optional.of("v1"), FIELDS, filled(48, 3)));
    }

    @Test
    void a_different_kid_is_not_equal() {
      assertThat(base())
          .isNotEqualTo(slot("LOCAL", "k2", Optional.of("v1"), FIELDS, filled(48, 3)));
    }

    @Test
    void a_different_key_version_is_not_equal() {
      assertThat(base()).isNotEqualTo(slot("LOCAL", "k1", Optional.empty(), FIELDS, filled(48, 3)));
    }

    @Test
    void different_fields_are_not_equal() {
      assertThat(base())
          .isNotEqualTo(slot("LOCAL", "k1", Optional.of("v1"), List.of(), filled(48, 3)));
    }

    @Test
    void a_different_ek_is_not_equal() {
      assertThat(base())
          .isNotEqualTo(slot("LOCAL", "k1", Optional.of("v1"), FIELDS, filled(48, 4)));
    }

    @Test
    void null_and_other_types_are_not_equal() {
      assertThat(base()).isNotEqualTo(null).isNotEqualTo("Slot");
    }
  }

  @Test
  void to_string_shows_only_the_ek_length() {
    assertThat(base())
        .hasToString(
            "Slot[alg=LOCAL, kid=k1, keyVersion=Optional[v1],"
                + " fields=[Field[name=a, value=2 bytes]], ek=48 bytes]");
  }
}
