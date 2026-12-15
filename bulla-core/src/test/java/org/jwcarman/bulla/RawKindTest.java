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
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

import java.util.Set;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.config.WriterRule;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class RawKindTest {

  private static final Context CURRENT = Context.of("purpose", "api-token", "tenant", "new");
  private static final Context FROM = Context.of("purpose", "api-token", "tenant", "old");

  @Nested
  class A_new_raw_kind {

    @Test
    void is_labelled_raw() {
      assertThat(Kind.raw().label()).isEqualTo("raw");
    }

    @Test
    void trusts_any_writer_and_has_no_previous_context() {
      RawKind raw = Kind.raw();

      assertThat(raw.writerRule()).isEqualTo(new WriterRule.AnyTrusted());
      assertThat(raw.hasPrevious()).isFalse();
      assertThat(raw.previousContextsFor(CURRENT)).isEmpty();
    }

    @Test
    void equals_every_other_new_raw_kind() {
      assertThat(Kind.raw()).isEqualTo(Kind.raw()).hasSameHashCodeAs(Kind.raw());
    }

    @Test
    void to_string_is_its_label() {
      assertThat(Kind.raw()).hasToString("RawKind[raw]");
    }
  }

  @Nested
  class Writer_rule {

    @Test
    void written_by_names_the_identities() {
      assertThat(Kind.raw().writtenBy("a", "b").writerRule())
          .isEqualTo(new WriterRule.WrittenBy(Set.of("a", "b")));
    }

    @Test
    void unsigned_declares_an_unsigned_writer() {
      assertThat(Kind.raw().unsigned().writerRule()).isEqualTo(new WriterRule.Unsigned());
    }

    @Test
    void leaves_the_original_unchanged() {
      RawKind raw = Kind.raw();

      raw.writtenBy("a");

      assertThat(raw.writerRule()).isEqualTo(new WriterRule.AnyTrusted());
    }

    @Test
    void written_by_with_no_names_is_refused() {
      RawKind raw = Kind.raw();

      assertThatIllegalArgumentException().isThrownBy(raw::writtenBy);
    }

    @Test
    void written_by_with_a_blank_name_is_refused() {
      RawKind raw = Kind.raw();

      assertThatIllegalArgumentException().isThrownBy(() -> raw.writtenBy(""));
    }

    @Test
    void unsigned_after_written_by_is_refused_naming_raw() {
      RawKind raw = Kind.raw().writtenBy("a");

      assertThatIllegalArgumentException().isThrownBy(raw::unsigned).withMessageContaining("raw");
    }

    @Test
    void written_by_after_unsigned_is_refused() {
      RawKind raw = Kind.raw().unsigned();

      assertThatIllegalArgumentException().isThrownBy(() -> raw.writtenBy("a"));
    }

    @Test
    void written_by_twice_is_refused() {
      RawKind raw = Kind.raw().writtenBy("a");

      assertThatIllegalArgumentException().isThrownBy(() -> raw.writtenBy("b"));
    }
  }

  @Nested
  class Previous_contexts {

    @Test
    void map_the_current_context_in_declaration_order() {
      RawKind raw = Kind.raw().previously(c -> FROM).previously(UnaryOperator.identity());

      assertThat(raw.hasPrevious()).isTrue();
      assertThat(raw.previousContextsFor(CURRENT)).containsExactly(FROM, CURRENT).isUnmodifiable();
    }

    @Test
    void a_function_returning_null_is_refused_naming_raw_and_previous_context() {
      RawKind raw = Kind.raw().previously(c -> null);

      assertThatIllegalArgumentException()
          .isThrownBy(() -> raw.previousContextsFor(CURRENT))
          .withMessageContaining("raw")
          .withMessageContaining("previous context");
    }

    @Test
    void a_null_function_is_refused() {
      RawKind raw = Kind.raw();

      assertThatNullPointerException().isThrownBy(() -> raw.previously(null));
    }

    @Test
    void a_null_current_context_is_refused() {
      RawKind raw = Kind.raw().previously(c -> FROM);

      assertThatNullPointerException().isThrownBy(() -> raw.previousContextsFor(null));
    }
  }

  @Nested
  class Equality {

    private static final UnaryOperator<Context> PREVIOUS = c -> FROM;

    @Test
    void equal_writer_rules_and_the_same_previous_functions_are_equal() {
      RawKind a = Kind.raw().writtenBy("a").previously(PREVIOUS);
      RawKind b = Kind.raw().writtenBy("a").previously(PREVIOUS);

      assertThat(a).isEqualTo(b).hasSameHashCodeAs(b);
    }

    @Test
    void a_different_writer_rule_is_not_equal() {
      assertThat(Kind.raw().unsigned()).isNotEqualTo(Kind.raw());
    }

    @Test
    void a_different_previous_function_is_not_equal() {
      UnaryOperator<Context> other = c -> FROM;

      assertThat(Kind.raw().previously(other)).isNotEqualTo(Kind.raw().previously(PREVIOUS));
    }

    @Test
    void is_not_equal_to_other_types() {
      assertThat(Kind.raw()).isNotEqualTo(null).isNotEqualTo("raw");
    }
  }
}
