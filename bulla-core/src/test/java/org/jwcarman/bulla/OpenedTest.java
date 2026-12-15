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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;

import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.Staleness.Fix;
import org.jwcarman.bulla.Staleness.Reason;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OpenedTest {

  private static final Staleness CURRENT = new Staleness(false, Fix.NONE, Set.of());
  private static final Staleness OLD_CIPHER =
      new Staleness(true, Fix.REENCRYPT, Set.of(Reason.CIPHER));

  private static Opened opened() {
    return new Opened(
        new byte[] {1, 2, 3}, new Writer.Unsigned(), "key", Optional.of("v1"), CURRENT);
  }

  @Nested
  class Opened_values {

    @Test
    void bytes_are_copied_in_and_out() {
      byte[] source = {1, 2, 3};
      var opened = new Opened(source, new Writer.Unsigned(), "key", Optional.empty(), CURRENT);
      source[0] = 9;
      opened.bytes()[1] = 9;

      assertThat(opened.bytes()).containsExactly(1, 2, 3);
    }

    @Test
    void to_string_omits_the_bytes() {
      var opened =
          new Opened(
              "secret".getBytes(UTF_8),
              new Writer.Signed("id", "sid", "ML-DSA-65"),
              "key",
              Optional.of("v1"),
              CURRENT);

      assertThat(opened.toString())
          .doesNotContain("secret")
          .contains("key")
          .contains("sid")
          .contains("v1");
    }

    @Test
    void equal_contents_are_equal() {
      assertThat(opened()).isEqualTo(opened()).hasSameHashCodeAs(opened());
    }

    static Stream<Named<Object>> differentValues() {
      return Stream.of(
          named(
              "other bytes",
              new Opened(new byte[] {1}, new Writer.Unsigned(), "key", Optional.of("v1"), CURRENT)),
          named(
              "other writer",
              new Opened(
                  new byte[] {1, 2, 3},
                  new Writer.Signed("id", "s", "ML-DSA-65"),
                  "key",
                  Optional.of("v1"),
                  CURRENT)),
          named(
              "other key name",
              new Opened(
                  new byte[] {1, 2, 3},
                  new Writer.Unsigned(),
                  "other",
                  Optional.of("v1"),
                  CURRENT)),
          named(
              "other key version",
              new Opened(
                  new byte[] {1, 2, 3}, new Writer.Unsigned(), "key", Optional.empty(), CURRENT)),
          named(
              "other staleness",
              new Opened(
                  new byte[] {1, 2, 3},
                  new Writer.Unsigned(),
                  "key",
                  Optional.of("v1"),
                  OLD_CIPHER)),
          named("not an Opened", "key"));
    }

    @ParameterizedTest
    @MethodSource("differentValues")
    void any_difference_makes_them_unequal(Object other) {
      assertThat(opened()).isNotEqualTo(other);
    }

    @Test
    void nulls_are_refused() {
      var writer = new Writer.Unsigned();
      var version = Optional.<String>empty();

      assertThatThrownBy(() -> new Opened(new byte[0], writer, null, version, CURRENT))
          .isInstanceOf(NullPointerException.class);
    }
  }

  @Nested
  class Open_only_values {

    private Opened openOnly() {
      return new Opened(new byte[] {1, 2, 3}, new Writer.Unsigned(), "key", Optional.empty(), null);
    }

    @Test
    void staleness_is_refused_when_there_is_none() {
      var opened = openOnly();

      assertThatThrownBy(opened::staleness)
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("this Bulla instance is open-only");
    }

    @Test
    void they_compare_print_and_hash_without_staleness() {
      var withStaleness =
          new Opened(new byte[] {1, 2, 3}, new Writer.Unsigned(), "key", Optional.empty(), CURRENT);

      assertThat(openOnly())
          .isEqualTo(openOnly())
          .hasSameHashCodeAs(openOnly())
          .isNotEqualTo(withStaleness);
      assertThat(withStaleness).isNotEqualTo(openOnly());
      assertThat(openOnly().toString()).contains("staleness=undefined (open-only)");
    }
  }

  @Nested
  class Staleness_values {

    static Stream<Arguments> consistent() {
      return Stream.of(
          Arguments.of(false, Fix.NONE, Set.of()),
          Arguments.of(true, Fix.REWRAP, Set.of(Reason.SLOT_SET)),
          Arguments.of(true, Fix.RESIGN, Set.of(Reason.SIGNER)));
    }

    @ParameterizedTest
    @MethodSource("consistent")
    void consistent_values_are_accepted(boolean stale, Fix fix, Set<Reason> reasons) {
      assertThatCode(() -> new Staleness(stale, fix, reasons)).doesNotThrowAnyException();
    }

    static Stream<Arguments> inconsistent() {
      return Stream.of(
          Arguments.of(true, Fix.REWRAP, Set.of()),
          Arguments.of(false, Fix.NONE, Set.of(Reason.CIPHER)),
          Arguments.of(true, Fix.NONE, Set.of(Reason.CIPHER)),
          Arguments.of(false, Fix.REWRAP, Set.of()));
    }

    @ParameterizedTest
    @MethodSource("inconsistent")
    void inconsistent_values_are_refused(boolean stale, Fix fix, Set<Reason> reasons) {
      assertThatThrownBy(() -> new Staleness(stale, fix, reasons))
          .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void reasons_are_copied() {
      var reasons = new HashSet<>(Set.of(Reason.CIPHER));
      var staleness = new Staleness(true, Fix.REENCRYPT, reasons);
      reasons.add(Reason.SIGNER);

      assertThat(staleness.reasons()).containsExactly(Reason.CIPHER);
    }

    @Test
    void reasons_iterate_in_declaration_order() {
      var reasons = new LinkedHashSet<Reason>();
      reasons.add(Reason.SIGNER);
      reasons.add(Reason.DECRYPT_ONLY_KEY);
      reasons.add(Reason.CIPHER);

      var staleness = new Staleness(true, Fix.REENCRYPT, reasons);

      assertThat(staleness.reasons())
          .containsExactly(Reason.CIPHER, Reason.DECRYPT_ONLY_KEY, Reason.SIGNER);
    }

    @Test
    void reasons_cannot_be_changed() {
      var reasons = OLD_CIPHER.reasons();

      assertThatThrownBy(() -> reasons.add(Reason.SIGNER))
          .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void no_reasons_are_an_empty_unchangeable_set() {
      var reasons = CURRENT.reasons();

      assertThat(reasons).isEmpty();
      assertThatThrownBy(reasons::clear).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void a_null_reason_is_refused() {
      var reasons = new HashSet<Reason>();
      reasons.add(null);

      assertThatThrownBy(() -> new Staleness(true, Fix.REWRAP, reasons))
          .isInstanceOf(NullPointerException.class);
    }
  }

  @Nested
  class Writer_values {

    @Test
    void a_signed_writer_needs_both_ids() {
      assertThatThrownBy(() -> new Writer.Signed("id", null, "ML-DSA-65"))
          .isInstanceOf(NullPointerException.class);
    }

    @Test
    void a_signed_writer_needs_its_identity() {
      assertThatThrownBy(() -> new Writer.Signed(null, "sid", "ML-DSA-65"))
          .isInstanceOf(NullPointerException.class)
          .hasMessage("identity");
    }
  }
}
