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
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.builder;

import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Staleness.Reason;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OpenedTest {

  private static final Staleness CURRENT = new Staleness.Current();
  private static final OpenedBy OPENED_BY = new OpenedBy("key", Optional.of("v1"));

  @Nested
  class Opened_values {

    @Test
    void to_string_omits_the_value() {
      var opened =
          new Opened<>(
              "secret",
              new Provenance.Signed("id", "sid", "ML-DSA-65"),
              new Staleness.Stale(Set.of(Reason.CIPHER)),
              OPENED_BY);

      assertThat(opened.toString())
          .doesNotContain("secret")
          .contains("sid")
          .contains("CIPHER")
          .contains("key")
          .contains("v1");
    }

    @Test
    void equal_components_are_equal() {
      var one = new Opened<>("v", new Provenance.Unsigned(), CURRENT, OPENED_BY);
      var two = new Opened<>("v", new Provenance.Unsigned(), CURRENT, OPENED_BY);

      assertThat(one).isEqualTo(two).hasSameHashCodeAs(two);
    }

    @Test
    void a_byte_array_value_is_compared_by_reference() {
      byte[] array = {1, 2, 3};
      var same = new Opened<>(array, new Provenance.Unsigned(), CURRENT, OPENED_BY);
      var sameArray = new Opened<>(array, new Provenance.Unsigned(), CURRENT, OPENED_BY);
      var copy = new Opened<>(array.clone(), new Provenance.Unsigned(), CURRENT, OPENED_BY);

      assertThat(same).isEqualTo(sameArray).isNotEqualTo(copy);
    }

    @Test
    void nulls_are_refused() {
      var writer = new Provenance.Unsigned();

      assertThatThrownBy(() -> new Opened<>(null, writer, CURRENT, OPENED_BY))
          .isInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> new Opened<>("v", writer, null, OPENED_BY))
          .isInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> new Opened<>("v", null, CURRENT, OPENED_BY))
          .isInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> new Opened<>("v", writer, CURRENT, null))
          .isInstanceOf(NullPointerException.class);
    }
  }

  @Nested
  class Opened_by_values {

    @Test
    void they_carry_the_key_name_and_version() {
      var bulla = builder().key(ConfigFixtures.local("a")).build();

      var opened =
          Ops.open(bulla, Envelope.fromBytes(Ops.seal(bulla, new byte[] {1}, CTX).bytes()), CTX);

      assertThat(opened.openedBy().keyName()).isEqualTo("a");
      assertThat(opened.openedBy().keyVersion()).isEmpty();
    }

    @Test
    void a_version_the_backend_reports_is_carried() {
      var key = ScriptedKeyWrapper.key("s");
      var bulla =
          builder().key(key).keyWrapper(new ScriptedKeyWrapper().versions("1", "7")).build();

      var opened =
          Ops.open(bulla, Envelope.fromBytes(Ops.seal(bulla, new byte[] {1}, CTX).bytes()), CTX);

      assertThat(opened.openedBy()).isEqualTo(new OpenedBy("s", Optional.of("7")));
    }

    @Test
    void nulls_are_refused() {
      assertThatThrownBy(() -> new OpenedBy(null, Optional.empty()))
          .isInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> new OpenedBy("key", null)).isInstanceOf(NullPointerException.class);
    }
  }

  @Nested
  class Open_only_values {

    @Test
    void staleness_is_unmeasured() {
      var sealer = builder().key(ConfigFixtures.local("a")).build();
      var opener = builder().key(ConfigFixtures.local("a")).openOnly().build();

      var opened =
          Ops.open(opener, Envelope.fromBytes(Ops.seal(sealer, new byte[] {1}, CTX).bytes()), CTX);

      assertThat(opened.staleness()).isEqualTo(new Staleness.Unmeasured());
    }
  }

  @Nested
  class Staleness_values {

    @Test
    void a_stale_value_needs_a_reason() {
      var none = Set.<Reason>of();
      var noneEnum = EnumSet.noneOf(Reason.class);

      assertThatThrownBy(() -> new Staleness.Stale(none))
          .isInstanceOf(IllegalArgumentException.class);
      assertThatThrownBy(() -> new Staleness.Stale(noneEnum))
          .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void reasons_are_copied() {
      var reasons = new HashSet<>(Set.of(Reason.CIPHER));
      var staleness = new Staleness.Stale(reasons);
      reasons.add(Reason.SIGNER);

      assertThat(staleness.reasons()).containsExactly(Reason.CIPHER);
    }

    @Test
    void reasons_iterate_in_declaration_order() {
      var reasons = new LinkedHashSet<Reason>();
      reasons.add(Reason.CONTEXT);
      reasons.add(Reason.SIGNER);
      reasons.add(Reason.DECRYPT_ONLY_KEY);
      reasons.add(Reason.CIPHER);

      assertThat(new Staleness.Stale(reasons).reasons())
          .containsExactly(Reason.CIPHER, Reason.DECRYPT_ONLY_KEY, Reason.SIGNER, Reason.CONTEXT);
    }

    @Test
    void reasons_cannot_be_changed() {
      var reasons = new Staleness.Stale(Set.of(Reason.CIPHER)).reasons();

      assertThatThrownBy(() -> reasons.add(Reason.SIGNER))
          .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void a_null_reason_is_refused() {
      var reasons = new HashSet<Reason>();
      reasons.add(null);

      assertThatThrownBy(() -> new Staleness.Stale(reasons))
          .isInstanceOf(NullPointerException.class);
    }

    @Test
    void the_cases_switch_exhaustively() {
      Staleness staleness = new Staleness.Current();

      String label =
          switch (staleness) {
            case Staleness.Current _ -> "current";
            case Staleness.Stale _ -> "stale";
            case Staleness.Unmeasured _ -> "unmeasured";
          };

      assertThat(label).isEqualTo("current");
    }
  }

  @Nested
  class Writer_values {

    @Test
    void a_signed_writer_needs_both_ids() {
      assertThatThrownBy(() -> new Provenance.Signed("id", null, "ML-DSA-65"))
          .isInstanceOf(NullPointerException.class);
    }

    @Test
    void a_signed_writer_needs_its_identity() {
      assertThatThrownBy(() -> new Provenance.Signed(null, "sid", "ML-DSA-65"))
          .isInstanceOf(NullPointerException.class)
          .hasMessage("identity");
    }
  }
}
